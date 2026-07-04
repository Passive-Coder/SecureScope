"""SecureScope command-line interface (Stage 01 Typer CLI / single binary).

Examples
--------
    securescope scan .
    securescope scan owner/repo --branch main --fail-on high
    securescope scan . --format sarif --output results.sarif
    securescope serve --port 8000

Exit codes map to CI state: 0 = gate passed (pass/warn), 1 = gate failed,
2 = scan error.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer

try:
    from .config import load_config
    from .models import ScanRequest, Severity
    from .pipeline import build_scan
    from .rules import load_core_rulepack
    from .sarif import to_sarif
    from .store import store
except ImportError:  # Allow `python backend/app/cli.py` execution.
    backend_root = Path(__file__).resolve().parents[1]
    if str(backend_root) not in sys.path:
        sys.path.insert(0, str(backend_root))
    from app.config import load_config
    from app.models import ScanRequest, Severity
    from app.pipeline import build_scan
    from app.rules import load_core_rulepack
    from app.sarif import to_sarif
    from app.store import store

app = typer.Typer(
    name="securescope",
    help="Context-aware security analysis for open-source dependencies.",
    add_completion=False,
    no_args_is_help=True,
)

_SEVERITY_COLOR = {
    "critical": typer.colors.BRIGHT_RED,
    "high": typer.colors.RED,
    "medium": typer.colors.YELLOW,
    "low": typer.colors.BLUE,
}
_VERDICT_COLOR = {"pass": typer.colors.GREEN, "warn": typer.colors.YELLOW, "fail": typer.colors.RED}


def _default_fail_on(repository: str) -> Severity:
    candidate = Path(repository).expanduser()
    if candidate.is_dir():
        config = load_config(candidate)
        if config.fail_on in {"critical", "high", "medium", "low"}:
            return Severity(config.fail_on)
    return Severity.high


def _print_table(scan) -> None:
    typer.secho(f"\nSecureScope · {scan.repository} @ {scan.commit}", bold=True)
    verdict = scan.verdict
    typer.secho(
        f"Verdict: {verdict.upper()}  ·  Posture score: {scan.score}/100  ·  "
        f"fail-on {scan.fail_on.value}",
        fg=_VERDICT_COLOR.get(verdict, typer.colors.WHITE),
        bold=True,
    )
    s = scan.summary
    typer.echo(
        f"Findings: {len(scan.findings)}  "
        f"(critical {s.critical}, high {s.high}, medium {s.medium}, low {s.low})  "
        f"· reachable {s.reachable} · fix-ready {s.fix_ready}\n"
    )

    if getattr(scan, "warnings", None):
        for warning in scan.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW, err=True)
        typer.echo("")

    if not scan.findings:
        typer.secho("No findings.", fg=typer.colors.GREEN)
        return
    for finding in scan.findings:
        tag = "REACH" if finding.reachable else "  -  "
        typer.secho(
            f"  [{finding.severity.value.upper():<8}] ",
            fg=_SEVERITY_COLOR.get(finding.severity.value, typer.colors.WHITE),
            nl=False,
        )
        typer.echo(
            f"{tag} {finding.title}\n"
            f"          {finding.file}:{finding.line}  ·  {finding.rule_id}  ·  "
            f"score {finding.score}  ·  {finding.cwe}"
        )


def _emit_ci_outputs(scan) -> None:
    """When running inside GitHub Actions, set step outputs and a job summary."""
    import os

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        s = scan.summary
        try:
            with open(github_output, "a", encoding="utf-8") as handle:
                handle.write(f"verdict={scan.verdict}\n")
                handle.write(f"score={scan.score}\n")
                handle.write(f"findings={len(scan.findings)}\n")
                handle.write(f"critical={s.critical}\n")
                handle.write(f"high={s.high}\n")
                handle.write(f"reachable={s.reachable}\n")
                handle.write(f"patches={len(scan.patches)}\n")
                handle.write(f"rule-pack={scan.rule_pack}\n")
        except OSError:
            pass

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        s = scan.summary
        icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(scan.verdict, "•")
        lines = [
            "## SecureScope results",
            "",
            f"{icon} **Verdict: {scan.verdict.upper()}** · Posture score "
            f"**{scan.score}/100** · gate `fail-on {scan.fail_on.value}`",
            "",
            f"`{scan.repository}` @ `{scan.commit}`",
            "",
            "| Severity | Count |",
            "| --- | --- |",
            f"| Critical | {s.critical} |",
            f"| High | {s.high} |",
            f"| Medium | {s.medium} |",
            f"| Low | {s.low} |",
            f"| **Reachable** | **{s.reachable}** |",
            f"| **Fix-ready** | **{s.fix_ready}** |",
            "",
        ]
        if scan.findings:
            lines += ["### Top findings", "", "| Severity | Rule | Location | Title |", "| --- | --- | --- | --- |"]
            for finding in scan.findings[:15]:
                lines.append(
                    f"| {finding.severity.value} | `{finding.rule_id}` | "
                    f"`{finding.file}:{finding.line}` | {finding.title} |"
                )
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
        except OSError:
            pass


@app.command()
def scan(
    repository: str = typer.Argument(
        ".", help="Local path, owner/repo, or Git URL to scan."
    ),
    branch: str = typer.Option("main", "--branch", "-b", help="Branch to scan."),
    fail_on: Optional[Severity] = typer.Option(
        None,
        "--fail-on",
        "-f",
        help="Severity that fails the gate (default: securescope.yml or 'high').",
    ),
    output_format: str = typer.Option(
        "table", "--format", help="Output format: table, json, or sarif."
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write the report to a file instead of stdout."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Skip OSV.dev network lookups (rule pack only)."
    ),
    validate_patches: bool = typer.Option(
        False,
        "--validate-patches",
        help="Apply generated patches in an isolated copy and run validation.",
    ),
) -> None:
    """Scan a repository and emit a report, gating on severity for CI."""
    if offline:
        import os

        os.environ["SECURESCOPE_OFFLINE"] = "1"

    # Resolve local paths (e.g. ".") to an absolute path before scanning.
    candidate = Path(repository).expanduser()
    if candidate.exists():
        repository = str(candidate.resolve())

    threshold = fail_on or _default_fail_on(repository)
    try:
        request = ScanRequest(
            repository=repository,
            branch=branch,
            fail_on=threshold,
            offline=offline,
            validate_patches=validate_patches,
        )
        scan_result = build_scan(request)
    except (RuntimeError, ValueError, TimeoutError) as exc:
        typer.secho(f"Scan failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    fmt = output_format.lower()
    if fmt == "json":
        rendered = json.dumps(scan_result.model_dump(by_alias=True, mode="json"), indent=2)
    elif fmt == "sarif":
        rendered = json.dumps(to_sarif(scan_result), indent=2)
    elif fmt == "table":
        rendered = None
    else:
        typer.secho(f"Unknown format: {output_format}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if rendered is not None:
        if output:
            output.write_text(rendered, encoding="utf-8")
            typer.secho(f"Wrote {fmt.upper()} report to {output}", fg=typer.colors.GREEN, err=True)
        else:
            typer.echo(rendered)
    else:
        _print_table(scan_result)
        if output:
            output.write_text(
                json.dumps(to_sarif(scan_result), indent=2), encoding="utf-8"
            )

    _emit_ci_outputs(scan_result)

    if scan_result.verdict == "fail":
        typer.secho(
            f"\nGate failed: reachable {threshold.value}+ findings present.",
            fg=typer.colors.RED,
            bold=True,
            err=True,
        )
        raise typer.Exit(code=1)


# @app.command()
# def rulepack() -> None:
#     """Print a summary of the bundled rule pack."""
#     pack = load_core_rulepack()
#     typer.secho(f"SecureScope rule pack {pack.version}", bold=True)
#     typer.echo(
#         f"  dependency rules: {len(pack.dependency_rules)}\n"
#         f"  pattern rules:    {len(pack.pattern_rules)}"
#     )


# @app.command()
# def learn() -> None:
#     """Aggregate pending developer feedback into the next rule-pack weights."""
#     result = store.run_learning()
#     typer.echo(
#         f"{result.rule_pack}: processed {result.processed} signals across "
#         f"{result.updated_rules} rules"
#     )


# @app.command("export-state")
# def export_state(
#     output: Path = typer.Option(
#         Path("securescope-state.json"), "--output", "-o", help="Export destination."
#     )
# ) -> None:
#     """Export persisted scans, feedback, and learned weights as JSON."""
#     output.write_text(json.dumps(store.export_state(), indent=2), encoding="utf-8")
#     typer.echo(f"Wrote SecureScope state to {output}")


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0", help="Bind host."),
    port: int = typer.Option(8000, help="Bind port."),
    reload: bool = typer.Option(False, "--reload", help="Enable autoreload."),
) -> None:
    """Run the SecureScope API server."""
    import uvicorn

    uvicorn.run("app.main:app", host=host, port=port, reload=reload)


@app.command()
def version() -> None:
    """Print the SecureScope version."""
    typer.echo("SecureScope 0.1.0")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
