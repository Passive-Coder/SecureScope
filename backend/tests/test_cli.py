import json
from pathlib import Path

from typer.testing import CliRunner

from app.cli import app

runner = CliRunner()


def _write_vuln_repo(root: Path) -> None:
    (root / "requirements.txt").write_text("jinja2==3.1.2\n")
    (root / "app.py").write_text("import jinja2\n", encoding="utf-8")


def test_cli_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "SecureScope" in result.stdout


def test_cli_scan_gate_fails_on_reachable_high(tmp_path: Path) -> None:
    _write_vuln_repo(tmp_path)
    result = runner.invoke(app, ["scan", str(tmp_path), "--fail-on", "high", "--offline"])
    assert result.exit_code == 1  # gate failed -> non-zero CI exit


def test_cli_scan_json_format(tmp_path: Path) -> None:
    _write_vuln_repo(tmp_path)
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--format", "json", "--fail-on", "low", "--offline"]
    )
    payload = json.loads(result.stdout)
    assert payload["verdict"] in {"pass", "warn", "fail"}
    assert payload["findings"]


def test_cli_scan_sarif_to_file(tmp_path: Path) -> None:
    _write_vuln_repo(tmp_path)
    out = tmp_path / "out.sarif"
    runner.invoke(
        app,
        ["scan", str(tmp_path), "--format", "sarif", "--output", str(out), "--offline"],
    )
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
