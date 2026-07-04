"""Convert DAST scan results into SecureScope ``Finding`` objects.

Maps :class:`~app.dast.nuclei.NucleiResult` instances to the common
:class:`~app.models.Finding` model used throughout the pipeline, so DAST
findings merge seamlessly with SAST and SCA findings in Stage 04
(Correlation).
"""

from __future__ import annotations

import hashlib

from ..models import Finding, Remediation, RiskFactors, Severity

from .nuclei import NucleiResult

SEVERITY_BASE_SCORE = {
    Severity.critical: 9.4,
    Severity.high: 8.1,
    Severity.medium: 5.7,
    Severity.low: 3.2,
}

# Remediation advice keyed by CWE.
_REMEDIATION: dict[str, tuple[str, str]] = {
    "CWE-79": (
        "Sanitise all user input before reflecting it in HTML responses. "
        "Use context-aware output encoding or a CSP with strict-dynamic.",
        "- render(user_input)\n+ render(escape(user_input))",
    ),
    "CWE-89": (
        "Use parameterised queries or an ORM instead of string concatenation.",
        "- cursor.execute(f\"SELECT * FROM t WHERE id={uid}\")\n"
        "+ cursor.execute(\"SELECT * FROM t WHERE id=%s\", [uid])",
    ),
    "CWE-918": (
        "Validate and allowlist URLs before making server-side HTTP requests.",
        "- requests.get(user_url)\n+ requests.get(validate_url(user_url))",
    ),
    "CWE-942": (
        "Restrict CORS origins to trusted domains instead of using wildcards.",
        "- Access-Control-Allow-Origin: *\n+ Access-Control-Allow-Origin: https://app.example.com",
    ),
    "CWE-319": (
        "Enable HSTS by adding the Strict-Transport-Security header.",
        "- (no HSTS header)\n+ Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
    ),
    "CWE-1021": (
        "Add a Content-Security-Policy header and X-Frame-Options to prevent clickjacking.",
        "- (no CSP/X-Frame-Options)\n+ Content-Security-Policy: default-src 'self'\n"
        "+ X-Frame-Options: DENY",
    ),
    "CWE-22": (
        "Validate and sanitise file paths. Reject path traversal sequences.",
        "- open(user_path)\n+ open(sanitize_path(user_path, allowed_base))",
    ),
    "CWE-601": (
        "Validate redirect targets against an allowlist of trusted destinations.",
        "- redirect(request.args['next'])\n+ redirect(validate_redirect(request.args['next']))",
    ),
    "CWE-16": (
        "Set the X-Content-Type-Options: nosniff header to prevent MIME-type sniffing.",
        "- (no header)\n+ X-Content-Type-Options: nosniff",
    ),
    "CWE-200": (
        "Disable verbose error pages and stack traces in production.",
        "- DEBUG = True\n+ DEBUG = False",
    ),
}

_DEFAULT_REMEDIATION = (
    "Review the finding and apply the appropriate security control.",
    "# See DAST scan evidence for details",
)


def _finding_id(template_id: str, matched_at: str) -> str:
    digest = hashlib.sha1(f"DAST:{template_id}:{matched_at}".encode()).hexdigest()
    return f"SS-DAST-{digest[:8].upper()}"


def _dast_score(severity: Severity) -> float:
    """DAST findings are always confirmed-reachable, so score is higher."""
    score = SEVERITY_BASE_SCORE[severity]
    # DAST-confirmed findings get a slight boost over SAST equivalents
    return round(min(10.0, score * 1.05), 1)


def nuclei_results_to_findings(results: list[NucleiResult]) -> list[Finding]:
    """Convert a list of Nuclei results into SecureScope Finding objects.

    Every DAST finding is marked as ``reachable=True`` and
    ``confidence="high"`` because the vulnerability was confirmed by
    actually probing the running application.
    """
    findings: list[Finding] = []
    seen: set[str] = set()  # dedupe by template_id + matched_at

    for result in results:
        dedupe_key = f"{result.template_id}:{result.matched_at}"
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        try:
            severity = Severity(result.severity)
        except ValueError:
            severity = Severity.medium

        remediation_summary, remediation_diff = _REMEDIATION.get(
            result.cwe, _DEFAULT_REMEDIATION
        )

        description = result.description or result.name
        if result.matched_at:
            description += f"\n\nMatched at: {result.matched_at}"
        if result.curl_command:
            description += f"\n\nReproduction: {result.curl_command[:400]}"

        evidence_parts = [f"[DAST] {result.name}"]
        if result.matched_at:
            evidence_parts.append(f"URL: {result.matched_at}")
        if result.matcher_name:
            evidence_parts.append(f"Matcher: {result.matcher_name}")
        evidence = " · ".join(evidence_parts)

        score = _dast_score(severity)

        finding = Finding(
            id=_finding_id(result.template_id, result.matched_at),
            title=f"[DAST] {result.name}"[:160],
            severity=severity,
            score=score,
            confidence="high",
            reachable=True,  # DAST findings are always confirmed-reachable
            package="application",
            installed_version="runtime",
            fixed_version=None,
            file="(runtime)",
            line=0,
            cwe=result.cwe,
            rule_id=f"SS-DAST-{result.template_id}",
            evidence=evidence[:600],
            description=description[:800],
            reachability_path=[
                result.matched_at or result.host,
                f"Nuclei template: {result.template_id}",
                "Confirmed by DAST — vulnerability exploitable at runtime",
            ],
            purl=None,
            references=list(result.reference)[:5],
            factors=RiskFactors(
                cvss=SEVERITY_BASE_SCORE[severity],
                reachability=1.0,   # Always reachable — confirmed dynamically
                exposure=1.0,       # Exposed — reachable over HTTP
                environment=0.95 if severity in {Severity.critical, Severity.high} else 0.85,
            ),
            remediation=Remediation(
                available=True,
                validated=False,
                summary=remediation_summary,
                diff=remediation_diff,
            ),
        )
        findings.append(finding)

    return findings
