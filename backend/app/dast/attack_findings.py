"""Convert attack-harness results into SecureScope ``Finding`` objects.

Mirrors :mod:`app.dast.findings` (the Nuclei converter) so that
attack-injection findings merge seamlessly with SAST/SCA/Nuclei findings in
the Correlation stage.  Remediation is generated **offline** from
deterministic, CWE-keyed templates — no external LLM call — so scans stay
reproducible in CI.
"""

from __future__ import annotations

import hashlib

from ..models import Finding, Remediation, RiskFactors, Severity

from .attacks import AttackResult

_SEVERITY_BASE_SCORE = {
    Severity.critical: 9.4,
    Severity.high: 8.1,
    Severity.medium: 5.7,
    Severity.low: 3.2,
}

# Offline remediation templates keyed by CWE: (summary, suggested diff).
_REMEDIATION: dict[str, tuple[str, str]] = {
    "CWE-89": (
        "Use parameterised queries / an ORM. Never build SQL by string "
        "concatenation. Add strict input validation and least-privilege DB roles.",
        '- cursor.execute(f"SELECT * FROM accounts WHERE id={uid}")\n'
        '+ cursor.execute("SELECT * FROM accounts WHERE id = %s", [uid])',
    ),
    "CWE-78": (
        "Never pass user input to a shell. Use an argument array with the "
        "language's exec API and an allowlist of permitted operations.",
        "- os.system(f\"convert {user_file} out.png\")\n"
        "+ subprocess.run(['convert', user_file, 'out.png'], shell=False)",
    ),
    "CWE-22": (
        "Resolve the requested path against a fixed base directory and reject "
        "anything that escapes it. Prefer an allowlist of file ids over raw paths.",
        "- open(os.path.join(base, user_path))\n"
        "+ p = (base / user_path).resolve()\n"
        "+ if not p.is_relative_to(base): raise Forbidden()\n"
        "+ open(p)",
    ),
    "CWE-79": (
        "Context-aware output encoding on every reflected value; add a strict "
        "Content-Security-Policy. Prefer framework auto-escaping templates.",
        "- return f\"<div>{name}</div>\"\n"
        "+ return render_template('page.html', name=name)  # auto-escaped",
    ),
    "CWE-918": (
        "Allowlist outbound hosts, resolve+validate the IP (block link-local / "
        "RFC1918 / metadata ranges), and disable redirects on server-side fetches.",
        "- requests.get(user_url)\n"
        "+ requests.get(validate_egress(user_url), allow_redirects=False)",
    ),
    "CWE-306": (
        "Require authentication and authorization on every sensitive route via "
        "centralized middleware; deny by default. Apply least privilege and "
        "segregation of duties for admin/financial actions.",
        "- @app.get('/admin')\n"
        "+ @app.get('/admin')\n"
        "+ @requires_role('admin')  # deny-by-default middleware",
    ),
    "CWE-209": (
        "Disable debug mode in production and return generic error pages. Log "
        "the detail server-side with a correlation id instead.",
        "- app.run(debug=True)\n"
        "+ app.run(debug=False)  # generic 500 page; details to server logs",
    ),
    "CWE-311": (
        "Never return full PANs. Mask to last-4, encrypt at rest, tokenize for "
        "storage, and keep card data inside PCI scope.",
        '- {"card_number": card.pan}\n'
        '+ {"card_last4": card.pan[-4:]}',
    ),
    "CWE-798": (
        "Rotate the exposed key immediately, remove it from responses/source, "
        "and load secrets from a vault/HSM at runtime.",
        "- AWS_KEY = 'AKIA...'\n"
        "+ AWS_KEY = secrets_manager.get('aws/key')  # never in responses",
    ),
    "CWE-400": (
        "Add load shedding and per-client rate limiting, set request/timeout "
        "budgets, and cap concurrency with a bounded worker pool.",
        "+ app.add_middleware(RateLimit, limit='100/min', burst=20)\n"
        "+ server.timeout = 15  # shed slow/abusive connections",
    ),
    "CWE-770": (
        "Introduce rate limiting (per IP / per credential) returning 429 with "
        "Retry-After, plus a WAF/CDN throttle in front of the app.",
        "+ @limiter.limit('60/minute')\n"
        "  @app.post('/login')",
    ),
    "CWE-837": (
        "Enforce idempotency keys server-side: persist the key + result and "
        "return the original response (or 409) on replay. Detect duplicate "
        "payments at the ledger with a unique constraint.",
        "+ if ledger.seen(idempotency_key):\n"
        "+     return ledger.result_for(idempotency_key)  # no double charge\n"
        "  post_transaction(...)",
    ),
    "CWE-319": (
        "Serve exclusively over TLS and send HSTS with a long max-age and "
        "includeSubDomains; redirect http→https.",
        "+ Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
    ),
    "CWE-1021": (
        "Add a restrictive Content-Security-Policy and X-Frame-Options: DENY to "
        "block injection and clickjacking.",
        "+ Content-Security-Policy: default-src 'self'\n"
        "+ X-Frame-Options: DENY",
    ),
    "CWE-16": (
        "Set X-Content-Type-Options: nosniff and other baseline security "
        "headers via a central response middleware.",
        "+ X-Content-Type-Options: nosniff",
    ),
}

_DEFAULT_REMEDIATION = (
    "Review the confirmed runtime behaviour and apply the appropriate security "
    "control at the responsible endpoint.",
    "# See attack evidence for the exact request that confirmed this issue.",
)


def _finding_id(attack_id: str, endpoint: str, cwe: str) -> str:
    digest = hashlib.sha1(f"ATTACK:{attack_id}:{endpoint}:{cwe}".encode()).hexdigest()
    return f"SS-ATTACK-{digest[:8].upper()}"


def attack_results_to_findings(results: list[AttackResult]) -> list[Finding]:
    """Convert attack-harness results into SecureScope ``Finding`` objects.

    Every attack finding is confirmed dynamically, so it is marked
    ``reachable=True``.  ``confidence`` is carried through from the probe
    (``high`` for concrete signals, ``medium`` for heuristic ones).
    """
    findings: list[Finding] = []
    seen: set[str] = set()

    for res in results:
        finding_id = _finding_id(res.attack_id, res.endpoint, res.cwe)
        if finding_id in seen:
            continue
        seen.add(finding_id)

        try:
            severity = Severity(res.severity)
        except ValueError:
            severity = Severity.medium

        summary, diff = _REMEDIATION.get(res.cwe, _DEFAULT_REMEDIATION)
        base_score = _SEVERITY_BASE_SCORE[severity]
        # Confirmed-reachable boost, tempered by probe confidence.
        confidence_factor = {"high": 1.05, "medium": 0.95, "low": 0.85}.get(res.confidence, 1.0)
        score = round(min(10.0, base_score * confidence_factor), 1)

        description = res.description
        if res.payload:
            description += f"\n\nInjected: {res.payload}"
        description += f"\n\nConfirmed at: {res.method} {res.endpoint}"

        evidence = f"[ATTACK:{res.attack_id}] {res.evidence}"

        findings.append(
            Finding(
                id=finding_id,
                title=f"[Attack] {res.name}"[:160],
                severity=severity,
                score=score,
                confidence=res.confidence if res.confidence in {"high", "medium", "low"} else "medium",
                reachable=True,
                package="application",
                installed_version="runtime",
                fixed_version=None,
                file=res.endpoint,  # the responsible endpoint the UI highlights
                line=0,
                cwe=res.cwe,
                rule_id=f"SS-ATTACK-{res.attack_id}",
                evidence=evidence[:600],
                description=description[:800],
                reachability_path=[
                    f"{res.method} {res.endpoint}",
                    f"Injected: {res.payload}",
                    f"Confirmed by attack injection ({res.attack_id}) — exploitable at runtime",
                ],
                purl=None,
                references=list(res.references)[:5],
                source="dast",
                factors=RiskFactors(
                    cvss=base_score,
                    reachability=1.0,
                    exposure=1.0,
                    environment=0.95 if severity in {Severity.critical, Severity.high} else 0.85,
                ),
                remediation=Remediation(
                    available=True,
                    validated=False,
                    summary=summary,
                    diff=diff,
                    validation_status="review",
                ),
            )
        )

    return findings
