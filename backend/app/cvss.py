"""Self-contained CVSS v3.1 base-score calculator.

SecureScope Stage 04 advertises a "CVSS calc". OSV / GHSA advisories ship a
CVSS vector string but not always a numeric base score, so we compute it from
the vector using the official CVSS v3.1 specification (no third-party
dependency). The implementation is intentionally pure and deterministic.
"""

from __future__ import annotations

import math

# Metric weights from the CVSS v3.1 specification (section 7.4).
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
# Privileges Required depends on Scope.
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}


def _roundup(value: float) -> float:
    """Round up to one decimal place, per the CVSS v3.1 appendix A."""
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a ``CVSS:3.x/AV:N/...`` string into a metric map."""
    metrics: dict[str, str] = {}
    for part in vector.strip().split("/"):
        if ":" not in part:
            continue
        key, _, raw = part.partition(":")
        key = key.strip().upper()
        if key in {"CVSS"}:
            continue
        metrics[key] = raw.strip().upper()
    return metrics


def base_score(vector: str) -> float | None:
    """Compute the CVSS v3.1 base score for a vector string.

    Returns ``None`` if the vector is missing required base metrics.
    """
    metrics = parse_vector(vector)
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        return None
    try:
        scope_changed = metrics["S"] == "C"
        pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED

        iss = 1 - (
            (1 - _CIA[metrics["C"]])
            * (1 - _CIA[metrics["I"]])
            * (1 - _CIA[metrics["A"]])
        )
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss

        exploitability = (
            8.22
            * _AV[metrics["AV"]]
            * _AC[metrics["AC"]]
            * pr_table[metrics["PR"]]
            * _UI[metrics["UI"]]
        )
    except KeyError:
        return None

    if impact <= 0:
        return 0.0
    raw = (1.08 if scope_changed else 1.0) * (impact + exploitability)
    return _roundup(min(raw, 10.0))


def severity_for_score(score: float) -> str:
    """Map a base score to the qualitative severity bands (CVSS v3.1 §5)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "low"


def severity_for_vector(vector: str) -> str | None:
    score = base_score(vector)
    if score is None:
        return None
    return severity_for_score(score)
