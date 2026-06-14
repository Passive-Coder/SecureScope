"""SARIF 2.1.0 emitter for the Stage 06 reporting layer.

Produces Static Analysis Results Interchange Format output consumable by
GitHub Code Scanning, IDEs, and any SARIF host. Implemented directly against
the 2.1.0 schema so there is no runtime dependency on sarif-om.
"""

from __future__ import annotations

from .models import Scan, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
TOOL_NAME = "SecureScope"
TOOL_URI = "https://github.com/Passive-Coder/SecureScope"

# SARIF result.level values keyed by SecureScope severity.
_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
}

# security-severity is a 0-10 string read by GitHub Code Scanning.
_SECURITY_SEVERITY = {
    Severity.critical: "9.5",
    Severity.high: "8.1",
    Severity.medium: "5.5",
    Severity.low: "3.1",
}


def _rules(scan: Scan) -> list[dict]:
    seen: dict[str, dict] = {}
    for finding in scan.findings:
        if finding.rule_id in seen:
            continue
        seen[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.rule_id.replace("-", ""),
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description},
            "helpUri": TOOL_URI,
            "properties": {
                "tags": ["security", finding.cwe],
                "security-severity": _SECURITY_SEVERITY[finding.severity],
                "cwe": finding.cwe,
            },
            "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        }
    return list(seen.values())


def _results(scan: Scan) -> list[dict]:
    results: list[dict] = []
    for finding in scan.findings:
        message = finding.description
        if finding.remediation.available and finding.remediation.summary:
            message = f"{message}\n\nRemediation: {finding.remediation.summary}"
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _LEVEL[finding.severity],
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "partialFingerprints": {"securescope/v1": finding.id},
                "properties": {
                    "securescopeId": finding.id,
                    "severity": finding.severity.value,
                    "contextScore": finding.score,
                    "confidence": finding.confidence,
                    "reachable": finding.reachable,
                    "package": finding.package,
                    "installedVersion": finding.installed_version,
                    "fixedVersion": finding.fixed_version,
                    "cwe": finding.cwe,
                },
            }
        )
    return results


def to_sarif(scan: Scan) -> dict:
    """Render a complete SARIF 2.1.0 log for a scan."""
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "informationUri": TOOL_URI,
                        "version": "0.1.0",
                        "rules": _rules(scan),
                    }
                },
                "automationDetails": {
                    "id": f"securescope/{scan.id}",
                },
                "versionControlProvenance": [
                    {
                        "repositoryUri": scan.repository,
                        "revisionId": scan.commit,
                        "branch": scan.branch,
                    }
                ],
                "results": _results(scan),
            }
        ],
    }
