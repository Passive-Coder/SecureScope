"""Nuclei output parser — converts JSON-lines output to typed results.

Nuclei emits one JSON object per line when invoked with ``-jsonl``.
This module parses that output and normalises it into
:class:`NucleiResult` dataclasses that the findings converter can
consume.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

logger = logging.getLogger("securescope.dast.nuclei")

# Nuclei severity → SecureScope severity mapping.
SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "low",
    "unknown": "medium",
}

# Nuclei template-id prefix → CWE mapping for common vulnerability classes.
CWE_MAP: dict[str, str] = {
    "xss": "CWE-79",
    "sqli": "CWE-89",
    "sql-injection": "CWE-89",
    "ssrf": "CWE-918",
    "lfi": "CWE-22",
    "rfi": "CWE-98",
    "redirect": "CWE-601",
    "cors": "CWE-942",
    "csp": "CWE-1021",
    "hsts": "CWE-319",
    "x-frame": "CWE-1021",
    "x-content-type": "CWE-16",
    "cve": "CWE-1395",
    "misconfig": "CWE-16",
    "exposure": "CWE-200",
    "default-login": "CWE-798",
    "tech-detect": "CWE-200",
}


@dataclass(frozen=True)
class NucleiResult:
    """A single vulnerability finding from Nuclei."""

    template_id: str
    name: str
    severity: str
    description: str
    matched_at: str
    matcher_name: str
    curl_command: str
    host: str
    ip: str
    timestamp: str
    tags: tuple[str, ...]
    reference: tuple[str, ...]
    cwe: str
    extracted_results: tuple[str, ...] = ()


def _infer_cwe(template_id: str, tags: tuple[str, ...]) -> str:
    """Best-effort CWE assignment from Nuclei template metadata."""
    tid = template_id.lower()
    for prefix, cwe in CWE_MAP.items():
        if prefix in tid:
            return cwe
    # Fall back to tags
    for tag in tags:
        tag_lower = tag.lower()
        for prefix, cwe in CWE_MAP.items():
            if prefix in tag_lower:
                return cwe
    return "CWE-693"  # Generic: Protection Mechanism Failure


def parse_nuclei_output(raw_output: str) -> list[NucleiResult]:
    """Parse Nuclei JSON-lines output into a list of :class:`NucleiResult`.

    Lines that fail to parse are skipped with a warning — partial results
    are always returned so the scan is never fully lost.
    """
    results: list[NucleiResult] = []
    if not raw_output or not raw_output.strip():
        return results

    for line_num, line in enumerate(raw_output.strip().splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            logger.warning("Skipping non-JSON Nuclei output line %d", line_num)
            continue

        if not isinstance(record, dict):
            continue

        info = record.get("info", {}) if isinstance(record.get("info"), dict) else {}
        tags = tuple(info.get("tags", [])) if isinstance(info.get("tags"), list) else ()
        refs = tuple(info.get("reference", [])) if isinstance(info.get("reference"), list) else ()

        template_id = str(record.get("template-id", record.get("templateID", "unknown")))
        severity_raw = str(info.get("severity", "unknown")).lower()
        severity = SEVERITY_MAP.get(severity_raw, "medium")

        extracted = record.get("extracted-results", [])
        if not isinstance(extracted, list):
            extracted = []

        results.append(
            NucleiResult(
                template_id=template_id,
                name=str(info.get("name", template_id)),
                severity=severity,
                description=str(info.get("description", "")).strip()[:600],
                matched_at=str(record.get("matched-at", record.get("matched", ""))),
                matcher_name=str(record.get("matcher-name", record.get("matcher_name", ""))),
                curl_command=str(record.get("curl-command", "")),
                host=str(record.get("host", "")),
                ip=str(record.get("ip", "")),
                timestamp=str(record.get("timestamp", "")),
                tags=tags,
                reference=refs,
                cwe=_infer_cwe(template_id, tags),
                extracted_results=tuple(str(r) for r in extracted),
            )
        )

    logger.info("Parsed %d findings from Nuclei output", len(results))
    return results
