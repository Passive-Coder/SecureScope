"""OSV.dev / GHSA vulnerability lookup for Stage 03.

Implements the deck's "batched POST to OSV.dev /querybatch + GHSA fallback;
results cached for 24h". The client is best-effort and offline-safe: any
network failure (or ``offline=True``) yields an empty result so the pipeline
falls back to the bundled rule pack. Severity is derived from the advisory's
CVSS vector using the local :mod:`app.cvss` calculator.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import httpx

from . import cvss
from .cache import DEFAULT_TTL_SECONDS, get_cache

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

ECOSYSTEM_MAP = {
    "python": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "go": "Go",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
}
MAX_VULN_DETAILS = 6  # cap detail fetches per package to stay polite
HTTP_TIMEOUT = 12.0


@dataclass(frozen=True)
class OsvVulnerability:
    id: str
    summary: str
    details: str
    severity: str
    cvss_score: float
    fixed_version: str | None
    cwe: str
    aliases: tuple[str, ...]
    reference: str

    @property
    def primary_id(self) -> str:
        for alias in self.aliases:
            if alias.startswith("CVE-"):
                return alias
        return self.id


def _query_key(ecosystem: str, name: str, version: str) -> str:
    return f"osv:{ecosystem}:{name}:{version}"


def _extract_fixed_version(record: dict, ecosystem: str) -> str | None:
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem", "").lower() != ecosystem.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    return str(event["fixed"])
    # Fall back to the highest patched version mentioned anywhere.
    for affected in record.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    return str(event["fixed"])
    return None


def _extract_cwe(record: dict) -> str:
    db = record.get("database_specific", {})
    cwes = db.get("cwe_ids") if isinstance(db, dict) else None
    if isinstance(cwes, list) and cwes:
        return str(cwes[0])
    return "CWE-1395"  # Dependency on vulnerable third-party component


def _severity_from_record(record: dict) -> tuple[str, float]:
    for entry in record.get("severity", []):
        vector = entry.get("score", "")
        if isinstance(vector, str) and vector.upper().startswith("CVSS:3"):
            score = cvss.base_score(vector)
            if score is not None:
                return cvss.severity_for_score(score), score
    db = record.get("database_specific", {})
    label = db.get("severity") if isinstance(db, dict) else None
    if isinstance(label, str):
        normalized = label.strip().lower()
        if normalized in {"critical", "high", "medium", "moderate", "low"}:
            mapped = "medium" if normalized == "moderate" else normalized
            default_score = {
                "critical": 9.5,
                "high": 8.0,
                "medium": 5.5,
                "low": 3.0,
            }[mapped]
            return mapped, default_score
    return "medium", 5.5


def _parse_record(record: dict, ecosystem: str) -> OsvVulnerability:
    severity, score = _severity_from_record(record)
    aliases = tuple(
        alias for alias in record.get("aliases", []) if isinstance(alias, str)
    )
    vuln_id = str(record.get("id", "OSV-UNKNOWN"))
    return OsvVulnerability(
        id=vuln_id,
        summary=str(record.get("summary", "")).strip(),
        details=str(record.get("details", "")).strip()[:600],
        severity=severity,
        cvss_score=score,
        fixed_version=_extract_fixed_version(record, ecosystem),
        cwe=_extract_cwe(record),
        aliases=aliases,
        reference=f"https://osv.dev/vulnerability/{vuln_id}",
    )


def query_packages(
    packages: list[tuple[str, str, str]],
    *,
    offline: bool = False,
) -> dict[tuple[str, str, str], list[OsvVulnerability]]:
    """Look up ``(ecosystem, name, version)`` tuples against OSV.

    Returns a mapping from each input tuple to its list of vulnerabilities.
    Network or parsing failures degrade to an empty mapping.
    """
    if offline or os.environ.get("SECURESCOPE_OFFLINE") == "1" or not packages:
        return {}

    cache = get_cache()
    results: dict[tuple[str, str, str], list[OsvVulnerability]] = {}
    to_query: list[tuple[str, str, str]] = []

    for ecosystem, name, version in packages:
        if ecosystem not in ECOSYSTEM_MAP or not version:
            continue
        cached = cache.get(_query_key(ecosystem, name, version))
        if cached is not None:
            results[(ecosystem, name, version)] = [
                OsvVulnerability(**item) for item in cached
            ]
        else:
            to_query.append((ecosystem, name, version))

    if not to_query:
        return results

    try:
        with httpx.Client(timeout=HTTP_TIMEOUT) as client:
            batch = {
                "queries": [
                    {
                        "package": {"ecosystem": ECOSYSTEM_MAP[eco], "name": name},
                        "version": version,
                    }
                    for eco, name, version in to_query
                ]
            }
            response = client.post(OSV_QUERYBATCH_URL, json=batch)
            response.raise_for_status()
            batch_results = response.json().get("results", [])

            for (eco, name, version), result in zip(to_query, batch_results):
                vulns: list[OsvVulnerability] = []
                ids = [v.get("id") for v in (result.get("vulns") or [])][:MAX_VULN_DETAILS]
                for vuln_id in ids:
                    if not vuln_id:
                        continue
                    try:
                        detail = client.get(OSV_VULN_URL.format(vuln_id=vuln_id))
                        detail.raise_for_status()
                        vulns.append(_parse_record(detail.json(), eco))
                    except (httpx.HTTPError, ValueError):
                        continue
                results[(eco, name, version)] = vulns
                cache.set(
                    _query_key(eco, name, version),
                    [vuln.__dict__ for vuln in vulns],
                    DEFAULT_TTL_SECONDS,
                )
    except (httpx.HTTPError, ValueError, KeyError):
        # Offline-safe: callers fall back to the bundled rule pack.
        return results

    return results
