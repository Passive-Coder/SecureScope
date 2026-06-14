"""Package URL (PURL) helpers for the Stage 02 dependency graph.

Normalises ecosystem-specific names into the ``pkg:type/name@version`` spec so
downstream stages and SARIF output can reference a stable identifier.
"""

from __future__ import annotations

_TYPE_MAP = {
    "python": "pypi",
    "npm": "npm",
    "maven": "maven",
    "go": "golang",
    "cargo": "cargo",
    "nuget": "nuget",
    "rubygems": "gem",
}


def to_purl(ecosystem: str, name: str, version: str | None = None) -> str:
    purl_type = _TYPE_MAP.get(ecosystem, ecosystem)
    base = f"pkg:{purl_type}/{name.lower()}"
    return f"{base}@{version}" if version else base
