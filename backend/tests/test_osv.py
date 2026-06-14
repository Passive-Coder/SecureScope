"""OSV.dev integration tests.

The live lookup is skipped by default (the suite runs with
``SECURESCOPE_OFFLINE=1``). Run with ``SECURESCOPE_OFFLINE=0`` and network
access to exercise the real API.
"""

import os

import pytest

from app import osv


def test_offline_returns_empty() -> None:
    result = osv.query_packages([("python", "jinja2", "3.1.2")], offline=True)
    assert result == {}


@pytest.mark.skipif(
    os.environ.get("SECURESCOPE_OFFLINE", "1") == "1",
    reason="network-gated OSV.dev test",
)
def test_live_osv_lookup_finds_jinja2_vuln() -> None:  # pragma: no cover - network
    result = osv.query_packages([("python", "jinja2", "2.11.0")], offline=False)
    vulns = result.get(("python", "jinja2", "2.11.0"), [])
    assert vulns, "expected OSV to report vulnerabilities for jinja2 2.11.0"
    assert any(v.primary_id.startswith(("CVE-", "GHSA-")) for v in vulns)
