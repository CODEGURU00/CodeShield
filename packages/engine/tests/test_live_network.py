"""Live network integration tests (opt-in).

Run with ``CODESHIELD_NETWORK_TESTS=1``. These hit the real OSV.dev and FIRST
EPSS APIs to prove the clients speak to the production services.
"""

from __future__ import annotations

import os

import pytest

from codeshield_engine.enrichment import fetch_epss_scores
from codeshield_engine.scanners.osv import query_osv_api

NETWORK_ENABLED = os.environ.get("CODESHIELD_NETWORK_TESTS") == "1"
pytestmark = [
    pytest.mark.network,
    pytest.mark.skipif(not NETWORK_ENABLED, reason="set CODESHIELD_NETWORK_TESTS=1 to run live network tests"),
]


def test_osv_api_live_lodash_4_17_15_is_vulnerable() -> None:
    result = query_osv_api(
        [
            ("npm", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15"),
            ("npm", "left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0"),
        ]
    )
    assert result.queries == 2
    lodash_matches = [m for m in result.matches if m.name == "lodash"]
    assert lodash_matches, "expected live OSV.dev advisories for lodash 4.17.15"
    aliases = {alias for m in lodash_matches for alias in (m.record.get("aliases") or [])}
    ids = {m.record.get("id") for m in lodash_matches}
    assert "CVE-2021-23337" in aliases or "GHSA-35jh-r3h4-6jhm" in ids
    # left-pad 1.3.0 is a clean package; no advisories should be returned for it.
    assert not any(m.name == "left-pad" for m in result.matches)
    assert result.missing_advisories == []


def test_osv_api_live_fixed_lodash_has_no_cve_2021_23337() -> None:
    result = query_osv_api([("npm", "lodash", "4.17.21", "pkg:npm/lodash@4.17.21")])
    for match in result.matches:
        aliases = match.record.get("aliases") or []
        assert "CVE-2021-23337" not in aliases


def test_epss_api_live_returns_known_cve() -> None:
    lookup = fetch_epss_scores(["CVE-2021-23337", "CVE-2017-0144"])
    assert lookup.failed is False, lookup.error
    assert lookup.requested == 2
    assert "CVE-2021-23337" in lookup.scores
    assert 0.0 <= lookup.scores["CVE-2021-23337"] <= 1.0
    assert "CVE-2017-0144" in lookup.scores
