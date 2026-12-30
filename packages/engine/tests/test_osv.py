"""OSV vulnerability intelligence tests (advisory parsing + API client)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from codeshield_engine.errors import ScannerError
from codeshield_engine.enrichment import extract_cve_ids
from codeshield_engine.scanners.osv import (
    OSV_API_USER_AGENT,
    build_advisory,
    build_osv_scanner_command,
    extract_cvss,
    extract_cwes,
    extract_fixed_versions,
    extract_references,
    is_withdrawn,
    parse_cvss_vector,
    parse_osv_scanner_output,
    query_osv_api,
    severity_label_from_record,
)

LODASH_GHSA: dict[str, Any] = {
    "schema_version": "1.6.0",
    "id": "GHSA-35jh-r3h4-6jhm",
    "modified": "2023-11-08T04:06:24Z",
    "published": "2021-03-08T15:35:02Z",
    "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"],
    "summary": "Command Injection in lodash",
    "details": "Versions of lodash prior to 4.17.21 are vulnerable to command injection via template.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "4.17.21"},
                    ],
                }
            ],
            "database_specific": {"severity": "HIGH"},
        },
        {
            "package": {"ecosystem": "npm", "name": "other-package"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
        },
    ],
    "references": [
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
        {"type": "WEB", "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"},
        {"type": "FIX", "url": "https://github.com/lodash/lodash/commit/123"},
        {"type": "FIX", "url": "javascript:alert(1)"},
        {"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"},
    ],
    "database_specific": {"cwe_ids": ["CWE-77", "CWE-94"], "severity": "HIGH"},
}

MULTI_FIX_RECORD: dict[str, Any] = {
    "id": "PYSEC-2024-1",
    "aliases": [],
    "summary": "Multi-branch advisory",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "Flask"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.3.3"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}, {"fixed": "3.0.3"}, {"fixed": "3.1.0"}]},
            ],
        }
    ],
}


def test_parse_cvss_vector_versions_and_invalid() -> None:
    v31 = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v31 is not None and v31.version == "3.1" and v31.base_score == 9.8
    v30 = parse_cvss_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v30 is not None and v30.version == "3.0" and v30.base_score == 9.8
    v2 = parse_cvss_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert v2 is not None and v2.version == "2.0" and v2.base_score == 7.5
    v2_prefixed = parse_cvss_vector("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert v2_prefixed is not None and v2_prefixed.base_score == 7.5
    v4 = parse_cvss_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert v4 is not None and v4.version == "4.0" and 0.0 <= v4.base_score <= 10.0
    assert parse_cvss_vector("") is None
    assert parse_cvss_vector("not-a-vector") is None
    assert parse_cvss_vector("CVSS:3.1/AV:X") is None


def test_extract_cvss_prefers_3_1_over_other_versions() -> None:
    record = {
        "severity": [
            {"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
            {"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"},
        ]
    }
    cvss = extract_cvss(record)
    assert cvss is not None
    assert cvss.version == "3.1"
    assert cvss.vector == "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
    assert cvss.base_score == 7.2
    assert extract_cvss({"severity": [{"type": "CVSS_V3", "score": "garbage"}]}) is None
    assert extract_cvss({}) is None


def test_advisory_label_cwes_references() -> None:
    assert severity_label_from_record({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert severity_label_from_record({"affected": [{"ecosystem_specific": {"severity": "important"}}]}) == "HIGH"
    assert severity_label_from_record({"database_specific": {"severity": "weird"}}) is None
    assert extract_cwes(LODASH_GHSA) == ["CWE-77", "CWE-94"]
    refs = extract_references(LODASH_GHSA)
    assert [r["url"] for r in refs] == [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
        "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
        "https://github.com/lodash/lodash/commit/123",
    ]
    assert len(extract_references({"references": [{"url": f"https://example.com/{i}"} for i in range(30)]})) == 12
    assert extract_references({"references": [{"url": "ftp://example.com"}]}) == []


def test_extract_fixed_versions_only_matching_package() -> None:
    fixed = extract_fixed_versions(LODASH_GHSA, "npm", "lodash", "lodash")
    assert fixed == ["4.17.21"]  # 9.9.9 belongs to "other-package"
    multi = extract_fixed_versions(MULTI_FIX_RECORD, "PyPI", "flask", "flask")
    assert multi == ["2.3.3", "3.0.3", "3.1.0"]
    # Case / spelling differences in package names still match.
    assert extract_fixed_versions(LODASH_GHSA, "npm", "LODASH", "lodash") == ["4.17.21"]


def test_build_advisory_snapshot_is_bounded_and_reproducible() -> None:
    record = dict(LODASH_GHSA)
    record["details"] = "A" * 9000
    advisory = build_advisory(record, "npm", "lodash", "lodash")
    assert advisory["id"] == "GHSA-35jh-r3h4-6jhm"
    assert advisory["aliases"] == ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"]
    assert len(advisory["details"]) <= 6001 and advisory["details"].endswith("…")
    assert advisory["severity_label"] == "HIGH"
    assert advisory["cvss"]["version"] == "3.1"
    assert advisory["cvss"]["base_score"] == 7.2
    assert advisory["fixed_versions"] == ["4.17.21"]
    assert advisory["affected_ranges"] == [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ]
    # Same record + package always yields the same snapshot.
    assert advisory == build_advisory(record, "npm", "lodash", "lodash")
    assert build_advisory(MULTI_FIX_RECORD, "PyPI", "Flask", "flask")["severity_label"] is None
    assert build_advisory(MULTI_FIX_RECORD, "PyPI", "Flask", "flask")["cvss"] is None


def test_osv_scanner_command_and_output_parser() -> None:
    assert build_osv_scanner_command("osv-scanner.exe", "C:/repo", "C:/out/result.json") == [
        "osv-scanner.exe",
        "scan",
        "source",
        "--recursive",
        "--no-resolve",
        "--no-ignore",
        "--format",
        "json",
        "--verbosity",
        "error",
        "--output-file",
        "C:/out/result.json",
        "C:/repo",
    ]
    payload = {
        "results": [
            {
                "source": {"path": "/repo/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "lodash",
                            "version": "4.17.15",
                            "ecosystem": "npm",
                            "purl": "pkg:npm/lodash@4.17.15",
                        },
                        "vulnerabilities": [dict(LODASH_GHSA)],
                    },
                    {
                        "package": {
                            "name": "flask",
                            "version": "2.0.0",
                            "ecosystem": "PyPI",
                            "purl": "pkg:pypi/flask@2.0.0",
                        },
                        "vulnerabilities": [
                            dict(MULTI_FIX_RECORD),
                            {"id": "GHSA-withdrawn", "withdrawn": "2024-01-01T00:00:00Z"},
                        ],
                    },
                    {
                        "package": {"name": "serde", "version": "v1.0.100", "ecosystem": "crates.io"},
                        "vulnerabilities": [{"id": "RUSTSEC-2024-0001"}],
                    },
                    {
                        "package": {"name": "stdlib", "version": "1.20.0", "ecosystem": "Go"},
                        "vulnerabilities": [{"id": "GO-2024-0001"}],
                    },
                    {
                        "package": {"name": "broken", "version": "not-semver", "ecosystem": "npm"},
                        "vulnerabilities": [{"id": "GHSA-skip"}],
                    },
                ],
            },
            {
                "source": {"path": "/repo/sub/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "Lodash",
                            "version": "4.17.15",
                            "ecosystem": "npm",
                            "purl": "pkg:npm/lodash@4.17.15",
                        },
                        "vulnerabilities": [dict(LODASH_GHSA)],
                    }
                ],
            },
        ]
    }
    matches = parse_osv_scanner_output(payload)
    keys = [(m.ecosystem, m.name, m.version, m.record["id"], m.source) for m in matches]
    assert keys == [
        ("npm", "lodash", "4.17.15", "GHSA-35jh-r3h4-6jhm", "osv-scanner"),
        ("PyPI", "flask", "2.0.0", "PYSEC-2024-1", "osv-scanner"),
        ("crates.io", "serde", "1.0.100", "RUSTSEC-2024-0001", "osv-scanner"),
    ]
    assert matches[0].record["_codeshield_source"] == "/repo/package-lock.json"
    assert is_withdrawn({"withdrawn": "2024-01-01T00:00:00Z"}) is True
    assert is_withdrawn({}) is False
    assert parse_osv_scanner_output({"results": "bogus"}) == []


class _OsvHandler:
    """Small stateful OSV.dev mock server."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self.batch_responses: list[httpx.Response] = []
        self.advisories: dict[str, dict[str, Any]] = {
            LODASH_GHSA["id"]: LODASH_GHSA,
            MULTI_FIX_RECORD["id"]: MULTI_FIX_RECORD,
            "GHSA-withdrawn": {
                "id": "GHSA-withdrawn",
                "summary": "Withdrawn advisory",
                "withdrawn": "2024-01-01T00:00:00Z",
            },
        }
        # One entry per deduplicated query, in query order:
        # lodash, flask, serde.
        self.next_batches: list[list[dict[str, Any]]] = [
            [
                {"vulns": [{"id": LODASH_GHSA["id"], "modified": "x"}, {"id": "GHSA-withdrawn"}]},
                {"vulns": [{"id": "PYSEC-2024-1"}]},
                {"vulns": [{"id": MULTI_FIX_RECORD["id"]}, {"id": "GHSA-404"}]},
            ]
        ]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = None
        if request.method == "POST":
            body = json.loads(request.content.decode("utf-8"))
        self.requests.append((request.method, request.url.path, body))
        if request.url.path == "/v1/querybatch":
            if self.batch_responses:
                return self.batch_responses.pop(0)
            events = self.next_batches.pop(0) if self.next_batches else []
            return httpx.Response(200, json={"results": events})
        if request.url.path.startswith("/v1/vulns/"):
            vid = request.url.path.rsplit("/", 1)[-1]
            advisory = self.advisories.get(vid)
            if advisory is None:
                return httpx.Response(404, json={"error": "not found"})
            return httpx.Response(200, json=advisory)
        return httpx.Response(404)


def test_query_osv_api_batches_dedupes_and_skips_withdrawn() -> None:
    handler = _OsvHandler()
    sleeps: list[float] = []
    packages = [
        ("npm", "Lodash", "4.17.15", "pkg:npm/lodash@4.17.15"),
        ("npm", "lodash", "v4.17.15", None),  # duplicate query
        ("PyPI", "Flask", "2.0.0", "pkg:pypi/flask@2.0.0"),
        ("crates.io", "serde", "1.0.100", None),
        ("npm", "express", "^4.17.0", None),  # non-concrete
        ("Go", "stdlib", "1.20.0", None),  # unsupported ecosystem
        ("PyPI", "Flask", "2.0.0", "pkg:pypi/flask@2.0.0"),  # duplicate
    ]
    result = query_osv_api(
        packages,
        base_url="https://osv.test",
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
    )
    assert result.queries == 3
    assert result.chunks == 1
    # One querybatch + four distinct advisory lookups
    # (lodash, GHSA-withdrawn, PYSEC-2024-1, GHSA-404).
    assert result.requests == 1 + 4
    assert result.unique_advisories == 4
    assert result.missing_advisories == ["GHSA-404"]
    assert result.retries == 0
    assert [m.record["id"] for m in result.matches] == [
        LODASH_GHSA["id"],  # GHSA-withdrawn follows and is skipped
        MULTI_FIX_RECORD["id"],  # referenced by the flask query
        "PYSEC-2024-1",  # MULTI_FIX_RECORD is the PYSEC advisory, also referenced by serde
    ]
    assert all(m.source == "osv.dev-api" for m in result.matches)

    batch_body = handler.requests[0][2]
    assert batch_body == {
        "queries": [
            {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.15"},
            {"package": {"ecosystem": "PyPI", "name": "flask"}, "version": "2.0.0"},
            {"package": {"ecosystem": "crates.io", "name": "serde"}, "version": "1.0.100"},
        ]
    }
    assert sleeps == []


def test_query_osv_api_chunks_and_user_agent() -> None:
    seen_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("User-Agent"))
        body = json.loads(request.content)
        assert len(body["queries"]) <= 2
        return httpx.Response(200, json={"results": [{} for _ in body["queries"]]})

    result = query_osv_api(
        [("npm", "a", "1.0.0", None), ("npm", "b", "1.0.0", None), ("npm", "c", "1.0.0", None)],
        base_url="https://osv.test",
        chunk_size=2,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    assert result.queries == 3
    assert result.chunks == 2
    assert result.requests == 2
    assert result.matches == []
    assert seen_headers == [OSV_API_USER_AGENT, OSV_API_USER_AGENT]


def test_query_osv_api_retries_429_and_5xx_then_succeeds() -> None:
    handler = _OsvHandler()
    handler.batch_responses = [
        httpx.Response(429, headers={"Retry-After": "1"}, json={"error": "slow down"}),
        httpx.Response(503, json={"error": "unavailable"}),
        httpx.Response(200, json={"results": [{"vulns": [{"id": LODASH_GHSA["id"]}]}]}),
    ]
    handler.next_batches.append([])
    sleeps: list[float] = []
    result = query_osv_api(
        [("npm", "lodash", "4.17.15", None)],
        base_url="https://osv.test",
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        max_retries=3,
        backoff_base=0.5,
    )
    assert result.retries == 2
    assert sleeps == [1.0, 1.0]  # Retry-After honoured, then 0.5 * 2**1
    assert [m.record["id"] for m in result.matches] == [LODASH_GHSA["id"]]


def test_query_osv_api_terminal_failures_raise_sanitized_errors() -> None:
    def exhaust_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})

    with pytest.raises(ScannerError) as excinfo:
        query_osv_api(
            [("npm", "lodash", "4.17.15", None)],
            base_url="https://osv.test",
            transport=httpx.MockTransport(exhaust_handler),
            sleep=lambda _: None,
            max_retries=2,
        )
    assert excinfo.value.code == "OSV_API_UNAVAILABLE"
    assert "after retries" in excinfo.value.message

    def bad_request(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "bad"})

    with pytest.raises(ScannerError) as excinfo2:
        query_osv_api(
            [("npm", "lodash", "4.17.15", None)],
            base_url="https://osv.test",
            transport=httpx.MockTransport(bad_request),
            sleep=lambda _: None,
        )
    assert excinfo2.value.code == "OSV_API_ERROR"

    def invalid_shape(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [{"vulns": []}]})  # 1 result for 2 queries

    with pytest.raises(ScannerError) as excinfo3:
        query_osv_api(
            [("npm", "a", "1.0.0", None), ("npm", "b", "1.0.0", None)],
            base_url="https://osv.test",
            transport=httpx.MockTransport(invalid_shape),
            sleep=lambda _: None,
        )
    assert excinfo3.value.code == "OSV_API_INVALID_RESPONSE"


def test_query_osv_api_empty_input_makes_no_requests() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(500)

    result = query_osv_api(
        [("npm", "lodash", "^4.0.0", None)],
        base_url="https://osv.test",
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    assert result.queries == 0 and calls == [] and result.matches == []


def test_extract_cve_ids() -> None:
    assert extract_cve_ids(LODASH_GHSA) == ["CVE-2021-23337"]
    assert extract_cve_ids({"id": "CVE-2024-12345", "aliases": ["GHSA-x", "cve-2024-12345"]}) == ["CVE-2024-12345"]
    assert extract_cve_ids({"id": "GHSA-only", "aliases": ["PYSEC-1"]}) == []
    assert extract_cve_ids({"id": "GHSA-x", "related": ["CVE-2020-0001"]}) == ["CVE-2020-0001"]
