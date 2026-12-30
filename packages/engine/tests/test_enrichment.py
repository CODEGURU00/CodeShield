"""FIRST EPSS enrichment client tests."""

from __future__ import annotations

import json

import httpx

from codeshield_engine.enrichment import EPSS_USER_AGENT, fetch_epss_scores


def test_fetch_epss_scores_parses_rows_and_batches_requests() -> None:
    seen: list[tuple[str, dict[str, str], str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        seen.append((request.url.path, params, request.headers.get("User-Agent")))
        cves = params["cve"].split(",")
        rows = []
        for cve in cves:
            if cve == "CVE-2021-23337":
                rows.append({"cve": cve, "epss": "0.41234", "percentile": "0.97", "date": "2026-12-26"})
            elif cve == "CVE-2023-32681":
                rows.append({"cve": cve, "epss": "0.0012"})
            elif cve == "CVE-2020-0003":
                rows.append({"cve": cve, "epss": "not-a-number"})  # malformed row ignored
            # CVE-2020-0004 is simply absent from the response
        return httpx.Response(200, json={"status": "OK", "data": rows})

    lookup = fetch_epss_scores(
        ["CVE-2021-23337", "cve-2023-32681", "CVE-2020-0003", "CVE-2020-0004", "GHSA-not-a-cve", "CVE-2021-23337"],
        url="https://epss.test/data/v1/epss",
        chunk_size=2,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    assert lookup.failed is False and lookup.error is None
    assert lookup.requested == 4
    assert lookup.requests == 2
    assert lookup.scores == {"CVE-2021-23337": 0.41234, "CVE-2023-32681": 0.0012}
    assert seen[0][0] == "/data/v1/epss"
    assert seen[0][1] == {"cve": "CVE-2020-0003,CVE-2020-0004", "limit": "2"}
    assert seen[1][1] == {"cve": "CVE-2021-23337,CVE-2023-32681", "limit": "2"}
    assert seen[0][2] == EPSS_USER_AGENT


def test_fetch_epss_empty_input_makes_no_requests() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("should not be called")

    lookup = fetch_epss_scores(["not-a-cve"], url="https://epss.test", transport=httpx.MockTransport(handler))
    assert lookup.requested == 0 and lookup.requests == 0 and lookup.scores == {} and lookup.failed is False


def test_fetch_epss_retries_then_succeeds() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, json={"status": "error"})
        if calls["n"] == 2:
            return httpx.Response(502, text="bad gateway")
        return httpx.Response(200, json={"data": [{"cve": "CVE-2024-0001", "epss": 0.25}]})

    sleeps: list[float] = []
    lookup = fetch_epss_scores(
        ["CVE-2024-0001"],
        url="https://epss.test",
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        max_retries=2,
        backoff_base=0.5,
    )
    assert lookup.failed is False
    assert lookup.scores == {"CVE-2024-0001": 0.25}
    assert sleeps == [0.5, 1.0]
    assert lookup.requests == 3


def test_fetch_epss_failures_are_reported_not_raised() -> None:
    def server_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    lookup = fetch_epss_scores(
        ["CVE-2024-0001"], url="https://epss.test", transport=httpx.MockTransport(server_error), sleep=lambda _: None
    )
    assert lookup.failed is True and "HTTP 503" in (lookup.error or "") and lookup.scores == {}

    def client_error(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400)

    lookup = fetch_epss_scores(
        ["CVE-2024-0001"], url="https://epss.test", transport=httpx.MockTransport(client_error), sleep=lambda _: None
    )
    assert lookup.failed is True and "HTTP 400" in (lookup.error or "")

    def transport_error(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    lookup = fetch_epss_scores(
        ["CVE-2024-0001"],
        url="https://epss.test",
        transport=httpx.MockTransport(transport_error),
        sleep=lambda _: None,
        max_retries=1,
    )
    assert lookup.failed is True and lookup.error == "EPSS API could not be reached."

    def invalid_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not json</html>")

    lookup = fetch_epss_scores(
        ["CVE-2024-0001"], url="https://epss.test", transport=httpx.MockTransport(invalid_json), sleep=lambda _: None
    )
    assert lookup.failed is True and "invalid JSON" in (lookup.error or "")

    def wrong_shape(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": "nope"})

    lookup = fetch_epss_scores(
        ["CVE-2024-0001"], url="https://epss.test", transport=httpx.MockTransport(wrong_shape), sleep=lambda _: None
    )
    assert lookup.failed is True and "unexpected response shape" in (lookup.error or "")


def test_epss_ignores_out_of_range_probabilities() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = {"data": [{"cve": "CVE-2024-0001", "epss": "1.5"}, {"cve": "CVE-2024-0002", "epss": "0.5"}]}
        return httpx.Response(200, content=json.dumps(payload).encode())

    lookup = fetch_epss_scores(
        ["CVE-2024-0001", "CVE-2024-0002"], url="https://epss.test", transport=httpx.MockTransport(handler)
    )
    assert lookup.scores == {"CVE-2024-0002": 0.5}
