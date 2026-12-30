"""OSV vulnerability intelligence.

Two interchangeable sources feed one normalizer:

* **OSV-Scanner v2** (primary, when the binary is executable on the host):
  runs ``osv-scanner scan source --recursive --no-resolve --format json`` with
  ``--no-resolve`` so no package-manager resolution commands are executed
  against untrusted repository content.
* **OSV.dev REST API** (transparent fallback): queries ``/v1/querybatch`` with
  exact package coordinates, then fetches each full advisory from
  ``/v1/vulns/{id}``. Only concrete, locked versions are ever queried.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import httpx
from cvss import CVSS2, CVSS3, CVSS4

from ..errors import ScannerError
from ..sandbox import run_command
from .normalize import (
    ECOSYSTEM_CARGO,
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    SUPPORTED_ECOSYSTEMS,
    lookup_key,
    normalize_name,
    normalize_version,
    sorted_versions,
)

OSV_API_BASE = "https://api.osv.dev"
OSV_API_USER_AGENT = "CodeShield/0.1 (vulnerability scanner; OSV.dev API client)"
OSV_BATCH_SIZE = 100
OSV_BATCH_MAX_QUERIES = 1000
SEVERITY_LABELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

_SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "IMPORTANT": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


@dataclass(frozen=True)
class CvssInfo:
    version: str  # "2.0" | "3.0" | "3.1" | "4.0"
    vector: str
    base_score: float  # 0.0 - 10.0


@dataclass(frozen=True)
class VulnerabilityMatch:
    """One (package version, advisory) pair from either OSV source."""

    ecosystem: str
    raw_name: str
    name: str
    version: str
    purl: str | None
    record: dict[str, Any]
    source: str  # "osv-scanner" | "osv.dev-api"


@dataclass
class OsvApiResult:
    matches: list[VulnerabilityMatch] = field(default_factory=list)
    queries: int = 0
    chunks: int = 0
    unique_advisories: int = 0
    requests: int = 0
    retries: int = 0
    missing_advisories: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Advisory field extraction
# ---------------------------------------------------------------------------
def osv_query_name(ecosystem: str, raw_name: str) -> str:
    """Name spelling expected by OSV.dev for an ecosystem."""
    if ecosystem == ECOSYSTEM_PYPI:
        return normalize_name(ECOSYSTEM_PYPI, raw_name)
    if ecosystem == ECOSYSTEM_NPM:
        return normalize_name(ECOSYSTEM_NPM, raw_name)
    return raw_name.strip()


def parse_cvss_vector(vector: str) -> CvssInfo | None:
    """Compute a CVSS base score from a vector string. Invalid vectors return None."""
    text = (vector or "").strip()
    if not text:
        return None
    try:
        if text.startswith("CVSS:4."):
            obj = CVSS4(text)
            version = "4.0"
        elif text.startswith("CVSS:3.1"):
            obj = CVSS3(text)
            version = "3.1"
        elif text.startswith("CVSS:3.0"):
            obj = CVSS3(text)
            version = "3.0"
        elif text.startswith("CVSS:2"):
            obj = CVSS2(text.split("/", 1)[1] if text.startswith("CVSS:2") and "/" in text else text)
            version = "2.0"
        elif text.startswith("AV:"):
            obj = CVSS2(text)
            version = "2.0"
        else:
            return None
        score = float(obj.base_score)
    except Exception:
        return None
    if not (0.0 <= score <= 10.0):
        return None
    return CvssInfo(version=version, vector=text, base_score=round(score, 1))


_VERSION_PREFERENCE = {"3.1": 0, "3.0": 1, "4.0": 2, "2.0": 3}


def extract_cvss(record: Mapping[str, Any]) -> CvssInfo | None:
    """Return the most authoritative CVSS vector/score present in an OSV record."""
    candidates: list[CvssInfo] = []
    for entry in record.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if not isinstance(score, str):
            continue
        parsed = parse_cvss_vector(score)
        if parsed:
            candidates.append(parsed)
    if not candidates:
        return None
    candidates.sort(key=lambda item: (_VERSION_PREFERENCE.get(item.version, 9), -item.base_score))
    return candidates[0]


def severity_label_from_record(record: Mapping[str, Any]) -> str | None:
    """Extract the advisory's own qualitative severity label, if published."""
    db = record.get("database_specific")
    if isinstance(db, dict):
        raw = db.get("severity")
        if isinstance(raw, str):
            mapped = _SEVERITY_ALIASES.get(raw.strip().upper())
            if mapped:
                return mapped
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        eco = affected.get("ecosystem_specific")
        if isinstance(eco, dict):
            raw = eco.get("severity")
            if isinstance(raw, str):
                mapped = _SEVERITY_ALIASES.get(raw.strip().upper())
                if mapped:
                    return mapped
    return None


def extract_cwes(record: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    db = record.get("database_specific")
    if isinstance(db, dict) and isinstance(db.get("cwe_ids"), list):
        for item in db["cwe_ids"]:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
    for affected in record.get("affected") or []:
        if isinstance(affected, dict):
            db2 = affected.get("database_specific")
            if isinstance(db2, dict) and isinstance(db2.get("cwe_ids"), list):
                for item in db2["cwe_ids"]:
                    if isinstance(item, str) and item.strip():
                        out.append(item.strip())
    return list(dict.fromkeys(out))


_REFERENCE_TYPES = {"ADVISORY", "ARTICLE", "FIX", "REPORT", "WEB", "EVIDENCE", "PACKAGE", "DETECTION", "GIT"}


def extract_references(record: Mapping[str, Any], limit: int = 12) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for ref in record.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = ref.get("url")
        if not isinstance(url, str) or not url.startswith(("https://", "http://")):
            continue
        if url in seen:
            continue
        seen.add(url)
        ref_type = str(ref.get("type") or "WEB").upper()
        out.append({"type": ref_type if ref_type in _REFERENCE_TYPES else "WEB", "url": url})
        if len(out) >= limit:
            break
    return out


def _affected_matches_package(
    affected: Mapping[str, Any], ecosystem: str, raw_name: str, name: str
) -> bool:
    pkg = affected.get("package")
    if not isinstance(pkg, dict):
        return False
    eco = pkg.get("ecosystem")
    pkg_name = pkg.get("name")
    if not isinstance(eco, str) or not isinstance(pkg_name, str):
        return False
    if eco != ecosystem:
        return False
    return lookup_key(ecosystem, pkg_name) == lookup_key(ecosystem, raw_name or name)


def extract_fixed_versions(record: Mapping[str, Any], ecosystem: str, raw_name: str, name: str) -> list[str]:
    """Collect fixed versions from matching ``affected[].ranges[].events``."""
    fixed: list[str] = []
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        if not _affected_matches_package(affected, ecosystem, raw_name, name):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed.append(event["fixed"])
    return sorted_versions(ecosystem, fixed)


def extract_affected_events(record: Mapping[str, Any], ecosystem: str, raw_name: str, name: str) -> list[dict[str, Any]]:
    """Keep only the compact affected ranges for the matched package."""
    out: list[dict[str, Any]] = []
    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        if not _affected_matches_package(affected, ecosystem, raw_name, name):
            continue
        ranges: list[dict[str, Any]] = []
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            events = [
                {key: str(value) for key, value in event.items() if key in ("introduced", "fixed", "last_affected", "limit")}
                for event in (rng.get("events") or [])
                if isinstance(event, dict)
            ]
            if events:
                ranges.append({"type": str(rng.get("type") or "ECOSYSTEM"), "events": events})
        if ranges:
            out.append({"package": {"ecosystem": ecosystem, "name": name}, "ranges": ranges})
    return out


def build_advisory(record: Mapping[str, Any], ecosystem: str, raw_name: str, name: str) -> dict[str, Any]:
    """Build the compact, reproducible advisory snapshot stored with a finding."""
    cvss = extract_cvss(record)
    label = severity_label_from_record(record)
    summary = record.get("summary") if isinstance(record.get("summary"), str) else None
    details = record.get("details") if isinstance(record.get("details"), str) else None
    if details and len(details) > 6000:
        details = details[:6000].rstrip() + "…"
    aliases = [a for a in record.get("aliases") or [] if isinstance(a, str)]
    return {
        "id": str(record.get("id") or ""),
        "aliases": aliases,
        "summary": summary,
        "details": details,
        "published": record.get("published") if isinstance(record.get("published"), str) else None,
        "modified": record.get("modified") if isinstance(record.get("modified"), str) else None,
        "severity_label": label,
        "cvss": (
            {"version": cvss.version, "vector": cvss.vector, "base_score": cvss.base_score} if cvss else None
        ),
        "cwes": extract_cwes(record),
        "references": extract_references(record),
        "fixed_versions": extract_fixed_versions(record, ecosystem, raw_name, name),
        "affected_ranges": extract_affected_events(record, ecosystem, raw_name, name),
    }


def is_withdrawn(record: Mapping[str, Any]) -> bool:
    return bool(record.get("withdrawn"))


# ---------------------------------------------------------------------------
# OSV.dev REST API client
# ---------------------------------------------------------------------------
class _HttpRetrier:
    """Small retry helper for idempotent OSV.dev requests."""

    def __init__(
        self,
        client: httpx.Client,
        *,
        max_retries: int,
        backoff_base: float,
        sleep: Callable[[float], None],
    ) -> None:
        self.client = client
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.sleep = sleep
        self.retries = 0
        self.requests = 0
        # Detail lookups run in a small thread pool, so counters are guarded.
        self._lock = threading.Lock()

    def _count(self, *, retry: bool = False) -> None:
        with self._lock:
            if retry:
                self.retries += 1
            else:
                self.requests += 1

    def request(self, method: str, url: str, *, allow_not_found: bool = False, **kwargs: Any) -> httpx.Response:
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                self._count()
                response = self.client.request(method, url, **kwargs)
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < self.max_retries:
                    self._count(retry=True)
                    self.sleep(self._delay(attempt, None))
                    continue
                raise ScannerError(
                    "OSV_API_UNAVAILABLE",
                    "OSV.dev API could not be reached after retries.",
                ) from exc

            if response.status_code == 404 and allow_not_found:
                return response
            if response.status_code == 429 or response.status_code >= 500:
                if attempt < self.max_retries:
                    self._count(retry=True)
                    retry_after = response.headers.get("Retry-After")
                    self.sleep(self._delay(attempt, retry_after))
                    continue
                raise ScannerError(
                    "OSV_API_UNAVAILABLE",
                    f"OSV.dev API returned HTTP {response.status_code} after retries.",
                )
            if response.status_code >= 400:
                raise ScannerError(
                    "OSV_API_ERROR",
                    f"OSV.dev API rejected the request (HTTP {response.status_code}).",
                )
            return response
        raise ScannerError("OSV_API_UNAVAILABLE", "OSV.dev API request failed.") from last_error

    def _delay(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                seconds = float(retry_after)
                if 0 < seconds <= 10:
                    return seconds
            except ValueError:
                pass
        return self.backoff_base * (2 ** attempt)


def _querybatch(
    retrier: _HttpRetrier,
    base_url: str,
    queries: Sequence[dict[str, Any]],
) -> list[list[dict[str, Any]]]:
    """Run one or more querybatch requests; returns per-query minimal vuln refs."""
    all_results: list[list[dict[str, Any]]] = []
    for start in range(0, len(queries), OSV_BATCH_MAX_QUERIES):
        chunk = list(queries[start : start + OSV_BATCH_MAX_QUERIES])
        response = retrier.request("POST", f"{base_url}/v1/querybatch", json={"queries": chunk})
        try:
            payload = response.json()
        except ValueError as exc:
            raise ScannerError("OSV_API_INVALID_RESPONSE", "OSV.dev API returned invalid JSON.") from exc
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ScannerError("OSV_API_INVALID_RESPONSE", "OSV.dev API returned an unexpected querybatch shape.")
        for item in results:
            vulns = item.get("vulns") if isinstance(item, dict) else None
            if not isinstance(vulns, list):
                all_results.append([])
                continue
            all_results.append([v for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)])
    return all_results


def _fetch_advisory(retrier: _HttpRetrier, base_url: str, vuln_id: str) -> dict[str, Any] | None:
    response = retrier.request("GET", f"{base_url}/v1/vulns/{vuln_id}", allow_not_found=True)
    if response.status_code == 404:
        return None
    try:
        payload = response.json()
    except ValueError as exc:
        raise ScannerError("OSV_API_INVALID_RESPONSE", "OSV.dev API returned invalid JSON for an advisory.") from exc
    if not isinstance(payload, dict) or payload.get("id") != vuln_id:
        raise ScannerError("OSV_API_INVALID_RESPONSE", "OSV.dev API returned an unexpected advisory shape.")
    return payload


def query_osv_api(
    packages: Iterable[tuple[str, str, str, str | None]],
    *,
    base_url: str = OSV_API_BASE,
    timeout: float = 25.0,
    chunk_size: int = OSV_BATCH_SIZE,
    max_retries: int = 3,
    backoff_base: float = 0.6,
    detail_workers: int = 6,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> OsvApiResult:
    """Query OSV.dev for exact package versions.

    ``packages`` yields ``(ecosystem, raw_name, version, purl)``. Only packages
    from supported ecosystems with concrete versions are sent.
    """
    result = OsvApiResult()
    queries: list[dict[str, Any]] = []
    query_meta: list[tuple[str, str, str, str | None]] = []
    seen_query: set[tuple[str, str, str]] = set()
    for ecosystem, raw_name, version, purl in packages:
        if ecosystem not in SUPPORTED_ECOSYSTEMS:
            continue
        canonical = normalize_version(ecosystem, version)
        if not canonical:
            continue
        query_name = osv_query_name(ecosystem, raw_name)
        if not query_name:
            continue
        key = (ecosystem, lookup_key(ecosystem, query_name), canonical)
        if key in seen_query:
            continue
        seen_query.add(key)
        queries.append({"package": {"ecosystem": ecosystem, "name": query_name}, "version": canonical})
        query_meta.append((ecosystem, raw_name, canonical, purl))

    result.queries = len(queries)
    if not queries:
        return result

    headers = {"User-Agent": OSV_API_USER_AGENT, "Accept": "application/json"}
    with httpx.Client(timeout=timeout, headers=headers, transport=transport, follow_redirects=False) as client:
        retrier = _HttpRetrier(client, max_retries=max_retries, backoff_base=backoff_base, sleep=sleep)
        step = max(1, min(chunk_size, OSV_BATCH_MAX_QUERIES))
        refs_per_query: list[list[dict[str, Any]]] = []
        for start in range(0, len(queries), step):
            refs_per_query.extend(_querybatch(retrier, base_url, queries[start : start + step]))
            result.chunks += 1

        wanted_ids: list[str] = []
        seen_ids: set[str] = set()
        for refs in refs_per_query:
            for ref in refs:
                vid = ref["id"]
                if vid not in seen_ids:
                    seen_ids.add(vid)
                    wanted_ids.append(vid)

        advisories: dict[str, dict[str, Any] | None] = {}

        def load(vuln_id: str) -> tuple[str, dict[str, Any] | None]:
            return vuln_id, _fetch_advisory(retrier, base_url, vuln_id)

        if wanted_ids:
            workers = max(1, min(detail_workers, len(wanted_ids)))
            if workers == 1:
                for vid in wanted_ids:
                    advisories[vid] = _fetch_advisory(retrier, base_url, vid)
            else:
                with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="osv") as pool:
                    for vid, payload in pool.map(load, wanted_ids):
                        advisories[vid] = payload

        result.retries = retrier.retries
        result.requests = retrier.requests
        result.unique_advisories = len(wanted_ids)

        for (ecosystem, raw_name, canonical, purl), refs in zip(query_meta, refs_per_query):
            for ref in refs:
                vid = ref["id"]
                record = advisories.get(vid)
                if record is None:
                    if vid not in result.missing_advisories:
                        result.missing_advisories.append(vid)
                    continue
                if is_withdrawn(record):
                    continue
                result.matches.append(
                    VulnerabilityMatch(
                        ecosystem=ecosystem,
                        raw_name=raw_name,
                        name=normalize_name(ecosystem, raw_name),
                        version=canonical,
                        purl=purl,
                        record=record,
                        source="osv.dev-api",
                    )
                )
    return result


# ---------------------------------------------------------------------------
# OSV-Scanner subprocess runner + parser
# ---------------------------------------------------------------------------
_SCANNER_ECOSYSTEMS = {
    "npm": ECOSYSTEM_NPM,
    "pypi": ECOSYSTEM_PYPI,
    "crates.io": ECOSYSTEM_CARGO,
}


def map_osv_scanner_ecosystem(value: str | None) -> str | None:
    if not value:
        return None
    return _SCANNER_ECOSYSTEMS.get(value.strip().lower())


def build_osv_scanner_command(binary: str, source_dir: str, output_file: str) -> list[str]:
    """Exact argument vector for OSV-Scanner v2 (no shell, no resolution)."""
    return [
        binary,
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
        output_file,
        source_dir,
    ]


def run_osv_scanner(
    binary: str,
    source_dir: str | os.PathLike[str],
    *,
    work_dir: str | os.PathLike[str] | None = None,
    timeout: float = 240.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run OSV-Scanner v2 against a source tree and return (parsed JSON, run metadata).

    Exit code 0 means no vulnerabilities; 1 means vulnerabilities were found and
    the JSON report is still valid; anything else is a scanner failure.
    """
    src = str(Path(source_dir))
    with tempfile.TemporaryDirectory(prefix="codeshield-osv-", dir=str(work_dir) if work_dir else None) as tmp:
        output_file = str(Path(tmp) / "osv-results.json")
        args = build_osv_scanner_command(binary, src, output_file)
        started = time.monotonic()
        try:
            cmd = run_command(args, timeout=timeout, error_cls=ScannerError, error_prefix="SCANNER")
        except ScannerError as exc:
            if exc.code.endswith("_TIMEOUT"):
                raise ScannerError("SCANNER_TIMEOUT", "OSV-Scanner exceeded its execution deadline.") from exc
            if exc.code.endswith("_UNAVAILABLE"):
                raise ScannerError("SCANNER_UNAVAILABLE", "OSV-Scanner could not be executed on this host.") from exc
            raise
        duration_ms = int((time.monotonic() - started) * 1000)
        if cmd.returncode not in (0, 1):
            detail = (cmd.stderr or cmd.stdout or "").strip().splitlines()
            hint = detail[-1][:200] if detail else f"exit code {cmd.returncode}"
            raise ScannerError(
                "SCANNER_FAILED",
                f"OSV-Scanner exited with code {cmd.returncode}: {hint}",
            )
        if not os.path.exists(output_file):
            raise ScannerError("SCANNER_INVALID_OUTPUT", "OSV-Scanner did not produce a JSON report.")
        try:
            with open(output_file, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ScannerError("SCANNER_INVALID_OUTPUT", "OSV-Scanner produced unreadable JSON output.") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise ScannerError("SCANNER_INVALID_OUTPUT", "OSV-Scanner JSON output has an unexpected shape.")
        meta = {
            "exit_code": cmd.returncode,
            "duration_ms": duration_ms,
            "vulnerabilities_found": cmd.returncode == 1,
        }
        return payload, meta


def parse_osv_scanner_output(payload: Mapping[str, Any]) -> list[VulnerabilityMatch]:
    """Normalize OSV-Scanner v2 machine JSON into VulnerabilityMatch records."""
    matches: list[VulnerabilityMatch] = []
    seen: set[tuple[str, str, str, str]] = set()
    results = payload.get("results")
    if not isinstance(results, list):
        return matches
    for source_block in results:
        if not isinstance(source_block, dict):
            continue
        source_path = None
        source = source_block.get("source")
        if isinstance(source, dict) and isinstance(source.get("path"), str):
            source_path = source["path"]
        for pkg_block in source_block.get("packages") or []:
            if not isinstance(pkg_block, dict):
                continue
            pkg = pkg_block.get("package")
            if not isinstance(pkg, dict):
                continue
            ecosystem = map_osv_scanner_ecosystem(pkg.get("ecosystem") if isinstance(pkg.get("ecosystem"), str) else None)
            if not ecosystem:
                continue
            raw_name = pkg.get("name") if isinstance(pkg.get("name"), str) else ""
            version = normalize_version(ecosystem, pkg.get("version") if isinstance(pkg.get("version"), str) else None)
            if not raw_name or not version:
                continue
            purl = pkg.get("purl") if isinstance(pkg.get("purl"), str) else None
            for record in pkg_block.get("vulnerabilities") or []:
                if not isinstance(record, dict):
                    continue
                vuln_id = record.get("id")
                if not isinstance(vuln_id, str) or is_withdrawn(record):
                    continue
                key = (ecosystem, lookup_key(ecosystem, raw_name), version, vuln_id)
                if key in seen:
                    continue
                seen.add(key)
                enriched = dict(record)
                if source_path:
                    enriched.setdefault("_codeshield_source", source_path)
                matches.append(
                    VulnerabilityMatch(
                        ecosystem=ecosystem,
                        raw_name=raw_name,
                        name=normalize_name(ecosystem, raw_name),
                        version=version,
                        purl=purl,
                        record=enriched,
                        source="osv-scanner",
                    )
                )
    return matches
