"""Exploit-likelihood enrichment via the public FIRST EPSS API."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

import httpx

EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_USER_AGENT = "CodeShield/0.1 (vulnerability scanner; EPSS enrichment)"
EPSS_BATCH_SIZE = 50

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass
class EpssLookup:
    scores: dict[str, float] = field(default_factory=dict)
    requested: int = 0
    failed: bool = False
    error: str | None = None
    requests: int = 0


def extract_cve_ids(record: Mapping[str, Any]) -> list[str]:
    """Return canonical CVE ids referenced by an OSV advisory (id + aliases)."""
    candidates: list[str] = []
    if isinstance(record.get("id"), str):
        candidates.append(record["id"])
    aliases = record.get("aliases")
    if isinstance(aliases, list):
        candidates.extend(alias for alias in aliases if isinstance(alias, str))
    related = record.get("related")
    if isinstance(related, list):
        candidates.extend(alias for alias in related if isinstance(alias, str))
    out: list[str] = []
    for value in candidates:
        if _CVE_RE.match(value.strip()):
            canonical = value.strip().upper()
            if canonical not in out:
                out.append(canonical)
    return out


def fetch_epss_scores(
    cve_ids: Iterable[str],
    *,
    url: str = EPSS_API_URL,
    timeout: float = 20.0,
    chunk_size: int = EPSS_BATCH_SIZE,
    max_retries: int = 2,
    backoff_base: float = 0.5,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> EpssLookup:
    """Look up EPSS probabilities for CVE ids.

    Never raises for network/API problems: returns ``failed=True`` and a
    sanitized error so the risk engine can mark E as unknown (not safe).
    """
    unique = sorted({cve.strip().upper() for cve in cve_ids if isinstance(cve, str) and _CVE_RE.match(cve.strip())})
    lookup = EpssLookup(requested=len(unique))
    if not unique:
        return lookup
    headers = {"User-Agent": EPSS_USER_AGENT, "Accept": "application/json"}
    step = max(1, min(chunk_size, 100))
    try:
        with httpx.Client(timeout=timeout, headers=headers, transport=transport, follow_redirects=False) as client:
            for start in range(0, len(unique), step):
                chunk = unique[start : start + step]
                params = {"cve": ",".join(chunk), "limit": len(chunk)}
                response: httpx.Response | None = None
                for attempt in range(max_retries + 1):
                    try:
                        lookup.requests += 1
                        response = client.get(url, params=params)
                    except httpx.HTTPError:
                        response = None
                    if response is not None and response.status_code < 500 and response.status_code != 429:
                        break
                    if attempt < max_retries:
                        sleep(backoff_base * (2 ** attempt))
                if response is None:
                    lookup.failed = True
                    lookup.error = "EPSS API could not be reached."
                    return lookup
                if response.status_code >= 400:
                    lookup.failed = True
                    lookup.error = f"EPSS API returned HTTP {response.status_code}."
                    return lookup
                payload: Any = response.json()
                rows = payload.get("data") if isinstance(payload, dict) else None
                if not isinstance(rows, list):
                    lookup.failed = True
                    lookup.error = "EPSS API returned an unexpected response shape."
                    return lookup
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    cve = row.get("cve")
                    epss = row.get("epss")
                    if not isinstance(cve, str):
                        continue
                    try:
                        probability = float(epss)
                    except (TypeError, ValueError):
                        continue
                    if 0.0 <= probability <= 1.0:
                        lookup.scores[cve.upper()] = probability
    except ValueError:
        lookup.failed = True
        lookup.error = "EPSS API returned invalid JSON."
    return lookup
