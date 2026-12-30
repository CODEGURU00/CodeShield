"""Deterministic license classification.

Classifies license metadata found in manifests / lockfiles / SBOMs into four
review-oriented buckets: ``permissive``, ``weak_copyleft``, ``strong_copyleft``
and ``unknown``. Anything not positively recognized is ``unknown`` and flagged
for human review. Results are engineering signals for triage, not legal advice.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

LICENSE_PERMISSIVE = "permissive"
LICENSE_WEAK_COPYLEFT = "weak_copyleft"
LICENSE_STRONG_COPYLEFT = "strong_copyleft"
LICENSE_UNKNOWN = "unknown"
CATEGORY_ORDER = (LICENSE_PERMISSIVE, LICENSE_WEAK_COPYLEFT, LICENSE_STRONG_COPYLEFT, LICENSE_UNKNOWN)
CATEGORY_LABELS = {
    LICENSE_PERMISSIVE: "Permissive",
    LICENSE_WEAK_COPYLEFT: "Weak copyleft",
    LICENSE_STRONG_COPYLEFT: "Strong copyleft",
    LICENSE_UNKNOWN: "Unknown / review",
}

_CATEGORY_BY_ID: dict[str, str] = {}
_CANONICAL_BY_LOWER: dict[str, str] = {}


def _register(category: str, ids: Iterable[str]) -> None:
    for license_id in ids:
        _CATEGORY_BY_ID[license_id.lower()] = category
        _CANONICAL_BY_LOWER[license_id.lower()] = license_id


_register(
    LICENSE_PERMISSIVE,
    [
        "MIT",
        "MIT-0",
        "Apache-2.0",
        "Apache-1.1",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "0BSD",
        "Unlicense",
        "CC0-1.0",
        "Zlib",
        "BSL-1.0",
        "Python-2.0",
        "PSF-2.0",
        "Artistic-2.0",
        "WTFPL",
        "X11",
        "NCSA",
        "PostgreSQL",
        "BlueOak-1.0.0",
        "CC-BY-3.0",
        "CC-BY-4.0",
        "UPL-1.0",
        "AFL-3.0",
        "AAL",
    ],
)
_register(
    LICENSE_WEAK_COPYLEFT,
    [
        "MPL-2.0",
        "MPL-1.1",
        "LGPL-2.0-only",
        "LGPL-2.0-or-later",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "EPL-1.0",
        "EPL-2.0",
        "CDDL-1.0",
        "CDDL-1.1",
        "CPL-1.0",
        "IPL-1.0",
    ],
)
_register(
    LICENSE_STRONG_COPYLEFT,
    [
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "SSPL-1.0",
        "OSL-3.0",
        "EUPL-1.1",
        "EUPL-1.2",
        "CPAL-1.0",
        "RPL-1.5",
        "RPL-1.1",
        "QPL-1.0",
    ],
)

# Lower-cased, whitespace-collapsed spellings seen in package metadata.
_ALIASES: dict[str, str] = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit license (mit)": "MIT",
    "expat": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "apache 1.1": "Apache-1.1",
    "apache license 1.1": "Apache-1.1",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd-2-clause license": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "isc license": "ISC",
    "the unlicense": "Unlicense",
    "cc0 1.0": "CC0-1.0",
    "cc0": "CC0-1.0",
    "zlib license": "Zlib",
    "boost software license 1.0": "BSL-1.0",
    "python software foundation license": "PSF-2.0",
    "artistic 2.0": "Artistic-2.0",
    "artistic license 2.0": "Artistic-2.0",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mpl 1.1": "MPL-1.1",
    "lgpl 2.1": "LGPL-2.1-only",
    "lgplv2.1": "LGPL-2.1-only",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl 3.0": "LGPL-3.0-only",
    "lgplv3": "LGPL-3.0-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-2.0": "LGPL-2.0-only",
    "gpl 2.0": "GPL-2.0-only",
    "gplv2": "GPL-2.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2": "GPL-2.0-only",
    "gpl 3.0": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3": "GPL-3.0-only",
    "agpl 3.0": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "epl 2.0": "EPL-2.0",
    "epl 1.0": "EPL-1.0",
    "cddl 1.0": "CDDL-1.0",
    "cddl 1.1": "CDDL-1.1",
    "sspl 1.0": "SSPL-1.0",
    "osl 3.0": "OSL-3.0",
    "eupl 1.2": "EUPL-1.2",
    "elastic license 2.0": "Elastic-2.0",
    "elastic-2.0": "Elastic-2.0",
    "commons clause": "Commons-Clause",
    "busl-1.1": "BUSL-1.1",
}

# Explicitly recognized but non-standard / source-available licenses: these are
# never treated as permissive; they are flagged for review.
_REVIEW_ONLY_IDS = {
    "elastic-2.0": "Source-available license (Elastic License 2.0); not OSI-approved open source and requires legal review.",
    "commons-clause": "Source-available rider (Commons Clause); restrictions require legal review.",
    "busl-1.1": "Source-available license (BUSL-1.1); production use restrictions require legal review.",
}

_PLUS_FAMILIES = {
    "gpl-2.0": "GPL-2.0-or-later",
    "gpl-3.0": "GPL-3.0-or-later",
    "lgpl-2.0": "LGPL-2.0-or-later",
    "lgpl-2.1": "LGPL-2.1-or-later",
    "lgpl-3.0": "LGPL-3.0-or-later",
    "agpl-3.0": "AGPL-3.0-or-later",
}

_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^\s()]+", re.IGNORECASE)
_SPDX_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$")


@dataclass(frozen=True)
class LicenseToken:
    raw: str
    normalized: str | None
    category: str
    evidence: str


@dataclass(frozen=True)
class LicenseAssessment:
    category: str
    raw: tuple[str, ...]
    tokens: tuple[LicenseToken, ...]
    needs_review: bool
    summary: str
    expressions: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "category_label": CATEGORY_LABELS[self.category],
            "raw": list(self.raw),
            "needs_review": self.needs_review,
            "summary": self.summary,
            "expressions": self.expressions,
            "tokens": [
                {
                    "raw": token.raw,
                    "normalized": token.normalized,
                    "category": token.category,
                    "evidence": token.evidence,
                }
                for token in self.tokens
            ],
        }


def _normalize_single(raw_value: str) -> tuple[str | None, str, str]:
    """Return (normalized_id_or_None, category, evidence) for one license identifier."""
    raw = raw_value.strip()
    if not raw:
        return None, LICENSE_UNKNOWN, "Empty license value."
    key = re.sub(r"\s+", " ", raw).strip().lower()

    if key.endswith("+") and key[:-1].strip() in _PLUS_FAMILIES:
        normalized = _PLUS_FAMILIES[key[:-1].strip()]
        return normalized, _CATEGORY_BY_ID[normalized.lower()], f"'{raw}' normalized to SPDX {normalized}."

    alias = _ALIASES.get(key)
    if alias:
        alias_key = alias.lower()
        if alias_key in _REVIEW_ONLY_IDS:
            return None, LICENSE_UNKNOWN, _REVIEW_ONLY_IDS[alias_key]
        if alias_key in _CATEGORY_BY_ID:
            return alias, _CATEGORY_BY_ID[alias_key], f"'{raw}' normalized to SPDX {alias}."

    lowered = key
    if lowered in _REVIEW_ONLY_IDS:
        return None, LICENSE_UNKNOWN, _REVIEW_ONLY_IDS[lowered]
    if lowered in _CATEGORY_BY_ID:
        canonical = _CANONICAL_BY_LOWER[lowered]
        return canonical, _CATEGORY_BY_ID[lowered], f"Recognized SPDX identifier {canonical}."

    # SPDX expression with a version-style id that is not in the table.
    if _SPDX_ID_RE.match(raw) and not raw.isdigit():
        return None, LICENSE_UNKNOWN, f"Unrecognized license identifier '{raw}'; requires human review."
    return None, LICENSE_UNKNOWN, f"Unrecognized license text '{raw[:80]}'; requires human review."


@dataclass
class _ExprResult:
    category: str
    tokens: list[LicenseToken]
    review_reasons: list[str] = field(default_factory=list)


def _parse_expression(expression: str, original: str | None = None) -> _ExprResult:
    """Classify a single SPDX-style expression (OR / AND / WITH / parentheses)."""
    tokens = _TOKEN_RE.findall(expression)
    pos = 0
    result_tokens: list[LicenseToken] = []
    review: list[str] = []
    has_operator = False

    def parse_or() -> str:
        nonlocal pos, has_operator
        left = parse_and()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            has_operator = True
            pos += 1
            right = parse_and()
            left = _combine_or(left, right)
        return left

    def parse_and() -> str:
        nonlocal pos, has_operator
        left = parse_atom()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            has_operator = True
            pos += 1
            right = parse_atom()
            left = _combine_and(left, right)
        return left

    def parse_atom() -> str:
        nonlocal pos
        if pos >= len(tokens):
            return LICENSE_UNKNOWN
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            value = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
                return value
            review.append("Unbalanced parentheses in license expression; requires human review.")
            return LICENSE_UNKNOWN
        if tok == ")":
            pos += 1
            return LICENSE_UNKNOWN
        if tok.upper() in ("AND", "OR", "WITH"):
            pos += 1
            return LICENSE_UNKNOWN
        pos += 1
        normalized, category, evidence = _normalize_single(tok)
        raw_token = tok
        # Optional WITH exception clause.
        if pos < len(tokens) and tokens[pos].upper() == "WITH":
            pos += 1
            if pos < len(tokens) and tokens[pos] not in ("(", ")"):
                exception = tokens[pos]
                pos += 1
                evidence = f"{evidence} Exception: {exception} (obligations may differ; review)."
                raw_token = f"{tok} WITH {exception}"
        result_tokens.append(LicenseToken(raw=raw_token, normalized=normalized, category=category, evidence=evidence))
        if category == LICENSE_UNKNOWN:
            review.append(evidence)
        return category

    category = parse_or()
    if pos < len(tokens):
        review.append(f"Could not fully parse license expression '{expression[:80]}'.")
        category = LICENSE_UNKNOWN
    return _ExprResult(category=category, tokens=result_tokens, review_reasons=review)


def _strength(category: str) -> int:
    return {
        LICENSE_PERMISSIVE: 0,
        LICENSE_WEAK_COPYLEFT: 1,
        LICENSE_STRONG_COPYLEFT: 2,
        LICENSE_UNKNOWN: 3,
    }[category]


def _combine_and(left: str, right: str) -> str:
    if LICENSE_UNKNOWN in (left, right):
        return LICENSE_UNKNOWN
    return left if _strength(left) >= _strength(right) else right


def _combine_or(left: str, right: str) -> str:
    if LICENSE_UNKNOWN in (left, right):
        return LICENSE_UNKNOWN
    return left if _strength(left) <= _strength(right) else right


def _has_expression_syntax(value: str) -> bool:
    return bool(re.search(r"\b(AND|OR|WITH)\b", value, re.IGNORECASE)) or "(" in value or ")" in value


def assess_licenses(raw_licenses: Sequence[str] | None) -> LicenseAssessment:
    """Classify a package's license metadata.

    Conservative rules:

    * ``OR`` picks the least restrictive branch (a permissive option exists),
      but every branch is still listed as evidence.
    * ``AND`` picks the most restrictive branch.
    * Any unrecognized token makes the whole expression ``unknown`` + review.
    * Missing license metadata is ``unknown`` + review, never "safe".
    """
    cleaned = [str(item).strip() for item in (raw_licenses or []) if str(item).strip()]
    if not cleaned:
        return LicenseAssessment(
            category=LICENSE_UNKNOWN,
            raw=(),
            tokens=(),
            needs_review=True,
            summary="No license metadata was found for this package; license status is unknown and requires review.",
        )

    all_tokens: list[LicenseToken] = []
    categories: list[str] = []
    review_reasons: list[str] = []
    expressions = False

    for entry in cleaned:
        if _has_expression_syntax(entry):
            expressions = True
            parsed = _parse_expression(entry)
            all_tokens.extend(parsed.tokens)
            categories.append(parsed.category)
            review_reasons.extend(parsed.review_reasons)
        else:
            normalized, category, evidence = _normalize_single(entry)
            all_tokens.append(LicenseToken(raw=entry, normalized=normalized, category=category, evidence=evidence))
            categories.append(category)
            if category == LICENSE_UNKNOWN:
                review_reasons.append(evidence)

    # Multiple independent license fields mean the package is offered under
    # alternatives (npm "licenses" arrays are OR-style); an unknown alternative
    # keeps the result unknown unless a recognized category dominates.
    if LICENSE_UNKNOWN in categories:
        category = LICENSE_UNKNOWN
    else:
        known = [c for c in categories if c != LICENSE_UNKNOWN]
        order = [LICENSE_STRONG_COPYLEFT, LICENSE_WEAK_COPYLEFT, LICENSE_PERMISSIVE]
        category = next((c for c in order if c in known), LICENSE_UNKNOWN)

    needs_review = category == LICENSE_UNKNOWN
    if len(set(c for c in categories if c != LICENSE_UNKNOWN)) > 1:
        expressions = True
    label = CATEGORY_LABELS[category]
    if category == LICENSE_UNKNOWN:
        summary = "License could not be classified confidently and requires human review."
    else:
        raw_text = " ; ".join(cleaned[:4])
        summary = f"Classified as {label.lower()} based on declared license metadata: {raw_text}."
        if expressions:
            summary += " Expression contains multiple terms; review the listed evidence."
    return LicenseAssessment(
        category=category,
        raw=tuple(cleaned),
        tokens=tuple(all_tokens),
        needs_review=needs_review,
        summary=summary[:500],
        expressions=expressions,
    )


def summarize_licenses(assessments: Iterable[LicenseAssessment]) -> dict[str, int]:
    counts = {category: 0 for category in CATEGORY_ORDER}
    for item in assessments:
        counts[item.category] = counts.get(item.category, 0) + 1
    return counts
