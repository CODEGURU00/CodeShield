"""Ecosystem, package name and version normalization.

Only the three ecosystems CodeShield claims to support are represented here:
npm (Node.js), PyPI (Python) and crates.io (Rust). Anything else is counted as
unsupported and never silently presented as covered.
"""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

ECOSYSTEM_NPM = "npm"
ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_CARGO = "crates.io"
SUPPORTED_ECOSYSTEMS: tuple[str, ...] = (ECOSYSTEM_NPM, ECOSYSTEM_PYPI, ECOSYSTEM_CARGO)

PURL_TYPE_TO_ECOSYSTEM = {"npm": ECOSYSTEM_NPM, "pypi": ECOSYSTEM_PYPI, "cargo": ECOSYSTEM_CARGO}
ECOSYSTEM_TO_PURL_TYPE = {value: key for key, value in PURL_TYPE_TO_ECOSYSTEM.items()}

_MAVEN_OR_PEP503 = re.compile(r"[-_.]+")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")
_RANGE_PREFIXES = ("^", "~", ">", "<", "=", "*", "!", "|", " ")


def normalize_name(ecosystem: str, name: str) -> str:
    """Normalize a package name for storage and comparison."""
    raw = (name or "").strip()
    if ecosystem == ECOSYSTEM_PYPI:
        return _MAVEN_OR_PEP503.sub("-", raw).lower()
    if ecosystem == ECOSYSTEM_NPM:
        return raw.lower()
    if ecosystem == ECOSYSTEM_CARGO:
        return raw
    return raw


def lookup_key(ecosystem: str, name: str) -> str:
    """Key used to join scanner output with manifest/lockfile context."""
    if ecosystem == ECOSYSTEM_CARGO:
        # crates.io treats '-' and '_' as equivalent for lookup purposes.
        return (name or "").strip().lower().replace("_", "-")
    return normalize_name(ecosystem, name)


def is_valid_npm_name(name: str) -> bool:
    return bool(_NPM_NAME.match((name or "").strip().lower()))


def _semver_parts(version: str) -> tuple[int, int, int, str | None]:
    candidate = version.strip()
    if candidate.startswith("v") and len(candidate) > 1 and candidate[1].isdigit():
        candidate = candidate[1:]
    match = _SEMVER.match(candidate)
    if not match:
        raise ValueError(f"not a concrete semantic version: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3)), match.group(4)


def _semver_sort_key(version: str) -> tuple[object, ...]:
    major, minor, patch, prerelease = _semver_parts(version)
    base: tuple[object, ...] = (major, minor, patch)
    if prerelease is None:
        return base + (1,)
    identifiers: list[tuple[int, object]] = []
    for part in prerelease.split("."):
        if part.isdigit():
            identifiers.append((0, int(part)))
        else:
            identifiers.append((1, part))
    return base + (0, tuple(identifiers))


def normalize_version(ecosystem: str, raw: str | None) -> str | None:
    """Return a canonical concrete version, or ``None`` if the value is a range/unknown.

    A non-concrete version is never guessed. Callers record it as unknown and
    skip advisory queries that require an exact version.
    """
    if raw is None:
        return None
    version = str(raw).strip()
    if not version or len(version) > 80:
        return None

    if ecosystem in (ECOSYSTEM_NPM, ECOSYSTEM_CARGO):
        candidate = version
        if candidate.startswith("v") and len(candidate) > 1 and candidate[1].isdigit():
            candidate = candidate[1:]
        match = _SEMVER.match(candidate)
        if not match:
            return None
        suffix = f"-{match.group(4)}" if match.group(4) else ""
        return f"{match.group(1)}.{match.group(2)}.{match.group(3)}{suffix}"

    if ecosystem == ECOSYSTEM_PYPI:
        if version[0] in _RANGE_PREFIXES:
            return None
        try:
            parsed = Version(version)
        except InvalidVersion:
            return None
        return str(parsed)

    return None


def version_key(ecosystem: str, version: str) -> object:
    if ecosystem == ECOSYSTEM_PYPI:
        return Version(version)
    return _semver_sort_key(version)


def compare_versions(ecosystem: str, left: str, right: str) -> int:
    """Compare two concrete versions; returns -1, 0 or 1. Raises ValueError for invalid input."""
    left_key = version_key(ecosystem, left)
    right_key = version_key(ecosystem, right)
    if left_key < right_key:  # type: ignore[operator]
        return -1
    if left_key > right_key:  # type: ignore[operator]
        return 1
    return 0


def sorted_versions(ecosystem: str, versions: list[str] | tuple[str, ...]) -> list[str]:
    """Return de-duplicated valid concrete versions in ascending order."""
    valid: dict[str, str] = {}
    for version in versions:
        canonical = normalize_version(ecosystem, version)
        if canonical and canonical not in valid:
            valid[canonical] = canonical
    try:
        return sorted(valid.values(), key=lambda item: version_key(ecosystem, item))
    except (InvalidVersion, ValueError):
        return sorted(valid.values())


def is_concrete_version(ecosystem: str, version: str | None) -> bool:
    return normalize_version(ecosystem, version) is not None


def is_fixed_candidate(ecosystem: str, installed: str, candidate: str) -> bool:
    """A remediation candidate must be a valid version strictly newer than installed."""
    inst = normalize_version(ecosystem, installed)
    cand = normalize_version(ecosystem, candidate)
    if not inst or not cand:
        return False
    try:
        return compare_versions(ecosystem, cand, inst) > 0
    except (InvalidVersion, ValueError):
        return False
