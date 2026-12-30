"""Read-only manifest and lockfile analysis.

This module never executes package managers or repository code. It parses
text files only, and produces:

* declared direct dependencies with production/development scope,
* a catalog of resolved packages (used by the native CycloneDX fallback when
  the Syft binary cannot run on the host),
* reverse-dependency counts from lockfile graphs for risk criticality,
* an explicit list of detected-but-unsupported manifests.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .normalize import (
    ECOSYSTEM_CARGO,
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    lookup_key,
    normalize_name,
    normalize_version,
)

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_FILES = 300
MAX_DEPTH = 7

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    "dist",
    "build",
    "target",
    "vendor",
    "coverage",
}

_UNSUPPORTED_MANIFEST_NAMES = {
    "yarn.lock": "Yarn lockfile",
    "pnpm-lock.yaml": "pnpm lockfile",
    "bun.lockb": "Bun lockfile",
    "bun.lock": "Bun lockfile",
    "go.mod": "Go modules",
    "go.sum": "Go modules",
    "Gemfile.lock": "RubyGems",
    "composer.lock": "Composer/PHP",
    "pom.xml": "Maven",
    "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle",
    "Package.resolved": "Swift Package Manager",
    "mix.lock": "Hex/Elixir",
    "pubspec.lock": "Pub/Dart",
    "packages.lock.json": "NuGet",
    "paket.lock": "NuGet",
}

_DEV_TOKENS = {"dev", "development", "test", "tests", "testing", "ci", "lint", "docs", "doc"}

# Lockfile basenames (lower-cased). Resolved lockfile entries are preferred as
# the primary catalog record when a manifest declaration duplicates them.
_LOCKFILE_BASENAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
}


def _is_lock_source(source: str) -> bool:
    return source.rsplit("/", 1)[-1].lower() in _LOCKFILE_BASENAMES


def _source_dir(source: str) -> str:
    return source.rsplit("/", 1)[0] if "/" in source else ""


def _lock_resolves_manifest(ecosystem: str, manifest_source: str, lock_source: str) -> bool:
    """Return True when ``lock_source`` is the lockfile that pins ``manifest_source``.

    Only a lockfile that belongs to the same project directory and package
    manager may replace a range-only manifest declaration. An unrelated
    lockfile (for example ``Pipfile.lock`` next to ``requirements.txt``) must
    not erase the unknown-version placeholder, because that would silently
    present a different resolution as if it were the declared dependency.
    """
    if _source_dir(manifest_source) != _source_dir(lock_source):
        return False
    manifest_name = manifest_source.rsplit("/", 1)[-1].lower()
    lock_name = lock_source.rsplit("/", 1)[-1].lower()
    if ecosystem == ECOSYSTEM_NPM:
        return manifest_name == "package.json" and lock_name in {"package-lock.json", "npm-shrinkwrap.json"}
    if ecosystem == ECOSYSTEM_CARGO:
        return manifest_name == "cargo.toml" and lock_name == "cargo.lock"
    if ecosystem == ECOSYSTEM_PYPI:
        return manifest_name == "pyproject.toml" and lock_name == "poetry.lock"
    return False

_REQ_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<rest>.*)$")
_SPEC_OP = re.compile(r"^(?P<op>===|==|~=|!=|<=|>=|<|>)\s*(?P<ver>[^,;\s]+)\s*(?P<tail>.*)$")


@dataclass(frozen=True)
class DeclaredDependency:
    ecosystem: str
    name: str
    raw_name: str
    spec: str
    scope: str  # "production" | "development"
    manifest_path: str
    section: str


@dataclass(frozen=True)
class CatalogPackage:
    ecosystem: str
    raw_name: str
    name: str
    version: str | None
    version_raw: str
    licenses: tuple[str, ...]
    source: str
    location: str


@dataclass
class DependencyContext:
    direct: bool | None
    scope: str | None
    dependents_count: int | None
    evidence: list[str] = field(default_factory=list)


@dataclass
class RepoAnalysis:
    declared: list[DeclaredDependency] = field(default_factory=list)
    packages: list[CatalogPackage] = field(default_factory=list)
    dependents: dict[tuple[str, str], int] = field(default_factory=dict)
    graph_ecosystems: set[str] = field(default_factory=set)
    dev_packages: set[tuple[str, str]] = field(default_factory=set)
    manifests_by_ecosystem: dict[str, list[str]] = field(default_factory=dict)
    unsupported_manifests: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _is_dev_tokens(text: str) -> bool:
    tokens = {token for token in re.split(r"[^a-z0-9]+", text.lower()) if token}
    return bool(tokens & _DEV_TOKENS)


def _license_values(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        cleaned = value.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(value, dict):
        for key in ("type", "name", "id"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return (candidate.strip(),)
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_license_values(item))
        return tuple(dict.fromkeys(out))
    return ()


class _Collector:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.analysis = RepoAnalysis()
        self._seen_declared: set[tuple[str, str, str, str, str, str]] = set()
        self._catalog_raw: list[CatalogPackage] = []
        self._manifest_ecosystems: set[str] = set()
        self.parsed_files: set[str] = set()

    # -- recording helpers -------------------------------------------------
    def declare(self, ecosystem: str, raw_name: str, spec: str, scope: str, path: str, section: str) -> None:
        raw = raw_name.strip()
        if not raw:
            return
        name = normalize_name(ecosystem, raw)
        dedupe = (ecosystem, lookup_key(ecosystem, raw), scope, path, section, spec)
        if dedupe in self._seen_declared:
            return
        self._seen_declared.add(dedupe)
        self.analysis.declared.append(
            DeclaredDependency(
                ecosystem=ecosystem,
                name=name,
                raw_name=raw,
                spec=spec.strip(),
                scope=scope,
                manifest_path=path,
                section=section,
            )
        )
        self._mark_manifest(ecosystem, path)

    def catalog(
        self,
        ecosystem: str,
        raw_name: str,
        version: str | None,
        version_raw: str,
        *,
        path: str,
        location: str,
        licenses: tuple[str, ...] = (),
    ) -> None:
        raw = raw_name.strip()
        if not raw:
            return
        self._catalog_raw.append(
            CatalogPackage(
                ecosystem=ecosystem,
                raw_name=raw,
                name=normalize_name(ecosystem, raw),
                version=version,
                version_raw=version_raw,
                licenses=licenses,
                source=path,
                location=location,
            )
        )

    def add_edge(self, ecosystem: str, dep_raw_name: str) -> None:
        self.analysis.graph_ecosystems.add(ecosystem)
        key = (ecosystem, lookup_key(ecosystem, dep_raw_name))
        self.analysis.dependents[key] = self.analysis.dependents.get(key, 0) + 1

    def mark_dev(self, ecosystem: str, raw_name: str) -> None:
        self.analysis.dev_packages.add((ecosystem, lookup_key(ecosystem, raw_name)))

    def _mark_manifest(self, ecosystem: str, path: str) -> None:
        self._manifest_ecosystems.add(ecosystem)
        bucket = self.analysis.manifests_by_ecosystem.setdefault(ecosystem, [])
        if path not in bucket:
            bucket.append(path)

    def finalize(self) -> RepoAnalysis:
        # A range-only manifest declaration produces an "unknown version"
        # placeholder. Drop that placeholder only when a lockfile that pins
        # the *same* manifest resolved a concrete version for the package.
        locked_by_source: dict[tuple[str, str], list[CatalogPackage]] = {}
        for pkg in self._catalog_raw:
            if pkg.version is not None and _is_lock_source(pkg.source):
                key_name = (pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name))
                locked_by_source.setdefault(key_name, []).append(pkg)

        merged: dict[tuple[str, str, str | None], CatalogPackage] = {}
        order: list[tuple[str, str, str | None]] = []
        for pkg in self._catalog_raw:
            key_name = (pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name))
            if pkg.version is None:
                resolvers = locked_by_source.get(key_name, [])
                if any(_lock_resolves_manifest(pkg.ecosystem, pkg.source, lock.source) for lock in resolvers):
                    continue
            key = (key_name[0], key_name[1], pkg.version)
            existing = merged.get(key)
            if existing is None:
                merged[key] = pkg
                order.append(key)
                continue
            # Same package + version seen in several files: keep one record
            # (first source wins, manifests are parsed before lockfiles) and
            # merge license evidence from every occurrence.
            licenses = tuple(dict.fromkeys([*existing.licenses, *pkg.licenses]))
            merged[key] = CatalogPackage(
                ecosystem=existing.ecosystem,
                raw_name=existing.raw_name,
                name=existing.name,
                version=existing.version,
                version_raw=existing.version_raw,
                licenses=licenses,
                source=existing.source,
                location=existing.location,
            )
        packages = [merged[key] for key in order]
        packages.sort(key=lambda p: (p.ecosystem, p.name.lower(), p.version or "~unknown"))
        self.analysis.packages = packages
        # Make the reverse-dependency count explicit (0) for every resolved
        # package in ecosystems that have a lockfile graph.
        for pkg in packages:
            if pkg.ecosystem in self.analysis.graph_ecosystems:
                key = (pkg.ecosystem, lookup_key(pkg.ecosystem, pkg.raw_name))
                self.analysis.dependents.setdefault(key, 0)
        self.analysis.declared.sort(
            key=lambda d: (d.ecosystem, d.name, d.manifest_path, d.section, d.spec)
        )
        unsupported = sorted(set(self.analysis.unsupported_manifests))
        self.analysis.unsupported_manifests = unsupported
        return self.analysis


# ---------------------------------------------------------------------------
# npm
# ---------------------------------------------------------------------------
def _parse_package_json(text: str, path: str, col: _Collector) -> None:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        col.analysis.notes.append(f"Could not parse {path} as JSON.")
        return
    if not isinstance(data, dict):
        return
    sections = (
        ("dependencies", "production"),
        ("optionalDependencies", "production"),
        ("peerDependencies", "production"),
        ("devDependencies", "development"),
    )
    for section, scope in sections:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for raw_name, spec in block.items():
            if not isinstance(raw_name, str) or not isinstance(spec, str):
                continue
            col.declare(ECOSYSTEM_NPM, raw_name, spec, scope, path, section)
            # A bare concrete semver in package.json is an exact npm pin.
            exact = normalize_version(ECOSYSTEM_NPM, spec)
            col.catalog(
                ECOSYSTEM_NPM,
                raw_name,
                exact,
                spec,
                path=path,
                location=f"{path}#{section}",
            )


def _npm_lock_name(entry_path: str) -> str | None:
    if "node_modules/" not in entry_path:
        return None
    return entry_path.rsplit("node_modules/", 1)[-1] or None


def _parse_package_lock(text: str, path: str, col: _Collector) -> None:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        col.analysis.notes.append(f"Could not parse {path} as JSON.")
        return
    if not isinstance(data, dict):
        return
    version = data.get("lockfileVersion", 1)
    if isinstance(version, (int, float)) and version >= 2 and isinstance(data.get("packages"), dict):
        packages = data["packages"]
        col.analysis.graph_ecosystems.add(ECOSYSTEM_NPM)
        for entry_path, entry in packages.items():
            if not isinstance(entry_path, str) or not isinstance(entry, dict):
                continue
            dep_blocks = (entry.get("dependencies"), entry.get("optionalDependencies"))
            if entry_path == "":
                # Root package edges; direct declarations come from package.json
                # when present, otherwise the lockfile root is authoritative.
                for block in dep_blocks:
                    if isinstance(block, dict):
                        for dep_name, spec in block.items():
                            if isinstance(dep_name, str):
                                col.add_edge(ECOSYSTEM_NPM, dep_name)
                if _sibling(path, "package.json") not in col.parsed_files:
                    for section, scope in (
                        ("dependencies", "production"),
                        ("optionalDependencies", "production"),
                        ("devDependencies", "development"),
                    ):
                        block = entry.get(section)
                        if isinstance(block, dict):
                            for dep_name, spec in block.items():
                                if isinstance(dep_name, str):
                                    col.declare(
                                        ECOSYSTEM_NPM,
                                        dep_name,
                                        spec if isinstance(spec, str) else "",
                                        scope,
                                        path,
                                        f"root.{section}",
                                    )
                continue
            name = _npm_lock_name(entry_path)
            if not name:
                continue
            raw_version = entry.get("version")
            normalized = normalize_version(ECOSYSTEM_NPM, raw_version if isinstance(raw_version, str) else None)
            for block in dep_blocks:
                if isinstance(block, dict):
                    for dep_name in block:
                        if isinstance(dep_name, str):
                            col.add_edge(ECOSYSTEM_NPM, dep_name)
            if entry.get("dev") is True:
                col.mark_dev(ECOSYSTEM_NPM, name)
            col.catalog(
                ECOSYSTEM_NPM,
                name,
                normalized,
                raw_version if isinstance(raw_version, str) else "unknown",
                path=path,
                location=entry_path,
                licenses=_license_values(entry.get("license") or entry.get("licenses")),
            )
        return

    # lockfileVersion 1: nested "dependencies" tree with "requires" edges.
    col.analysis.graph_ecosystems.add(ECOSYSTEM_NPM)

    def walk(deps: object, depth: int = 0) -> None:
        if not isinstance(deps, dict) or depth > 12:
            return
        for raw_name, entry in deps.items():
            if not isinstance(raw_name, str) or not isinstance(entry, dict):
                continue
            raw_version = entry.get("version")
            normalized = normalize_version(ECOSYSTEM_NPM, raw_version if isinstance(raw_version, str) else None)
            requires = entry.get("requires")
            if isinstance(requires, dict):
                for dep_name in requires:
                    if isinstance(dep_name, str):
                        col.add_edge(ECOSYSTEM_NPM, dep_name)
            if entry.get("dev") is True:
                col.mark_dev(ECOSYSTEM_NPM, raw_name)
            col.catalog(
                ECOSYSTEM_NPM,
                raw_name,
                normalized,
                raw_version if isinstance(raw_version, str) else "unknown",
                path=path,
                location=f"dependencies.{raw_name}",
            )
            walk(entry.get("dependencies"), depth + 1)

    walk(data.get("dependencies"))
    if not any(d.ecosystem == ECOSYSTEM_NPM for d in col.analysis.declared):
        for raw_name, entry in data.get("dependencies", {}).items() if isinstance(data.get("dependencies"), dict) else []:
            if isinstance(entry, dict):
                col.declare(ECOSYSTEM_NPM, raw_name, "", "production", path, "lockfile.root")


def _sibling(path: str, filename: str) -> str:
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    return f"{parent}/{filename}" if parent else filename


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------
def parse_requirement_line(raw_line: str) -> tuple[str, str, str | None] | None:
    """Parse a PEP 508-ish requirement string or requirements.txt line.

    Returns ``(name, spec, exact_version)`` where ``exact_version`` is only set
    for a single ``==``/``===`` pin that resolves to a concrete PEP 440 version.
    """
    line = raw_line.strip()
    if not line or line.startswith("#") or line.startswith("-"):
        return None
    line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
    line = re.sub(r"\s+--hash=\S+", "", line).strip()
    if ";" in line:
        line = line.split(";", 1)[0].strip()
    if not line or line.startswith("-"):
        return None
    match = _REQ_LINE.match(line)
    if not match:
        return None
    name = match.group("name")
    rest = match.group("rest").strip()
    if rest.startswith("@"):
        return name, rest, None
    if not rest:
        return name, "", None
    spec_match = _SPEC_OP.match(rest)
    if not spec_match:
        return name, rest, None
    op = spec_match.group("op")
    ver = spec_match.group("ver")
    tail = spec_match.group("tail").strip().lstrip(",").strip()
    tail = re.sub(r"\s*,\s*", ", ", tail)
    exact: str | None = None
    if op in ("==", "===") and not tail and "*" not in ver:
        exact = normalize_version(ECOSYSTEM_PYPI, ver)
    spec = f"{op}{ver}"
    if tail:
        spec = f"{spec}, {tail}"
    return name, spec, exact


def _parse_requirements(text: str, path: str, col: _Collector) -> None:
    scope = "development" if _is_dev_tokens(Path(path).stem) else "production"
    joined = re.sub(r"\\\r?\n", " ", text)
    for line in joined.splitlines():
        parsed = parse_requirement_line(line)
        if not parsed:
            continue
        name, spec, exact = parsed
        col.declare(ECOSYSTEM_PYPI, name, spec, scope, path, "requirements")
        col.catalog(
            ECOSYSTEM_PYPI,
            name,
            exact,
            spec or "unknown",
            path=path,
            location=path,
        )


def _parse_pyproject(text: str, path: str, col: _Collector) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        col.analysis.notes.append(f"Could not parse {path} as TOML.")
        return

    project = data.get("project")
    if isinstance(project, dict):
        for item in project.get("dependencies") or []:
            if not isinstance(item, str):
                continue
            parsed = parse_requirement_line(item)
            if not parsed:
                continue
            name, spec, exact = parsed
            col.declare(ECOSYSTEM_PYPI, name, spec, "production", path, "project.dependencies")
            col.catalog(ECOSYSTEM_PYPI, name, exact, spec or "unknown", path=path, location=path)
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group, items in optional.items():
                scope = "development" if _is_dev_tokens(str(group)) else "production"
                section = f"project.optional-dependencies.{group}"
                if not isinstance(items, list):
                    continue
                for item in items:
                    if not isinstance(item, str):
                        continue
                    parsed = parse_requirement_line(item)
                    if not parsed:
                        continue
                    name, spec, exact = parsed
                    col.declare(ECOSYSTEM_PYPI, name, spec, scope, path, section)
                    col.catalog(ECOSYSTEM_PYPI, name, exact, spec or "unknown", path=path, location=path)

    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        def poetry_block(block: object, scope: str, section: str) -> None:
            if not isinstance(block, dict):
                return
            for raw_name, spec_value in block.items():
                if not isinstance(raw_name, str) or raw_name.lower() == "python":
                    continue
                spec = ""
                exact: str | None = None
                if isinstance(spec_value, str):
                    spec = spec_value
                    if not any(spec.startswith(p) for p in "^~><=*!") and "," not in spec:
                        exact = normalize_version(ECOSYSTEM_PYPI, spec)
                elif isinstance(spec_value, dict):
                    version_value = spec_value.get("version")
                    if isinstance(version_value, str):
                        spec = version_value
                        if not any(spec.startswith(p) for p in "^~><=*!") and "," not in spec:
                            exact = normalize_version(ECOSYSTEM_PYPI, spec)
                col.declare(ECOSYSTEM_PYPI, raw_name, spec, scope, path, section)
                col.catalog(ECOSYSTEM_PYPI, raw_name, exact, spec or "unknown", path=path, location=path)

        poetry_block(poetry.get("dependencies"), "production", "tool.poetry.dependencies")
        poetry_block(poetry.get("dev-dependencies"), "development", "tool.poetry.dev-dependencies")
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, group in groups.items():
                if isinstance(group, dict):
                    scope = "development" if _is_dev_tokens(str(group_name)) else "production"
                    poetry_block(group.get("dependencies"), scope, f"tool.poetry.group.{group_name}.dependencies")


def _parse_poetry_lock(text: str, path: str, col: _Collector) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        col.analysis.notes.append(f"Could not parse {path} as TOML.")
        return
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        raw_version = str(pkg.get("version") or "")
        normalized = normalize_version(ECOSYSTEM_PYPI, raw_version)
        col.catalog(
            ECOSYSTEM_PYPI,
            pkg["name"],
            normalized,
            raw_version or "unknown",
            path=path,
            location=f"package.{pkg['name']}",
        )


def _parse_pipfile_lock(text: str, path: str, col: _Collector) -> None:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        col.analysis.notes.append(f"Could not parse {path} as JSON.")
        return
    if not isinstance(data, dict):
        return
    for section, scope in (("default", "production"), ("develop", "development")):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for raw_name, entry in block.items():
            if not isinstance(raw_name, str) or not isinstance(entry, dict):
                continue
            raw_version = str(entry.get("version") or "").lstrip("=")
            normalized = normalize_version(ECOSYSTEM_PYPI, raw_version)
            if scope == "development":
                col.mark_dev(ECOSYSTEM_PYPI, raw_name)
            col.catalog(
                ECOSYSTEM_PYPI,
                raw_name,
                normalized,
                raw_version or "unknown",
                path=path,
                location=f"{section}.{raw_name}",
            )


# ---------------------------------------------------------------------------
# Rust / Cargo
# ---------------------------------------------------------------------------
def _cargo_dep_entries(block: object) -> list[tuple[str, str]]:
    """Return (name, version_spec) pairs from a Cargo dependency table."""
    if not isinstance(block, dict):
        return []
    out: list[tuple[str, str]] = []
    for key, value in block.items():
        if not isinstance(key, str):
            continue
        if isinstance(value, str):
            out.append((key, value))
        elif isinstance(value, dict):
            package = value.get("package") if isinstance(value.get("package"), str) else key
            version_value = value.get("version") if isinstance(value.get("version"), str) else ""
            out.append((package, version_value))
    return out


def _parse_cargo_toml(text: str, path: str, col: _Collector) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        col.analysis.notes.append(f"Could not parse {path} as TOML.")
        return
    blocks: list[tuple[object, str, str]] = [
        (data.get("dependencies"), "production", "dependencies"),
        (data.get("dev-dependencies"), "development", "dev-dependencies"),
        (data.get("build-dependencies"), "production", "build-dependencies"),
    ]
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, cfg_data in target.items():
            if isinstance(cfg_data, dict):
                blocks.extend(
                    [
                        (cfg_data.get("dependencies"), "production", f"target.{cfg}.dependencies"),
                        (cfg_data.get("dev-dependencies"), "development", f"target.{cfg}.dev-dependencies"),
                        (cfg_data.get("build-dependencies"), "production", f"target.{cfg}.build-dependencies"),
                    ]
                )
    for block, scope, section in blocks:
        for raw_name, spec in _cargo_dep_entries(block):
            # Cargo manifest versions are semver *requirements* (caret by default),
            # so they are recorded as specs and never as resolved versions.
            col.declare(ECOSYSTEM_CARGO, raw_name, spec, scope, path, section)
            col.catalog(ECOSYSTEM_CARGO, raw_name, None, spec or "unknown", path=path, location=f"{path}#{section}")


def _parse_cargo_lock(text: str, path: str, col: _Collector) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        col.analysis.notes.append(f"Could not parse {path} as TOML.")
        return
    col.analysis.graph_ecosystems.add(ECOSYSTEM_CARGO)
    packages = data.get("package") or []
    if not isinstance(packages, list):
        return
    for pkg in packages:
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        raw_name = pkg["name"]
        raw_version = str(pkg.get("version") or "")
        normalized = normalize_version(ECOSYSTEM_CARGO, raw_version)
        dependencies = pkg.get("dependencies")
        if isinstance(dependencies, list):
            for dep in dependencies:
                if isinstance(dep, str) and dep.strip():
                    dep_name = dep.strip().split()[0]
                    col.add_edge(ECOSYSTEM_CARGO, dep_name)
        col.catalog(
            ECOSYSTEM_CARGO,
            raw_name,
            normalized,
            raw_version or "unknown",
            path=path,
            location=f"package.{raw_name}@{raw_version}",
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def analyze_repository(source_dir: str | os.PathLike[str]) -> RepoAnalysis:
    """Walk a repository snapshot (read-only) and analyze supported manifests."""
    root = Path(source_dir)
    col = _Collector(root)
    if not root.is_dir():
        return col.finalize()

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_parts = current.relative_to(root).parts
        if len(rel_parts) >= MAX_DEPTH:
            dirnames[:] = []
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".git"))
        for filename in filenames:
            lower = filename.lower()
            if lower in _UNSUPPORTED_MANIFEST_NAMES:
                rel_dir = _rel(current, root)
                label = filename if rel_dir in ("", ".") else f"{rel_dir}:{filename}"
                col.analysis.unsupported_manifests.append(label)
                continue
            is_req = bool(re.match(r"^.*requirements([-_.].*)?\.txt$", lower))
            if (
                lower in {"package.json", "package-lock.json", "npm-shrinkwrap.json"}
                or is_req
                or lower in {"pyproject.toml", "poetry.lock", "pipfile.lock", "cargo.toml", "cargo.lock"}
            ):
                candidates.append(current / filename)
        if len(candidates) > MAX_MANIFEST_FILES * 4:
            break

    # Parse manifests before lockfiles so direct declarations are known before
    # lockfiles decide whether the root lock entry owns declarations.
    candidates = sorted(
        set(candidates),
        key=lambda p: (p.name.lower() in _LOCKFILE_BASENAMES, p.as_posix().lower()),
    )[:MAX_MANIFEST_FILES]
    for path in candidates:
        rel = _rel(path, root)
        lower = path.name.lower()
        col.parsed_files.add(rel)
        text = _read_text(path)
        if text is None:
            col.analysis.notes.append(f"Skipped unreadable or oversized manifest {rel}.")
            continue
        if lower == "package.json":
            _parse_package_json(text, rel, col)
        elif lower in {"package-lock.json", "npm-shrinkwrap.json"}:
            _parse_package_lock(text, rel, col)
        elif re.match(r"^.*requirements([-_.].*)?\.txt$", lower):
            _parse_requirements(text, rel, col)
        elif lower == "pyproject.toml":
            _parse_pyproject(text, rel, col)
        elif lower == "poetry.lock":
            _parse_poetry_lock(text, rel, col)
        elif lower == "pipfile.lock":
            _parse_pipfile_lock(text, rel, col)
        elif lower == "cargo.toml":
            _parse_cargo_toml(text, rel, col)
        elif lower == "cargo.lock":
            _parse_cargo_lock(text, rel, col)

    analysis = col.finalize()
    if analysis.unsupported_manifests:
        ecosystems = sorted({_UNSUPPORTED_MANIFEST_NAMES[name.split(":")[-1]] for name in analysis.unsupported_manifests})
        analysis.notes.append(
            "Unsupported ecosystems detected and not scanned: " + ", ".join(ecosystems) + "."
        )
    return analysis


def _key(ecosystem: str, name: str) -> tuple[str, str]:
    return ecosystem, lookup_key(ecosystem, name)


def build_context(analysis: RepoAnalysis, ecosystem: str, name: str) -> DependencyContext:
    """Derive risk-scoring context for one package from repository analysis."""
    key = _key(ecosystem, name)
    declared_hits = [d for d in analysis.declared if _key(d.ecosystem, d.raw_name) == key]
    evidence: list[str] = []

    if declared_hits:
        direct: bool | None = True
        scope: str | None = (
            "production" if any(d.scope == "production" for d in declared_hits) else "development"
        )
        for hit in declared_hits[:3]:
            evidence.append(f"Declared as {hit.scope} dependency in {hit.manifest_path} ({hit.section}).")
    elif any(d.ecosystem == ecosystem for d in analysis.declared):
        direct = False
        scope = "development" if key in analysis.dev_packages else None
        evidence.append("Not declared in project manifests; resolved transitively via lockfile.")
        if scope is None:
            evidence.append("Transitive dependency scope (production vs development) is unknown from available lockfile data.")
    else:
        direct = None
        scope = None
        evidence.append("No supported manifest was available to determine whether this dependency is direct.")

    if ecosystem in analysis.graph_ecosystems:
        dependents: int | None = analysis.dependents.get(key, 0)
        evidence.append(f"Lockfile dependency graph lists {dependents} reverse dependency edge(s).")
    else:
        dependents = None
        evidence.append("No supported dependency graph was available for this ecosystem.")

    return DependencyContext(direct=direct, scope=scope, dependents_count=dependents, evidence=evidence)
