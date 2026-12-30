"""Manifest and lockfile analysis tests."""

from __future__ import annotations

import json
from pathlib import Path

from codeshield_engine.scanners.manifests import (
    analyze_repository,
    build_context,
    parse_requirement_line,
)


def _write(base: Path, rel: str, content: str) -> None:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _npm_repo(root: Path) -> None:
    _write(
        root,
        "package.json",
        json.dumps(
            {
                "name": "demo-app",
                "version": "1.0.0",
                "dependencies": {"lodash": "4.17.15", "express": "^4.17.1"},
                "devDependencies": {"jest": "29.0.0"},
            }
        ),
    )
    _write(
        root,
        "package-lock.json",
        json.dumps(
            {
                "name": "demo-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {
                        "name": "demo-app",
                        "dependencies": {"express": "^4.17.1", "lodash": "4.17.15"},
                        "devDependencies": {"jest": "29.0.0"},
                    },
                    "node_modules/express": {
                        "version": "4.17.1",
                        "license": "MIT",
                        "dependencies": {"accepts": "~1.3.7", "lodash": "4.17.15"},
                    },
                    "node_modules/accepts": {
                        "version": "1.3.7",
                        "license": "MIT",
                        "dependencies": {"mime-types": "2.1.35"},
                    },
                    "node_modules/mime-types": {"version": "2.1.35", "license": "MIT"},
                    "node_modules/lodash": {"version": "4.17.15", "license": "MIT"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True, "license": "MIT"},
                    "node_modules/js-tokens": {
                        "version": "4.0.0",
                        "dev": True,
                        "license": "MIT",
                        "dependencies": {"jest": "29.0.0"},
                    },
                    "node_modules/@types/node": {"version": "20.0.0", "dev": True, "license": "MIT"},
                },
            }
        ),
    )


def test_npm_lockfile_v3_analysis(tmp_path: Path) -> None:
    _npm_repo(tmp_path)
    analysis = analyze_repository(tmp_path)

    declared = {(d.ecosystem, d.name, d.scope, d.manifest_path) for d in analysis.declared}
    assert ("npm", "lodash", "production", "package.json") in declared
    assert ("npm", "express", "production", "package.json") in declared
    assert ("npm", "jest", "development", "package.json") in declared
    # Root declarations are not duplicated from the lockfile when package.json exists.
    assert not any(d.manifest_path == "package-lock.json" for d in analysis.declared)

    packages = {(p.ecosystem, p.raw_name, p.version): p for p in analysis.packages}
    assert ("npm", "lodash", "4.17.15") in packages
    assert ("npm", "express", "4.17.1") in packages
    assert ("npm", "jest", "29.0.0") in packages
    assert ("npm", "@types/node", "20.0.0") in packages
    # The range "^4.17.1" from package.json must not survive as a concrete version.
    assert not any(p.version not in (None,) and p.version not in ("4.17.15", "4.17.1", "29.0.0", "1.3.7", "2.1.35", "4.0.0", "20.0.0") for p in analysis.packages)
    # npm scoped packages resolve package.json entries too
    package_json_entries = [p for p in analysis.packages if p.source == "package.json"]
    assert {p.raw_name for p in package_json_entries} == {"lodash", "jest"}

    assert analysis.dependents[("npm", "lodash")] == 2
    assert analysis.dependents[("npm", "express")] == 1
    assert analysis.dependents[("npm", "accepts")] == 1
    assert analysis.dependents[("npm", "mime-types")] == 1
    assert analysis.dependents[("npm", "jest")] == 1
    assert analysis.dependents[("npm", "js-tokens")] == 0
    assert analysis.dependents[("npm", "@types/node")] == 0
    assert ("npm", "jest") in analysis.dev_packages
    assert analysis.graph_ecosystems == {"npm"}

    lodash_ctx = build_context(analysis, "npm", "lodash")
    assert lodash_ctx.direct is True
    assert lodash_ctx.scope == "production"
    assert lodash_ctx.dependents_count == 2
    assert any("Declared as production" in item for item in lodash_ctx.evidence)

    js_tokens = build_context(analysis, "npm", "js-tokens")
    assert js_tokens.direct is False
    assert js_tokens.scope == "development"
    assert js_tokens.dependents_count == 0

    accepts = build_context(analysis, "npm", "accepts")
    assert accepts.direct is False
    assert accepts.scope is None
    assert accepts.dependents_count == 1


def test_npm_lockfile_v1_nested_tree(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "package-lock.json",
        json.dumps(
            {
                "name": "legacy",
                "lockfileVersion": 1,
                "dependencies": {
                    "lodash": {"version": "4.17.15"},
                    "express": {
                        "version": "4.16.0",
                        "requires": {"lodash": "4.17.15", "accepts": "1.3.7"},
                        "dependencies": {"accepts": {"version": "1.3.7", "requires": {"mime-types": "2.1.35"}}},
                    },
                    "mime-types": {"version": "2.1.35"},
                },
            }
        ),
    )
    analysis = analyze_repository(tmp_path)
    assert analysis.graph_ecosystems == {"npm"}
    assert analysis.dependents[("npm", "lodash")] == 1
    assert analysis.dependents[("npm", "accepts")] == 1
    assert analysis.dependents[("npm", "mime-types")] == 1
    versions = {p.raw_name: p.version for p in analysis.packages}
    assert versions["lodash"] == "4.17.15"
    assert versions["accepts"] == "1.3.7"
    # No package.json: root lockfile dependencies become declarations.
    assert {d.name for d in analysis.declared} == {"lodash", "express", "mime-types"}


def test_python_manifests(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "requirements.txt",
        "\n".join(
            [
                "# runtime dependencies",
                "requests==2.31.0",
                "Flask>=2.0,<3",
                "urllib3==2.0.7 ; python_version >= '3.8'",
                "pkg @ https://example.com/pkg-1.0.whl",
                "-r requirements-dev.txt",
                "local-pkg==1.2.3 --hash=sha256:abcdef",
                "wrapped==3.1.0 \\",
                "  --hash=sha256:deadbeef",
            ]
        ),
    )
    _write(tmp_path, "requirements-dev.txt", "pytest==7.4.0\n")
    _write(
        tmp_path,
        "pyproject.toml",
        "\n".join(
            [
                "[project]",
                'name = "demo"',
                "dependencies = [",
                '  "httpx==0.28.1",',
                '  "click>=8.0",',
                "]",
                "[project.optional-dependencies]",
                'dev = ["ruff==0.1.0"]',
                'docs = ["sphinx==7.0.0"]',
            ]
        ),
    )
    _write(
        tmp_path,
        "poetry.lock",
        "\n".join(
            [
                "[[package]]",
                'name = "idna"',
                'version = "3.6"',
                "",
                "[[package]]",
                'name = "requests"',
                'version = "2.31.0"',
            ]
        ),
    )
    _write(
        tmp_path,
        "Pipfile.lock",
        json.dumps(
            {
                "default": {"flask": {"version": "==3.0.0"}},
                "develop": {"flake8": {"version": "==7.0.0"}},
            }
        ),
    )

    analysis = analyze_repository(tmp_path)
    declared = {(d.ecosystem, d.name, d.scope, d.spec, d.manifest_path) for d in analysis.declared}
    assert ("PyPI", "requests", "production", "==2.31.0", "requirements.txt") in declared
    assert ("PyPI", "flask", "production", ">=2.0, <3", "requirements.txt") in declared
    assert ("PyPI", "pytest", "development", "==7.4.0", "requirements-dev.txt") in declared
    assert ("PyPI", "httpx", "production", "==0.28.1", "pyproject.toml") in declared
    # Optional dependency groups that name dev/test/docs tooling are development scope.
    assert ("PyPI", "ruff", "development", "==0.1.0", "pyproject.toml") in declared
    assert ("PyPI", "sphinx", "development", "==7.0.0", "pyproject.toml") in declared

    pkg_versions = {(p.source, p.name): p.version for p in analysis.packages}
    assert pkg_versions[("requirements.txt", "requests")] == "2.31.0"
    assert pkg_versions[("requirements.txt", "flask")] is None
    assert pkg_versions[("requirements.txt", "pkg")] is None
    assert pkg_versions[("requirements.txt", "local-pkg")] == "1.2.3"
    assert pkg_versions[("poetry.lock", "idna")] == "3.6"
    assert pkg_versions[("Pipfile.lock", "flask")] == "3.0.0"
    assert pkg_versions[("Pipfile.lock", "flake8")] == "7.0.0"
    assert ("PyPI", "flake8") in analysis.dev_packages
    assert "PyPI" not in analysis.graph_ecosystems

    # requests is declared in requirements.txt and appears in poetry.lock, but
    # both entries share one normalized package key, so only one concrete row
    # survives (the first-seen manifest entry is the primary record).
    requests_rows = [p for p in analysis.packages if p.name == "requests"]
    assert len(requests_rows) == 1
    assert requests_rows[0].source == "requirements.txt"
    # Pipfile.lock does not resolve requirements.txt, so the range-only Flask
    # declaration stays as an explicit unknown-version record next to the
    # concrete Pipfile.lock entry.
    flask_rows = [p for p in analysis.packages if p.name == "flask"]
    assert {(p.source, p.version) for p in flask_rows} == {("requirements.txt", None), ("Pipfile.lock", "3.0.0")}
    ctx = build_context(analysis, "PyPI", "Requests")
    assert ctx.direct is True
    assert ctx.scope == "production"
    assert ctx.dependents_count is None
    assert any("No supported dependency graph" in item for item in ctx.evidence)


def test_parse_requirement_line_edge_cases() -> None:
    assert parse_requirement_line("requests==2.31.0") == ("requests", "==2.31.0", "2.31.0")
    assert parse_requirement_line("requests===2.31.0") == ("requests", "===2.31.0", "2.31.0")
    assert parse_requirement_line("requests>=2.0,<3") == ("requests", ">=2.0, <3", None)
    assert parse_requirement_line("requests==2.*") == ("requests", "==2.*", None)
    assert parse_requirement_line("requests[security]==2.31.0") == ("requests", "==2.31.0", "2.31.0")
    assert parse_requirement_line("requests") == ("requests", "", None)
    assert parse_requirement_line("# comment") is None
    assert parse_requirement_line("-e .") is None
    assert parse_requirement_line("") is None


def test_cargo_manifests(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "Cargo.toml",
        "\n".join(
            [
                "[package]",
                'name = "demo"',
                'version = "0.1.0"',
                "[dependencies]",
                'serde = "1.0"',
                'tokio = { version = "1", features = ["full"] }',
                'renamed = { package = "actual-crate", version = "0.2" }',
                "[dev-dependencies]",
                'criterion = "0.5"',
                "[target.'cfg(unix)'.dependencies]",
                'libc = "0.2"',
            ]
        ),
    )
    _write(
        tmp_path,
        "Cargo.lock",
        "\n".join(
            [
                "version = 3",
                "[[package]]",
                'name = "demo"',
                'version = "0.1.0"',
                'dependencies = ["serde", "tokio 1.35.0"]',
                "[[package]]",
                'name = "serde"',
                'version = "1.0.193"',
                "[[package]]",
                'name = "tokio"',
                'version = "1.35.0"',
                'dependencies = ["serde"]',
                "[[package]]",
                'name = "libc"',
                'version = "0.2.150"',
            ]
        ),
    )
    analysis = analyze_repository(tmp_path)
    assert analysis.graph_ecosystems == {"crates.io"}
    assert analysis.dependents[("crates.io", "serde")] == 2
    assert analysis.dependents[("crates.io", "tokio")] == 1
    assert analysis.dependents[("crates.io", "libc")] == 0
    declared = {(d.name, d.scope, d.spec) for d in analysis.declared}
    assert ("serde", "production", "1.0") in declared
    assert ("actual-crate", "production", "0.2") in declared
    assert ("criterion", "development", "0.5") in declared
    assert ("libc", "production", "0.2") in declared
    # criterion has no lockfile entry and must remain version-unknown.
    criterion = [p for p in analysis.packages if p.raw_name == "criterion"]
    assert len(criterion) == 1 and criterion[0].version is None and criterion[0].version_raw == "0.5"
    serde_ctx = build_context(analysis, "crates.io", "serde")
    assert serde_ctx.direct is True and serde_ctx.scope == "production" and serde_ctx.dependents_count == 2


def test_unsupported_manifests_are_reported_not_hidden(tmp_path: Path) -> None:
    _write(tmp_path, "yarn.lock", "# yarn lockfile v1\n")
    _write(tmp_path, "services/api/go.mod", "module example.com/api\n")
    _write(tmp_path, "package.json", json.dumps({"dependencies": {"lodash": "4.17.15"}}))
    analysis = analyze_repository(tmp_path)
    assert analysis.unsupported_manifests == ["services/api:go.mod", "yarn.lock"]
    assert any("Unsupported ecosystems detected" in note for note in analysis.notes)
    # Declared-only package without lockfile stays concrete because package.json pins it exactly.
    assert any(p.raw_name == "lodash" and p.version == "4.17.15" for p in analysis.packages)


def test_empty_repository_yields_no_context(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "hello")
    analysis = analyze_repository(tmp_path)
    assert analysis.packages == []
    assert analysis.declared == []
    ctx = build_context(analysis, "npm", "lodash")
    assert ctx.direct is None
    assert ctx.scope is None
    assert ctx.dependents_count is None
