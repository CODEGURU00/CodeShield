"""CycloneDX SBOM construction and parsing tests."""

from __future__ import annotations

import json
from pathlib import Path

from codeshield_engine.scanners.manifests import analyze_repository
from codeshield_engine.scanners.sbom import (
    NATIVE_GENERATOR_NAME,
    build_native_cyclonedx,
    build_syft_command,
    make_purl,
    parse_cyclonedx,
)


def test_make_purl_supported_ecosystems() -> None:
    assert make_purl("npm", "lodash", "4.17.15") == "pkg:npm/lodash@4.17.15"
    assert make_purl("npm", "@scope/pkg", "1.2.3") == "pkg:npm/%40scope/pkg@1.2.3"
    assert make_purl("PyPI", "Flask", "3.0.0") == "pkg:pypi/flask@3.0.0"
    assert make_purl("PyPI", "zope.interface", None) == "pkg:pypi/zope-interface"
    assert make_purl("crates.io", "serde_json", "1.0.0") == "pkg:cargo/serde_json@1.0.0"


def test_syft_command_vector() -> None:
    assert build_syft_command("/bin/syft", "/tmp/repo", "/tmp/out.json") == [
        "/bin/syft",
        "scan",
        "dir:/tmp/repo",
        "-o",
        "cyclonedx-json=/tmp/out.json",
        "-q",
    ]


def test_native_cyclonedx_round_trip(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"lodash": "4.17.15", "@scope/pkg": "^1.0.0"},
                "devDependencies": {"jest": "29.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\nFlask>=2.0\n", encoding="utf-8")
    analysis = analyze_repository(tmp_path)
    document = build_native_cyclonedx(analysis, tool_version="0.1.0-test")

    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    assert document["metadata"]["tools"]["components"][0]["name"] == NATIVE_GENERATOR_NAME
    assert {"name": "codeshield:generator_mode", "value": "native-fallback"} in document["metadata"]["properties"]
    assert document["serialNumber"].startswith("urn:uuid:")

    by_purl = {c["purl"]: c for c in document["components"]}
    assert "pkg:npm/lodash@4.17.15" in by_purl
    assert "pkg:npm/%40scope/pkg" in by_purl
    assert "version" not in by_purl["pkg:npm/%40scope/pkg"]
    props = {p["name"]: p["value"] for p in by_purl["pkg:npm/%40scope/pkg"]["properties"]}
    assert props["codeshield:version_unknown"] == "true"
    assert props["codeshield:version_spec"] == "^1.0.0"
    assert props["codeshield:source"] == "package.json"
    assert props["codeshield:cataloger"] == NATIVE_GENERATOR_NAME

    parsed = parse_cyclonedx(document)
    assert parsed.unknown_version_count == 2  # @scope/pkg and Flask are range-only
    names = {(p.ecosystem, p.name, p.version) for p in parsed.packages}
    assert ("npm", "lodash", "4.17.15") in names
    assert ("npm", "@scope/pkg", None) in names
    assert ("npm", "jest", "29.0.0") in names
    assert ("PyPI", "requests", "2.31.0") in names
    assert ("PyPI", "flask", None) in names
    assert parsed.unsupported_components == 0


def test_parse_syft_style_cyclonedx_merges_and_filters() -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "name": "lodash",
                "version": "4.17.15",
                "purl": "pkg:npm/lodash@4.17.15",
                "licenses": [{"license": {"id": "MIT"}}],
                "properties": [
                    {"name": "syft:package:foundBy", "value": "javascript-package-cataloger"},
                    {"name": "syft:location:0:path", "value": "/app/package-lock.json"},
                ],
            },
            {
                "type": "library",
                "name": "lodash",
                "version": "4.17.15",
                "purl": "pkg:npm/lodash@4.17.15",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
                "properties": [
                    {"name": "syft:package:foundBy", "value": "javascript-lock-cataloger"},
                    {"name": "syft:location:0:path", "value": "/app/sub/package-lock.json"},
                ],
            },
            {
                "type": "library",
                "name": "pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/%40scope/pkg@1.0.0",
                "licenses": [{"license": {"name": "ISC"}}],
            },
            {
                "type": "library",
                "name": "Flask",
                "version": "3.0.0",
                "purl": "pkg:pypi/Flask@3.0.0",
            },
            {
                "type": "library",
                "name": "serde",
                "version": "1.0.193",
                "purl": "pkg:cargo/serde@1.0.193",
            },
            {
                "type": "library",
                "name": "golang-thing",
                "version": "0.1.0",
                "purl": "pkg:golang/example.com/thing@0.1.0",
            },
            {"type": "library", "name": "no-purl", "version": "1.0.0"},
            {"type": "library", "name": "bad-purl", "purl": "not-a-purl"},
            {
                "type": "library",
                "name": "nested",
                "version": "2.0.0",
                "purl": "pkg:npm/nested@2.0.0",
                "components": [
                    {"type": "library", "name": "inner", "version": "1.0.0", "purl": "pkg:npm/inner@1.0.0"}
                ],
            },
        ],
    }
    parsed = parse_cyclonedx(document)
    # 9 top-level components plus 1 nested component.
    assert parsed.total_components == 10
    assert parsed.unsupported_components == 3  # golang, no-purl, bad-purl
    by_name = {p.name: p for p in parsed.packages}
    assert set(by_name) == {"lodash", "@scope/pkg", "flask", "serde", "nested", "inner"}

    lodash = by_name["lodash"]
    assert lodash.version == "4.17.15"
    assert lodash.licenses == ("MIT", "MIT OR Apache-2.0")
    assert set(lodash.found_by) == {"javascript-package-cataloger", "javascript-lock-cataloger"}
    assert set(lodash.locations) == {"/app/package-lock.json", "/app/sub/package-lock.json"}
    assert lodash.purl == "pkg:npm/lodash@4.17.15"

    scoped = by_name["@scope/pkg"]
    assert scoped.raw_name == "@scope/pkg"
    assert scoped.purl == "pkg:npm/%40scope/pkg@1.0.0"
    assert scoped.licenses == ("ISC",)

    flask = by_name["flask"]
    assert flask.ecosystem == "PyPI" and flask.raw_name == "Flask"
    assert flask.purl == "pkg:pypi/flask@3.0.0"

    assert by_name["serde"].ecosystem == "crates.io"
    assert parsed.unknown_version_count == 0
