"""Ecosystem, name and version normalization tests."""

from __future__ import annotations

import pytest

from codeshield_engine.scanners.normalize import (
    compare_versions,
    is_concrete_version,
    is_fixed_candidate,
    is_valid_npm_name,
    lookup_key,
    normalize_name,
    normalize_version,
    sorted_versions,
)


def test_normalize_name_per_ecosystem() -> None:
    assert normalize_name("PyPI", "Flask") == "flask"
    assert normalize_name("PyPI", "zope.interface") == "zope-interface"
    assert normalize_name("PyPI", "My_Pkg__Name") == "my-pkg-name"
    assert normalize_name("npm", "@Scope/Pkg") == "@scope/pkg"
    assert normalize_name("crates.io", "Serde_JSON") == "Serde_JSON"


def test_lookup_key() -> None:
    assert lookup_key("PyPI", "Flask_SQLAlchemy") == "flask-sqlalchemy"
    assert lookup_key("npm", "Lodash") == "lodash"
    assert lookup_key("crates.io", "serde_json") == lookup_key("crates.io", "serde-json")


def test_is_valid_npm_name() -> None:
    assert is_valid_npm_name("lodash")
    assert is_valid_npm_name("@scope/pkg-name")
    assert not is_valid_npm_name("bad name")
    assert not is_valid_npm_name("../evil")
    assert not is_valid_npm_name("")


def test_normalize_version_concrete_only() -> None:
    assert normalize_version("npm", "v4.17.15") == "4.17.15"
    assert normalize_version("npm", "1.2.3-beta.1") == "1.2.3-beta.1"
    assert normalize_version("npm", "^4.17.15") is None
    assert normalize_version("npm", "~1.2.3") is None
    assert normalize_version("npm", "latest") is None
    assert normalize_version("npm", ">=1.0.0 <2.0.0") is None
    assert normalize_version("PyPI", "2.31.0") == "2.31.0"
    assert normalize_version("PyPI", "1.0") == "1.0"
    assert normalize_version("PyPI", "==1.0") is None
    assert normalize_version("PyPI", "1.0.*") is None
    assert normalize_version("crates.io", "1.0") is None  # not concrete semver
    assert normalize_version("crates.io", "1.0.193") == "1.0.193"
    assert normalize_version("npm", None) is None
    assert normalize_version("npm", "x" * 200) is None


def test_sorted_versions_and_compare() -> None:
    assert sorted_versions("npm", ["1.10.0", "1.2.0", "v1.2.0", "2.0.0-rc.1", "2.0.0", "^1.0.0"]) == [
        "1.2.0",
        "1.10.0",
        "2.0.0-rc.1",
        "2.0.0",
    ]
    assert sorted_versions("PyPI", ["1.0.0", "1.0.0rc1", "1.0.0.post1", "0.9"]) == [
        "0.9",
        "1.0.0rc1",
        "1.0.0",
        "1.0.0.post1",
    ]
    assert compare_versions("npm", "1.2.3", "1.2.4") == -1
    assert compare_versions("npm", "1.2.3", "1.2.3") == 0
    assert compare_versions("PyPI", "2.0", "1.9.9") == 1
    assert is_concrete_version("npm", "1.0.0")
    assert not is_concrete_version("npm", "^1.0.0")


def test_is_fixed_candidate() -> None:
    assert is_fixed_candidate("npm", "4.17.15", "4.17.21")
    assert not is_fixed_candidate("npm", "4.17.15", "4.17.15")
    assert not is_fixed_candidate("npm", "4.17.15", "4.17.14")
    assert not is_fixed_candidate("npm", "4.17.15", "latest")
    assert not is_fixed_candidate("PyPI", "2.31.0", "2.31.*")
    with pytest.raises(ValueError):
        compare_versions("npm", "not-a-version", "1.0.0")
