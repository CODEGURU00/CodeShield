"""Scanner integrations for CodeShield."""

from .normalize import (  # noqa: F401
    ECOSYSTEM_CARGO,
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    SUPPORTED_ECOSYSTEMS,
    compare_versions,
    lookup_key,
    normalize_name,
    normalize_version,
    sorted_versions,
)
