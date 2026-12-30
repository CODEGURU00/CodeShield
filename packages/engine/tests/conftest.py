"""Shared fixtures for engine tests."""

from __future__ import annotations

import secrets as py_secrets
import string
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / ".tools"
GITLEAKS_BINARY = TOOLS_DIR / "gitleaks" / "gitleaks.exe"
GITLEAKS_CONFIG = TOOLS_DIR / "gitleaks" / "gitleaks.toml"


def fake_github_token() -> str:
    """Generate a random, never-real GitHub PAT-shaped token for scanner tests.

    The value is generated at test time and never persisted. It matches the
    Gitleaks ``github-pat`` rule shape (``ghp_`` + 36 alphanumerics).
    """
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(py_secrets.choice(alphabet) for _ in range(36))


@pytest.fixture(scope="session")
def gitleaks_path() -> Path:
    if not GITLEAKS_BINARY.is_file():
        pytest.skip("Gitleaks binary is not installed in .tools/gitleaks")
    return GITLEAKS_BINARY


@pytest.fixture(scope="session")
def gitleaks_config() -> Path:
    if not GITLEAKS_CONFIG.is_file():
        pytest.skip("Gitleaks config is not installed in .tools/gitleaks")
    return GITLEAKS_CONFIG
