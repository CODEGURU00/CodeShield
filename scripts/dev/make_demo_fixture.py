"""Create the CodeShield demo fixture repository and ZIP archive.

The fixture contains real, publicly disclosed vulnerable dependency versions
(pinned so OSV.dev returns live advisories), a deliberately fake GitHub token
that is generated randomly at run time (never a real credential), and an
untrusted ``.gitleaks.toml`` that must be ignored by the scanner.

Nothing here is executed; the output is only read as data by the scanners.
"""

from __future__ import annotations

import json
import secrets
import string
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = REPO_ROOT / ".local" / "fixtures"
REPO_DIR = OUT_DIR / "vulnerable-demo"
ARCHIVE_PATH = OUT_DIR / "vulnerable-demo.zip"


def _fake_token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "ghp_" + "".join(secrets.choice(alphabet) for _ in range(36))


def build_repo() -> None:
    (REPO_DIR / "src").mkdir(parents=True, exist_ok=True)
    (REPO_DIR / "deploy").mkdir(parents=True, exist_ok=True)

    package_json = {
        "name": "acme-storefront",
        "version": "1.4.0",
        "private": True,
        "dependencies": {"express": "4.17.1", "lodash": "4.17.15"},
        "devDependencies": {"jest": "29.0.0"},
    }
    (REPO_DIR / "package.json").write_text(json.dumps(package_json, indent=2) + "\n", encoding="utf-8")

    lock = {
        "name": "acme-storefront",
        "version": "1.4.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "acme-storefront",
                "version": "1.4.0",
                "dependencies": {"express": "4.17.1", "lodash": "4.17.15"},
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
            "node_modules/gpl-report-kit": {
                "version": "1.0.0",
                "dev": True,
                "license": "GPL-3.0-only",
            },
            "node_modules/legacy-license-lib": {
                "version": "0.5.0",
                "license": "SEE LICENSE IN LICENSE.md",
            },
        },
    }
    (REPO_DIR / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

    (REPO_DIR / "requirements.txt").write_text("requests==2.31.0\nFlask==2.0.1\n", encoding="utf-8")

    token = _fake_token()
    (REPO_DIR / "deploy" / "production.env").write_text(
        "# Demo fixture only — token generated randomly by make_demo_fixture.py\n"
        f"GITHUB_TOKEN={token}\n"
        "LOG_LEVEL=info\n",
        encoding="utf-8",
    )
    (REPO_DIR / "src" / "server.js").write_text(
        "const express = require('express');\n"
        "const _ = require('lodash');\n"
        "const app = express();\n"
        "app.get('/health', (_req, res) => res.json({ ok: _.identity(true) }));\n"
        "module.exports = app;\n",
        encoding="utf-8",
    )
    # Untrusted repository config that would disable Gitleaks rules if honoured.
    (REPO_DIR / ".gitleaks.toml").write_text(
        "title = 'untrusted repo config'\n[extend]\nuseDefault = false\n",
        encoding="utf-8",
    )
    (REPO_DIR / "README.md").write_text(
        "# Acme Storefront (demo fixture)\n\n"
        "Intentionally outdated dependencies used by the CodeShield demo script. "
        "Do not deploy.\n",
        encoding="utf-8",
    )


def build_archive() -> None:
    if ARCHIVE_PATH.exists():
        ARCHIVE_PATH.unlink()
    with zipfile.ZipFile(ARCHIVE_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(REPO_DIR.rglob("*")):
            if path.is_file():
                zf.write(path, arcname=f"acme-storefront/{path.relative_to(REPO_DIR).as_posix()}")


def main() -> int:
    build_repo()
    build_archive()
    print(f"fixture repo: {REPO_DIR}")
    print(f"fixture zip:  {ARCHIVE_PATH} ({ARCHIVE_PATH.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
