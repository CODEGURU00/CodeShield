"""Generate a local .env (never committed) with fresh random secrets for Windows dev."""

from __future__ import annotations

import secrets
from pathlib import Path

from cryptography.fernet import Fernet

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_PATH = REPO_ROOT / ".env"


def main() -> int:
    if ENV_PATH.exists():
        print(".env already exists; leaving it unchanged.")
        return 0
    jwt_secret = secrets.token_urlsafe(48)
    fernet_key = Fernet.generate_key().decode("ascii")
    webhook_secret = secrets.token_urlsafe(32)
    data_dir = (REPO_ROOT / ".local" / "data").as_posix()
    content = f"""# Generated locally by scripts/dev/write_local_env.py. DO NOT COMMIT.
CODESHIELD_APP_ENV=development
LOG_LEVEL=INFO
API_BASE_URL=http://localhost:8000
FRONTEND_URL=http://localhost:3000
CORS_ORIGINS=http://localhost:3000
DATABASE_URL=postgresql+psycopg://codeshield:codeshield_dev_password@127.0.0.1:5432/codeshield
REDIS_URL=redis://127.0.0.1:6379/0
DATA_DIR={data_dir}
MAX_UPLOAD_BYTES=52428800
JWT_SECRET={jwt_secret}
JWT_ALGORITHM=HS256
ACCESS_TOKEN_TTL_SECONDS=900
REFRESH_TOKEN_TTL_DAYS=7
ENCRYPTION_KEY={fernet_key}
COOKIE_SECURE=false
EXPOSE_PASSWORD_RESET_TOKEN=true
RATE_LIMIT_ENABLED=true
SYFT_PATH=.tools/syft/syft.exe
OSV_SCANNER_PATH=.tools/osv-scanner.exe
GITLEAKS_PATH=.tools/gitleaks/gitleaks.exe
GITLEAKS_CONFIG_PATH=.tools/gitleaks/gitleaks.toml
OSV_API_BASE=https://api.osv.dev
EPSS_API_URL=https://api.first.org/data/v1/epss
SCANNER_TIMEOUT_SECONDS=240
GITLEAKS_TIMEOUT_SECONDS=180
EPSS_ENABLED=true
ALLOW_NATIVE_FALLBACK=true
LLM_PROVIDER=none
GITHUB_WEBHOOK_SECRET={webhook_secret}
"""
    ENV_PATH.write_text(content, encoding="utf-8")
    ENV_PATH.chmod(0o600)
    print(f"Wrote {ENV_PATH} with freshly generated secrets.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
