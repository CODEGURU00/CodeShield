# Setup & Deployment Guide

## 1. Local Windows Development (without Docker)

### Prerequisites
- Python 3.11+ with `.venv` created
- Node.js 20+ / npm 10+
- Portable tools installed via `powershell -ExecutionPolicy Bypass -File scripts/dev/bootstrap-local.ps1` (PostgreSQL, Redis, Syft, OSV-Scanner, Gitleaks into `.tools/`)

### Environment Configuration
Generate `.env` with fresh random secrets (never commit `.env`):
```powershell
.\.venv\Scripts\python.exe scripts\dev\write_local_env.py
```

### Install Python Dependencies
```powershell
.\.venv\Scripts\python.exe -m pip install -e .\packages\engine[dev] -e .\apps\api[dev] -e .\apps\worker
```
*(Note: `kombu>=5.3.4,<5.5` is pinned in `apps/api/pyproject.toml` and `apps/worker/pyproject.toml` to stay compatible with `celery==5.4.0` and `redis==5.2.1`.)*

### Start Services
```powershell
# PostgreSQL
.\.tools\pgsql\bin\postgres.exe -D .local\pgdata

# Redis
.\.tools\redis\redis-server.exe --port 6379 --dir .local\redisdata

# Migrations
.\.venv\Scripts\python.exe -m alembic -c apps\api\alembic.ini upgrade head

# API (:8000)
.\.venv\Scripts\python.exe -m uvicorn codeshield_api.main:app --host 127.0.0.1 --port 8000

# Celery Worker (Windows requires --pool=solo)
.\.venv\Scripts\python.exe -m celery -A codeshield_worker.celery_app:celery_app worker --pool=solo -Q codeshield -l info

# Frontend (:3000)
npm --prefix apps/web install
npm --prefix apps/web run dev
```

## 2. Optional Integrations

### LLM Analyst Provider
By default `LLM_PROVIDER=none` (deterministic evidence summary mode). To enable an LLM:
```env
LLM_PROVIDER=openai            # openai | openai_compatible | anthropic | ollama
LLM_API_KEY=<your-key>
LLM_MODEL=gpt-4o-mini
LLM_BASE_URL=                  # required for openai_compatible / ollama
```

### GitHub App
```env
GITHUB_APP_ID=<app-id>
GITHUB_APP_PRIVATE_KEY=<pem-with-\n-escapes>
GITHUB_WEBHOOK_SECRET=<random-secret>
```

## 3. Local Docker Compose Stack

1. Install Docker Engine and the Docker Compose plugin.
2. Copy `.env.example` to `.env`. Replace `POSTGRES_PASSWORD`, `JWT_SECRET`, and `ENCRYPTION_KEY` with fresh random values.
3. Start the stack:
   ```bash
   docker compose config --quiet
   docker compose up --build -d
   ```
4. Check `http://127.0.0.1:8000/health` and `http://127.0.0.1:3000`. The Compose worker explicitly selects the Linux scanner binaries installed in its image, overriding Windows paths in the developer template.

## 4. Public Production Deployment (single Linux host)

The repository includes `docker-compose.prod.yml` and a Caddy configuration for automatic HTTPS. This is a single-host deployment, not a horizontally scalable setup.

1. Provision a Linux VPS with Docker Engine and the Compose plugin. Point the domain's DNS A/AAAA records to the VPS and allow inbound TCP 80/443 (plus UDP 443 for HTTP/3).
2. Copy `.env.example` to `.env`. Set strong unique `POSTGRES_PASSWORD`, `JWT_SECRET`, and valid Fernet `ENCRYPTION_KEY` values. Set `CODESHIELD_DOMAIN` to the DNS hostname only, for example `security.example.com`.
3. Keep `LLM_PROVIDER=none` unless you have a valid provider/model/key configured. Never commit `.env` or put credentials in GitHub issues, screenshots, or demo fixtures.
4. Start both Compose files:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml config --quiet
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d
   ```
5. Open `https://$CODESHIELD_DOMAIN`. Caddy obtains and renews certificates automatically. The API and web host ports remain bound to loopback; public traffic enters through Caddy.

**Production blockers that remain:** SMTP is not implemented/configured, so password-reset and invitation email delivery are unavailable; with production settings, reset tokens are not exposed in API responses. The MVP stores uploads/reports on a local Docker volume, so keep one application host/worker and configure encrypted backups. Do not scale API/worker replicas or move to multiple hosts until storage is migrated to shared object storage and operational backup/restore has been tested.

Docker Compose was not executable in the current Windows/container environment. The GitHub Actions `compose-e2e` job now builds the images, starts all services, checks health, and runs the browser-to-worker workflow on a Docker-capable Linux runner. Treat only a successful run of that job as proof the Compose path passed.
