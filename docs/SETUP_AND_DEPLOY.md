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

## 3. Docker Compose Deployment (Linux / Docker hosts)

1. Copy `.env.example` to `.env`, generate `JWT_SECRET`, `ENCRYPTION_KEY`, and set `POSTGRES_PASSWORD`.
2. Set `COOKIE_SECURE=true`, `EXPOSE_PASSWORD_RESET_TOKEN=false`, and `CODESHIELD_APP_ENV=production` behind your TLS reverse proxy.
3. Run:
   ```bash
   docker compose up --build -d
   ```
4. Check `http://127.0.0.1:8000/health` and `http://127.0.0.1:3000`.

*(Note: Docker Compose was delivered and reviewed structurally, but not executed on the Windows host where Docker is not installed.)*
