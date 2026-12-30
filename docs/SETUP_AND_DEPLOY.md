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
By default `LLM_PROVIDER=none` (deterministic evidence summary mode). Gemini is supported through the backend's `generateContent` API. Configure these values only in the private API runtime environment or its secret manager:

```env
LLM_PROVIDER=gemini
LLM_API_KEY=<injected-by-secret-manager>
LLM_MODEL=<enabled-gemini-model-id>
LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta
LLM_TIMEOUT_SECONDS=45
LLM_MAX_OUTPUT_TOKENS=1400
```

Other supported providers: `openai`, `openai_compatible`, `anthropic`, and `ollama`.

**Secret handling**
- Never put a real key in `.env.example`, source code, Docker image layers, logs, or a committed file.
- For local development, keep the actual value only in the ignored local `.env` file. For deployment, inject `LLM_API_KEY` directly into the API service from the host's secret manager.
- A GitHub Actions secret is only available to a workflow that explicitly maps it into a job. It does not automatically configure a deployed API.
- If the provider is unavailable, times out, or returns output that fails schema/evidence validation, CodeShield stores a completed deterministic fallback with a visible notice. The scanner, SBOM, vulnerability enrichment, and deterministic risk scoring continue independently of Gemini.
- Never reuse a key that was committed to a public repository. Revoke it at the provider first; removing it from the current file does not erase Git history.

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
