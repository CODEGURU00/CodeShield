# CodeShield — AI-Assisted Software Supply Chain Security Platform

> **Know what's vulnerable in your software, understand why it matters, and fix it with confidence.**

CodeShield is an end-to-end, multi-tenant software supply chain security MVP built for early-stage SaaS startups and engineering teams without dedicated security specialists.

## Key Capabilities

- **Multi-tenant Auth & RBAC**: Registration, login/logout, password recovery, active session management, refresh token rotation via `HttpOnly` `SameSite=Strict` cookies, organizations, invitations, Owner/Admin/Developer roles, and audit logs.
- **Secure Source Import**: Hardened ZIP archive upload (path traversal, symlink, and zip-bomb checks) plus GitHub App integration (gracefully reports `not_configured` until credentials are set). Repository code is never executed.
- **Real Scanning Pipeline (`packages/engine`)**:
  - Supported ecosystems: **Node.js/npm** (`package.json`, `package-lock.json`), **Python** (`requirements.txt`, `pyproject.toml`, `poetry.lock`), **Rust/Cargo** (`Cargo.toml`, `Cargo.lock`).
  - **CycloneDX SBOM** generation (`syft`, with recorded native cataloger fallback when blocked).
  - **Vulnerability Detection** (`osv-scanner`, with recorded `api.osv.dev` fallback when blocked) + **FIRST EPSS** enrichment.
  - **Secret Detection** (`gitleaks` with `--redact` and pinned default ruleset; raw secrets are never stored or sent to LLMs).
  - **License Intelligence**: Permissive / weak copyleft / strong copyleft / unknown classifications with review flags (informational, not legal advice).
- **Deterministic Risk Engine (`risk-v1`)**: `R = 0.35·S + 0.25·E + 0.20·X + 0.20·C` normalized 0–100 with explicit `unknown` flags, reproducible JSONB factors, and advisory CVSS kept separate from contextual priority.
- **Evidence-Grounded AI Security Analyst**: Configurable LLM providers (`openai`, `openai_compatible`, `anthropic`, `ollama`) with strict JSON schema validation, ungrounded CVE/ID rejection, citations, and transparent `deterministic` fallback mode when no API key is configured.
- **Human-Approved Remediation**: Propose upgrades from verified fixed versions, run isolated compatibility checks (scripts disabled) separately from security rescans, enforce Owner/Admin approval, download unified `.patch` files, or open non-merged GitHub PRs when connected.
- **Reporting & Exports**: Deterministic JSON and PDF reports (ReportLab) with SHA-256 checksums, plus CycloneDX SBOM exports.
- **Dark-first Next.js 15 Dashboard (`apps/web`)**: All 15+ routes backed strictly by live API data with honest empty states, optional light mode, React Query polling, and Recharts visualizations.

## Monorepo Layout

```text
codeshield/
  apps/
    web/                 # Next.js 15 + React 19 + Tailwind + Recharts + React Query
    api/                 # FastAPI REST API (/api/v1), SQLAlchemy, Alembic
    worker/              # Celery worker (scans + remediation validation)
  packages/
    engine/              # Pure Python scanning, risk, remediation & validation engine
  infrastructure/
    docker/              # Hardened non-root Dockerfiles (api, worker, web)
    migrations/          # Alembic database migrations (0001, 0002)
  docs/                  # Implementation plan, architecture, API, threat model, deploy, demo
  scripts/dev/           # Local Windows bootstrap, env generator, demo fixture & scan script
  .github/workflows/     # CI workflow (engine, api/worker, web)
  docker-compose.yml     # Hardened Compose stack
  Makefile               # Common dev/test/build shortcuts
```

## Quick Start (Local Development)

See [docs/SETUP_AND_DEPLOY.md](docs/SETUP_AND_DEPLOY.md) for full Windows and Docker instructions.

```bash
# 1. Start PostgreSQL and Redis (or use Docker Compose)
# 2. Apply migrations
.venv/Scripts/python.exe -m alembic -c apps/api/alembic.ini upgrade head

# 3. Start API (:8000)
.venv/Scripts/python.exe -m uvicorn codeshield_api.main:app --host 127.0.0.1 --port 8000

# 4. Start Celery worker (Windows requires --pool=solo)
.venv/Scripts/python.exe -m celery -A codeshield_worker.celery_app:celery_app worker --pool=solo -Q codeshield -l info

# 5. Start Web UI (:3000)
npm --prefix apps/web run dev
```

Open **http://localhost:3000** (API docs: **http://127.0.0.1:8000/api/docs**).

## Documentation

- [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
- [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/API.md](docs/API.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/SETUP_AND_DEPLOY.md](docs/SETUP_AND_DEPLOY.md)
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)
