# CodeShield — Technical Implementation Plan

> Status: living document. See `DEVELOPMENT_STATUS.md` for current progress.

## 1. Environment Findings (verified before coding)

| Capability | Result | Consequence |
|---|---|---|
| Node.js / npm | v24.11.0 / 11.6.1 | Next.js 15 frontend builds locally |
| Python | 3.11.0 | FastAPI/Celery/engine run in a local `.venv` |
| Git | 2.56.1 | Available |
| Docker / Compose | **Not installed** | Compose files are delivered and lint-checked, but live verification uses local processes |
| PostgreSQL / Redis | **Not installed** | Portable pinned builds downloaded into `.tools/` by `scripts/dev/bootstrap-local.ps1` |
| Syft / OSV-Scanner / Gitleaks | **Not installed** | Official Windows release binaries downloaded into `.tools/` |
| Internet access | Available (pypi, npm, GitHub, OSV, EPSS) | Real scanners and registries are used during verification |
| LLM API key | **Not configured** | AI layer runs in clearly-labelled deterministic-fallback mode; provider is pluggable via env |
| GitHub App credentials | **Not configured** | GitHub integration reports `not_configured`; ZIP upload is the fully testable import path |
| S3-compatible storage | Not configured | Local encrypted-volume storage behind a `Storage` interface; S3 not required for MVP |

No secrets were found in the environment; nothing was printed or persisted.

## 2. Architecture

```
apps/web (Next.js 15 + TS + Tailwind + shadcn-style UI + React Query + Recharts)
        │  REST /api/v1 (Bearer access token in memory, refresh cookie, X-Organization-Id)
        ▼
apps/api (FastAPI): auth, orgs, projects, repos, scans, findings, AI, remediation, reports, GitHub, webhooks
        │  enqueue Celery task via Redis
        ▼
apps/worker (Celery): scan pipeline, remediation validation
        │
        ├── packages/engine (pure Python, no DB): archive safety, Syft, OSV-Scanner, Gitleaks,
        │     license intelligence, deterministic risk scoring, AI validation/providers/RAG,
        │     remediation patching & validation, JSON/PDF reports
        ▼
PostgreSQL 16 (UUID PKs, JSONB evidence, org-scoped indexes)   Redis 7 (broker + rate limits)
```

Design rules:

- **Engine is pure** (no DB, no global config): deterministic and unit-testable.
- **API owns persistence and authorization**; worker imports the same service functions.
- **Scans run asynchronously** through Celery/Redis; API returns `202` with a scan ID and the UI polls.
- **Failures are explicit**: any scanner failure fails the scan with an error code; nothing is silently skipped.
- **AI is additive**: every finding has a deterministic explanation and score; the LLM can only produce
  validated, citation-checked JSON, otherwise the deterministic analyst output is returned and labelled.
- **Repository content is untrusted**: never executed, only read as data by scanners; ZIP extraction is hardened;
  AI prompts wrap repository-derived strings as untrusted data and validate outputs against evidence.

## 3. Data Model (PostgreSQL)

`users`, `sessions`, `password_reset_tokens`, `organizations`, `organization_members`, `organization_invitations`,
`projects`, `integration_installations`, `repositories`, `scans`, `scan_logs`, `packages`, `sboms`,
`vulnerability_records`, `findings`, `ai_analyses`, `remediations`, `reports`, `notifications`, `audit_logs`,
`webhook_events`.

- UUID primary keys generated in Python (`uuid4`), `TIMESTAMPTZ` UTC timestamps.
- Every tenant-owned row carries `organization_id`; repository layer always filters by the authorized org.
- Scans are immutable history (no delete API); findings store reproducible `risk_factors` JSONB.
- Raw secrets are never persisted: Gitleaks runs with `--redact` and only metadata + masked preview are stored.
- Integration credentials are Fernet-encrypted at rest and never returned by any endpoint.

## 4. Risk Model (`risk-v1`)

`R = 0.35·S + 0.25·E + 0.20·X + 0.20·C`, each factor normalized 0–100, rounded half-up, priorities
Critical 80–100, High 60–79, Medium 35–59, Low 0–34.

- **S — normalized severity**: CVSS base ×10 (or advisory severity label). Unknown → 50 + `unknown`.
- **E — exploitability evidence**: EPSS probability ×100 when available; unknown → 50 + `unknown`.
- **X — exposure context**: direct/transitive, prod/dev scope from manifests and lockfiles; unknown → 50.
- **C — criticality**: reverse-dependency count in lockfile graph + direct-production bonus; unknown → 50.
- Original advisory severity/CVSS stays separate from contextual risk priority.
- Stored `risk_factors` include all inputs, sources, weights, model version and unknown flags → byte-reproducible.

## 5. Remediation Workflow

`propose` (verified fixed versions from OSV evidence) → isolated workspace patched (no repo code executed) →
`validate` async task: (a) compatibility check via dependency resolution with scripts disabled
(`pip install --dry-run --no-deps`, `npm install --package-lock-only --ignore-scripts`) and
(b) independent security rescan (Syft + OSV-Scanner) → results stored separately →
`approve` by Owner/Admin → optional GitHub PR creation (never merged) or patch download. ZIP repos stop at
approval + patch download; PR creation returns a clear `github_not_connected` error.

## 6. Delivery Phases & Vertical Slices

| Phase | Scope | Exit evidence |
|---|---|---|
| 0 | Environment inspection, plan, monorepo scaffold, local tooling | tools installed, versions printed |
| 1 | Foundation: config, DB models, Alembic, auth, orgs, roles, audit | pytest auth + tenant isolation |
| 2 | Vertical slice: ZIP import → Celery scan → Syft → OSV-Scanner → Gitleaks → risk → DB → API | real scan of vulnerable fixture with persisted findings |
| 3 | Frontend shell + auth + dashboard + findings + scans + repos/projects | Vitest + running UI against real API data |
| 4 | AI analyst (evidence, providers, validation, deterministic fallback, RAG Q&A) | pytest AI validation/provider failure tests |
| 5 | Remediation (propose/validate/approve/PR) | pytest remediation + real rescan |
| 6 | Reports (JSON/PDF), SBOM export, GitHub App + webhooks, analyst page, remediation/reports/settings pages | API tests + UI |
| 7 | Hardening, rate limiting, logging, Docker/compose, CI, E2E Playwright, docs, demo script | full test suite + E2E run + status doc |

## 7. Verification Strategy

- Engine unit tests (no network): archive attacks, SBOM parsing, normalization, risk reproducibility, license
  classification, secret redaction, AI schema/citation validation, patch generation, PDF/JSON reports.
- API integration tests against real PostgreSQL (`codeshield_test`), Redis rate limiter, and real scanners on
  controlled fixtures (no live exploitation, synthetic fake credentials).
- Frontend unit/component tests with Vitest + Testing Library.
- Playwright E2E against the real stack: register → org → project → ZIP import → scan → findings → AI analysis
  → remediation validate → owner approval → report export.
- Anything that cannot be executed in this environment (Docker Compose build, live GitHub App, live LLM call,
  SMTP delivery) is reported as **not performed / configuration required**, never as passing.

## 8. Local vs Docker Runtime

- **Local (verified here):** `.tools/` portable PostgreSQL 16.2, Redis 5.0.14 (Windows port), Syft 1.58.0,
  OSV-Scanner 2.8.1, Gitleaks 8.30.1; `.venv`; `npm run dev`; worker uses `celery --pool=solo` on Windows.
- **Docker (delivered, not executable here):** `docker-compose.yml` with `postgres:16-alpine`, `redis:7-alpine`,
  hardened non-root API/worker/web images, resource limits, internal networks, no Docker socket.
