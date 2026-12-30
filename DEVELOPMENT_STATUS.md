# CodeShield — Development Status

> Updated: 2026-12-27

## Completed Modules

- **Foundation & Auth**: FastAPI backend (`/api/v1`), PostgreSQL 16 schema + Alembic migrations (`0001_initial_schema`, `0002_ai_analysis_scope`), Argon2id auth, JWT access tokens (in-memory only in browser), `HttpOnly` `SameSite=Strict` rotated refresh cookies, password reset flow, active session revocation, multi-tenant organizations, Owner/Admin/Developer RBAC, invitations, and audit logs.
- **Repository Import**: Hardened ZIP upload (path traversal, symlink, backslash, and zip-bomb checks) + GitHub App installation/import/webhook routes (gracefully report `not_configured` until credentials are provided).
- **Scanning Engine (`packages/engine`)**:
  - npm (`package.json`, `package-lock.json`), Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`), Rust/Cargo (`Cargo.toml`, `Cargo.lock`).
  - CycloneDX 1.5 SBOM generation (`syft`, with recorded `codeshield-native-cataloger` fallback when blocked by Windows Application Control policy).
  - Vulnerability detection via `osv-scanner` v2.8.1 (**primary mode**, fixed `--no-ignore` so parent `.gitignore` entries never hide extracted archives) + `api.osv.dev` fallback + FIRST EPSS enrichment.
  - Secret detection via `gitleaks` v8.30.1 (**primary mode**, `--redact`, pinned default ruleset resolved to an absolute path, ANSI escape stripping).
  - License intelligence (permissive / weak copyleft / strong copyleft / unknown + review flags).
- **Risk Prioritization (`codeshield-risk-v1`)**: Reproducible `R = 0.35·S + 0.25·E + 0.20·X + 0.20·C` model with unknown flags and advisory CVSS kept separate.
- **AI Security Analyst**: Evidence bundle builder, strict JSON schema validation, ungrounded CVE/identifier rejection, configurable providers (`openai`, `openai_compatible`, `anthropic`, `ollama`), and clearly labeled `deterministic` fallback mode.
- **Remediation Assistant**: Propose from verified fixed versions, isolated validation separating compatibility checks from security rescans, Owner/Admin approve/reject, patch download, and gated non-merged GitHub PR creation.
- **Reporting & Exports**: Deterministic JSON and PDF reports (ReportLab) with SHA-256 checksums, plus CycloneDX SBOM exports.
- **Frontend (`apps/web`)**: Next.js `15.5.31` (upgraded past CVE-2025-66478), React 19, TypeScript, Tailwind CSS (dark-first + light mode toggle), TanStack React Query, Recharts, same-origin API proxy (`next.config.mjs`). All 15+ required routes built with honest empty states: `/`, `/login`, `/register`, `/dashboard`, `/projects`, `/repositories`, `/scans`, `/scans/[id]`, `/findings`, `/findings/[id]`, `/analyst`, `/remediation`, `/reports`, `/settings`, `/settings/integrations`, `/settings/team`.
- **Infrastructure & Docs**: `docker-compose.yml`, hardened non-root Dockerfiles (`api`, `worker`, `web`), `.github/workflows/ci.yml`, `Makefile`, `README.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/THREAT_MODEL.md`, `docs/SETUP_AND_DEPLOY.md`, `docs/DEMO_SCRIPT.md`, plus `kombu>=5.3.4,<5.5` pinned in `apps/api/pyproject.toml` and `apps/worker/pyproject.toml`.

## Test & Verification Results

| Suite | Result |
|---|---|
| `packages/engine/tests` | **178 passed, 3 skipped** (after `--no-ignore` and `secrets.py` fixes; `test_secrets.py` 6/6 re-verified) |
| `apps/worker/tests` | **35 passed** |
| `apps/api/tests` | **61 passed** |
| `apps/web` (`tsc --noEmit`, `vitest run`) | **0 type errors, 4/4 passed** |
| `apps/web` (`next build` 15.5.31) | **17/17 pages built cleanly** |
| Live Browser E2E (`http://localhost:3000`) | Passed end-to-end: register → org → empty dashboard → project → ZIP upload → live Celery scan (`Completed` in 7.9s, `osv-scanner` primary 2.8.1, `gitleaks` primary 8.30.1, `codeshield-native-cataloger` fallback, 9 pkgs, 18 findings) → Recharts charts → `/findings` (real secret path `deploy/production.env:2`) → finding detail + `Analyze` → `/analyst` cited Q&A → `/reports` PDF generation (`codeshield-scan-57403756.pdf`, 14.1 KB, SHA-256) |

## Bugs Found & Fixed During Live E2E

1. **`kombu 5.7.0` vs `redis 5.2.1` mismatch**: Celery worker crashed on startup with `VersionMismatch`. Installed `kombu==5.4.2` and pinned `kombu>=5.3.4,<5.5` in `apps/api/pyproject.toml` and `apps/worker/pyproject.toml`.
2. **OSV-Scanner skipped extracted workspaces (`--no-ignore`)**: Because `.local/` is listed in the root `.gitignore`, OSV-Scanner v2 exited `128` (`No package sources found`). Added `--no-ignore` to `build_osv_scanner_command` and updated its unit test.
3. **Gitleaks relative config path under isolated `cwd`**: Passing `.tools/gitleaks/gitleaks.toml` while `cwd=tmp_path` caused Gitleaks to fail with exit code 1. Resolved paths to absolute in `secrets.py` and `runtime.py`, and stripped ANSI escape codes from error messages.
4. **Secret `file_path` vs `file` key in UI**: Updated frontend types and views to read `secret.file_path`.
5. **Next.js CVE warning (`15.2.4` → `15.5.31`)**: Upgraded Next.js in `apps/web`.
6. **UI polish bugs caught in live E2E**: Fixed `risk-v1` factor card value field (`detail.value` instead of `detail.score`) on `/findings/[id]`, and added `scanStatus` to query keys + full refetch on `/scans/[id]` so the `Findings` tab updates immediately once a scan transitions to `completed`.

## Not Performed / Configuration Required

- **Docker Compose execution**: Docker is not installed on this Windows host; Compose files and Dockerfiles are delivered and reviewed structurally only.
- **Live GitHub App / PR creation**: Requires `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, and `GITHUB_WEBHOOK_SECRET`.
- **Live LLM API calls**: Requires `LLM_PROVIDER`, `LLM_MODEL`, and `LLM_API_KEY` (or Ollama `LLM_BASE_URL`); deterministic mode is active.
- **SMTP email delivery**: Not configured; dev tokens are surfaced once in responses.
- **S3 object storage**: MVP uses private local disk storage behind `codeshield_api/storage.py`.
- **Syft binary on Windows**: Blocked by host Application Control policy (`codeshield-native-cataloger` fallback runs and is recorded explicitly). Linux Docker worker image installs Syft cleanly.
- **Playwright CLI run**: Spec written at `apps/web/e2e/smoke.spec.ts` (live interactive E2E was verified via browser automation; Chromium binary download/CLI run was not executed).
