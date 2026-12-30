# CodeShield — Architecture Overview

## System Context

```text
Browser (http://localhost:3000)
   │  Same-origin requests (HttpOnly SameSite=Strict refresh cookie + in-memory Bearer token + X-Organization-Id)
   ▼
apps/web (Next.js 15 App Router)
   │  Rewrites /api/v1/* and /health → CODESHIELD_API_INTERNAL_URL (http://127.0.0.1:8000)
   ▼
apps/api (FastAPI) ───────────────► PostgreSQL 16 (UUID PKs, JSONB evidence, org-scoped queries)
   │                                       ▲
   │  Enqueue via Redis/Celery             │
   ▼                                       │
apps/worker (Celery, queue: codeshield) ───┘
   │
   └── packages/engine (pure Python, no DB):
         sandbox.py       → safe ZIP / tar.gz extraction (no execution, traversal/bomb guards)
         scanners/sbom.py → Syft wrapper + native CycloneDX fallback
         scanners/osv.py  → OSV-Scanner wrapper + OSV.dev API fallback + EPSS
         scanners/secrets.py → Gitleaks (--redact, pinned gitleaks.toml)
         licenses.py      → SPDX/manifest license categorization
         risk.py          → deterministic risk-v1 model
         remediation.py   → verified version selection + isolated patch generation
```

## Key Architectural Decisions

1. **Same-origin API proxy (`next.config.mjs`)**: Proxying `/api/v1/*` and `/health` through Next.js keeps the `SameSite=Strict` `HttpOnly` refresh cookie working cleanly across reloads without widening cookie scope or storing tokens in `localStorage`.
2. **Pure scanning engine (`packages/engine`)**: Contains zero database or web framework imports, keeping parsing, risk scoring, license categorization, and remediation patching deterministic and unit-testable offline.
3. **Explicit provenance & failure handling**: Every scan records `scanner_versions.<stage>.mode` (`primary` or `fallback`) and any `fallback_reason`. Gitleaks is mandatory — if it fails, the scan fails explicitly.
4. **Separate compatibility vs security validation**: Passing `npm --package-lock-only --ignore-scripts` or `pip --dry-run --no-deps` never marks a remediation safe; an independent SBOM + OSV rescan verifies whether the vulnerability is resolved.
5. **Organization isolation**: Every tenant-owned row carries `organization_id`, and API dependencies (`get_org_context` / `require_membership`) verify membership before any read or write. Cross-org resource lookups return `404` to avoid ID enumeration.
6. **Evidence-grounded AI**: The analyst constructs an evidence bundle strictly from stored DB records (with secrets redacted). LLM responses must pass Pydantic schema validation and ungrounded-identifier checks; when no LLM key is configured, the analyst returns clearly labeled deterministic evidence summaries.
7. **Storage interface**: Local private storage (`DATA_DIR/uploads`, `DATA_DIR/reports`, `DATA_DIR/work`) is used for MVP; S3-compatible storage can be added behind `codeshield_api/storage.py` without changing routers.
