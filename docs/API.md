# CodeShield — REST API Reference

Base URL: `/api/v1` (interactive OpenAPI UI at `/api/docs`, schema at `/api/v1/openapi.json`).

## Conventions

- **Auth**: `Authorization: Bearer <access_token>` (15-min TTL, memory-only in browser) + `HttpOnly` `SameSite=Strict` refresh cookie scoped to `/api/v1/auth`.
- **Tenant scoping**: Org-scoped routes require `X-Organization-Id: <uuid>`.
- **Envelopes**:
  - Auth endpoints (`/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/me`) return top-level JSON objects.
  - All other routes wrap payloads in `{"data": ...}` (with optional `"meta": {"total", "limit", "offset"}`).
  - Errors return `{"error": {"code": "...", "message": "...", "details": ...}}`.

## Endpoints

| Group | Method & Path | Role | Notes |
|---|---|---|---|
| Health | `GET /health`, `GET /api/v1/health` | Public | Real DB & Redis ping + `llm_mode` + `github_configured` |
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout` | Public | Argon2id password hashing + refresh token rotation |
| Auth | `GET /auth/me`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}` | Auth | Active session management |
| Auth | `POST /auth/password-reset/request`, `POST /auth/password-reset/confirm` | Public | Returns token in dev only when `EXPOSE_PASSWORD_RESET_TOKEN=true` |
| Orgs | `POST /organizations`, `GET /organizations`, `GET /organizations/current`, `PATCH /organizations/current` | Auth / Admin | Multi-tenant workspaces |
| Team | `GET /organizations/current/members`, `PATCH .../members/{id}`, `DELETE .../members/{id}` | Member / Admin | Owner guards prevent removing last owner |
| Invites | `POST .../invitations`, `GET .../invitations`, `DELETE .../invitations/{id}`, `POST /invitations/accept` | Admin / Auth | Single-use token; email mismatch rejected |
| Audit | `GET /organizations/current/audit-logs` | Admin | Paginated security event log |
| Projects | `GET /projects`, `POST /projects`, `GET /projects/{id}`, `PATCH /projects/{id}`, `DELETE /projects/{id}` | Member / Admin | Includes repo & finding counts |
| SBOM | `GET /projects/{id}/sbom` | Member | Latest completed CycloneDX SBOM JSON |
| Repos | `GET /repositories`, `POST /repositories/import` (ZIP), `POST /repositories/import-github`, `GET /repositories/{id}`, `DELETE /repositories/{id}` | Member / Admin | Hardened archive validation |
| Scans | `POST /scans` (`202`), `GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/logs`, `GET /scans/{id}/findings`, `GET /scans/{id}/packages`, `GET /scans/{id}/sbom` | Member | Async via Redis + Celery |
| Findings | `GET /findings`, `GET /findings/{id}`, `PATCH /findings/{id}`, `POST /findings/{id}/analyze`, `GET /findings/{id}/analyses` | Member | Search, filter, sort, triage, AI analysis |
| Analyst | `GET /analyst/status`, `POST /analyst/query`, `GET /analyst/history` | Member | Org/project/finding scoped Q&A with evidence map |
| Remediation | `POST /findings/{id}/remediate` (`202`), `GET /remediations`, `GET /remediations/{id}`, `POST /remediations/{id}/validate` (`202`), `POST /remediations/{id}/approve`, `POST /remediations/{id}/reject`, `POST /remediations/{id}/pull-request`, `GET /remediations/{id}/patch` | Member / Admin | Approve/reject/PR restricted to Owner/Admin; patch download requires approval |
| Reports | `POST /reports`, `GET /reports`, `GET /reports/{id}`, `GET /reports/{id}/download` | Member | JSON & PDF with `X-Report-SHA256` |
| Integrations | `GET /integrations` (`?probe=true`), `POST /integrations/github/installations`, `DELETE /integrations/github/installations/{id}` | Member / Admin | Fernet-encrypted credentials; never returned |
| Webhooks | `POST /webhooks/github` | HMAC | Constant-time `X-Hub-Signature-256` verification |
