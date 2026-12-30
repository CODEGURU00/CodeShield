# CodeShield — Threat Model

## Assets Protected
- User credentials (Argon2id hashes), active sessions, refresh tokens (SHA-256 hashed in DB).
- Organization tenant data (projects, repositories, SBOMs, findings, reports, audit logs).
- Integration tokens (Fernet-encrypted at rest, never returned by any API endpoint).
- Detected secrets inside scanned repositories (redacted by Gitleaks `--redact`; raw values never persisted or sent to LLMs).
- Host/worker execution environment processing untrusted repository archives.

## Key Threats & Mitigations

| Threat | Mitigation Implemented |
|---|---|
| **Arbitrary code execution from untrusted repos** | Never runs `npm install` scripts, `setup.py`, or build hooks. Compatibility checks pass `--ignore-scripts` / `--dry-run --no-deps`. |
| **Zip Slip / symlink / zip bomb attacks** | `packages/engine/codeshield_engine/sandbox.py` validates archive paths, backslashes, symlinks, file count, and uncompressed byte limits before extraction. Upload capped at `MAX_UPLOAD_BYTES` (50 MiB). |
| **Cross-tenant data access (IDOR)** | Every DB query filters by `organization_id` from verified membership (`get_org_context`). Non-member org lookups return `404`. |
| **Token theft / XSS persistence** | Browser stores JWT access tokens in JS memory only. Refresh tokens use `HttpOnly`, `SameSite=Strict`, rotated single-use cookies with replay revocation (replay revokes all user sessions). |
| **Prompt injection / hallucinated CVEs** | Repository strings are wrapped as untrusted data, secrets are excluded, and LLM responses are validated against stored evidence identifiers (`validate_analyst_output`). |
| **Weakened secret detection rules** | Worker passes pinned `.tools/gitleaks/gitleaks.toml` via `--config`, ignoring any `.gitleaks.toml` inside the scanned repository. |
| **Forged webhooks** | `POST /api/v1/webhooks/github` verifies `X-Hub-Signature-256` with `hmac.compare_digest`. |
| **Unauthorized remediation merge** | Approval requires Owner/Admin role; PR creation never auto-merges; patch download is gated on `approved` or `pull_request_opened` status. |
| **Container privilege escalation** | `docker-compose.yml` uses non-root users, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, memory/CPU limits, internal network isolation, and no Docker socket mounts. |
| **Brute force / abuse** | Redis-backed rate limits on auth, scans, remediation, analyst, and report generation endpoints. |

## Known Limitations / Production Hardening Needed
- **Local storage**: Replace local disk storage in `storage.py` with encrypted S3/object storage for multi-node deployments.
- **No SMTP server**: Password-reset and invitation tokens are returned once in dev/response flows rather than emailed. Set `EXPOSE_PASSWORD_RESET_TOKEN=false` in production and integrate SMTP/SES.
- **Windows Application Control**: On locked-down Windows hosts, `syft.exe` and `osv-scanner.exe` may be blocked; deploy the Linux worker Docker container in production for primary binary execution.
- **Cookie `Secure` flag**: Set `COOKIE_SECURE=true` behind HTTPS in production.
