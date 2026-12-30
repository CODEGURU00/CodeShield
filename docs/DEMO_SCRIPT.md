# CodeShield — Hackathon Demonstration Script (5 Minutes)

## Setup Before Demo
1. Ensure PostgreSQL, Redis, FastAPI (`:8000`), Celery worker, and Next.js (`:3000`) are running.
2. Confirm `/health` returns `200 OK` (`database.ok: true`, `redis.ok: true`).
3. Have `.local/fixtures/vulnerable-demo.zip` ready (generated via `python scripts/dev/make_demo_fixture.py`).

## Walkthrough

1. **Account & Multi-Tenant Isolation (0:00–0:45)**
   - Open `http://localhost:3000/register`, create a founder account, then create your organization (e.g. `Demo SaaS Corp`).
   - Show the **empty state** on `/dashboard`: zero fabricated numbers — CodeShield only visualizes real scan data.
   - Mention in-memory JWT access tokens + `HttpOnly` `SameSite=Strict` rotated refresh cookies.

2. **Project & Hardened ZIP Import (0:45–1:30)**
   - Go to `/projects`, create project `Billing API`.
   - Go to `/repositories`, upload `vulnerable-demo.zip` (note the GitHub App tab explicitly shows `Not Configured` rather than faking a connection).
   - Highlight SHA-256 archive tracking and Zip Slip/bomb validation.

3. **Asynchronous Security Scan (1:30–2:30)**
   - Click **Scan** → redirects to `/scans/[id]` with live polling.
   - Walk through **Scanner Provenance** (Gitleaks primary mode; explicit fallback badges if Syft/OSV-Scanner are blocked on Windows).
   - Inspect **Packages** (license categories + review flags) and **SBOM** (CycloneDX JSON download).

4. **Risk Prioritization & Evidence-Grounded Analyst (2:30–3:30)**
   - Open `/findings` → filter by severity/type/search; point out advisory CVSS kept separate from `risk-v1` score.
   - Click a vulnerability finding → show `S/E/X/C` factor breakdown with weights and `unknown` flags.
   - Click **Analyze** and open `/analyst` → ask `"Which findings are most urgent?"` and show cited findings + explicit deterministic fallback badge (or live LLM if configured).
   - Open a secret finding → show redacted preview (raw credentials never stored or sent to AI).

5. **Human-Approved Remediation & Reporting (3:30–5:00)**
   - On a vulnerability finding, click **Propose Fix** → `/remediation`.
   - Show **Compatibility Check** separated from **Security Rescan**.
   - As Owner/Admin, approve with a note and download the `.patch` file (mention PR creation is gated on approval + GitHub App config and never auto-merges).
   - Open `/reports` → generate and download a **PDF Scan Summary** (with SHA-256 integrity hash).
