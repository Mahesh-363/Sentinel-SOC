# SENTINEL SOC V2 — Architecture & Product Decisions

**Last Updated:** 2026-11-26 (Phase 0 Audit)  
**Rule:** Decisions below establish baseline defaults from the Sentinel SOC V2 specification and Phase 0 codebase audit. Changes require explicit user approval.

---

## 1. Settled Platform Defaults (from V2 Spec)

| Decision Area | Decision | Rationale & Constraints |
| :--- | :--- | :--- |
| **Where scanning runs** | Local Windows 11 sensor (`sensor/`) | The web app/API only stores, correlates, and displays results; never performs direct network scans from the server. |
| **Data residency** | Local PC by default (`sqlite:///./sentinel.db`) | Zero telemetry leaves the PC unless the user explicitly enables encrypted sync for an organization tenant. |
| **Scanning authorization** | Own or connected networks only, after recorded consent | Requires explicit consent record, CIDR allow-list scope, rate limit, and audit log entry. No exploitation, brute-forcing, or packet interception. |
| **Detection format** | Sigma rules mapped to MITRE ATT&CK | Versioned, reviewable YAML rule files replacing hardcoded Python `if` chains (built in Phase 5). |
| **AI provider** | Free-tier or local model behind `BaseAIProvider` | Sends only redacted, minimized finding summaries (never raw logs unless opted in). Strictly read-only. |
| **Cloud security order** | AWS first, then Azure, then Google Cloud | Read-only least-privilege roles/connectors implemented one provider at a time (Phase 9). |
| **Notifications** | Email (SMTP/free provider) first, Telegram bot second | WhatsApp omitted unless a compliant free method is verified and documented (Phase 8). |
| **Traffic analytics** | Self-hosted Umami or Plausible, or none | Cookie-less, zero third-party trackers on a security product (Phase 10). |
| **Funding model** | All core features free; voluntary UPI page | Hosting costs and sustainability plan documented explicitly with zero paywalls (Phase 10 & Final Delivery). |

---

## 2. Phase 0 Technical Decisions (Audit-Driven)

1. **Windows 11 Sensor Stack (`DEC-01`):**
   - Extend the existing Python 3.11+ `sensor/sentinel_sensor/` agent rather than rewriting in Rust.
   - Install at user-level by default (`%LOCALAPPDATA%\SentinelSensor` + user logon Task Scheduler entry) with clean `--uninstall`.
   - Features requiring elevation (Security Event Log, BitLocker status, SYSTEM socket PIDs) must cleanly report `'requires administrator'` rather than escalating or failing silently.
2. **Schema & Migrations (`DEC-02`):**
   - Standardize all schema changes on **Alembic** (`alembic/versions/`).
   - Remove runtime `Base.metadata.create_all()` and raw SQLite `ALTER TABLE` logic from `backend/app/main.py` and `backend/app/db/seed.py` in Phase 1.
3. **RBAC Normalization (`DEC-03`):**
   - Standardize organizational roles on `Owner`, `Admin`, `Analyst`, `Viewer` per Phase 1 requirements, enforcing central `require_role(...)` on every non-public API route.
4. **Demo Mode Isolation (`DEC-04`):**
   - Eliminate unconditional fabricated seeding in `backend/app/db/seed.py`.
   - Move sample/lab records exclusively behind an explicit `Demo Mode` toggle flagged in both API responses (`is_demo: true`) and UI banners.
5. **Secrets Encryption (`DEC-05`):**
   - Introduce an application-level symmetric encryption wrapper (Fernet/AES-GCM via `cryptography`, keyed via dedicated `SECRETS_ENCRYPTION_KEY`) for integration credentials, API keys, and cloud role details—never returned by GET APIs or logged.
6. **Build & Contract Integrity (`DEC-06`):**
   - Remove `ignoreBuildErrors: true` and `ignoreDuringBuilds: true` from `frontend/next.config.mjs` and add live-backend integration tests alongside Playwright mocked UI tests so API schema mismatches cannot hide.
