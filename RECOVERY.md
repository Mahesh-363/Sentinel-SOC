# SENTINEL SOC V2 — Session Recovery & Handoff Ledger

**Last Updated:** 2026-11-26T12:29+05:30  
**Current Phase:** Phase 0 (`Audit and Architecture`) — Approved (`TESTED`); starting Phase 1.

---

## 1. Repository State Snapshot
- **Branch:** `main` (tracking `origin/main`).
- **Pre-existing local unstaged change (untouched):** `FREE_DEPLOYMENT_READINESS_REPORT.md` (1 blank line addition present prior to Phase 0).
- **Phase 0 Documentation Files Created (no application code changed):**
  - `docs/MODULES.md`
  - `docs/architecture/OVERVIEW.md`
  - `DECISIONS.md`
  - `PROJECT_STATUS.md`
  - `RECOVERY.md`
- **Local untracked/gitignored runtime artifacts present in root:** `sentinel.db`, `sentinel.db.bak_20261118_112539`, `sentinel_sensor_buffer.db`, `sentinel_sensor.log`, `config.yaml`, `.venv/`, `venv/`. (Do not commit any of these.)

---

## 2. Verified Baseline Commands (Windows PowerShell)
- **Backend Tests:** `.\.venv\Scripts\python.exe -m pytest -v` (43 passed)
- **Frontend Unit Tests:** `Push-Location frontend; npm test; Pop-Location` (4 passed)
- **Frontend Typecheck:** `Push-Location frontend; npx tsc --noEmit; Pop-Location` (0 errors)
- **Frontend Lint:** `Push-Location frontend; npm run lint; Pop-Location` (0 errors, 1 warning)
- **Frontend Build:** `Push-Location frontend; npm run build; Pop-Location` (26 pages compiled)
- **Frontend Playwright E2E (Mocked):** `Push-Location frontend; npx playwright test; Pop-Location` (15 passed)
- **Live Backend Smoke:** `.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000` -> `GET /health` returns 200.

---

## 3. Environment Variable Names Discovered (Values Omitted)
- **Backend (`backend/app/config.py`, `.env.example`, `docker-compose.yml`):**
  `APP_NAME`, `APP_VERSION`, `ENVIRONMENT` / `APP_ENV`, `DEBUG`, `PORT`, `HOST`, `API_V1_STR`, `SECRET_KEY`, `ALGORITHM` / `JWT_ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `INITIAL_ADMIN_EMAIL` / `ADMIN_EMAIL`, `INITIAL_ADMIN_PASSWORD` / `ADMIN_PASSWORD`, `DATABASE_URL`, `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_RECYCLE`, `DB_POOL_PRE_PING`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `REDIS_URL`, `REDIS_ENABLED`, `BACKEND_CORS_ORIGINS` / `CORS_ORIGINS`, `TRUSTED_PROXIES` / `TRUSTED_PROXIES_CIDRS`, `LOG_LEVEL` / `LOGGING_LEVEL`, `LOG_FILE`, `AI_PROVIDER`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `LOCAL_AI_BASE_URL` / `LOCAL_AI_URL`, `LOCAL_AI_MODEL`, `AI_DAILY_QUOTA_LIMIT`, `ABUSEIPDB_API_KEY`, `ALIENVAULT_OTX_KEY` / `OTX_API_KEY`, `GREYNOISE_API_KEY`, `SPAMHAUS_DQS_KEY`, `THREAT_INTEL_CACHE_TTL_HOURS`, `EMAIL_ENABLED` / `SMTP_ENABLED`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `EMAILS_FROM_NAME`, `EMAILS_FROM_EMAIL` / `SMTP_FROM`, `SENSOR_HEARTBEAT_TIMEOUT_SECONDS`, `SENSOR_TOKEN_EXPIRY_HOURS`, `AWS_ENABLED`, `AWS_REGION`, `AWS_ROLE_ARN`.
- **Frontend (`frontend/.env.example`, `docker-compose.yml`):**
  `NEXT_PUBLIC_API_URL`, `NODE_ENV`, `NEXT_TELEMETRY_DISABLED`.

---

## 4. Next Action When Resuming
1. Confirm user has approved **Phase 0** (`docs/architecture/OVERVIEW.md`, `DECISIONS.md`, `PROJECT_STATUS.md`).
2. Begin **Phase 1: Platform Foundation (`M14`, `M15`)**:
   - Harden auth (rate limiting, TOTP MFA, non-leaking recovery, `UserSession` tracking/revocation).
   - Normalize RBAC (`Owner`, `Admin`, `Analyst`, `Viewer`) and secure **every** unauthenticated/un-gated route.
   - Enforce org isolation, member invites, encrypted secrets vault, privacy export/deletion/retention, and explicit Demo Mode isolation.
   - Quarantine/remove fabricated `seed.py` telemetry outside Demo Mode and migrate cleanly via Alembic.
