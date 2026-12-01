# SENTINEL SOC V2 — Session Recovery & Handoff Ledger

**Last Updated:** 2026-11-29T10:15+05:30
**Current Phase:** Phase 4 (`M05`: `TESTED` — Formally Signed Off `2026-11-29`); **Phases 5–10 remain `NOT STARTED` and `LOCKED`.**

---

## 1. Repository State Snapshot
- **Branch:** `main` (Phase 0 committed at `d703c3c`; Phases 1–3 working tree).
- **Pre-existing local unstaged change (untouched):** `FREE_DEPLOYMENT_READINESS_REPORT.md`.
- **Alembic Head on `sentinel.db`:** `a1b2c3d4e5f6 (head)` (`phase4_coverage_transparency`), chained from `f3a9c8e1b204` -> `e7b4a9c2d105` -> `d4e8b2c19a03` -> `c8e3f9a1b204` -> `c2a7d9e4f112` -> `b1f4c8e2a901` -> `6b9ee0d25d10`.
- **Pre-Phase-4 Backups Verified (`var/backups/`):**
  - `var/backups/sentinel.db.bak_20261128_182500` (`9,228,288` bytes, `PRAGMA integrity_check = ok`)
  - `var/backups/sensor_config.yaml.bak_20261128_182500` (`sha256: d2f0cb13bc5f75bfdab99a01ef7399f7a15134b32f54de353d612635e1c2b6ff`)
  - `var/backups/sentinel_sensor_buffer.db.bak_20261128_182500` (`28,672` bytes, `PRAGMA integrity_check = ok`)
- **Pre-M04/M05 SMB Remediation Backup (`2026-11-29`):**
  - `sentinel.db.bak_20261129_1055` (`12,206,080` bytes) prior to reclassifying `CONFIG-SMB-LAN-EXPOSED` (`a9c08da6-7a27-4c71-bc78-09ea606be9b5`) via offline scan `f4331888-9e77-4eae-9cd1-aececbd2412d`.
- **Controlled CVE Validation Lab (`2026-11-29`):**
  - `backend/tests/test_phase4_cve_validation_lab.py` runs exclusively against `tmp_path / "synthetic_cve_lab.db"` and never writes to `sentinel.db` or local dev organizations.
  - Fixed `vuln_matcher.py` NVD/OSV camelCase range-key parity (`vendor`/`product`, `versionStartIncluding`/`versionEndExcluding`), verified by `113/113` pytest.
- **Pre-Production-Scan Backup (`2026-11-29`):**
  - `sentinel.db.bak_20261129_1144` (`PRAGMA integrity_check = ok`) prior to production scan `e8b5867b-0c9e-44c1-92fe-a42e75449c20` on `<DEV_HOST>` (`33` unique `CONFIRMED` CVEs, `0` duplicates).
- **Pre-Accuracy-Remediation Backup (`2026-11-29`):**
  - `sentinel.db.bak_20261129_1156` (`PRAGMA integrity_check = ok`) prior to offline reassessment `e79b21ee-791e-4d72-808f-787ec4223c6d` (`37` actionable `CONFIRMED` CVEs, `248` `False Positive` candidates, `0` duplicates).
- **Pre-Historical-Cleanup Backup (`2026-11-29`):**
  - `var/backups/sentinel.db.bak_20261129_1210` (`19,652,608` bytes, `PRAGMA integrity_check = ok`) prior to reclassifying `245` historical `POSSIBLE_FALSE_POSITIVE` rows from `Fixed` to `False Positive` (`HISTORICAL_CANDIDATES_RECLASSIFIED`).
- **Formal Phase 4 Sign-Off (`2026-11-29`):** `M05` formally signed off (`37` active `CONFIRMED`, `493` `False Positive` candidates, `33` historical `Fixed`, `563` total, `0` duplicates). Phase 5 (`M07`–`M10`) remains `NOT STARTED` / `LOCKED`.
- **Local Key & `.next` Isolation Files (Gitignored):**
  - `.sentinel_dev_keys.json` — development-only key bundle restricted to the current Windows user via `icacls` (never committed; ignored via `.sentinel_dev_keys*`).
  - `frontend/.next-verify/` and `frontend/.next-playwright/` — isolated build output directories for `npm run build:verify` and `npx playwright test` so `npm run dev` (`.next`) is never corrupted during test or build runs.
- **Key Remediation Files Added/Updated:**
  - Encryption & Recovery: `backend/app/core/dev_keys.py`, `backend/app/core/crypto.py`, `backend/app/core/mfa_service.py`, `backend/app/config.py`, `backend/app/api/v1/auth_mfa.py`, `backend/app/api/v1/auth.py`, `backend/app/api/v1/secrets.py`, `backend/app/api/v1/admin.py`, `backend/scripts/dev_recover_unreadable_secrets.py`, `.env.example`, `.gitignore`.
  - Frontend `distDir` Isolation: `frontend/next.config.mjs`, `frontend/package.json`, `frontend/playwright.config.ts`, `frontend/scripts/with-distdir.mjs`, `frontend/scripts/playwright-server.mjs`.
  - Regression Tests: `backend/tests/test_mfa_decryption_and_recovery.py`.

---

## 2. Verified Commands (Windows PowerShell)
- **Alembic Status:** `.\.venv\Scripts\alembic.exe current` -> `e7b4a9c2d105 (head)`
- **Dev Unreadable Secrets Dry-Run:** `.\.venv\Scripts\python.exe backend\scripts\dev_recover_unreadable_secrets.py` (inspects without mutating DB; pass `--apply --confirm-dev-reset [--include-vault]` ONLY after explicit user approval)
- **Backend & Sensor Tests:** `.\.venv\Scripts\python.exe -m pytest -v` (`97 passed`, 0 failed)
- **Sensor CLI & Status:** `.\.venv\Scripts\python.exe sensor\install.py --status` (currently `3.0.0`, `enrolled=true`, `auto_start_enabled=false`, `monitoring_status=Stopped`)
- **Frontend Unit Tests:** `cmd /c "cd /d frontend && npm test"` (`4 passed`)
- **Frontend Typecheck & Lint:** `cmd /c "cd /d frontend && npx tsc --noEmit && npm run lint"` (`0` errors, `0` warnings)
- **Isolated Production Build (Safe While `next dev` Runs):** `cmd /c "cd /d frontend && npm run build:verify"` (`26/26` routes -> `.next-verify`)
- **Isolated Playwright E2E (Safe While `next dev` Runs):** `cmd /c "cd /d frontend && npx playwright test"` (`19 passed` -> `.next-playwright` on port `3100`)

---

## 3. Recovery & Operational Procedures

### A. MFA & Encryption Key Recovery (No-Lockout Policy)
1. **Production / Non-Dev Configuration:** Always set strong `SECRET_KEY` and `ENCRYPTION_KEY` (or `SECRETS_ENCRYPTION_KEY`) in `.env` / secret store (`ENCRYPTION_KEY_ID=v1`). When rotating keys, keep prior keys in `PREVIOUS_ENCRYPTION_KEYS="v1=<old_key>,v0=<older_key>"` and call `POST /api/v1/secrets/rotate-encryption` (`Owner`/`Admin`).
2. **User Backup-Code Self-Recovery:** Even if encrypted TOTP cannot decrypt (HTTP `503`), one-time hashed `mfa_backup_codes_hash` still works on `POST /api/v1/auth/mfa/verify-login` without lockout.
3. **Admin MFA Recovery Procedure (Non-Dev & Dev):** An `Owner`, `Admin`, or `Platform Administrator` resets the locked user's MFA via:
   - `POST /api/v1/admin/users/{user_id}/reset-mfa` with `{"confirm_email": "<user@email>", "reason": "<audit justification>"}`.
   - Clears `mfa_enabled`, `mfa_secret`, pending secret, replay counter, and backup hashes; revokes all active `UserSession` rows; records `ADMIN_MFA_RECOVERY_RESET` in `AuditLog`. The user can then log in with password and re-enroll Google Authenticator QR cleanly.
4. **Local Dev Database Unrecoverable Ephemeral-Key Cleanup (Executed 2026-11-26T15:41+05:30):**
   - **Pre-Recovery Backup:** `var/backups/sentinel.db.bak_20261126_154052` (`8,056,832` bytes, `PRAGMA integrity_check = ok`, `50` tables verified after cleanly stopping `uvicorn`).
   - **Executed Command:** `.\.venv\Scripts\python.exe backend\scripts\dev_recover_unreadable_secrets.py --apply --confirm-dev-reset --include-vault`
   - **Result:** Cleared the 1 unrecoverable MFA TOTP record (`<dev-user@example.local>`) and 1 unrecoverable Vault entry (`test_key` / `****3456`), wrote `DEV_MFA_SECRET_RESET` and `DEV_VAULT_SECRET_RESET` entries to `audit_logs` (`705 -> 707`), preserved `admin@sentinelsoc.com` and all other 48 tables unchanged (`integrity_check = ok`), and restarted `uvicorn` cleanly on `127.0.0.1:8000`.
   - **Future Inspection:** `.\.venv\Scripts\python.exe backend\scripts\dev_recover_unreadable_secrets.py` (dry-run; currently reports `0` unreadable records).

### B. Frontend `.next` Missing Chunks (`./948.js`, `./682.js`) Recovery & Prevention
- **Cause:** Running `npm run build` or Playwright against `frontend\.next` while `npm run dev` was serving from the same `frontend\.next` manifest/chunk directory.
- **Prevention:** Always run `npm run build:verify` (`.next-verify`) and `npx playwright test` (`.next-playwright` on port `3100`) instead of sharing `.next` with `next dev`.
- **Recovery If Corrupted:** Stop running `next dev` Node/Next processes, remove `frontend\.next`, then restart `npm run dev` cleanly:
  ```powershell
  if (Test-Path 'frontend\.next') { Remove-Item -Recurse -Force 'frontend\.next' }
  Push-Location frontend; npm run dev; Pop-Location
  ```
- **Sensor Note:** Use `.\.venv\Scripts\python.exe` (do not use pre-existing broken `sensor\.venv\Scripts\python.exe`).

---

## 4. Next Action When Resuming
1. Phases 0–5, Phase 5.8 (Docker/PostgreSQL 16), and Phase 6 (`M06` Threat Intelligence) are verified and signed off (`128` backend pytest + `4` frontend unit + `21` Playwright E2E + `30/30` production build).
2. **Pre-5.7 Backup:** `var/backups/sentinel.db.bak_20261129_1554` (`PRAGMA integrity_check = ok`, Alembic `e5f6a7b8c9d0`).
3. **Current Phase 6 Schema:** Alembic `f6a7b8c9d0e1` (reversible via `alembic downgrade e5f6a7b8c9d0`).
4. **Phases 7–10 (`M12` AI Copilot, `M13` Analytics, `M11` AWS, `M16` Public Site)** remain `NOT STARTED / LOCKED` until explicit user approval.


### Phases 7–10 Baseline (2026-11-29)
- **Alembic head**: `f6a7b8c9d0e1 (head)` (no schema changes required in Phases 7–10).
- **Verified DB & Backup**: `sentinel.db` and `var/backups/sentinel.db.bak_20261129_1554` both verified `PRAGMA integrity_check = ok`.
- **Verification baseline**: `131 passed` backend pytest, `4 passed` frontend unit tests, `0` `tsc`/ESLint errors, `30/30` `npm run build:verify`, `24 passed` Playwright E2E.
- **Final Remediation Sprint (`2026-11-29`)**:
  - **Pre-sprint online backup**: `sentinel.db.bak_20261129_183542` (`PRAGMA integrity_check = ok`).
  - **Alembic head**: `a2b3c4d5e6f8` (verified on SQLite `sentinel.db` and ephemeral PostgreSQL 16 Docker container).
  - **Post-remediation verification**: `146 passed` backend pytest, `7 passed` standalone sensor pytest, `4 passed` frontend unit tests, `0` `npm audit` vulnerabilities, `0` `tsc`/ESLint errors/warnings, `30/30` `npm run build:verify`, `24 passed` Playwright E2E.
- **Public Demo Launch Prep (`2026-11-29`)**:
  - **Reset Public Demo Data**: Call `seed_public_demo_dataset(db, reset=True)` in `backend/app/db/public_demo.py` to restore `sentinel-public-demo` without affecting any real organization.
  - **Emergency Disable**: Set `PUBLIC_DEMO_ENABLED=false` in `.env` / hosting env and restart the backend; `/api/v1/public-demo/*` immediately returns `503`.
  - **Verification**: `147 passed` backend pytest, `7 passed` sensor pytest, `4 passed` frontend unit, `31/31` `build:verify`, `25 passed` Playwright E2E.
