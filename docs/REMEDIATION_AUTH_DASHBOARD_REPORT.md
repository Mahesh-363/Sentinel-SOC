# Sentinel SOC — Authentication, Public Demo, Icon Route & Dashboard Remediation Report

**Date:** 2026-11-30
**Scope:** Repository-wide remediation of dashboard `401 Invalid or expired token` errors, token lifecycle handling, public live demo verification, duplicate Next.js icon/favicon route conflicts, and dashboard API integration.

---

## 1. Identified Root Causes

### A. Dashboard `401 Invalid or expired token` Loop
- **Backend Verification:** Inspection of `backend/app/core/security.py`, `backend/app/core/auth_service.py`, `backend/app/core/dependencies.py`, and `backend/app/api/v1/auth.py` confirmed that JWT signing (`SECRET_KEY` persisted in `.sentinel_dev_keys.json`), `sub` + `sid` claim generation, `UserSession` persistence, expiry (`ACCESS_TOKEN_EXPIRE_MINUTES=1440`), and server-side revocation (`/auth/logout`) are consistent and working correctly.
- **Frontend Root Cause:**
  1. `frontend/src/lib/auth-context.tsx` hydrated `sentinel_token` and `sentinel_user` from `localStorage` on mount **without** checking JWT `exp` or reacting to `401 Unauthorized` responses.
  2. `frontend/src/lib/api.ts` (`fetchApi` / `fetchPaginatedApi`) threw `Error("Invalid or expired token")` on `401` without notifying `AuthProvider` to clear the stale/revoked session.
  3. Consequently, an expired, revoked, or pre-key-rotation token in `localStorage` caused `/api/v1/demo-mode`, `/api/v1/notifications?unread_only=true`, and `/api/v1/dashboard/stats` to fail with `401`, while `DashboardPage` remained mounted and polled `/dashboard/stats` every 15 seconds.
  4. `fetchApi` also attached any stale `Authorization` and `X-Organization-Id` headers to unauthenticated endpoints (`/auth/login`, `/auth/register`, `/public-demo/*`).

### B. Duplicate Next.js Icon / Favicon Routes
- `frontend/public/` contained `favicon.ico`, `icon.png`, and `icon.svg` alongside `frontend/src/app/favicon.ico`, `frontend/src/app/icon.png`, `frontend/src/app/icon.svg`, and `frontend/src/app/apple-icon.png`, triggering Next.js conflicting route errors for `/favicon.ico`, `/icon.svg`, and `/icon.png`.

---

## 2. Files Modified / Added

| File | Action | Purpose |
| :--- | :--- | :--- |
| `frontend/public/favicon.ico`, `icon.png`, `icon.svg` | Removed | Eliminated duplicate static files conflicting with App Router metadata assets under `frontend/src/app/`. Preserved `frontend/public/branding/` and `site.webmanifest`. |
| `frontend/src/lib/api.ts` | Modified | Added `isUnauthenticatedEndpoint()` guard so auth/public-demo endpoints never receive stale Bearer/Org headers; added centralized `sentinel:unauthorized` event dispatch on HTTP `401` (with `skipUnauthorizedEvent` opt-out for `/auth/logout`). |
| `frontend/src/lib/auth-context.tsx` | Modified | Added `isJwtExpired()` pre-check on `localStorage` hydration, idempotent `clearLocalSession()`, race-safe `sentinel:unauthorized` listener (`handlingUnauthorizedRef`) to prevent concurrent redirect loops, `authNotice` state, and explicit token capture before clearing state on `logout()`. |
| `frontend/src/app/login/page.tsx` | Modified | Displays `authNotice` banner when redirected from an expired/revoked session and clears it on submission. |
| `frontend/src/app/dashboard/page.tsx` | Modified | Ignores `401` error banner rendering (handled cleanly by `AuthProvider` redirect), clears stale errors on recovery, and suppresses misleading `0` KPI cards when `error && !stats`. |
| `backend/tests/test_auth_dashboard_lifecycle.py` | Added | End-to-end backend test covering login, `sub`/`sid` claims, `/auth/me`, `/demo-mode`, `/notifications`, `/dashboard/stats`, expired/invalid JWT rejection, cross-org `403` isolation, `/logout` session revocation, and anonymous `/public-demo/overview`. |
| `frontend/e2e/auth_lifecycle.spec.ts` | Added | Playwright E2E test verifying HTTP `200` on `/favicon.ico`, `/icon.svg`, `/icon.png`, and verifying `401` on `/dashboard` clears `sentinel_token` and redirects to `/login`. |
| `frontend/e2e/sentinel_soc.spec.ts` | Modified | Added default `/api/v1/**` & `/api/v1/demo-mode` mocks inside `mockAuth` (LIFO fallback) so mocked E2E tests do not leak unmocked calls to a live backend on port `8000`. |

---

## 3. Security Considerations

- **No Auth Weakening:** JWT signature verification, `UserSession` revocation checks, expiry enforcement, RBAC, MFA, and tenant isolation (`X-Organization-Id` membership validation) remain strictly enforced on the backend.
- **No Secret Exposure:** JWT secrets and tokens are never logged or exposed in UI error messages.
- **Public Demo Isolation:** `/demo` and `/api/v1/public-demo/*` remain strictly anonymous, read-only (`GET`-only), and isolated to `sentinel-public-demo`.
- **Rate Limiter Fallback:** Local development preserves the documented in-memory sliding-window fallback when Redis is absent; multi-instance deployments remain configurable via `REDIS_URL`.

---

## 4. Automated Verification Results

Executed after final edits:

| Suite | Result | Details |
| :--- | :---: | :--- |
| **Backend Pytest** (`pytest backend/tests/`) | **154 passed, 0 failed** | Includes new `test_full_auth_dashboard_and_session_lifecycle` (`12.16s` standalone, `287.68s` full suite). |
| **Frontend TypeScript** (`npx tsc --noEmit`) | **0 errors** | Exit code `0`. |
| **Frontend ESLint** (`npx eslint src --max-warnings 0`) | **0 errors, 0 warnings** | Exit code `0`. |
| **Frontend Production Build** (`npm run build:verify`) | **31/31 pages built** | Exit code `0`. |
| **Playwright E2E** (`sentinel_soc`, `auth_lifecycle`, `public_demo`, `phase7_10`) | **26 passed, 0 failed** | Executed in `1.3m`. |
| **Playwright Real-API E2E** (`phase5_soc.spec.ts`) | **1 passed, 0 failed** | Executed in `1.7m` against isolated `:8105` FastAPI backend. |

---

## 5. Runtime Verification Results

Verified against live backend (`http://127.0.0.1:8000`) and Next.js frontend (`http://localhost:3100`):
- `GET http://127.0.0.1:8000/health` → **HTTP 200**
- `GET http://127.0.0.1:8000/api/v1/public-demo/overview` → **HTTP 200** (no auth required)
- `GET /favicon.ico`, `/icon.svg`, `/icon.png` → **HTTP 200** each; `HAS_ICON_CONFLICT_IN_LOGS: false`
- `/demo` in headless Chromium → `LIVE_DEMO_BANNER_VISIBLE: true`, `LIVE_DEMO_401_COUNT: 0`, `LIVE_DEMO_CONSOLE_ERRORS: 0`
- Stale `sentinel_token` on `/dashboard` → cleared `localStorage.sentinel_token` (`null`) and redirected cleanly to `http://localhost:3100/login` without polling loops.

---

## 6. Remaining Warnings & Known Limitations

- **Redis Startup Warning (Expected in Local Dev):** Backend logs `PUBLIC DEMO RATE LIMITER: Redis not configured — using per-process in-memory sliding window` when `REDIS_URL` is unset or Redis is not running locally. Set `REDIS_URL` (e.g., Upstash `rediss://...`) in multi-instance production.
- **No Refresh-Token Endpoint:** Sentinel SOC uses single 24-hour session-bound JWTs (`UserSession`); expired sessions require re-authentication via `/login`, which now happens automatically and cleanly.
- **Manual Browser Reload:** Any browser tab already holding a pre-fix stale token will automatically clear it and redirect to `/login` on its next API call or page reload.
