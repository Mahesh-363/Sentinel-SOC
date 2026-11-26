# SENTINEL SOC V2 — Project Status & Phase 0 Audit Ledger

**Last Updated:** 2026-11-26  
**Active Phase:** Phase 0 (`TESTED` / Approved) — Ready for Phase 1  
**Rule 9 Lifecycle Tokens:** `NOT STARTED` | `IN PROGRESS` | `IMPLEMENTED` | `TESTED` | `BLOCKED` | `NEEDS APPROVAL`

---

## 1. Phase Gate Tracker

| Phase | Name | Modules | Status | Notes |
| :---: | :--- | :--- | :--- | :--- |
| **0** | Audit and Architecture | All (`M01`–`M16`) | `TESTED` | Read-only audit complete; baseline tests ran; approved by user |
| **1** | Platform Foundation | `M14`, `M15` | `NOT STARTED` | Prerequisite: Phase 0 approved |
| **2** | Sensor & Windows Host Posture | `M01`, `M02` | `NOT STARTED` | Prerequisite: Phase 1 `TESTED` |
| **3** | Asset Inventory & Authorized Scanner | `M03`, `M04` | `NOT STARTED` | Prerequisite: Phase 2 `TESTED` |
| **4** | Vulnerability Assessment | `M05` | `NOT STARTED` | Prerequisite: Phase 3 `TESTED` |
| **5** | SOC Core (Logs, Detection, Alerts, Incidents) | `M07`–`M10` | `NOT STARTED` | Prerequisite: Phase 4 `TESTED` |
| **6** | Threat Intelligence | `M06` | `NOT STARTED` | Prerequisite: Phase 5 `TESTED` |
| **7** | Sentinel AI Copilot | `M12` | `NOT STARTED` | Prerequisite: Phases 5 & 6 `TESTED` |
| **8** | Analytics, Reporting & Notifications | `M13`, Platform | `NOT STARTED` | Prerequisite: Phase 5 `TESTED` |
| **9** | Cloud Security Monitoring (AWS first) | `M11` | `NOT STARTED` | Prerequisite: Phases 1 & 5 `TESTED` |
| **10** | Public Site & Community | `M16` | `NOT STARTED` | Prerequisite: Core phases stable |

---

## 2. Module Audit Table (`M01`–`M16`)

| ID | Module | Audit State | V2 Status | Key File Evidence & Observed Gaps |
| :--- | :--- | :--- | :--- | :--- |
| **M01** | Sensor & Agent Management | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/sensors.py`, `sensor/install.py`, `sensor/sentinel_sensor/service.py`, `frontend/src/app/sensors/page.tsx`. Pairing/revocation/heartbeat exist; missing `Stale` state, per-sensor permissions/scan scope, update path, clean Windows uninstall. |
| **M02** | Windows Host Security Posture | `PARTIAL` | `IN PROGRESS` | `sensor/sentinel_sensor/collectors/system.py`, `connections.py`, `security_logs.py`. Basic CPU/RAM/disk/outbound sockets only; `security_logs.py` is `pass` on Windows; missing Defender, FW, BitLocker, WU, listening ports, software inventory, admin/RDP/SMB1 checks. |
| **M03** | Asset & Network Inventory | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/assets.py`, `network.py`, `sensor/.../discovery.py`, `frontend/src/app/network/page.tsx`. ARP cache & CRUD exist; missing OUI DB, device-type confidence, unknown-device alert on ingest, connection history; fake gateway/router sync present. |
| **M04** | Internet & Network Scanner | `PARTIAL` | `IN PROGRESS` | `sensor/.../network.py`, `backend/app/core/ip_utils.py`. `collect_network_interfaces()`/`observe_public_ip()` unused by `service.py`; missing scan consent/CIDR allow-list/rate limits, Wi-Fi info, ping/mDNS/SSDP/port scans. |
| **M05** | Vulnerability Assessment | `MISSING` | `NOT STARTED` | No CVE/KEV/OSV/NVD matching, software vulnerability models, or UI exist. |
| **M06** | Threat Intelligence | `PARTIAL` | `IN PROGRESS` | `backend/app/core/threat_intel/adapters.py`, `api/v1/ip_intelligence.py`, `frontend/src/app/ip-intel/page.tsx`. 4 IP adapters + cache exist (offline-mocked); missing CISA KEV/OSV/NVD/abuse.ch, scheduled updates, domain lookup, expiry cleanup, `INTEL_SOURCES.md`. |
| **M07** | Detection & Correlation | `PARTIAL` | `IN PROGRESS` | `backend/app/core/detection_engine.py`, `risk_engine.py`, `api/v1/detections.py`. 13 Python rules seeded (only 6 evaluated in pipeline); not Sigma format; no MITRE field on rules; cross-tenant rule mutation bug; hidden risk formula. |
| **M08** | Log Management | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/events.py`, `reports.py`, `admin.py`, `frontend/src/app/events/page.tsx`. Ingestion & CSV/JSON export exist; retention is manual-only (no schedule, size cap, or DB search/FTS). |
| **M09** | Alert Management | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/detections.py`, `notifications.py`, `core/notification_service.py`. Alerts table & in-app notifications exist; no dedupe/suppression; unvalidated status transitions; SMTP email is a log-only stub; no Telegram bot. |
| **M10** | Incident Mgmt & Response | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/incidents.py`, `response.py`, `frontend/src/app/incidents/page.tsx`. Cases, timelines, approval playbooks exist; missing `incident_id` org check in `trigger_playbook`, `Viewer` can comment, `ISOLATE_HOST` dry-run only, no checklist tracking. |
| **M11** | Cloud Security Monitoring | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/aws.py`, `models/aws.py`, `frontend/src/app/aws-security/page.tsx`. Offline AWS fixtures only (`boto3` absent); `load_all_aws_fixtures` crashes on empty DB; plaintext `external_id`; Azure/GCP missing. |
| **M12** | Sentinel AI Copilot | `PARTIAL` | `IN PROGRESS` | `backend/app/core/ai/*`, `api/v1/ai_analyst.py`, `ai_helpdesk.py`. Provider interface & RAG exist; `ai_analyst` omits redaction; `ExplainErrorModal` (422/401) & feedback (422/500) broken; no unified record-citing copilot or injection guard. |
| **M13** | Analytics & Reporting | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/dashboard.py`, `reports.py`, `frontend/src/app/dashboard/page.tsx`, `reports/page.tsx`. KPIs & CSV/JSON exist; no PDF reports, no historical comparisons, empty risk defaults to `15`, mixes simulated alerts in KPI. |
| **M14** | Identity and Access | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/auth.py`, `core/dependencies.py`, `core/security.py`. Bcrypt + JWT + org check exist; missing login rate limit, TOTP MFA, web account recovery, `UserSession` revocation; several unauth/missing-RBAC routes. |
| **M15** | Org, Privacy & Settings | `PARTIAL` | `IN PROGRESS` | `backend/app/api/v1/organizations.py`, `admin.py`, `db/seed.py`. Org switch & audit log exist; missing encrypted secrets vault, user/org deletion, privacy export, explicit Demo Mode, invite flow; `seed.py` injects fake data. |
| **M16** | Public Site & Community | `MISSING` | `NOT STARTED` | `frontend/src/app/page.tsx` redirects to `/login`; no Awareness Center, SEO, UPI page, self-hosted analytics, or legal pages. |

---

## 3. Fabricated, Stubbed, or Hardcoded Items (Audit Priority)

1. `backend/app/db/seed.py:104-390` — Seeds fake assets, Linux sensor (`sak_seed_sample_key_for_linux_sensor`), network, 4 devices, events (`is_simulated=False`), detection (`is_simulated=False`), incident, and threat indicators outside Demo Mode.
2. `backend/app/api/v1/network.py:135-144` — `get_network_topology` hardcodes gateway `192.168.1.1` (`Online`, `is_monitored=True`) for every tenant.
3. `backend/app/api/v1/network.py:272-300` — `sync_network_integration` is a stub returning `"devices_synced": 4` and `"CONNECTED"` with zero router communication.
4. `backend/app/core/ip_utils.py:76-97` — `get_approximate_geoip` uses a 6-IP hardcoded map and returns synthetic `"AS-PUBLIC"`/`"Global Internet"` fallback.
5. `sensor/sentinel_sensor/collectors/discovery.py:31-32` — Hardcodes `vendor="Observed via ARP"` and `.1 == Router` guess without OUI database or confidence.
6. `sensor/sentinel_sensor/collectors/security_logs.py:14-17` — Windows security log collector is an empty `pass` stub.
7. `backend/app/core/notification_service.py:44-56` — SMTP delivery is a log-only stub (`EMAIL_ENABLED` never sends mail); UI displays `"SAFE DEV MOCK"` (`dashboard/page.tsx:417`).
8. `backend/app/api/v1/dashboard.py:37` — Empty fleet risk score defaults to `15` instead of honest `"no scans yet"` empty state.
9. `backend/app/config.py:16,78` — Insecure dev fallback `SECRET_KEY` and `INITIAL_ADMIN_PASSWORD = "SentinelAdmin123!"`.
10. `frontend/src/app/ip-intel/page.tsx:29` — Pre-populates search input with `"185.220.101.5"`.
11. `frontend/e2e/sentinel_soc.spec.ts` — All 15 Playwright tests mock backend responses via `page.route`.

---

## 4. Phase 0 Observed Test Baseline (2026-11-26)

| Suite / Command | Observed Result | Scope & Caveats |
| :--- | :--- | :--- |
| `.\.venv\Scripts\python.exe -m pytest -v` | **43 passed**, 2 warnings (103.61s) | SQLite `:memory:`; threat intel/AI/AWS tests exercise offline/mock paths |
| `npm test` (in `frontend/`) | **4 passed**, 0 failed | Date utility unit tests (`src/lib/date.test.ts`) |
| `npx tsc --noEmit` (in `frontend/`) | **0 errors** | Typecheck passes |
| `npm run lint` (in `frontend/`) | **0 errors**, 1 warning | `src/app/incidents/page.tsx:119` (`react-hooks/exhaustive-deps`) |
| `npm run build` (in `frontend/`) | **26/26 static pages built** | `next.config.mjs` skips TS & lint during build (`ignoreDuringBuilds`/`ignoreBuildErrors`) |
| `npx playwright test` (in `frontend/`) | **15 passed** (31.6s) | Mocked via `page.route(...)` and fake `localStorage` auth; does not hit live backend |
| `uvicorn backend.app.main:app --port 18000` | **HTTP 200** on `/health` & `/` | Startup healthy against SQLite `sentinel.db` |
