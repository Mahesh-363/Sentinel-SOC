# SENTINEL SOC V2 — Architecture & Product Decisions

**Last Updated:** 2026-11-28 (Formal Phase 3 Sign-Off)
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
   - Install at user-level by default (`%LOCALAPPDATA%\SentinelSensor`) with clean `--uninstall`; automatic Windows logon startup was later **superseded by `DEC-15`** in favor of explicit user-controlled monitoring.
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

---

## 3. Phase 1 Implementation Decisions

1. **RBAC Compatibility Bridge (`DEC-07`):**
   - Canonical Phase 1 roles (`Owner`, `Admin`, `Analyst`, `Viewer`) are normalized centrally in `backend/app/core/dependencies.py` alongside legacy names (`Organization Owner`, `Organization Administrator`, `Security Analyst`) so both existing callers and new UI/invite flows share one enforcement path.
2. **Database Session Revocation (`DEC-08`):**
   - Authenticated `/auth/register`, `/auth/login`, `/auth/mfa/verify-login`, and `/auth/change-password` issue JWTs bound to persistent `UserSession` IDs (`sid` claim) validated on every request in `get_current_user`, allowing immediate single-session logout and password-reset revocation.
3. **Demo Mode Strict Separation (`DEC-09`):**
   - `Organization.demo_mode_enabled` switches read/aggregate queries strictly via `.is_demo == org.demo_mode_enabled` so real telemetry and Demo Mode sample data never mix; disabling Demo Mode purges all `is_demo=True` records for that tenant without affecting real records.

---

## 4. Phase 2 Implementation Decisions

1. **Single Sensor Command Queue (`DEC-10`):**
   - Retired `Sensor.pending_commands` JSON column via Alembic (`c8e3f9a1b204`) and removed duplicate queue reads/writes in `backend/app/api/v1/response.py` and `sensors.py`. All commands (`ISOLATE_HOST`, `DIAGNOSTIC_PROBE`, `RUN_POSTURE_CHECK`, `UPDATE_SENSOR`) use `SensorCommand` exclusively.
2. **Normalized Host Posture & Shared Findings Model (`DEC-11`):**
   - Introduced `HostPostureSnapshot` and shared `Finding` (`findings` table) with deterministic `(organization_id, sensor_id, category, finding_fingerprint)` deduplication and automatic `resolved` transitions when a remediated check disappears from a fresh scan.
3. **User-Level Windows 11 Execution Boundary (`DEC-12`, logon auto-start superseded by `DEC-15`):**
   - `sensor/install.py --install-user` installs into `%LOCALAPPDATA%\SentinelSensor` under standard current-user privileges (`RunLevel=Limited` equivalent) — zero admin requests, zero `/ru SYSTEM`, and zero Windows service registration. (Automatic `ONLOGON` Task Scheduler registration (`SentinelSOCSensor`) was initially implemented and subsequently removed under **`DEC-15`**).
   - Read-only PowerShell (`-NoProfile -NonInteractive`), `manage-bde -status`, Registry queries, `psutil`, and `wevtutil qe` Event ID filters report `'requires administrator'` cleanly on protected resources (`BitLocker` and `Security` event channel under standard user mode) without suppressing errors or prompting for elevation.

---

## 5. Key Management & Dev Runtime Isolation Decisions

1. **Persistent Local Dev Keys & Versioned `MultiFernet` Keyring (`DEC-13`):**
   - Replaced ephemeral per-process dev secret generation (`secrets.token_urlsafe(48)` on every restart) with a gitignored, user-ACL-restricted `.sentinel_dev_keys.json` bundle in development (`backend/app/core/dev_keys.py`), while retaining strict fail-closed startup outside development when `SECRET_KEY` or `ENCRYPTION_KEY`/`SECRETS_ENCRYPTION_KEY` is missing.
   - Standardized encryption (`backend/app/core/crypto.py`) on `v2:<key_id>:<fernet_token>` envelopes via `MultiFernet`, supporting `ENCRYPTION_KEY_ID`, `PREVIOUS_ENCRYPTION_KEYS`, legacy `sentinel-dev-vault:{SECRET_KEY}` fallback derivation, safe `503`/`401` decryption error responses + audit logs (never HTTP `500`), hashed backup-code non-lockout, and audited admin MFA resets (`POST /api/v1/admin/users/{user_id}/reset-mfa`).
2. **Isolated Next.js Verification `distDir` (`DEC-14`):**
   - Configured `frontend/next.config.mjs` to honor `NEXT_DIST_DIR` and isolated verification builds (`npm run build:verify` -> `.next-verify`) and Playwright E2E (`frontend/scripts/playwright-server.mjs` -> `.next-playwright` on port `3100`), restoring `tsconfig.json` after custom `distDir` builds so live `npm run dev` (`.next`) is never corrupted concurrently.

---

## 6. User-Controlled Sensor Lifecycle Architecture (`DEC-15`, 2026-11-28)

1. **No Automatic Background Logon Startup or Auto-Restart Loops:**
   - Removed automatic Windows Scheduled Task (`SentinelSOCSensor`) and `HKCU\...\Run` startup registration; `install_user_level()` installs without auto-start and explicitly cleans prior logon startup entries while keeping enrollment (`config.yaml`) and buffered telemetry (`sentinel_sensor_buffer.db`) intact.
2. **Zero Cloud-Backend RCE Control Plane via Localhost Controller:**
   - Rejected backend `subprocess` spawning in favor of a separate, optional, idle, strictly `127.0.0.1:7432`-bound Local Sensor Controller (`sensor/sentinel_sensor/controller.py` started via `--controller`).
   - Browser calls `POST /api/v1/sensors/{sensor_id}/control-grant` (`Owner`/`Admin`/`Analyst` for `start`/`stop`; `Viewer` restricted to `status`) to obtain a short-lived, single-use HMAC-SHA256 `X-Sentinel-Grant` signed via `sensor.api_key_hash`, then sends it over CORS-origin-validated localhost HTTP to `127.0.0.1:7432`; raw `api_key` and `api_key_hash` are never exposed to the browser, replayed nonces return `409`, and remote hosts return `404 local_host_match: false`.
3. **Single-Instance & Interruptible Graceful Shutdown:**
   - Enforced single running sensor instance via Windows Named Mutex (`Local\SentinelSOCSensor_<id>`) + `sensor.pid`; wrapped slow Windows PowerShell/WMI collectors in `_run_interruptible` daemon threads in `service.py` plus fallback backend sync in `stop_user_monitoring()` so explicit `--stop` transitions both local OS state and backend `monitoring_status` cleanly to `Stopped`. HTTP `403` revocation on heartbeats invokes `self.stop()` immediately, and `--uninstall` cleans up running sensor and controller processes before directory removal.

---

## 7. Formal Phase 2 Closure Sign-Off (`DEC-16`, 2026-11-28)

- **Decision:** Formally sign off and close **Phase 2 (`M01` Sensor & Agent Management, `M02` Windows Host Security Posture)** under the product owner's approval on **2026-11-28**, incorporating the user-controlled lifecycle rules settled in **`DEC-15`**.
- **Confirmed Closure Baseline:**
  1. **No Automatic Sensor Startup:** Windows logon Scheduled Task (`SentinelSOCSensor`) and `HKCU\...\Run` startup persistence remain removed; `--install-user` keeps `auto_start_enabled=false`.
  2. **User-Controlled Monitoring:** Monitoring starts and stops solely on explicit operator CLI action or authorized browser Local Controller action, preserving existing sensor enrollment and offline telemetry buffer without auto-restart loops.
  3. **Existing Security Controls Preserved:** Server-side revocation (`revoke_sensor()` and `revoke_sensor_credential` playbook parity plus immediate client `403` termination), role-based access control, multi-tenant and Demo Mode isolation, origin-validated + single-use HMAC `127.0.0.1:7432` controller grants, and MFA/vault key protections remain enforced without regression.
  4. **Verification & Limitations Documented:** Automated regression (`86` backend pytest, `4` frontend unit tests, `18` Playwright E2E tests, `0` TypeScript/ESLint errors, `26/26` verification build), live Windows 11 CLI/controller verification, owner manual dashboard Start/Stop confirmation, and remaining non-blocking operational caveats are recorded in `PROJECT_STATUS.md`.
  5. **Phase 3 Lock:** **Phase 3 (`M03`, `M04`) remains `NOT STARTED` and `LOCKED`** until an explicit subsequent kickoff authorization.

---

## 8. Phase 3 Network Inventory & Safe Scanner Architecture (`DEC-17`, 2026-11-28)

1. **Bundled Offline IEEE MA-L OUI Dataset & Randomized MAC Honesty:**
   - Pre-compiled `40,562` IEEE Registration Authority MA-L manufacturer prefixes into compressed `sensor/sentinel_sensor/data/oui.json.gz` (`453,359` bytes) so all internal LAN MAC-to-vendor resolutions happen 100% locally offline without runtime MAC-vendor API calls or GPL dependencies.
   - Enforced strict IEEE 802 locally-administered bit detection (`0x02`) on both sensor (`oui_lookup.py`) and backend (`network_security.py`, `network_inventory_service.py`): randomized/private MACs suppress vendor resolution (`vendor=None`) and fall back cautiously to `hostname + subnet_cidr` correlation when stable hostnames exist.
2. **Terms-Compliant Public IP, ISP ASN & Approximate Regional Context:**
   - Rejected commercial-restricted or key-locked APIs (`ip-api.com` free tier) for outbound context; implemented `collect_public_internet_context()` using `api64.ipify.org`, `dnspython` Team Cymru BGP DNS (`origin.asn.cymru.com` / `AS<n>.asn.cymru.com`), and public RIR RDAP (`rdap.arin.net` with redirects), cached for `600s`.
   - Always attaches a non-bypassable geolocation disclaimer (`"Approximate regional allocation from public IP/ASN registry data only. Does not identify a precise street address or individual."`), keeps `approx_city=None`, masks trailing Wi-Fi AP BSSID octets (`aa:bb:cc:**:**:ff`), and surfaces Windows 11 Location Privacy restrictions honestly without privilege escalation.
3. **Dual-Enforced Consent & Safe RFC1918 Active Scanning Boundaries:**
   - Active scans (`RUN_NETWORK_SCAN`) require a persisted `ScanConsent` record (`confirmed_ownership=True`), active tenant association, RFC1918-only IPv4 blocks (`10/8`, `172.16/12`, `192.168/16`), minimum `/22` prefix (`<= 1,024` hosts), clamped `1–25 hosts/s` rate limit, and short-lived (`30m`) `SensorCommand` delivery.
   - `SafeNetworkScanner` independently re-validates consent ID, RFC1918 CIDR bounds, and `scan_scope.allowed_cidrs` on the sensor before sending any probe, uses non-privileged `subprocess.run` ICMP pings (`shell=False`), `arp -a`, stdlib UDP multicast mDNS/SSDP, and a documented 16-port TCP connect probe (`timeout=0.35s`) abortable via `_thread_stop_event`. Scan results ingest through shared `Finding(category="network_scan")` and emit `NEW_UNAUTHORIZED_LAN_DEVICE` at most once per unknown device until resolved.

---

## 9. Formal Phase 3 Closure Audit & Sign-Off (`DEC-18`, 2026-11-28)

- **Decision:** Formally sign off and close **Phase 3 (`M03` Asset & Network Inventory, `M04` Internet & Network Scanner)** as **`TESTED`** on **2026-11-28** following live Windows 11 LAN verification, closure audit hardening, and clean end-to-end automated regression.
- **Closure Audit Remediation & Confirmed Baseline:**
  1. **Multi-Consent CIDR Revocation & Command-Failure Sync:** Updated `revoke_scan_consent` (`backend/app/api/v1/network.py`) to retain CIDRs covered by remaining active consents while marking queued runs/commands for the revoked consent as `REVOKED`, and updated `acknowledge_sensor_command` (`backend/app/api/v1/sensors.py`) to transition `NetworkScanRun` rows to `FAILED` whenever `RUN_NETWORK_SCAN` fails or is refused by the sensor.
  2. **Legacy Gateway Trust & Dual-Stack IPv6 ASN Enrichment:** Normalized pre-Phase-3 authorized gateways to `Trusted` during discovery correlation (`network_inventory_service.py`), added Team Cymru IPv6 BGP DNS (`origin6.asn.cymru.com`) lookup (`sensor/sentinel_sensor/collectors/network.py`), and updated `%LOCALAPPDATA%\SentinelSensor` cleanly to `3.0.0` (`config.yaml` SHA-256 unchanged; auto-start disabled).
  3. **Phase 1 & Phase 2 Preservation + Next Phase Lock:** Confirmed `PRAGMA integrity_check = ok`, Alembic `e7b4a9c2d105 (head)`, intact MFA/vault decryption (`mfa_readable=1, mfa_unreadable=[]`), user-controlled Win11 Start/Stop lifecycle, **97/97** pytest passes, **4/4** frontend unit tests, **0** tsc/ESLint warnings, **26/26** verification build, and **19/19** Playwright E2E passes. **Phase 4 (`M05`) remains `NOT STARTED` and `LOCKED`.**

---

## DEC-19: Phase 4 (`M05` Vulnerability Assessment) Architecture & Formal Sign-Off (2026-11-29)
- **Status:** `APPROVED & SIGNED OFF` (2026-11-29).
- **Decisions Recorded:**
  1. **Free, Terms-Compliant Sources & Privacy Minimization:** Integrated `CISA KEV` (conditional `ETag`/`Last-Modified` caching), `OSV` (`/v1/querybatch` + `/v1/vulns/{id}`), and `NVD 2.0` (`SlidingWindowRateLimiter` 5 req/30s anonymous or 50 req/30s with optional `EncryptedSecret` API key). External requests transmit only sanitized `(cpe_vendor, cpe_product)` or `(ecosystem, package, version)` tuples—never hostnames, private IPs, or tenant IDs.
  2. **Deterministic Matching, Confidence & Conservative Outdated Checks:** Windows registry normalization deduplicates multi-component installers (e.g., Python sub-components), excludes browser PWA shims (`Google\Chrome`, `Microsoft\Edge`) from server/CLI CVE matching, never flags missing versions (`INSUFFICIENT_EVIDENCE`), and marks `OUTDATED` only against verified cached fixed/latest versions (`UNKNOWN_NO_RELIABLE_SOURCE` otherwise).
  3. **Prioritization, Advisory-Only Remediation & Delta History:** Deterministic ranking (`KEV` -> `CVSS` -> M02/M04 exposure -> match confidence -> remediation availability) with explicit CVSS disclaimer, disruptive-change warnings on config/upgrade advice, and `NEW`/`PERSISTING`/`FIXED`/`REOPENED` history without duplicate findings across rescans.
  4. **Verification Gate:** Alembic `f3a9c8e1b204 (head)`, **103/103** pytest passes, **4/4** frontend unit tests, **0** TypeScript/ESLint errors, **27/27** production verification build (`npm run build:verify`), and **20/20** Playwright E2E passes. **Phases 5–10 remain `NOT STARTED` and `LOCKED`.**

---

## DEC-20: M04 Self-Scan Exclusion & M05 Evidence-Based SMB Exposure Correlation (2026-11-29)
- **Status:** `APPROVED & VERIFIED` (2026-11-29).
- **Decisions Recorded:**
  1. **M04 Self-Scan Port-Probe Exclusion:** `SafeNetworkScanner` (`sensor/sentinel_sensor/collectors/scanner.py`) excludes all local IPv4 addresses assigned to the scanning sensor host (`collect_local_host_ipv4_addresses()`) from `_probe_safe_ports()`, preventing same-host TCP connects from bypassing host firewall inbound rules and generating false-positive LAN exposure findings while preserving gateway and peer device scanning.
  2. **M05 Multi-Signal SMB Exposure Classification:** `CONFIG-SMB-LAN-EXPOSED` (`backend/app/core/vuln_service.py`) cross-checks M04 TCP `445` observations with M02 `HostPostureSnapshot` (`listening_ports_json`, `firewall_profiles_json`, 24h staleness window, and self-scan provenance). Same-host or firewall-blocked observations classify as `POSSIBLE_FALSE_POSITIVE` (`LOCAL_ONLY`, `False Positive`), stale/missing/contradictory observations classify as `INSUFFICIENT_EVIDENCE`, and only corroborated non-loopback + inbound-allowed (or peer-verified) exposures classify as `CONFIRMED`/`PROBABLE` `LAN_EXPOSED`.
  3. **Audit-Preserving Reclassification:** Re-evaluation preserves original scan runs, `first_seen_at`, and `VulnerabilityFindingHistory` (`NEW -> RECLASSIFIED`), resolves linked `Finding` rows, and records `SMB_EXPOSURE_RECLASSIFIED` in `audit_logs`. Verified with **109/109** pytest, **4/4** frontend unit, **0** tsc/lint errors, **27/27** build, and **20/20** Playwright E2E.

---

## DEC-21: Phase 4 NVD Pagination, OSV Runtime Exclusion & Coverage Transparency (2026-11-29)
- **Status:** `APPROVED & VERIFIED` (2026-11-29).
- **Decisions Recorded:**
  1. **Un-truncated, Paginated NVD Sync:** Removed `nvd_targets[:5]` and `[:15]` truncation; `NVDAdapter.fetch_recent_cves_for_cpe()` uses NVD 2.0 `totalResults`/`startIndex` pagination (`resultsPerPage=100`, bounded `max_pages=3` prioritizing newest pages, retry/backoff on `429`/`503`) under `SlidingWindowRateLimiter`.
  2. **Runtime vs. Package OSV Boundary & Authoritative CPEs:** Windows Uninstall entries for `Python` and `Node.js` are host runtimes (`ecosystem=None`) and are not queried against OSV `PyPI:python`/`npm:node.js`; added authoritative CPEs for `Visual Studio Code`, `GitHub CLI/Desktop`, `Google Drive`, `OneDrive`, and `WSL`, and collapsed `SQL Server 2025` sub-components.
  3. **Coverage Transparency (`a1b2c3d4e5f6`):** `VulnerabilityScanRun.coverage_json` records mapped/unmapped/skipped counts and NVD pagination completion, reporting `COMPLETED_WITH_LIMITATIONS` whenever coverage is partial. Verified with **112/112** pytest, **4/4** frontend unit, **0** tsc/lint errors, **27/27** build, and **20/20** Playwright E2E.

---

## DEC-22: Phase 4 Controlled CVE Validation Lab & NVD/OSV Range Key Parity (2026-11-29)
- **Status:** `APPROVED & VERIFIED` (2026-11-29).
- **Decisions Recorded:**
  1. **NVD/OSV Range Key Parity (`vuln_matcher.py`):** `_range_matches_product()`, `_format_range()`, and `evaluate_software_against_record()` accept both snake_case (`cpe_vendor`, `cpe_product`, `version_start_including`, `version_end_excluding`, etc.) and NVD/OSV camelCase (`vendor`, `product`, `versionStartIncluding`, `versionEndExcluding`, etc.) so cached NVD/OSV advisories match accurately.
  2. **Isolated Synthetic CVE Lab (`backend/tests/test_phase4_cve_validation_lab.py`):** All controlled CVE validation uses a `tmp_path`-isolated SQLite DB (`synthetic_cve_lab.db`) with explicit synthetic tenant/asset labels, never touching `sentinel.db` or local dev organizations. Verified with **113/113** pytest, **4/4** frontend unit, **0** tsc/lint errors, **27/27** build, and **20/20** Playwright E2E.

---

## DEC-23: Phase 4 M05 Finding Accuracy Remediation (2026-11-29)
- **Status:** `APPROVED & VERIFIED` (2026-11-29).
- **Decisions Recorded:**
  1. **Candidate vs. Actionable Separation:** Low-confidence `POSSIBLE_FALSE_POSITIVE` / `INSUFFICIENT_EVIDENCE` matches (`keyword_partial`, unbounded `kev_catalog`, `DISPUTED`, Unix-only on Windows) are persisted as `False Positive` with empty `remediation_steps` and excluded from `overview` actionable totals (`total_open_findings`, `kev_count`, severity KPIs) and default `GET /findings` (`include_candidates=true` exposes them).
  2. **Branch-Aware `fixed_version` & Multi-Version `component_key`:** `_select_branch_fixed_version()` derives `fixed_version` from the matched branch, and `component_key` uses `{product_key}:{major}.{minor}` so `Python 3.11.9` and `3.14.3` never overwrite each other.
  3. **OS/Fork Applicability:** `Poradowski.com` Windows Redis port is explicitly attributed with fork notice; `CVE-2023-45145` (Unix socket) and `CVE-2022-3647` (`DISPUTED`) are downgraded to `POSSIBLE_FALSE_POSITIVE`. Verified with **114/114** pytest and production reassessment `e79b21ee`.
  4. **Historical Candidate Cleanup & Profile Separation:** Corrected the `245` `component_key`-migration `POSSIBLE_FALSE_POSITIVE` rows from `Fixed` back to `False Positive` (`RECLASSIFIED` history + `HISTORICAL_CANDIDATES_RECLASSIFIED` audit), separated `AssetVulnerabilityProfileOut` into `findings` (active actionable), `candidates`, and `historical_fixed`, and surfaced the Poradowski Redis fork notice in `remediation_steps`.
- **Formal Phase 4 Sign-Off (`2026-11-29`):** Phase 4 (`M05` Vulnerability Assessment) is formally closed as `SIGNED OFF / TESTED` with known limitations (`14` unmapped apps, Poradowski Windows Redis fork boundaries, `493` preserved non-actionable candidates, and independent CVE applicability verification). Phase 5 (`M07`–`M10`) remains `NOT STARTED` / `LOCKED`.
- **Phase 5 Architecture & Sign-Off (`DEC-24`, `2026-11-29`):**
  - **Search:** SQLite FTS5 (`security_events_fts`) locally and PostgreSQL GIN `to_tsvector` in Docker via shared `EventSearchService` (no OpenSearch).
  - **Queue/Worker:** Transactional `OutboxJob` (`outbox_jobs`) + lightweight Redis-backed worker (`backend/app/core/worker.py`) with bounded exponential backoff, idempotency, and dead-lettering (no Celery/Flower).
  - **Notifications:** In-app default with suppression-window dedup; optional TLS SMTP via `OutboxJob` (`EMAIL_ENABLED=False` default, zero credential logging).
  - **Detection/Sigma:** 13 native rules with MITRE ATT&CK mapping + safe `yaml.safe_load` Sigma import (`SigmaValidationError` on unsupported constructs) + `upsert_detection_result` dedup + 5 correlation patterns + M05 Critical/KEV bridge.
  - **Response/Evidence:** `IncidentEvidence` local SHA-256 storage (`var/evidence/`) + `ResponseExecution` 24h expiry, single-use replay protection, and multi-admin self-approval restriction. Phase 6 remains `NOT STARTED / LOCKED`.
- **Phase 5.6 Remediation & Final Acceptance (`2026-11-29`):**
  - Pinned `redis==5.2.1` in `backend/requirements.txt` and `.venv`; hardened `get_worker_health()` in `backend/app/core/worker.py` to surface `worker_healthy`, `status` (`healthy`/`degraded`), and explicit `redis_error`; verified live Redis `LPUSH`/`BRPOP` queue, restart recovery, idempotency, retry/backoff, and dead-lettering (`test_phase5_redis_worker.py`).
  - Updated `test_alembic_single_schema_path_fresh_and_legacy` to validate single head `e5f6a7b8c9d0` and Phase 5 tables/columns (`124 passed` across full `backend/tests`).
  - Wired Phase 5 UI workflows into `/detections`, `/incidents`, and `/notifications`, and verified `21 passed` Playwright E2E tests (including `phase5_soc.spec.ts` against an isolated real FastAPI backend).
- **Phase 5.7 Public Launch Readiness Remediation (`2026-11-29`):**
  - `SEC-01`: Upgraded `next` & `eslint-config-next` from `14.2.35` to `15.5.29` (eliminating all critical advisories; remaining build-time `postcss` high / `next` moderate advisories documented).
  - `SEC-02`: Added Redis-backed IP registration rate limiting with DB `AuditLog` fallback, generic non-enumerating duplicate responses, and `INVITE_ONLY_REGISTRATION` toggle (`test_phase5_7_registration_security.py`).
  - `SEC-03`: Hardened `backend/Dockerfile` (non-root `sentinel` user) and `docker-compose.yml` (dedicated `worker` service for `OutboxWorker`, fail-closed `${POSTGRES_PASSWORD:?}` / `${SECRET_KEY:?}` / `${INITIAL_ADMIN_PASSWORD:?}`).
  - `SEC-04`: Wired `_trigger_vuln_detection_bridge` -> `emit_vulnerability_detection_bridge` -> `create_or_link_incident` in `vuln_service.py` for `NEW`/`REOPENED` confirmed Critical/KEV findings (`test_phase5_7_m05_m07_bridge.py`).
  - `SEC-05`: Added `/privacy`, `/terms`, `/security` public trust routes with draft legal-review notices and auth-page footer links (`30/30` build, `21/21` Playwright, `126/126` pytest). Phase 6 remains `NOT STARTED / LOCKED`.
- **Phase 5.8 Docker & PostgreSQL 16 Acceptance (`2026-11-29`):**
  - Verified isolated 5-container stack (`postgres:16-alpine`, `redis:7-alpine`, `backend`, `worker`, `frontend`) with total ~`326.9 MiB` RAM, fresh Alembic `6b9ee0d25d10 -> e5f6a7b8c9d0` on PostgreSQL 16, PostgreSQL `to_tsvector` FTS (`total=1`), live Redis `OutboxWorker`, incident containment, and restart recovery.
- **Phase 6 (`M06` Threat Intelligence) Sign-Off (`DEC-25`, `2026-11-29`):**
  - Alembic `f6a7b8c9d0e1`: added `ThreatIndicator.dedup_hash`, `reputation_tier`, `score_explanation`, `hit_count`, and `threat_intel_feed_runs`.
  - Enforced evidence-backed scoring (`CONFIRMED_THREAT` requires `confidence >= 75` + supporting evidence; low-confidence/uncorroborated IOCs remain `UNCERTAIN` and never fire detection alerts). Integrated with M07/M08 detection (`match_event_against_threat_intel`) and M05 read-only vulnerability context (`128` pytest + `4` frontend unit + `21` E2E + `30/30` build pass). Phases 7–10 remain `NOT STARTED / LOCKED`.


- **Phases 7–10 (`M12`, `M13`, `M11`, `M16`) Architectural Decisions (2026-11-29)**:
  - **Deterministic Offline AI Fallback (`M12`)**: `run_security_analysis` in `backend/app/core/ai/analyst.py` appends a deterministic, evidence-grounded breakdown (`VERIFIED FACTS`, `INFERENCE & HYPOTHESES`, `UNCERTAINTY & UNKNOWNS`, `RECOMMENDATIONS`) whenever `res["status"] != "success"`, ensuring degraded/offline operation never returns an ungrounded generic stub.
  - **Zero-Data Analytics Accuracy (`M13`)**: `GET /api/v1/reports/summary` and `GET /api/v1/reports/analytics` return `"N/A"` and `None` respectively when `total_incidents == 0`, preventing misleading `100%` resolution claims.
  - **Provider Capability Honesty (`M11`)**: `GET /api/v1/aws/status` explicitly separates `supported_providers` (`aws` read-only STS AssumeRole) from `unsupported_providers` (`azure`, `gcp`) without fabricating multi-cloud integrations.
  - **Public Landing vs. Protected Workspace (`M16`)**: `/` serves the public landing page for unauthenticated visitors and offers a direct workspace link when authenticated, while `/dashboard` and all SOC routes remain protected behind `AppShell` authentication.
  - **Final Remediation Sprint Decisions (`2026-11-29`)**:
    - **PostCSS Remediation via npm `overrides`**: Used `"overrides": { "postcss": "^8.5.34" }` in `frontend/package.json` to patch `next@15.5.29`'s nested `postcss@8.4.31` without performing a breaking major Next.js 16 upgrade.
    - **STS Inline Read-Only Session Policy (`M11`)**: `sts.assume_role()` passes an inline `READ_ONLY_SESSION_POLICY` alongside `ExternalId` so AWS STS enforces read-only boundaries even if a connected role is over-privileged.
    - **Backward-Compatible Pagination Headers (`M05`/`M07`/`M10`)**: Paginated list endpoints (`assets`, `vulnerabilities/findings`, `incidents`, `detections/alerts`) return `List[...]` bodies with `X-Total-Count`, `X-Limit`, `X-Offset`, and `X-Has-More` headers so existing clients remain compatible while the UI renders server-backed pagination.
    - **abuse.ch URLhaus `ABUSECH_AUTH_KEY` (`M06`)**: Added optional `ABUSECH_AUTH_KEY` support and explicit `HTTP 410` failure diagnostics after verifying live URLhaus legacy exports now require a free `auth.abuse.ch` key.
  - **Public No-Account Demo Decisions (`2026-11-29`)**:
    - **Accountless GET-Only `/api/v1/public-demo/*` Router**: Rather than issuing anonymous visitor accounts or JWTs, public visitors access a dedicated `GET`-only router locked to `slug="sentinel-public-demo"`, eliminating account-creation abuse and write-surface exposure.
    - **Emergency Kill-Switch (`PUBLIC_DEMO_ENABLED`)**: `PUBLIC_DEMO_ENABLED=false` immediately disables all public demo endpoints with `HTTP 503` without requiring database resets or code changes.
