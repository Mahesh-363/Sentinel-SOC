# SENTINEL SOC V2 — Architecture Overview (Phase 0 Proposal)

**Status:** Proposed in Phase 0 (awaiting user approval before Phase 1 implementation)  
**Scope:** Target architecture built incrementally on top of the existing FastAPI + Next.js 14 + Python Sensor application.

---

## 1. System Topology & Data Sovereignty

```
+-------------------------------------------------------------------+
| Local Windows 11 Host (User-Level First)                          |
|  sentinel-sensor (Python 3.11+ service / scheduled task)          |
|   - Host Posture Collectors (Defender, FW, BitLocker*, Ports, SW) |
|   - Security Event Log Reader* (filtered Security IDs only)       |
|   - Authorized Network Scanner (consent + CIDR allow-list)        |
|   - SQLite Offline Buffer (sentinel_sensor_buffer.db)             |
+----------------------------------+--------------------------------+
                                   | HTTPS + X-Sensor-Key (SHA-256 hashed)
                                   | Localhost (127.0.0.1) by default;
                                   | Remote org sync only with explicit opt-in
                                   v
+-------------------------------------------------------------------+
| Sentinel SOC Backend API (FastAPI Modular Monolith)               |
|  - Auth, Sessions, TOTP MFA, Login Rate Limiter, RBAC (4 roles)   |
|  - Tenant Enforcement (organization_id + demo isolation flag)     |
|  - Encrypted Secrets Vault (Fernet/AES-GCM, never returned)       |
|  - Append-Only Audit Log (auth, RBAC, scans, exports, deletions)  |
|  - Engines: Vuln Matcher, Sigma/MITRE Detection, Risk, Alerts,    |
|    Incidents, Threat Intel Cache, AI Copilot (Read-Only), PDF     |
+--------------------+---------------------------+------------------+
                     |                           |
                     v                           v
      +-----------------------------+   +---------------------------+
      | Database (Alembic Managed)  |   | Next.js 14 Web Console    |
      | - SQLite (local default)    |   | - Public Site (SEO, Legal,|
      | - PostgreSQL 14+ (org mode) |   |   Awareness, UPI)         |
      +-----------------------------+   | - Private SOC (noindex)   |
                                        +---------------------------+
```
*\*Requires Administrator privileges; standard-user runs report `'requires administrator'` cleanly without silent failure or self-escalation.*

---

## 2. Web Application & Backend API Architecture

1. **Public vs. Authenticated Boundary (M16 / M14):**
   - Public routes (`/`, `/awareness/*`, `/contribute`, `/legal/*`) remain static/SSR-indexed with SEO metadata and zero third-party trackers.
   - All SOC application views (`/dashboard`, `/sensors`, `/assets`, `/network`, `/vulnerabilities`, `/detections`, `/incidents`, `/ai-copilot`, `/cloud`, `/admin`) require valid authentication and emit `X-Robots-Tag: noindex, nofollow`.
   - Fix `frontend/next.config.mjs` to enforce TypeScript (`tsc`) and ESLint during builds rather than ignoring errors.
2. **Authentication, Sessions & RBAC (M14):**
   - **Roles:** Normalize to `Owner`, `Admin`, `Analyst`, `Viewer` (mapping legacy `Organization Owner`/`Organization Administrator`/`Security Analyst` cleanly during Phase 1 migration).
   - **Sessions:** Track active sessions in `UserSession` (`jti` / token hash, expiry, revocation on logout/password reset) alongside short-lived JWTs.
   - **Hardening:** Per-IP/account login rate limiting, optional TOTP MFA, non-enumerating account recovery tokens, and central `require_role(...)` enforced on **every** API route.
3. **Multi-User & Organization Isolation (M15):**
   - Every tenant-owned table enforces non-null `organization_id` validated via `get_current_org` against `OrganizationMembership`.
   - **Demo Mode Segregation:** Replace unconditional demo seeding in `backend/app/db/seed.py` with an explicit per-organization/session Demo Mode (`is_demo=True`), clearly flagged in every API payload and UI banner. Real and demo records never combine in KPIs or findings.
   - **Secrets Vault:** Integration secrets (AWS STS External IDs/credentials, Threat Intel keys, SMTP/Telegram tokens, AI keys) encrypted at rest using a dedicated `SECRETS_ENCRYPTION_KEY` (AEAD/Fernet), never returned in API responses or written to logs.

---

## 3. Data Model & Storage Strategy

- **Single Schema Authority:** Migrate exclusively via **Alembic** (`alembic/versions/`); retire `Base.metadata.create_all()` + raw SQLite `ALTER TABLE` statements from `main.py` and `seed.py`.
- **Storage Placement:**
  - **Individual / Local Mode (Default):** SQLite database (`sentinel.db`) on the user's PC. Zero telemetry leaves the machine unless optional encrypted organization sync or external public-IP threat lookup is enabled by the user.
  - **Organization Mode:** PostgreSQL 14+ with connection pooling and TLS (`sslmode=require`).
- **Core Domain Extensions (Phases 1–9):**
  - *Phase 1:* `OrganizationInvite`, `OrganizationSetting`, `EncryptedSecret`, `PasswordResetToken`, `UserSession` usage.
  - *Phase 2:* `Sensor.permissions_json`, `Sensor.scan_scope_json`, `HostPostureSnapshot`, `Finding` (shared normalized model across host, network, vuln, and cloud).
  - *Phase 3:* `ScanConsent` (CIDR allow-list, timestamp, user audit link), `DeviceConnectionHistory`, `NetworkScanRun`.
  - *Phase 4–6:* `InstalledSoftware`, `VulnerabilityCache` (OSV/NVD/KEV), `VulnerabilityMatch`, `SuppressionRule`, `AlertDedupeKey`.

---

## 4. Windows 11 Sensor Technology & Privilege Design

### Selected Technology: Python 3.11+ Modular Agent (`sensor/sentinel_sensor/`)
- **Why Python over a Rust rewrite:** The repository already has a tested async Python sensor (`httpx`, `psutil`, `pyyaml`, SQLite `LocalBufferStorage`). Extending it avoids split toolchains while keeping collector interfaces modular (`collectors/windows/`, `collectors/linux/`, `collectors/macos/`) so Linux and macOS sensors plug into the same enrollment, heartbeat, and telemetry contract.
- **Packaging & Lifecycle:** User-level background runner via Windows Task Scheduler (`%LOCALAPPDATA%\SentinelSensor`) or optional NSSM/WinSW service, paired with dedicated `--install`, `--update`, and `--uninstall` commands that cleanly remove scheduled tasks/services, config, and local buffers.
- **Transport Security:** Outbound-only HTTPS (`verify_ssl=True` default; loopback `http://127.0.0.1` permitted only for local single-PC mode). One-time pairing code (`stk_*`) exchanged once for a revocable per-sensor API key (`sak_*`, stored hashed server-side).

### Windows 11 Permission Boundary (Least Privilege)
| Capability | Privilege Needed | Behavior if Unprivileged |
| :--- | :--- | :--- |
| CPU/RAM/Disk, network interfaces, gateway, Wi-Fi adapter info | Standard User | Runs natively via `psutil` / `netsh` / `Get-NetRoute` |
| Defender status, Firewall profiles, Windows Update, RDP/SMB1 registry | Standard User | Runs via PowerShell/WMI/Registry read-only |
| Installed software list & own-user listening ports | Standard User | Reads HKCU/HKLM Uninstall; elevated PIDs labeled `'requires administrator'` |
| ARP cache, consented subnet ping sweep, mDNS/SSDP, rate-limited port checks | Standard User | Runs within recorded CIDR allow-list only |
| **Security Event Log** (Security channel IDs 4624/4625/4672/4720/4732/1102) | **Administrator** *(or Event Log Readers)* | Reports capability `'requires administrator'`; skips silently-free |
| **BitLocker status** (`Get-BitLockerVolume` / `manage-bde`) | **Administrator** | Reports `'requires administrator'` |
| **SYSTEM/Service listening socket process names** | **Administrator** | Reports PID + `'requires administrator'` for process name |

---

## 5. Architecture Risk List

1. **Seed Data Contamination:** `seed.py` currently injects fake assets, devices, events, alerts, and incidents marked `is_simulated=False`. Must be quarantined/removed in Phase 1.
2. **Broken Frontend/Backend Contracts Hidden by Playwright Mocks:** `ExplainErrorModal`, `ai-helpdesk/feedback`, `network/integrations`, and `aws/fixtures/load-all-fixtures` fail against live FastAPI despite 15/15 mocked Playwright passes.
3. **Unauthenticated & Missing-RBAC Routes:** Public access to `/events/threat/indicators`, `/ip-intelligence/providers`, `/aws/iam-policy-template`, and missing role checks on comments/rule-tuning/AWS fixtures.
4. **Dual Migration & Dual Command Paths:** Mixing `create_all`/raw SQL with Alembic and `Sensor.pending_commands` with `SensorCommand` creates drift risk during schema changes.
5. **Trusted Proxy String Match:** `main.py` checks exact string membership in `TRUSTED_PROXIES` rather than CIDR subnet matching (`ipaddress`), risking IP spoofing behind reverse proxies.
6. **Unencrypted Integration Secrets & Plaintext Redaction Gaps:** `ai_analyst.py` skips `redaction.py`, and `AWSAccount.external_id` / `NetworkIntegration.config_json` lack encryption at rest.
