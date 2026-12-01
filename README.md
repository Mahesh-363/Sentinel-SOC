<div align="center">

<img src="frontend/public/branding/icon.svg" alt="Sentinel SOC Logo" width="84" height="84" />

# SENTINEL SOC

### *Your Security Operations. One Intelligent Platform.*

A multi-tenant, privacy-first Security Operations Center (SOC) platform unifying endpoint posture collection, consented LAN discovery, vulnerability assessment, threat intelligence, MITRE/Sigma detection, incident response, and advisory AI analysis.

[![Python](https://img.shields.io/badge/Python-3.11%2B-0A192F?style=for-the-badge&logo=python&logoColor=38BDF8)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-0A192F?style=for-the-badge&logo=fastapi&logoColor=38BDF8)](https://fastapi.tiangolo.com/)
[![Next.js](https://img.shields.io/badge/Next.js-15.5-0A192F?style=for-the-badge&logo=nextdotjs&logoColor=38BDF8)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-0A192F?style=for-the-badge&logo=typescript&logoColor=38BDF8)](https://www.typescriptlang.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%20%7C%20SQLite%203-0A192F?style=for-the-badge&logo=postgresql&logoColor=38BDF8)](https://www.postgresql.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-3.4-0A192F?style=for-the-badge&logo=tailwindcss&logoColor=38BDF8)](https://tailwindcss.com/)
[![Playwright](https://img.shields.io/badge/Playwright-1.65-0A192F?style=for-the-badge&logo=playwright&logoColor=38BDF8)](https://playwright.dev/)

[Quick Start](#-installation-and-quick-start) · [16 SOC Modules](#-soc-module-directory-m01m16) · [Architecture](#-architecture) · [Security](#-security-and-privacy) · [Status & Limitations](#-current-project-status-and-limitations) · [Documentation](#-documentation-directory)

</div>

---

## Product Overview

**Sentinel SOC** is engineered for defensive security teams, SOC analysts, cloud security engineers, and lab environments that need end-to-end visibility without mandatory paid SaaS dependencies. It runs natively with zero-configuration **SQLite 3** for local workstations and scales to **PostgreSQL 16 + Redis** via Docker Compose or free-tier cloud blueprints.

### Problems Addressed

- **Endpoint & Host Visibility:** Collects read-only **Windows 11** host security posture (Defender, Firewall, BitLocker status, Windows Update, Local Admins, RDP/NLA, SMBv1, listening ports, installed software) and security event logs via a user-controlled Python sensor; Linux supports incremental auth-log tailing and interface discovery (extended Linux & macOS posture collectors are currently stubs).
- **Asset & Network Discovery:** Combines MAC-first device deduplication, an offline `40,562`-prefix IEEE OUI database, `OBSERVED` vs. `INFERRED` CIDR topology, and dual-enforced RFC 1918 consented scanning.
- **Vulnerability & Threat Intelligence:** Caches CISA KEV, NVD 2.0, and OSV advisories with confidence classification (`CONFIRMED`, `PROBABLE`, `POSSIBLE_FALSE_POSITIVE`, `INSUFFICIENT_EVIDENCE`), alongside multi-type IOC normalization (`IPv4`, `IPv6`, `Domain`, `URL`, `Hash`).
- **Detection, Logs & Incident Response:** Provides full-text log search (SQLite FTS5 / PostgreSQL GIN), secret redaction at ingestion, MITRE ATT&CK rules, safe Sigma YAML import, alert lifecycle tracking, SHA-256 incident evidence verification, and human-approved response playbooks.
- **Cloud Security & Advisory AI:** Supports read-only AWS STS `AssumeRole` assessment and an evidence-grounded AI Copilot with secret/prompt-injection sanitization.

### Implemented Locally vs. External Integrations

| Capability | Local / Built-In Implementation | External / Staging Integration |
| :--- | :--- | :--- |
| **Database & Search** | SQLite 3 + FTS5 (zero-config default) | PostgreSQL 16 + GIN `to_tsvector` (Docker / Neon / Supabase) |
| **Queue & Rate Limiting** | In-memory fallback (`REDIS_ENABLED=false` default) | Redis 7 / Upstash `rediss://` for `OutboxJob` worker & shared rate limits |
| **AI Security Copilot** | Deterministic offline fallback (`AI_PROVIDER=fallback`, default) + local Markdown RAG (`rag.py`) | `GeminiFreeProvider` (`GEMINI_API_KEY`) & `LocalAIProvider` (Ollama) — *mocked HTTP tested; live LLM inference not tested* |
| **Cloud Security (AWS)** | Account ID / IAM Role ARN validation, read-only policy templates, & zero-cost fixtures | `boto3` STS `AssumeRole` (GuardDuty, Security Hub, S3, IAM) — *mocked STS/boto3 tested; live AWS verification pending* |
| **Threat Intelligence** | Local IOC store + live Feodo Tracker check (`HTTP 200`); URLhaus requires `ABUSECH_AUTH_KEY` | Optional free adapters (`ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `ALIENVAULT_OTX_KEY`, `SPAMHAUS_DQS_KEY`) — *mocked tests only; live keys unverified* |
| **Notifications** | In-app notification center + suppression windows | Optional TLS SMTP (`EMAIL_ENABLED=false` default) |

---

## SOC Module Directory (`M01`–`M16`)

### 1. Endpoint, Host Posture & Network Visibility

| ID | Module | Route | Implementation Summary |
| :---: | :--- | :--- | :--- |
| **M01** | **Sensor & Agent Management** | `/sensors` | Expiring pairing tokens, SHA-256 hashed `X-Sensor-Key` auth, unified `SensorCommand` queue, user-controlled Windows lifecycle (`--start`, `--stop`, `--status`, `--controller`), and immediate `403` revocation. |
| **M02** | **Windows Host Security Posture** | `/sensors` | Read-only Windows 11 host checks (Defender, Firewall, BitLocker, Windows Update, Local Admins, RDP/NLA, SMBv1, Listening Ports, Installed Software), filtered Event IDs, and normalized `Finding` lifecycle; Linux extended posture & macOS are stubbed. |
| **M03** | **Asset & Network Inventory** | `/network`, `/assets` | MAC-first deduplication, randomized-MAC vendor suppression, `40,562` offline IEEE OUI prefixes, `DeviceConnectionHistory`, `OBSERVED` vs. `INFERRED` CIDR topology, and gateway integration templates. |
| **M04** | **Internet & Network Scanner** | `/network` | Dual-enforced `ScanConsent` + RFC 1918-only (`/22` max `1,024` hosts) + rate cap (`1–25 hosts/s`), self-scan exclusion, Team Cymru ASN + RDAP context, and Wi-Fi/hotspot exposure card. |

### 2. Vulnerability & Threat Intelligence

| ID | Module | Route | Implementation Summary |
| :---: | :--- | :--- | :--- |
| **M05** | **Vulnerability Assessment** | `/vulnerabilities` | CISA KEV, NVD 2.0 paginated sync, and OSV package matching with ETag caching, KEV-first prioritization, `NEW`/`PERSISTING`/`FIXED`/`REOPENED` deltas, and advisory remediation steps. |
| **M06** | **Threat Intelligence** | `/ip-intel` | Multi-type IOC normalization (`IPv4`, `IPv6`, `Domain`, `URL`, `Hash`), `dedup_hash` upsert, `CONFIRMED_THREAT`/`SUSPICIOUS`/`UNCERTAIN`/`BENIGN` tiers, `ThreatIntelFeedRun` audit, live Feodo Tracker feed, and optional mocked-tested external adapters. |

### 3. Detection, Logs, Alerts & Incident Response

| ID | Module | Route | Implementation Summary |
| :---: | :--- | :--- | :--- |
| **M07** | **Detection & Correlation** | `/detections` | 13 native MITRE ATT&CK rules, safe `yaml.safe_load` Sigma YAML importer, `DetectionResult` deduplication, 5 multi-event correlation patterns, and M04/M05 finding bridges. |
| **M08** | **Log Management** | `/events` | Full-text search (SQLite FTS5 / PostgreSQL GIN), ingestion-time secret/credential redaction, 90-day retention with active-incident hold, and `OutboxJob` + Redis worker durability. |
| **M09** | **Alert Management** | `/notifications` | Structured alert triage, `AlertTransitionHistory`, suppression windows, in-app notification center, and optional TLS SMTP delivery via `OutboxJob` (`EMAIL_ENABLED=false` default). |
| **M10** | **Incident Management & Response** | `/incidents` | Case lifecycle, `IncidentEvidence` local SHA-256 verification (`var/evidence/`), and `ResponseExecution` playbooks with 24h expiry, single-use replay protection, and multi-admin self-approval guards. |

### 4. Cloud, AI, Analytics, Governance & Public Site

| ID | Module | Route | Implementation Summary |
| :---: | :--- | :--- | :--- |
| **M11** | **Cloud Security Monitoring** | `/aws-security` | Account ID & IAM Role ARN validation, least-privilege IAM policy templates, zero-cost fixtures, and `boto3` STS `AssumeRole` implementation (*verified with mocked `boto3`/STS; live AWS account verification pending*). |
| **M12** | **Sentinel AI Copilot** | `/ai-analyst`, `/ai-helpdesk` | Context sanitization (secret redaction + prompt-injection stripping), tenant/`is_demo` isolation, audit logs, local Markdown RAG helpdesk, and deterministic offline fallback (*mocked Gemini/Ollama tested; live LLM inference not tested*). |
| **M13** | **Analytics & Reporting** | `/reports` | SQL-aggregated analytics (`/reports/analytics`), RBAC-protected & audited vulnerability CSV export, and honest `"N/A"` zero-data handling. |
| **M14** | **Identity & Access** | `/login`, `/register`, `/admin` | Argon2/bcrypt password hashing, `UserSession` tracking/revocation, local canvas TOTP MFA QR + backup codes + step-replay lock, invite-only registration gate, and 5-tier RBAC. |
| **M15** | **Organization, Privacy & Settings** | `/admin` | Multi-tenant org isolation, `MultiFernet` encrypted secrets vault (`v2:<key_id>:<token>`), append-only `AuditLog`, retention & privacy export/purge, and isolated Demo Mode. |
| **M16** | **Public Site & Community** | `/`, `/demo`, `/privacy`, `/terms`, `/security` | Responsive public landing page, legal/trust pages, and isolated `GET`-only `/demo` workspace backed by `PUBLIC_DEMO_ENABLED` kill-switch (*public deployment pending*). |

---

## Screenshots & Visual Preview

> **Note:** Product UI screenshots are not yet committed to the repository. Placeholder slots below indicate the recommended captures to add under `docs/assets/screenshots/` before public release.

| View | Planned Path | Suggested Capture Scope |
| :--- | :--- | :--- |
| **Executive Dashboard** | `docs/assets/screenshots/dashboard.png` | KPI cards, 24h event trends, severity distribution, and dark/light theme toggle |
| **Network & Consented Scanner** | `docs/assets/screenshots/network-topology.png` | `OBSERVED` vs. `INFERRED` topology graph, OUI vendor badges, and `ScanConsentModal` |
| **Vulnerability Assessment** | `docs/assets/screenshots/vulnerabilities.png` | KEV-prioritized findings table, confidence badges, and `VulnerabilityDetailDrawer` |
| **Incidents & Response** | `docs/assets/screenshots/incidents.png` | Master-detail incident triage, SHA-256 evidence verification, and approval gate |
| **Public Read-Only Demo** | `docs/assets/screenshots/public-demo.png` | `/demo` workspace showing `PUBLIC DEMO MODE (READ-ONLY)` banner |

---

## Architecture

```mermaid
flowchart TB
    subgraph Endpoints["Monitored Endpoints & Local Sensor"]
        WinHost["Windows 11 Host (Primary)<br/>Linux Auth-Log Tail (Partial Stub)"]
        Sensor["Python Sensor<br/>(Win Posture, Event Logs, OUI, Safe RFC1918 Scanner)"]
        Buffer[("SQLite Local Buffer<br/>sentinel_sensor_buffer.db")]
        LocalCtrl["Localhost Controller<br/>127.0.0.1:7432 (HMAC-SHA256 Grant)"]
    end

    subgraph Frontend["Frontend Console (Next.js 15.5 App Router + React 18)"]
        UI["17 SOC Routes + /demo + Dark/Light Theme"]
        MW["Edge Middleware<br/>(Optional Staging Basic Auth)"]
        BFF["Server-Side BFF Proxy<br/>/api/v1/[...path] (Injects X-Staging-Access-Key)"]
    end

    subgraph Backend["FastAPI Core Engine (Python 3.11+)"]
        Gate["HTTP Middleware<br/>(Trusted Proxy CIDR Filter, Staging Gate, 2 MB Cap, Security Headers)"]
        Auth["JWT Sessions + TOTP MFA + 5-Tier RBAC + Tenant Isolation"]
        Engines["Detection (MITRE/Sigma) · Vuln Matcher · TI · Network · Incident/Response · AI Copilot"]
        Worker["OutboxJob Worker<br/>(backend/app/core/worker.py)"]
    end

    subgraph Data["Persistence & Evidence"]
        DB[("SQLite 3 + FTS5 (Dev/Lab)<br/>or PostgreSQL 16 + GIN FTS (Prod)")]
        Alembic["Alembic Migrations<br/>(14 Linear Revisions)"]
        Redis[("Optional Redis 7 / Upstash<br/>(Outbox & Rate Limits)")]
        Evidence[("Local Evidence Store<br/>var/evidence/ (SHA-256)")]
    end

    subgraph External["Optional / Pending External Services"]
        TI["CISA KEV · NVD 2.0 · OSV · Feodo Tracker<br/>(Optional TI Keys: Mocked / Unverified Live)"]
        AWS["AWS STS AssumeRole<br/>(Mocked Tested · Live AWS Pending)"]
        AI["Offline Deterministic Fallback (Default)<br/>(Optional Gemini / Ollama: Live Not Tested)"]
    end

    WinHost --> Sensor --> Buffer
    Sensor -->|"HTTPS + X-Sensor-Key"| Gate
    UI -->|"Same-Origin /api/v1/*"| BFF
    UI -.->|"Localhost Start/Stop"| LocalCtrl
    MW --> UI
    BFF -->|"HTTPS + X-Staging-Access-Key"| Gate
    Gate --> Auth --> Engines
    Engines --> DB
    Engines --> Evidence
    Alembic --> DB
    Engines --> Worker
    Worker <--> Redis
    Engines <--> TI
    Engines <--> AWS
    Engines <--> AI
```

### Layer Breakdown

1. **Endpoint Sensor (`sensor/sentinel_sensor/`):** Collects read-only host posture, filtered Windows Event Logs, ARP/interface discovery (`40,562` OUI prefixes), and consented RFC 1918 scans. Buffers offline telemetry in `sentinel_sensor_buffer.db` and exposes a strictly localhost controller (`127.0.0.1:7432`) requiring single-use HMAC-SHA256 grants.
2. **Frontend Console (`frontend/`):** Next.js `15.5.29` App Router UI with Tailwind CSS `3.4`, dark/light themes, `Ctrl+K` global search, optional Basic Auth middleware, and a server-side `/api/v1/[...path]` BFF proxy so staging tokens never ship in browser JavaScript.
3. **Backend API & Worker (`backend/app/`):** FastAPI (`0.110+`) with fail-closed production settings (`config.py`), `TRUSTED_PROXIES` CIDR filtering (`resolve_client_ip`), JWT + `UserSession` + TOTP MFA, tenant-scoped SQLAlchemy `2.0` queries, and a lightweight `OutboxJob` + Redis worker (`worker.py`) with in-memory fallback.
4. **Persistence & Migrations (`alembic/`):** Dialect-agnostic SQLAlchemy models supporting SQLite 3 (FTS5) locally and PostgreSQL 16 (GIN `to_tsvector`) in Docker/cloud, managed via 14 linear Alembic revisions (`a2b3c4d5e6f8` head).

---

## Technology Stack

| Layer | Technologies & Verified Versions |
| :--- | :--- |
| **Frontend** | Next.js `15.5.29` (App Router), React `18`, TypeScript `5`, Tailwind CSS `3.4.1`, Lucide React `1.73.0` |
| **Backend** | Python `3.11+`, FastAPI `0.110+`, Uvicorn `0.28+`, Pydantic `2.6+`, `pydantic-settings` `2.2+`, `httpx` `0.27+` |
| **Database & Migrations** | PostgreSQL `16` (`psycopg2-binary` `2.9.9+`), SQLite `3` (FTS5), SQLAlchemy `2.0.28+`, Alembic `1.13.1+` |
| **Background Processing** | Transactional `OutboxJob` queue + `redis` (`backend/app/core/worker.py`) with in-memory fallback |
| **Sensor & Telemetry** | Standalone Python sensor (`httpx`, `psutil` `5.9.8+`, `pyyaml` `6.0.1+`), Windows PowerShell/WMI/Event Log collectors, offline `oui.json.gz` |
| **Security & Auth** | `PyJWT` `2.8+`, `bcrypt` `4.1.2+`, `cryptography` `42.0+` (`MultiFernet`), TOTP MFA, `boto3` `1.34+` (optional AWS) |
| **Testing & Development** | `pytest` `8.1.1+` (observed `9.2.0`), Playwright `1.65.1`, ESLint (`next lint`), `tsc --noEmit`, Node `node:test` |
| **Deployment Configuration** | Docker & Docker Compose (`postgres:16-alpine`, `redis:7-alpine`), `render.yaml`, `frontend/vercel.json`, `.env.staging.example` |

---

## Security and Privacy

- **Authentication & Sessions:** Password hashing, `UserSession` persistence with revocation/expiry checks, login rate limiting, and mandatory first-login password rotation when bootstrapped with `INITIAL_ADMIN_PASSWORD`.
- **MFA & Backup Codes:** Local browser canvas TOTP QR generation (zero external QR requests), step-replay protection, rate-limited verification, `Cache-Control: no-store`, and one-time hashed backup codes.
- **RBAC & Tenant Isolation:** 5-tier role hierarchy (`Platform Administrator`, `Owner`, `Admin`, `Analyst`, `Viewer`) and strict `organization_id` membership checks (`get_current_org` never trusts unverified `X-Organization-Id` headers).
- **Sensor Enrollment & Lifecycle:** 48h single-use enrollment tokens, SHA-256 hashed `X-Sensor-Key` authentication, cross-tenant header rejection, and immediate `403` sensor termination upon revocation.
- **Network Scan Consent:** Dual-enforced active `ScanConsent`, RFC 1918-only targets (`/22` cap), bounded `1–25 hosts/s` rate limit, and same-host self-scan exclusion.
- **Public Demo Isolation:** `/api/v1/public-demo/*` is strictly `GET`-only, isolated to synthetic `is_demo=True` data (`sentinel-public-demo`), per-IP rate-limited, and gated by `PUBLIC_DEMO_ENABLED`.
- **Secret Handling, Audit & Backups:** Versioned `MultiFernet` (`v2:<key_id>:<token>`) secrets vault, ingestion-time log secret redaction, append-only `AuditLog`, and Fernet-encrypted PostgreSQL backup/restore scripts (`scripts/staging_db_backup.ps1`, `scripts/staging_db_restore.ps1`).

> **Important Security Notice:** Automated local tests and configuration checks verify code-level controls in a local environment; they do **not** constitute independent security certification or live production validation.

---

## Installation and Quick Start

For full setup instructions (including PostgreSQL, Docker Compose, and Windows sensor installation), see [INSTALLATION.md](INSTALLATION.md) and [docs/INSTALLATION.md](docs/INSTALLATION.md).

### Prerequisites

- **Python 3.11+**
- **Node.js 18+** (Node 20 LTS recommended)
- *(Optional)* **Docker & Docker Compose** (for PostgreSQL 16 + Redis 7)

### 1. Repository & Environment Setup

```powershell
# Clone repository and copy environment template
git clone https://github.com/Mahesh-363/Sentinel-SOC.git
cd Sentinel-SOC
Copy-Item .env.example .env   # Linux/macOS: cp .env.example .env
```

### 2. Backend & Database Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1  # Linux/macOS: source .venv/bin/activate
pip install -r backend/requirements.txt

# Apply Alembic migrations and start FastAPI
alembic upgrade head
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

Access the UI at `http://localhost:3000`, API health at `http://localhost:8000/health`, and Swagger docs (dev mode only) at `http://localhost:8000/docs`.

### 4. Docker Compose (PostgreSQL 16 + Redis 7 + Worker)

```bash
docker compose up -d --build
docker compose ps
```

### 5. Endpoint Sensor (Optional Local Telemetry)

```powershell
.\.venv\Scripts\python.exe sensor\install.py --status
.\.venv\Scripts\python.exe sensor\install.py --controller
```

### 6. Running Tests

```powershell
# Backend & sensor tests
.\.venv\Scripts\python.exe -m pytest -q

# Frontend unit, typecheck, lint, isolated build, and Playwright E2E
cd frontend
npm test
npx tsc --noEmit
npm run lint
npm run build:verify
npx playwright test
```

---

## Testing and Verification

The following **historical local verification results** were recorded on `2026-12-01` against the local Windows development environment and isolated test databases:

| Suite / Check | Command | Recorded Local Result |
| :--- | :--- | :--- |
| **Backend & Sensor Suite** | `pytest -q` | **170 passed**, 0 failed, 0 skipped |
| **Frontend Unit Tests** | `npm test` | **4 passed**, 0 failed |
| **TypeScript Check** | `npx tsc --noEmit` | **0 errors** |
| **ESLint** | `npm run lint` | **0 warnings, 0 errors** |
| **Production Build** | `npm run build:verify` | **31/31** routes built cleanly |
| **Playwright E2E** | `npx playwright test` | **29 passed**, 0 failed |

> **Scope Caveat:** These results reflect automated local verification (with mocked external cloud/AI/TI providers where noted) and do not represent independent penetration testing or live production certification.

---

## Current Project Status and Limitations

- **Implementation Status:** **Phases 0–10 (`M01`–`M16`)** and **Phases 11–12** (staging readiness, V2 UI, and read-only public demo) are implemented and verified locally. See [PROJECT_STATUS.md](PROJECT_STATUS.md) for the full phase ledger.
- **External Staging Pending:** Render, Vercel, Neon/Supabase, and Upstash resources are not yet provisioned or live-tested.
- **Render Proxy CIDR Pending:** `TRUSTED_PROXIES` defaults to fail-closed `127.0.0.1,::1` in `render.yaml` and `.env.staging.example` until `request.client.host` is verified on first staging boot.
- **External Integrations:** Live AWS accounts (`M11`) and live Gemini/Ollama providers (`M12`) are optional and not configured/verified against live external accounts in this repository.
- **Public Launch Gate:** Public demo deployment and external tester access have not yet been approved.

---

## Documentation Directory

| Document | Purpose |
| :--- | :--- |
| [README.md](README.md) | Project overview, module directory, architecture, and quick start |
| [INSTALLATION.md](INSTALLATION.md) | Concise local setup and quick-start guide |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Phase gate ledger (`M01`–`M16`) and verification history |
| [DECISIONS.md](DECISIONS.md) | Architecture and product decisions log (`DEC-01`–`DEC-24+`) |
| [RECOVERY.md](RECOVERY.md) | Key recovery, `.next` isolation, and operational runbooks |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Detailed system architecture and data flows |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Production/Docker deployment and reverse-proxy configuration |
| [docs/audits/](docs/audits/) | Historical security, privacy, E2E, and release-readiness audit reports |

---

## Contribution, License and Disclaimer

- **Contributions:** Issues and pull requests are welcome. Please keep changes scoped, avoid committing `.env` files or local databases, and run `pytest` plus frontend checks before submitting changes.
- **License:** No `LICENSE` file is currently present in this repository. All rights remain reserved by the repository owner unless a license is explicitly added.
- **Security & Responsible Use Disclaimer:** Sentinel SOC includes active LAN discovery and port-probing capabilities (`M04`). Use scanning and security assessment features **only** on systems and networks you own or have explicit written authorization to test.
