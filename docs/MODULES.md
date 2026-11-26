# SENTINEL SOC V2 — Consolidated Module Checklist (Source of Truth)

This document replaces the legacy 24-module list as the single source of truth for **SENTINEL SOC V2** (16 modules across 8 categories, plus platform requirements and settled defaults).

---

## Category 1: Sensors and Host Security

### M01. Sensor and Agent Management (NEW)
- Windows 11 sensor enrollment with a one-time pairing code
- Sensor health, version, last-seen, update and revocation
- Per-sensor permissions and scan scope
- Designed so Linux and macOS sensors can be added later

### M02. Windows Host Security Posture (NEW)
- Defender status, firewall status, BitLocker, Windows Update state
- Open listening ports and owning processes
- Installed software inventory
- Windows Event Log collection (security-relevant events only)
- Insecure configuration checks

---

## Category 2: Network and Asset Intelligence

### M03. Asset and Network Inventory (merges original 04, 05, 06, 07)
- Device discovery: phones, laptops, desktops, printers, TVs, IoT
- IP, MAC, manufacturer (OUI) identification
- Gateway identification, topology, network connection analysis
- Online/offline status and connection history
- New and unknown device detection with alerts
- Trusted device list

### M04. Internet and Network Scanner (merges original 01, 02)
- Public IP detection, ISP and approximate geolocation, IP reputation
- Wi-Fi and hotspot discovery for networks the user is connected to
- Authorized network scanning with consent, scope allow-list and rate limits
- Security risk assessment of findings

### M05. Vulnerability Assessment (original 03)
- Software inventory matched to known vulnerabilities (CVE, KEV, OSV)
- Outdated software identification
- Insecure configuration findings from M02 and M04
- Prioritized recommendations

---

## Category 3: Threat Intelligence and Detection

### M06. Threat Intelligence (merges original 08, 09)
- Free, terms-compliant feeds (CISA KEV, OSV, NVD, abuse.ch, AlienVault OTX)
- IP and domain investigation, reputation, threat classification
- Indicator collection, scheduled updates, source attribution on every result

### M07. Detection and Correlation Engine (merges original 10, 11)
- Detection rules in Sigma format with MITRE ATT&CK mapping
- Correlation of multiple events into related findings
- Suspicious behavior analysis and risk scoring
- Threat prioritization

---

## Category 4: Security Operations Center

### M08. Log Management (original 12)
- Collection, storage, search, analysis
- Retention policy, size limits, export and deletion

### M09. Alert Management (original 13)
- Real-time alerts, prioritization, status workflow
- Deduplication and suppression rules
- Notification routing (see platform requirements)

### M10. Incident Management and Response (merges original 14, 15)
- Incident creation from alerts, assignment, tracking, history
- Response playbooks, remediation instructions, resolution tracking
- Recovery recommendations

---

## Category 5: Cloud Security

### M11. Cloud Security Monitoring (merges original 16, 17, 18)
- Read-only connectors, built in this order: AWS first, then Azure, then Google Cloud
- Resource inventory, IAM checks, audit log monitoring (CloudTrail, Activity Log, Cloud Audit Logs)
- Security configuration assessment
- Credentials stored encrypted; least-privilege read-only roles documented

---

## Category 6: Artificial Intelligence

### M12. Sentinel AI Copilot (merges original 19, 20, 21)
- Natural language chat over the user's real findings
- Alert investigation, event correlation help, investigation summaries
- Step-by-step remediation guidance
- Guardrails: answers only from stored data, cites finding IDs, says no data when none exists

---

## Category 7: Analytics and Reporting

### M13. Analytics and Reporting (merges original 22, 23)
- Security posture dashboard, device statistics, threat trends, risk score
- Scan and incident history, posture comparisons over time
- Downloadable PDF reports

---

## Category 8: Platform Administration

### M14. Identity and Access (split from original 24)
- Authentication, MFA, sessions
- Role-based access control

### M15. Organization, Privacy and Settings (split from original 24)
- Individual and organization accounts, members
- Audit trails, integration management
- Privacy settings, encryption, data export and deletion, demo mode

### M16. Public Site and Community (from original 27, 32, 33, 34)
- Security Awareness Center, SEO for public pages only
- Voluntary UPI contribution page (Buy Me a Biryani)
- Privacy-respecting traffic analytics (self-hosted)

---

## Platform Requirements (Cross-Cutting)
- Advanced UI/UX and mobile responsive design
- Email notifications, plus Telegram bot as the free chat channel (WhatsApp only if a compliant free method is verified)
- Privacy and data encryption (in transit and at rest for secrets)
- Core features free, with the funding model documented
