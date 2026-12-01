# Sentinel SOC — Phase 4 (`M05`) Vulnerability Assessment API

All endpoints require authentication (`Authorization: Bearer <token>`) and active tenant context (`X-Organization-Id`). All queries are isolated by `organization_id` and `is_demo` (`Organization.demo_mode_enabled`).

## Endpoints

| Method | Path | Role Required | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vulnerabilities/overview` | Any org member | KPI counts, CVSS disclaimer, feed freshness summary, and latest `VulnerabilityScanRun`. |
| `GET` | `/api/v1/vulnerabilities/findings` | Any org member | Filterable prioritized list (`asset_id`, `severity`, `is_kev`, `match_classification`, `remediation_status`, `finding_type`, `include_fixed`, `q`). |
| `GET` | `/api/v1/vulnerabilities/findings/{finding_id}` | Any org member | Detailed evidence, advisory-only remediation steps, disruptive warnings, and lifecycle history. |
| `PATCH` | `/api/v1/vulnerabilities/findings/{finding_id}` | `Owner`, `Admin`, `Analyst` | Update `remediation_status` (`Open`, `In Progress`, `Mitigated`, `Fixed`, `Accepted Risk`, `False Positive`) and `remediation_notes`. |
| `GET` | `/api/v1/vulnerabilities/assets/{asset_id}` | Any org member | Asset normalized `InstalledSoftwareItem` inventory, conservative `outdated_status`, and asset findings. |
| `GET` | `/api/v1/vulnerabilities/scans` | Any org member | Recent `VulnerabilityScanRun` history with `new_findings_count`, `persisting_findings_count`, and `fixed_findings_count`. |
| `POST` | `/api/v1/vulnerabilities/scans` | `Owner`, `Admin`, `Analyst` | Trigger `ONLINE_AND_CACHE` or `OFFLINE_CACHE_ONLY` assessment across all org assets or a single `asset_id`. |
| `POST` | `/api/v1/vulnerabilities/scans/{scan_id}/cancel` | `Owner`, `Admin`, `Analyst` | Cancel a `QUEUED` or `RUNNING` assessment. |
| `GET` | `/api/v1/vulnerabilities/sources` | Any org member | Global cache status for `CISA_KEV`, `NVD`, and `OSV`. |
| `POST` | `/api/v1/vulnerabilities/sources/sync` | `Owner`, `Admin`, `Analyst` | Refresh CISA KEV and sanitized CPE/package queries for installed software. |
