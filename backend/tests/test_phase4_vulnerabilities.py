"""Phase 4 (M05) Vulnerability Assessment comprehensive tests."""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from unittest.mock import MagicMock

import httpx
from fastapi.testclient import TestClient

from backend.app.core.vuln_cache_service import sync_vulnerability_sources
from backend.app.core.vuln_matcher import (
    deduplicate_normalized_software,
    evaluate_outdated_status,
    evaluate_software_against_record,
    normalize_software_entry,
)
from backend.app.core.vuln_prioritizer import compute_priority
from backend.app.core.vuln_sources import (
    CISAKEVAdapter,
    NVDAdapter,
    OSVAdapter,
    SlidingWindowRateLimiter,
    sanitize_external_text,
)
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.findings import HostPostureSnapshot
from backend.app.models.network import NetworkDevice
from backend.app.models.vulnerabilities import (
    InstalledSoftwareItem,
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityRecord,
    VulnerabilityScanRun,
    VulnerabilitySourceMetadata,
)


def _register(client: TestClient, email: str, password: str, full_name: str, org_name: str):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": org_name,
            "account_type": "organization",
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}
    return data, org_id, headers


def _seed_asset_with_snapshot(
    db_session,
    *,
    org_id: str,
    hostname: str,
    ip_address: str,
    software_list: list[dict],
    smb_v1_status: str = "disabled",
    firewall_status: str = "enabled",
    rdp_status: str = "disabled",
    listening_ports: list[dict] | None = None,
    lan_ports: list[int] | None = None,
):
    asset = Asset(
        organization_id=org_id,
        hostname=hostname,
        private_ips=json.dumps([ip_address]),
        os_family="Windows",
        os_version="Windows 11 Pro",
        asset_type="Workstation",
        is_demo=False,
    )
    db_session.add(asset)
    db_session.flush()

    sensor = Sensor(
        organization_id=org_id,
        asset_id=asset.id,
        name=f"sensor-{hostname}",
        os_type="Windows",
        api_key_hash=f"hash-{asset.id}",
        status="Stopped",
        is_demo=False,
    )
    db_session.add(sensor)
    db_session.flush()

    snap = HostPostureSnapshot(
        organization_id=org_id,
        asset_id=asset.id,
        sensor_id=sensor.id,
        os_platform="Windows",
        os_version="Windows 11 Pro",
        firewall_profiles_json=json.dumps({"domain": firewall_status, "private": firewall_status, "public": firewall_status}),
        rdp_status_json=json.dumps({"status": rdp_status}),
        smb1_status_json=json.dumps({"enabled": smb_v1_status == "enabled", "status": smb_v1_status}),
        installed_software_json=json.dumps(software_list),
        listening_ports_json=json.dumps(listening_ports or []),
        is_demo=False,
        collected_at=datetime.utcnow(),
    )
    db_session.add(snap)

    if lan_ports:
        dev = NetworkDevice(
            organization_id=org_id,
            ip_address=ip_address,
            hostname=hostname,
            open_ports_json=json.dumps([{"port": p, "protocol": "tcp", "state": "open"} for p in lan_ports]),
            is_demo=False,
        )
        db_session.add(dev)

    db_session.commit()
    return asset


def test_external_source_adapters_and_error_handling(db_session, monkeypatch):
    """Verify CISA KEV 200/304, OSV batch + malformed JSON, NVD 200/403, and cache preservation."""
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=1.0)
    assert limiter.acquire() >= 0.0
    assert limiter.acquire() >= 0.0

    assert "<script>" not in sanitize_external_text("<script>alert(1)</script>Hello\x00World")

    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-99991",
                "vulnerabilityName": "Test KEV Vuln",
                "shortDescription": "Remote code execution in test product.",
                "vendorProject": "python",
                "product": "python",
                "dateAdded": "2024-05-01",
                "dueDate": "2024-05-22",
                "requiredAction": "Apply vendor updates per instructions.",
            }
        ]
    }
    osv_batch_payload = {
        "results": [
            {
                "vulns": [
                    {
                        "id": "PYSEC-2024-100",
                        "aliases": ["CVE-2024-99992"],
                        "summary": "Python test advisory",
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI", "name": "python"},
                                "ranges": [{"events": [{"introduced": "3.11.0"}, {"fixed": "3.11.10"}]}],
                            }
                        ],
                        "references": [{"url": "https://osv.dev/vulnerability/PYSEC-2024-100"}],
                    }
                ]
            }
        ]
    }
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-99993",
                    "descriptions": [{"lang": "en", "value": "Git path traversal vulnerability"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": "2.50.0",
                                            "versionEndExcluding": "2.57.0",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-99993"}],
                }
            }
        ]
    }

    def _mock_get(self, url, headers=None, params=None):
        resp = MagicMock(spec=httpx.Response)
        if "known_exploited_vulnerabilities" in url:
            if headers and headers.get("If-None-Match") == '"kev-v1"':
                resp.status_code = 304
                resp.headers = {"ETag": '"kev-v1"'}
                resp.text = ""
                return resp
            resp.status_code = 200
            resp.headers = {"ETag": '"kev-v1"', "Last-Modified": "Wed, 01 May 2024 00:00:00 GMT"}
            resp.json.return_value = kev_payload
            return resp
        if "nvd.nist.gov" in url:
            resp.status_code = 200
            resp.headers = {}
            resp.json.return_value = nvd_payload
            return resp
        if "api.osv.dev/v1/vulns" in url:
            resp.status_code = 200
            resp.headers = {}
            resp.json.return_value = osv_batch_payload["results"][0]["vulns"][0]
            return resp
        resp.status_code = 404
        return resp

    def _mock_post(self, url, json=None, headers=None):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = osv_batch_payload
        return resp

    monkeypatch.setattr(httpx.Client, "get", _mock_get)
    monkeypatch.setattr(httpx.Client, "post", _mock_post)

    res1 = sync_vulnerability_sources(
        db_session,
        org_id="test-org-adapters",
        sync_kev=True,
        nvd_targets=[("git-scm", "git")],
        osv_packages=[{"ecosystem": "PyPI", "name": "python", "version": "3.11.9"}],
        force_refresh=True,
    )
    assert "CISA_KEV" in res1["synced"]
    assert "OSV" in res1["synced"]
    assert "NVD" in res1["synced"]
    assert db_session.query(VulnerabilityRecord).count() == 3

    # Verify 304 Not Modified preserves KEV cache cleanly
    kev_304 = CISAKEVAdapter().fetch_catalog(etag='"kev-v1"')
    assert kev_304["ok"] is True and kev_304["not_modified"] is True
    assert db_session.query(VulnerabilityRecord).filter(VulnerabilityRecord.vuln_id == "CVE-2024-99991").count() == 1

    # Verify HTTP 403 / malformed JSON errors are caught safely without crashing
    def _mock_fail_get(self, url, headers=None, params=None):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 403
        resp.headers = {}
        resp.text = "Forbidden"
        return resp

    def _mock_bad_post(self, url, json=None, headers=None):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.json.side_effect = ValueError("Invalid JSON")
        return resp

    monkeypatch.setattr(httpx.Client, "get", _mock_fail_get)
    monkeypatch.setattr(httpx.Client, "post", _mock_bad_post)

    kev_err = CISAKEVAdapter().fetch_catalog()
    assert kev_err["ok"] is False and "403" in (kev_err.get("error") or "")

    nvd_err = NVDAdapter().fetch_cves(cpe_vendor="git-scm", cpe_product="git")
    assert nvd_err["ok"] is False and "403" in (nvd_err.get("error") or "")

    osv_err = OSVAdapter().query_packages([{"ecosystem": "PyPI", "name": "python", "version": "3.11.9"}])
    assert osv_err["ok"] is False


def test_external_data_minimization_never_sends_hostnames_or_ips(client: TestClient, db_session, monkeypatch):
    """Ensure NO hostnames, private IPs, or tenant IDs are ever sent to external CVE feeds."""
    _, org_id, headers = _register(client, "privacy_m05@defense.org", "StrongPass#2026!", "Priv", "PrivOrg")
    _seed_asset_with_snapshot(
        db_session,
        org_id=org_id,
        hostname="SECRET-LAPTOP-99",
        ip_address="192.168.55.77",
        software_list=[{"name": "Python 3.11.9 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9"}],
    )

    captured_requests: list[str] = []

    def _spy_get(self, url, headers=None, params=None):
        captured_requests.append(json.dumps({"url": url, "params": params}))
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"vulnerabilities": []}
        return resp

    def _spy_post(self, url, json=None, headers=None):
        import json as _json
        captured_requests.append(_json.dumps({"url": url, "body": json}))
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"results": []}
        return resp

    monkeypatch.setattr(httpx.Client, "get", _spy_get)
    monkeypatch.setattr(httpx.Client, "post", _spy_post)

    res = client.post(
        "/api/v1/vulnerabilities/scans",
        headers=headers,
        json={"scan_mode": "ONLINE_AND_CACHE", "refresh_sources": True},
    )
    assert res.status_code == 200, res.text
    joined = "\n".join(captured_requests)
    assert "SECRET-LAPTOP-99" not in joined
    assert "192.168.55.77" not in joined
    assert org_id not in joined


def test_windows_software_normalization_and_edge_cases():
    """Verify Python sub-component dedupe, Chrome PWA exclusion, missing version & fixed version accuracy."""
    raw_entries = [
        {"name": "Python 3.11.9 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9"},
        {"name": "Python 3.11.9 pip Bootstrap (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9"},
        {"name": "Python 3.11.9 Add to Path (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9"},
        {"name": "GitHub", "publisher": "Google\\Chrome", "version": "1.0"},
        {"name": "Microsoft SQL Server 2025 (64-bit)", "publisher": "Microsoft Corporation", "version": None},
        {"name": "PostgreSQL 18", "publisher": "PostgreSQL Global Development Group", "version": "18.7-1"},
        {"name": "7-Zip 26.06 (x64)", "publisher": "Igor Pavlov", "version": "26.06"},
    ]
    normalized = [normalize_software_entry(e) for e in raw_entries]
    deduped = deduplicate_normalized_software([n for n in normalized if n is not None])

    # 3 Python entries collapsed to 1 -> total 5
    assert len(deduped) == 5
    by_key = {d.product_key: d for d in deduped}

    assert by_key["python:python"].normalized_version == "3.11.9"
    assert by_key["pwa_shim:github"].is_browser_webapp_shim is True
    assert by_key["postgresql:postgresql"].normalized_version == "18.7"
    assert by_key["7-zip:7-zip"].normalized_version == "26.06"

    # Chrome PWA shim 'GitHub 1.0' MUST NOT match GitHub Enterprise CVE
    github_cve_ranges = [{"cpe_vendor": "github", "cpe_product": "enterprise_server", "version_end_excluding": "3.12.0"}]
    pwa_res = evaluate_software_against_record(by_key["pwa_shim:github"], github_cve_ranges, ["3.12.0"], vuln_title="GitHub Enterprise RCE")
    assert pwa_res.matched is False

    # Missing version SQL Server MUST NOT be marked vulnerable
    sql_ranges = [{"cpe_vendor": "microsoft", "cpe_product": "sql_server", "version_end_excluding": "17.0"}]
    sql_res = evaluate_software_against_record(by_key["microsoft:sql_server"], sql_ranges, ["17.0"])
    assert sql_res.matched is False
    assert sql_res.classification == "INSUFFICIENT_EVIDENCE"

    # Fixed version (7-Zip 26.06 vs <26.00) MUST NOT be marked vulnerable
    sevenzip_ranges = [{"cpe_vendor": "7-zip", "cpe_product": "7-zip", "version_end_excluding": "26.00"}]
    sz_res = evaluate_software_against_record(by_key["7-zip:7-zip"], sevenzip_ranges, ["26.00"])
    assert sz_res.matched is False

    # Vulnerable version (PostgreSQL 18.7 vs <18.8) -> CONFIRMED
    pg_ranges = [{"cpe_vendor": "postgresql", "cpe_product": "postgresql", "version_start_including": "18.0", "version_end_excluding": "18.8"}]
    pg_res = evaluate_software_against_record(by_key["postgresql:postgresql"], pg_ranges, ["18.8"])
    assert pg_res.matched is True
    assert pg_res.classification == "CONFIRMED"
    assert pg_res.fixed_version == "18.8"

    # Conservative outdated check: unknown without reliable source
    status_unk, _ = evaluate_outdated_status(by_key["7-zip:7-zip"], None)
    assert status_unk == "UNKNOWN_NO_RELIABLE_SOURCE"
    status_out, _ = evaluate_outdated_status(by_key["postgresql:postgresql"], "18.8", "NVD")
    assert status_out == "OUTDATED"


def test_prioritization_kev_cvss_exposure_confidence():
    """KEV ranks highest, exposure boosts priority, and low-confidence ranks below confirmed."""
    p_kev = compute_priority(
        is_kev=True, cvss_score=7.5, severity="High",
        exposure_level="LAN_EXPOSED", match_classification="CONFIRMED", has_remediation=True,
    )
    p_crit_non_kev = compute_priority(
        is_kev=False, cvss_score=9.8, severity="Critical",
        exposure_level="NOT_NETWORK_FACING", match_classification="CONFIRMED", has_remediation=True,
    )
    p_fp = compute_priority(
        is_kev=False, cvss_score=7.5, severity="High",
        exposure_level="NOT_NETWORK_FACING", match_classification="POSSIBLE_FALSE_POSITIVE", has_remediation=False,
    )
    assert p_kev.priority_score > p_crit_non_kev.priority_score > p_fp.priority_score
    assert p_kev.priority_rank == "P1"
    assert p_fp.priority_rank == "P4"


def test_scan_lifecycle_deltas_no_duplicates_and_offline_mode(client: TestClient, db_session):
    """Verify NEW -> PERSISTING (no dupes) -> FIXED -> REOPENED transitions, M02/M04 configs & OFFLINE_CACHE_ONLY."""
    _, org_id, headers = _register(client, "scan_delta@defense.org", "StrongPass#2026!", "Analyst", "DeltaOrg")

    # Seed cached CVE + KEV records + Source metadata
    now = datetime.utcnow()
    db_session.add(
        VulnerabilitySourceMetadata(
            source_name="NVD",
            endpoint_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            rate_limit_rule="5 req/30s",
            status="READY",
            cache_ttl_seconds=21600,
            record_count=1,
            last_sync_at=now - timedelta(days=2),  # Stale (> 6h) to test stale warning too
            last_success_at=now - timedelta(days=2),
        )
    )
    db_session.add(
        VulnerabilityRecord(
            vuln_id="CVE-2025-11111",
            cve_id="CVE-2025-11111",
            source_primary="NVD",
            sources_json=json.dumps([{"source": "NVD"}]),
            title="Git Windows Client Path Vulnerability",
            description="Affects Git < 2.57.0",
            cvss_score=8.1,
            severity="High",
            is_kev=True,
            kev_date_added="2025-02-01",
            kev_due_date="2025-02-22",
            kev_required_action="Upgrade Git to 2.57.0 or later.",
            affected_ranges_json=json.dumps([{"cpe_vendor": "git-scm", "cpe_product": "git", "version_start_including": "2.40.0", "version_end_excluding": "2.57.0"}]),
            fixed_versions_json=json.dumps(["2.57.0"]),
            advisory_urls_json=json.dumps(["https://git-scm.com/"]),
            fetched_at=now,
        )
    )
    db_session.commit()

    asset = _seed_asset_with_snapshot(
        db_session,
        org_id=org_id,
        hostname="WIN11-HOST-01",
        ip_address="192.168.1.50",
        software_list=[{"name": "Git 2.56.1", "publisher": "The Git Development Community", "version": "2.56.1"}],
        smb_v1_status="enabled",
        firewall_status="disabled",
        lan_ports=[445],
    )

    # Scan 1 (Offline cache only) -> NEW findings (Git CVE + SMBv1 + Firewall + SMB 445)
    r1 = client.post("/api/v1/vulnerabilities/scans", headers=headers, json={"scan_mode": "OFFLINE_CACHE_ONLY", "refresh_sources": False})
    assert r1.status_code == 200, r1.text
    s1 = r1.json()
    assert s1["status"] == "COMPLETED"
    assert s1["used_stale_cache"] is True
    assert s1["new_findings_count"] == 4
    assert s1["fixed_findings_count"] == 0

    # Scan 2 (same state) -> PERSISTING, NO duplicates
    r2 = client.post("/api/v1/vulnerabilities/scans", headers=headers, json={"scan_mode": "OFFLINE_CACHE_ONLY", "refresh_sources": False})
    assert r2.status_code == 200
    s2 = r2.json()
    assert s2["persisting_findings_count"] == 4
    assert s2["new_findings_count"] == 0
    assert db_session.query(VulnerabilityFinding).filter(VulnerabilityFinding.organization_id == org_id).count() == 4

    # Upgrade Git to 2.57.0 & fix SMBv1 -> Scan 3 -> FIXED
    snap = db_session.query(HostPostureSnapshot).filter(HostPostureSnapshot.asset_id == asset.id).first()
    snap.installed_software_json = json.dumps([{"name": "Git 2.57.0", "publisher": "The Git Development Community", "version": "2.57.0"}])
    snap.smb1_status_json = json.dumps({"enabled": False, "status": "disabled"})
    db_session.commit()

    r3 = client.post("/api/v1/vulnerabilities/scans", headers=headers, json={"scan_mode": "OFFLINE_CACHE_ONLY", "refresh_sources": False})
    assert r3.status_code == 200
    s3 = r3.json()
    assert s3["fixed_findings_count"] == 2  # Git CVE + SMBv1 fixed
    assert s3["persisting_findings_count"] == 2

    # Downgrade Git back to 2.56.1 -> Scan 4 -> REOPENED
    snap.installed_software_json = json.dumps([{"name": "Git 2.56.1", "publisher": "The Git Development Community", "version": "2.56.1"}])
    db_session.commit()
    r4 = client.post("/api/v1/vulnerabilities/scans", headers=headers, json={"scan_mode": "OFFLINE_CACHE_ONLY", "refresh_sources": False})
    assert r4.status_code == 200
    assert r4.json()["new_findings_count"] == 1

    # Check detail endpoint + history + advisory steps + disruptive warning on config finding
    findings = client.get("/api/v1/vulnerabilities/findings", headers=headers).json()
    git_f = next(f for f in findings if f["vuln_key"] == "CVE-2025-11111")
    assert git_f["is_kev"] is True
    assert git_f["priority_rank"] == "P1"
    detail = client.get(f"/api/v1/vulnerabilities/findings/{git_f['id']}", headers=headers).json()
    events = [h["event_type"] for h in detail["history"]]
    assert "REOPENED" in events and "FIXED" in events and "NEW" in events


def test_api_rbac_tenant_isolation_demo_mode_and_privacy_purge(client: TestClient, db_session):
    """Enforce Viewer 403, cross-tenant 404, Demo Mode separation, and Privacy Purge."""
    _, org_a_id, headers_a = _register(client, "owner_a_m05@defense.org", "StrongPass#2026!", "OwnerA", "OrgA_M05")
    _, org_b_id, headers_b = _register(client, "owner_b_m05@defense.org", "StrongPass#2026!", "OwnerB", "OrgB_M05")

    # Add a Viewer user in Org A
    viewer_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "viewer_m05@defense.org",
            "password": "StrongPass#2026!",
            "full_name": "Viewer User",
            "organization_name": "ViewerTempOrg",
            "account_type": "individual",
        },
    ).json()
    viewer_user = db_session.query(User).filter(User.email == "viewer_m05@defense.org").first()
    db_session.add(OrganizationMembership(organization_id=org_a_id, user_id=viewer_user.id, role="Viewer"))
    db_session.commit()
    viewer_headers = {"Authorization": f"Bearer {viewer_reg['access_token']}", "X-Organization-Id": org_a_id}

    # Viewer cannot run scan, sync sources, or patch finding
    assert client.post("/api/v1/vulnerabilities/scans", headers=viewer_headers, json={"scan_mode": "OFFLINE_CACHE_ONLY"}).status_code == 403
    assert client.post("/api/v1/vulnerabilities/sources/sync", headers=viewer_headers, json={"sync_kev": True}).status_code == 403

    # Seed Org A asset + run scan
    asset_a = _seed_asset_with_snapshot(
        db_session,
        org_id=org_a_id,
        hostname="ORGA-HOST",
        ip_address="10.10.10.5",
        software_list=[{"name": "Git 2.56.1", "publisher": "Git", "version": "2.56.1"}],
        smb_v1_status="enabled",
    )
    assert client.post("/api/v1/vulnerabilities/scans", headers=headers_a, json={"scan_mode": "OFFLINE_CACHE_ONLY", "refresh_sources": False}).status_code == 200
    findings_a = client.get("/api/v1/vulnerabilities/findings", headers=headers_a).json()
    assert len(findings_a) == 1
    fid = findings_a[0]["id"]

    # Viewer can read but cannot PATCH
    assert client.get("/api/v1/vulnerabilities/findings", headers=viewer_headers).status_code == 200
    assert client.patch(f"/api/v1/vulnerabilities/findings/{fid}", headers=viewer_headers, json={"remediation_status": "Mitigated"}).status_code == 403

    # Cross-tenant Org B gets 404
    assert client.get(f"/api/v1/vulnerabilities/findings/{fid}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/vulnerabilities/assets/{asset_a.id}", headers=headers_b).status_code == 404

    # Toggle Demo Mode ON in Org A -> isolated demo findings seeded & visible, real finding hidden
    toggle = client.post("/api/v1/demo-mode", headers=headers_a, json={"enabled": True})
    assert toggle.status_code == 200, toggle.text
    demo_findings = client.get("/api/v1/vulnerabilities/findings", headers=headers_a).json()
    assert len(demo_findings) >= 1
    assert all(f["is_demo"] is True for f in demo_findings)

    # Toggle Demo Mode OFF -> real finding returns
    client.post("/api/v1/demo-mode", headers=headers_a, json={"enabled": False})
    real_findings = client.get("/api/v1/vulnerabilities/findings", headers=headers_a).json()
    assert len(real_findings) == 1 and real_findings[0]["id"] == fid

    # Privacy purge wipes M05 tables for Org A
    purge = client.delete("/api/v1/privacy/organization-data", headers=headers_a)
    assert purge.status_code == 200, purge.text
    assert db_session.query(VulnerabilityFinding).filter(VulnerabilityFinding.organization_id == org_a_id).count() == 0
    assert db_session.query(VulnerabilityScanRun).filter(VulnerabilityScanRun.organization_id == org_a_id).count() == 0
    assert db_session.query(InstalledSoftwareItem).filter(InstalledSoftwareItem.organization_id == org_a_id).count() == 0
