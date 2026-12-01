"""Regression tests for Phase 4 M05 finding accuracy remediation."""
from __future__ import annotations

import json
from datetime import datetime

from fastapi.testclient import TestClient

from backend.app.core.vuln_service import run_vulnerability_scan
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization
from backend.app.models.findings import HostPostureSnapshot
from backend.app.models.vulnerabilities import VulnerabilityFinding, VulnerabilityRecord


def test_m05_accuracy_branch_fixed_multiversion_os_disputed_and_kpi_filtering(client: TestClient, db_session):
    """Verify all 4 accuracy fixes: candidate KPI exclusion, branch-aware fixed_version, multi-version Python, and OS/DISPUTED checks."""
    now = datetime.utcnow()
    reg = client.post("/api/v1/auth/register", json={
        "email": "acc@example.com",
        "password": "StrongPass!12345",
        "full_name": "Acc Tester",
        "organization_name": "AccOrg",
    })
    assert reg.status_code == 200, reg.text
    token = reg.json()["access_token"]
    org = db_session.query(Organization).filter_by(name="AccOrg").first()

    demo_org = Organization(name="AccDemoOrg", slug="acc-demo-org", demo_mode_enabled=True)
    db_session.add(demo_org)
    db_session.flush()

    asset = Asset(organization_id=org.id, hostname="WIN11-ACC", os_family="Windows", is_demo=False)
    db_session.add(asset)
    db_session.flush()
    sensor = Sensor(organization_id=org.id, asset_id=asset.id, name="S-ACC", os_type="Windows", status="Online", is_demo=False)
    db_session.add(sensor)
    db_session.flush()

    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            installed_software_json=json.dumps([
                {"name": "Python 3.11.9 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.9"},
                {"name": "Python 3.14.3", "publisher": "Python Software Foundation", "version": "3.14-64"},
                {"name": "Redis on Windows", "publisher": "Poradowski.com", "version": "5.0.14.1"},
                {"name": "Windows Subsystem for Linux", "publisher": "Microsoft Corporation", "version": "3.0.5.0"},
            ]),
            listening_ports_json="[]",
            collected_at=now,
            is_demo=False,
        )
    )

    # 1. Multi-branch Python CVE (shared by 3.11.9 and 3.14.3)
    db_session.add(
        VulnerabilityRecord(
            vuln_id="CVE-2026-15308",
            cve_id="CVE-2026-15308",
            source_primary="NVD",
            sources_json="[]",
            title="Python HTMLParser CPU DoS",
            description="CPython HTMLParser DoS",
            cvss_score=7.5,
            severity="High",
            is_kev=False,
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "python", "product": "python", "versionEndExcluding": "3.10.21"},
                {"match_type": "cpe", "vendor": "python", "product": "python", "versionStartIncluding": "3.11.0", "versionEndExcluding": "3.11.16"},
                {"match_type": "cpe", "vendor": "python", "product": "python", "versionStartIncluding": "3.14.0", "versionEndExcluding": "3.14.7"},
            ]),
            fixed_versions_json=json.dumps(["3.10.21", "3.11.16", "3.14.7"]),
            advisory_urls_json=json.dumps(["https://nvd.nist.gov/vuln/detail/CVE-2026-15308"]),
            fetched_at=now,
        )
    )
    # 2. Unix-only Redis CVE (CVE-2023-45145)
    db_session.add(
        VulnerabilityRecord(
            vuln_id="CVE-2023-45145",
            cve_id="CVE-2023-45145",
            source_primary="NVD",
            sources_json="[]",
            title="Redis Unix socket permission race",
            description="Redis begins listening on a Unix socket before adjusting its permissions.",
            cvss_score=3.6,
            severity="Low",
            is_kev=False,
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "redis", "product": "redis", "versionStartIncluding": "2.6.0", "versionEndExcluding": "6.2.14"}
            ]),
            fixed_versions_json=json.dumps(["6.2.14"]),
            advisory_urls_json="[]",
            fetched_at=now,
        )
    )
    # 3. Disputed Redis CVE (CVE-2022-3647)
    db_session.add(
        VulnerabilityRecord(
            vuln_id="CVE-2022-3647",
            cve_id="CVE-2022-3647",
            source_primary="NVD",
            sources_json="[]",
            title="Redis sigsegvHandler",
            description="** DISPUTED ** A vulnerability was found in Redis up to 6.2.7.",
            cvss_score=3.1,
            severity="Low",
            is_kev=False,
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "redis", "product": "redis", "versionEndExcluding": "6.2.8"}
            ]),
            fixed_versions_json=json.dumps(["6.2.8"]),
            advisory_urls_json="[]",
            fetched_at=now,
        )
    )
    # 4. Unbounded CISA KEV keyword-partial noise (must NOT inflate open/KEV KPIs)
    db_session.add(
        VulnerabilityRecord(
            vuln_id="CVE-2025-99999",
            cve_id="CVE-2025-99999",
            source_primary="CISA_KEV",
            sources_json="[]",
            title="Microsoft Windows Kernel Elevation of Privilege",
            description="Microsoft Windows kernel EoP",
            cvss_score=9.8,
            severity="Critical",
            is_kev=True,
            affected_ranges_json=json.dumps([{"match_type": "kev_catalog", "vendor": "microsoft", "product": "windows"}]),
            fixed_versions_json="[]",
            advisory_urls_json="[]",
            fetched_at=now,
        )
    )
    db_session.commit()

    run = run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert run.total_findings == 2  # Only the 2 CONFIRMED Python 3.11 + 3.14 findings

    # Python 3.11.9 and 3.14.3 must be separate component_keys with branch-accurate fixed_version
    py_findings = (
        db_session.query(VulnerabilityFinding)
        .filter_by(asset_id=asset.id, cve_id="CVE-2026-15308")
        .order_by(VulnerabilityFinding.installed_version.asc())
        .all()
    )
    assert len(py_findings) == 2
    assert {f.component_key for f in py_findings} == {"python:python:3.11", "python:python:3.14"}
    f_311, f_314 = py_findings[0], py_findings[1]
    assert f_311.fixed_version == "3.11.16"
    assert f_314.fixed_version == "3.14.7"

    # Unix-only & DISPUTED Redis CVEs must be POSSIBLE_FALSE_POSITIVE / False Positive
    f_unix = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, cve_id="CVE-2023-45145").first()
    f_disp = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, cve_id="CVE-2022-3647").first()
    assert f_unix.match_classification == "POSSIBLE_FALSE_POSITIVE"
    assert f_unix.remediation_status == "False Positive"
    assert "Poradowski" in f_unix.affected_vendor
    assert "Poradowski.com" in json.loads(f_unix.evidence_json)["fork_notice"]
    assert f_disp.match_classification == "POSSIBLE_FALSE_POSITIVE"
    assert f_disp.remediation_status == "False Positive"

    # API overview & findings must exclude low-confidence KEV candidates from actionable totals
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org.id}

    ov = client.get("/api/v1/vulnerabilities/overview", headers=headers).json()
    assert ov["total_open_findings"] == 2
    assert ov["kev_count"] == 0
    assert ov["critical_count"] == 0
    assert ov["high_count"] == 2
    assert ov["confirmed_count"] == 2
    assert ov["possible_fp_count"] >= 3  # Unix + Disputed + KEV keyword_partial

    fl_default = client.get("/api/v1/vulnerabilities/findings", headers=headers).json()
    assert len(fl_default) == 2
    fl_with_cand = client.get("/api/v1/vulnerabilities/findings?include_candidates=true", headers=headers).json()
    assert len(fl_with_cand) >= 5

    prof = client.get(f"/api/v1/vulnerabilities/assets/{asset.id}", headers=headers).json()
    assert prof["active_findings_count"] == 2
    assert len(prof["findings"]) == 2
    assert prof["candidates_count"] >= 3
    assert len(prof["candidates"]) >= 3
    assert prof["historical_fixed_count"] == 0

    # Demo org remains isolated
    assert db_session.query(VulnerabilityFinding).filter_by(organization_id=demo_org.id).count() == 0
