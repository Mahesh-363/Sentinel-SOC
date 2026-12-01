"""Phase 4 M05 Controlled CVE Validation Lab using an isolated temporary SQLite database.

All test data is explicitly synthetic and isolated from sentinel.db and real tenants.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.vuln_matcher import evaluate_software_against_record, normalize_software_entry
from backend.app.core.vuln_service import run_vulnerability_scan
from backend.app.database import Base
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization
from backend.app.models.findings import HostPostureSnapshot
from backend.app.models.vulnerabilities import (
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityRecord,
)


@pytest.fixture()
def lab_db(tmp_path: Path):
    """Create a dedicated, isolated temporary SQLite database for the CVE validation lab."""
    db_file = tmp_path / "synthetic_cve_lab.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = Session()
    try:
        yield session, db_file
    finally:
        session.close()
        engine.dispose()


def _seed_three_authoritative_cves(db):
    now = datetime.utcnow()
    records = [
        # 1. CVE-2025-0411 — 7-Zip Mark of the Web Bypass (CISA KEV, CVSS 7.0, fixed 24.09)
        VulnerabilityRecord(
            vuln_id="CVE-2025-0411",
            cve_id="CVE-2025-0411",
            source_primary="CISA_KEV",
            sources_json=json.dumps([{"source": "CISA_KEV"}, {"source": "NVD"}]),
            title="7-Zip Mark of the Web Bypass Vulnerability",
            description="7-Zip before 24.09 allows Mark-of-the-Web bypass when extracting crafted archives.",
            cvss_score=7.0,
            cvss_vector="CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
            severity="High",
            is_kev=True,
            kev_date_added="2025-02-06",
            kev_due_date="2025-02-27",
            kev_required_action="Upgrade 7-Zip to 24.09 or later.",
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "7-zip", "product": "7-zip", "versionEndExcluding": "24.09"}
            ]),
            fixed_versions_json=json.dumps(["24.09"]),
            advisory_urls_json=json.dumps([
                "https://www.7-zip.org/history.txt",
                "https://nvd.nist.gov/vuln/detail/CVE-2025-0411",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-0411",
            ]),
            fetched_at=now,
        ),
        # 2. CVE-2025-48384 — Git Link Following Vulnerability (CISA KEV, CVSS 8.0, fixed 2.49.1)
        VulnerabilityRecord(
            vuln_id="CVE-2025-48384",
            cve_id="CVE-2025-48384",
            source_primary="CISA_KEV",
            sources_json=json.dumps([{"source": "CISA_KEV"}, {"source": "NVD"}]),
            title="Git Link Following Vulnerability",
            description="Git 2.49.0 prior to 2.49.1 allows arbitrary file write via submodule path CR handling.",
            cvss_score=8.0,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:H/I:H/A:H",
            severity="High",
            is_kev=True,
            kev_date_added="2025-08-25",
            kev_due_date="2025-09-15",
            kev_required_action="Upgrade Git to 2.49.1 or later.",
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "git-scm", "product": "git", "versionStartIncluding": "2.49.0", "versionEndExcluding": "2.49.1"}
            ]),
            fixed_versions_json=json.dumps(["2.49.1"]),
            advisory_urls_json=json.dumps([
                "https://nvd.nist.gov/vuln/detail/CVE-2025-48384",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-48384",
            ]),
            fetched_at=now,
        ),
        # 3. CVE-2023-24329 — Python urllib.parse blocklist bypass (NVD, CVSS 7.5, non-KEV, fixed 3.11.4)
        VulnerabilityRecord(
            vuln_id="CVE-2023-24329",
            cve_id="CVE-2023-24329",
            source_primary="NVD",
            sources_json=json.dumps([{"source": "NVD"}]),
            title="Python urllib.parse URL blocklist bypass",
            description="urllib.parse in Python 3.11.0 before 3.11.4 allows blocklist bypass via leading whitespace.",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            severity="High",
            is_kev=False,
            affected_ranges_json=json.dumps([
                {"match_type": "cpe", "vendor": "python", "product": "python", "versionStartIncluding": "3.11.0", "versionEndExcluding": "3.11.4"}
            ]),
            fixed_versions_json=json.dumps(["3.11.4"]),
            advisory_urls_json=json.dumps([
                "https://github.com/python/cpython/issues/102153",
                "https://github.com/python/cpython/pull/99421",
                "https://nvd.nist.gov/vuln/detail/CVE-2023-24329",
            ]),
            fetched_at=now,
        ),
    ]
    for r in records:
        db.add(r)
    db.flush()


def _seed_synthetic_asset(db, *, software_list: list[dict]):
    org = Organization(name="Synthetic-Lab-Org", slug="synthetic-lab-org", demo_mode_enabled=False)
    db.add(org)
    db.flush()
    asset = Asset(
        organization_id=org.id,
        hostname="SYNTHETIC-WIN11-LAB",
        os_family="Windows",
        os_version="Windows 11 Lab",
        is_demo=False,
    )
    db.add(asset)
    db.flush()
    sensor = Sensor(
        organization_id=org.id,
        asset_id=asset.id,
        name="synthetic-lab-sensor",
        os_type="Windows",
        status="Online",
        is_demo=False,
    )
    db.add(sensor)
    db.flush()
    snap = HostPostureSnapshot(
        organization_id=org.id,
        sensor_id=sensor.id,
        asset_id=asset.id,
        os_platform="Windows",
        installed_software_json=json.dumps(software_list),
        listening_ports_json="[]",
        collected_at=datetime.utcnow(),
        is_demo=False,
    )
    db.add(snap)
    db.flush()
    return org, asset, sensor


def test_controlled_cve_validation_lab_vulnerable_fixed_uncertain_unrelated_and_lifecycle(lab_db):
    """Validate 3 authoritative CVEs end-to-end in an isolated temp SQLite DB."""
    db, db_file = lab_db
    assert db_file.name == "synthetic_cve_lab.db"
    assert db.query(Organization).filter(Organization.name == "production-placeholder-org").count() == 0

    _seed_three_authoritative_cves(db)
    org, asset, sensor = _seed_synthetic_asset(
        db,
        software_list=[
            {"name": "7-Zip 24.08 (x64)", "publisher": "Igor Pavlov", "version": "24.08"},
            {"name": "Git", "publisher": "The Git Development Community", "version": "2.49.0"},
            {"name": "Python 3.11.3 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.3"},
            # Unrelated products with identical version numbers -> must NOT match
            {"name": "CapCut", "publisher": "Bytedance", "version": "24.08"},
            {"name": "VLC media player", "publisher": "VideoLAN", "version": "3.11.3"},
        ],
    )

    # A. Vulnerable versions -> 3 CONFIRMED findings, KEV prioritized P1 over non-KEV P2
    run1 = run_vulnerability_scan(db, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert run1.status == "COMPLETED_WITH_LIMITATIONS"  # CapCut is unmapped
    assert run1.total_findings == 3
    assert run1.new_findings_count == 3

    findings = db.query(VulnerabilityFinding).filter_by(asset_id=asset.id).order_by(VulnerabilityFinding.priority_score.desc()).all()
    by_cve = {f.cve_id: f for f in findings}
    assert set(by_cve.keys()) == {"CVE-2025-0411", "CVE-2025-48384", "CVE-2023-24329"}

    assert by_cve["CVE-2025-0411"].match_classification == "CONFIRMED"
    assert by_cve["CVE-2025-0411"].fixed_version == "24.09"
    assert by_cve["CVE-2025-0411"].is_kev is True
    assert by_cve["CVE-2025-0411"].priority_rank == "P1"

    assert by_cve["CVE-2025-48384"].match_classification == "CONFIRMED"
    assert by_cve["CVE-2025-48384"].fixed_version == "2.49.1"
    assert by_cve["CVE-2025-48384"].is_kev is True
    assert by_cve["CVE-2025-48384"].priority_rank == "P1"

    assert by_cve["CVE-2023-24329"].match_classification == "CONFIRMED"
    assert by_cve["CVE-2023-24329"].fixed_version == "3.11.4"
    assert by_cve["CVE-2023-24329"].is_kev is False
    assert by_cve["CVE-2023-24329"].priority_rank == "P2"
    assert by_cve["CVE-2025-48384"].priority_score > by_cve["CVE-2023-24329"].priority_score

    # Rescan same state -> PERSISTING, zero duplicates
    run2 = run_vulnerability_scan(db, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert run2.persisting_findings_count == 3
    assert run2.new_findings_count == 0
    assert db.query(VulnerabilityFinding).filter_by(asset_id=asset.id).count() == 3

    # B. Fixed versions -> 0 active findings, all 3 marked FIXED
    db.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            installed_software_json=json.dumps([
                {"name": "7-Zip 24.09 (x64)", "publisher": "Igor Pavlov", "version": "24.09"},
                {"name": "Git", "publisher": "The Git Development Community", "version": "2.49.1"},
                {"name": "Python 3.11.4 Core Interpreter (64-bit)", "publisher": "Python Software Foundation", "version": "3.11.4"},
            ]),
            listening_ports_json="[]",
            collected_at=datetime.utcnow(),
            is_demo=False,
        )
    )
    db.flush()
    run3 = run_vulnerability_scan(db, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert run3.status == "COMPLETED"
    assert run3.total_findings == 0
    assert run3.fixed_findings_count == 3
    for f in db.query(VulnerabilityFinding).filter_by(asset_id=asset.id).all():
        assert f.is_fixed is True
        assert f.remediation_status == "Fixed"

    # Reintroduce vulnerable 7-Zip -> REOPENED
    db.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            installed_software_json=json.dumps([
                {"name": "7-Zip 24.08 (x64)", "publisher": "Igor Pavlov", "version": "24.08"},
            ]),
            listening_ports_json="[]",
            collected_at=datetime.utcnow(),
            is_demo=False,
        )
    )
    db.flush()
    run4 = run_vulnerability_scan(db, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert run4.total_findings == 1
    assert run4.new_findings_count == 1
    hist_7z = [
        h.event_type
        for h in db.query(VulnerabilityFindingHistory)
        .filter_by(vuln_finding_id=by_cve["CVE-2025-0411"].id)
        .order_by(VulnerabilityFindingHistory.recorded_at.asc())
        .all()
    ]
    assert hist_7z == ["NEW", "PERSISTING", "FIXED", "REOPENED"]

    # C. Uncertain version (missing/unknown) -> INSUFFICIENT_EVIDENCE, never CONFIRMED
    uncertain_sw = normalize_software_entry({"name": "7-Zip", "publisher": "Igor Pavlov", "version": None})
    res_uncertain = evaluate_software_against_record(
        uncertain_sw,
        [{"match_type": "cpe", "vendor": "7-zip", "product": "7-zip", "versionEndExcluding": "24.09"}],
        ["24.09"],
    )
    assert res_uncertain.matched is False
    assert res_uncertain.classification == "INSUFFICIENT_EVIDENCE"

    # Inclusive vs exclusive boundary verification
    incl_match = evaluate_software_against_record(
        normalize_software_entry({"name": "Git", "version": "2.49.0"}),
        [{"match_type": "cpe", "vendor": "git-scm", "product": "git", "versionStartIncluding": "2.49.0", "versionEndIncluding": "2.49.0"}],
        ["2.49.1"],
    )
    assert incl_match.matched is True and incl_match.classification == "CONFIRMED"
