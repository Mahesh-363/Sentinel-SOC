import uuid
from datetime import datetime

from backend.app.core.vuln_service import _upsert_vuln_finding_candidate
from backend.app.models.assets import Asset
from backend.app.models.auth import Organization
from backend.app.models.detections import DetectionResult
from backend.app.models.incidents import Incident
from backend.app.models.vulnerabilities import VulnerabilityScanRun


def test_sec04_m05_to_m07_bridge_confirmed_reopened_candidate_and_fp(db_session):
    org = Organization(name="BridgeOrg", slug=f"bridge-{uuid.uuid4().hex[:6]}", demo_mode_enabled=False)
    db_session.add(org)
    db_session.flush()

    asset = Asset(organization_id=org.id, hostname="win-bridge-01", os_family="Windows", asset_type="Workstation", is_demo=False)
    db_session.add(asset)
    db_session.flush()

    scan = VulnerabilityScanRun(organization_id=org.id, asset_id=asset.id, scan_mode="CACHE_ONLY", status="COMPLETED", is_demo=False)
    db_session.add(scan)
    db_session.flush()

    base_candidate = {
        "vuln_key": "CVE-2025-10001",
        "component_key": "openssl:3.0.0",
        "cve_id": "CVE-2025-10001",
        "finding_type": "CVE",
        "title": "Critical OpenSSL RCE",
        "description": "Confirmed Critical KEV",
        "cvss_score": 9.8,
        "severity": "Critical",
        "is_kev": True,
        "affected_product": "OpenSSL",
        "installed_version": "3.0.0",
        "match_confidence": "HIGH",
        "match_classification": "CONFIRMED",
        "exposure_level": "Network",
        "priority_score": 98,
        "priority_rank": 1,
        "data_source": "CISA_KEV",
        "source_retrieved_at": datetime.utcnow(),
        "remediation_status": "Open",
    }

    # 1. NEW Confirmed Critical KEV -> DetectionResult + Incident
    vf1, ev1 = _upsert_vuln_finding_candidate(db_session, org=org, asset=asset, scan_run=scan, candidate=base_candidate, is_demo=False)
    db_session.flush()
    assert ev1 == "NEW"
    dets = db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id).all()
    assert len(dets) == 1
    assert dets[0].hit_count == 1
    incs = db_session.query(Incident).filter(Incident.organization_id == org.id).all()
    assert len(incs) == 1

    # 2. PERSISTING repeated scan -> no duplicate DetectionResult or Incident
    vf2, ev2 = _upsert_vuln_finding_candidate(db_session, org=org, asset=asset, scan_run=scan, candidate=base_candidate, is_demo=False)
    db_session.flush()
    assert ev2 == "PERSISTING"
    assert vf2.id == vf1.id
    assert db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id).count() == 1

    # 3. POSSIBLE_FALSE_POSITIVE / CANDIDATE -> must NOT trigger DetectionResult
    fp_cand = dict(
        base_candidate,
        vuln_key="CVE-2025-20002",
        cve_id="CVE-2025-20002",
        match_classification="POSSIBLE_FALSE_POSITIVE",
        remediation_status="False Positive",
    )
    _vf_fp, ev_fp = _upsert_vuln_finding_candidate(db_session, org=org, asset=asset, scan_run=scan, candidate=fp_cand, is_demo=False)
    db_session.flush()
    assert ev_fp == "NEW"
    assert db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id).count() == 1

    # 4. Fixed -> REOPENED updates existing DetectionResult hit_count without duplicating
    vf1.is_fixed = True
    vf1.remediation_status = "Fixed"
    db_session.flush()
    _vf_reopen, ev_reopen = _upsert_vuln_finding_candidate(db_session, org=org, asset=asset, scan_run=scan, candidate=base_candidate, is_demo=False)
    db_session.flush()
    assert ev_reopen == "REOPENED"
    dets_after = db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id).all()
    assert len(dets_after) == 1
    assert dets_after[0].hit_count == 2

    # 5. Demo Mode isolation
    demo_asset = Asset(organization_id=org.id, hostname="demo-win", os_family="Windows", asset_type="Workstation", is_demo=True)
    db_session.add(demo_asset)
    db_session.flush()
    _vf_demo, _ = _upsert_vuln_finding_candidate(db_session, org=org, asset=demo_asset, scan_run=scan, candidate=base_candidate, is_demo=True)
    db_session.flush()
    assert db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id, DetectionResult.is_demo == False).count() == 1
    assert db_session.query(DetectionResult).filter(DetectionResult.organization_id == org.id, DetectionResult.is_demo == True).count() == 1
