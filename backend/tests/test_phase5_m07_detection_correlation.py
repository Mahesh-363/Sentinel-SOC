from datetime import datetime, timedelta
from fastapi.testclient import TestClient

from backend.app.core.detection_engine import (
    emit_vulnerability_detection_bridge,
    run_detection_pipeline_for_event,
    run_event_correlation,
)
from backend.app.models.auth import Organization
from backend.app.models.assets import Asset
from backend.app.models.detections import DetectionResult
from backend.app.models.events import SecurityEvent


def _register_org(client: TestClient, email: str, org_name: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "M07 Tester",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200, reg.text
    token = reg.json()["access_token"]
    org_id = reg.json()["organizations"][0]["id"]
    return {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}, org_id


def test_m07_mitre_rules_sigma_import_and_dedup(client: TestClient, db_session):
    headers, org_id = _register_org(client, "m07_sigma@defense.org", "OrgM07")

    rules_res = client.get("/api/v1/detections/rules", headers=headers)
    assert rules_res.status_code == 200
    rules = rules_res.json()
    assert len(rules) >= 13
    native_with_mitre = [r for r in rules if r["rule_source"] == "native" and r["mitre_technique_id"]]
    assert len(native_with_mitre) >= 12

    # Valid Sigma YAML import
    valid_sigma = """
title: Suspicious Encoded PowerShell Execution
id: 12345678-1234-1234-1234-123456789012
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: "-EncodedCommand"
  condition: selection
tags:
  - attack.t1059.001
"""
    imp = client.post(
        "/api/v1/detections/rules/import-sigma",
        headers=headers,
        json={"yaml_content": valid_sigma, "is_enabled": True},
    )
    assert imp.status_code == 200, imp.text
    imp_data = imp.json()
    assert imp_data["rule_source"] == "sigma"
    assert imp_data["mitre_technique_id"] == "T1059.001"
    assert imp_data["rule_version"] == 1

    # Unsupported Sigma constructs must be rejected with 422
    bad_sigma_timeframe = """
title: Bad Timeframe Rule
detection:
  selection:
    SourceIp: 1.2.3.4
  timeframe: 5m
  condition: selection
"""
    bad1 = client.post(
        "/api/v1/detections/rules/import-sigma",
        headers=headers,
        json={"yaml_content": bad_sigma_timeframe},
    )
    assert bad1.status_code == 422

    bad_sigma_regex = """
title: Bad Regex Modifier
detection:
  selection:
    CommandLine|re: ".*evil.*"
  condition: selection
"""
    bad2 = client.post(
        "/api/v1/detections/rules/import-sigma",
        headers=headers,
        json={"yaml_content": bad_sigma_regex},
    )
    assert bad2.status_code == 422

    # Trigger Sigma rule twice -> must deduplicate via hit_count
    asset = Asset(organization_id=org_id, hostname="win-m07", os_family="Windows", asset_type="Workstation", is_demo=False)
    db_session.add(asset)
    db_session.flush()

    for idx in range(2):
        ev = SecurityEvent(
            organization_id=org_id,
            asset_id=asset.id,
            event_type="process_exec",
            severity="High",
            title="PowerShell Launch",
            description=f"powershell.exe -EncodedCommand ZQBjAGgAbwAgADEA #{idx}",
            source_ip="10.1.1.5",
            is_demo=False,
            timestamp=datetime.utcnow(),
        )
        db_session.add(ev)
        db_session.flush()
        run_detection_pipeline_for_event(db_session, ev)

    sigma_alerts = (
        db_session.query(DetectionResult)
        .filter(
            DetectionResult.organization_id == org_id,
            DetectionResult.title.like("Sigma Match:%"),
        )
        .all()
    )
    assert len(sigma_alerts) == 1
    assert sigma_alerts[0].hit_count == 2

    # M05 -> M07 deduplicated bridge
    d1 = emit_vulnerability_detection_bridge(
        db_session,
        organization_id=org_id,
        is_demo=False,
        asset_id=asset.id,
        cve_id="CVE-2024-99999",
        severity="Critical",
        title="Critical KEV CVE-2024-99999 on win-m07",
        description="Confirmed KEV match",
        is_kev=True,
    )
    d2 = emit_vulnerability_detection_bridge(
        db_session,
        organization_id=org_id,
        is_demo=False,
        asset_id=asset.id,
        cve_id="CVE-2024-99999",
        severity="Critical",
        title="Critical KEV CVE-2024-99999 on win-m07",
        description="Confirmed KEV match",
        is_kev=True,
    )
    db_session.commit()
    assert d1.id == d2.id
    assert d2.hit_count == 2


def test_m07_five_correlation_patterns_and_demo_isolation(client: TestClient, db_session):
    headers, org_id = _register_org(client, "m07_corr@defense.org", "OrgCorr")

    asset = Asset(organization_id=org_id, hostname="srv-corr-01", os_family="Linux", asset_type="Server", is_demo=False)
    db_session.add(asset)
    db_session.flush()

    t0 = datetime.utcnow() - timedelta(minutes=10)
    events = [
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="lan_device", severity="Medium", title="New LAN device", description="MAC aa:bb:cc:dd:ee:ff", source_ip="192.168.1.99", is_demo=False, timestamp=t0),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="port_scan", severity="Medium", title="Port scan", description="Scan", source_ip="198.51.100.10", is_demo=False, timestamp=t0 + timedelta(seconds=30)),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="auth_failure", severity="High", title="SSH fail", description="Failed", source_ip="198.51.100.10", is_demo=False, timestamp=t0 + timedelta(seconds=60)),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="outbound_conn", severity="High", title="C2 beacon", description="Outbound", destination_ip="203.0.113.50", destination_port=4444, is_demo=False, timestamp=t0 + timedelta(seconds=120)),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="privilege_escalation", severity="High", title="Priv 1", description="sudo", is_demo=False, timestamp=t0 + timedelta(seconds=150)),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="privilege_escalation", severity="High", title="Priv 2", description="SeDebugPrivilege", is_demo=False, timestamp=t0 + timedelta(seconds=180)),
        SecurityEvent(organization_id=org_id, asset_id=asset.id, event_type="aws_iam", severity="Critical", title="AWS IAM change", description="AdministratorAccess", is_demo=False, timestamp=t0 + timedelta(seconds=210)),
    ]
    db_session.add_all(events)
    db_session.commit()

    corr_res = client.post("/api/v1/detections/correlate?window_seconds=1800", headers=headers)
    assert corr_res.status_code == 200
    assert corr_res.json()["correlated_groups_created"] == 5

    groups_res = client.get("/api/v1/detections/correlations", headers=headers)
    assert groups_res.status_code == 200
    rule_codes = {g["rule_code"] for g in groups_res.json()}
    assert {
        "MULTI_EVENT_CORRELATION",
        "PORT_SCAN_THEN_AUTH_FAILURE",
        "UNAUTHORIZED_DEVICE_THEN_AUTH_FAILURE",
        "PRIVILEGE_ESCALATION_SEQUENCE",
        "MULTI_SOURCE_SECURITY_CORRELATION",
    }.issubset(rule_codes)

    # Demo mode must not see production correlated groups
    org_obj = db_session.query(Organization).filter(Organization.id == org_id).first()
    org_obj.demo_mode_enabled = True
    db_session.commit()

    demo_groups = client.get("/api/v1/detections/correlations", headers=headers)
    assert demo_groups.status_code == 200
    assert demo_groups.json() == []
