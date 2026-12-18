"""Milestone 1 regression tests: asset demo isolation, incident retention, and privacy purge coverage."""
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from backend.app.models.assets import Asset, Sensor, SensorHeartbeat
from backend.app.models.auth import AuditLog
from backend.app.models.aws import AWSAccount, AWSResource
from backend.app.models.detections import AlertTransitionHistory, CorrelatedEventGroup, DetectionResult, DetectionRule
from backend.app.models.events import SecurityEvent, ThreatIntelFeedRun
from backend.app.models.incidents import Incident, IncidentEvent
from backend.app.models.notifications import Notification, NotificationPreference
from backend.app.models.outbox import OutboxJob
from backend.app.models.response import ResponsePlaybook


def _register_and_login(client: TestClient, email: str, org_name: str):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongMilestone1Pass!123",
            "full_name": "M1 Tester",
            "organization_name": org_name,
        },
    )
    assert r.status_code == 200, r.text
    data = r.json()
    org_id = data["organizations"][0]["id"]
    headers = {
        "Authorization": f"Bearer {data['access_token']}",
        "X-Organization-Id": org_id,
    }
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text
    return headers, org_id, me.json()["id"]


def test_m1_asset_single_endpoints_enforce_demo_mode_isolation(client: TestClient):
    headers, _org_id, _uid = _register_and_login(client, "m1_asset_demo@defense.org", "M1AssetDemoOrg")

    # Create a genuine asset (demo_mode=False)
    r_real = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "real-host-01", "os_family": "Linux", "asset_type": "Server"},
    )
    assert r_real.status_code == 200
    real_id = r_real.json()["id"]

    # Switch to demo mode
    assert client.post("/api/v1/demo-mode", headers=headers, json={"enabled": True}).status_code == 200

    # Genuine asset must NOT be visible/mutable/deletable in demo mode
    assert client.get(f"/api/v1/assets/{real_id}", headers=headers).status_code == 404
    assert client.get(f"/api/v1/assets/{real_id}/risk", headers=headers).status_code == 404
    assert client.patch(f"/api/v1/assets/{real_id}", headers=headers, json={"hostname": "tampered"}).status_code == 404
    assert client.delete(f"/api/v1/assets/{real_id}", headers=headers).status_code == 404

    # Create a demo asset while in demo mode
    r_demo = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "demo-host-01", "os_family": "Windows", "asset_type": "Workstation"},
    )
    assert r_demo.status_code == 200
    demo_id = r_demo.json()["id"]
    assert client.get(f"/api/v1/assets/{demo_id}", headers=headers).status_code == 200

    # Switch back to genuine mode: demo asset must NOT be accessible, genuine asset IS accessible
    assert client.post("/api/v1/demo-mode", headers=headers, json={"enabled": False}).status_code == 200
    assert client.get(f"/api/v1/assets/{demo_id}", headers=headers).status_code == 404
    assert client.get(f"/api/v1/assets/{real_id}", headers=headers).status_code == 200


def test_m1_admin_retention_cleanup_enforces_incident_retention_and_preserves_evidence(client: TestClient, db_session):
    headers, org_id, _uid = _register_and_login(client, "m1_retention@defense.org", "M1RetentionOrg")
    old_ts = datetime.utcnow() - timedelta(days=120)

    ev_unlinked = SecurityEvent(
        organization_id=org_id,
        event_type="port_scan",
        severity="Low",
        title="Old unlinked event",
        description="purgeable",
        timestamp=old_ts,
        is_demo=False,
    )
    ev_linked = SecurityEvent(
        organization_id=org_id,
        event_type="malware",
        severity="Critical",
        title="Old incident-linked event",
        description="must be preserved",
        timestamp=old_ts,
        is_demo=False,
    )
    db_session.add_all([ev_unlinked, ev_linked])
    db_session.flush()

    inc_open = Incident(
        organization_id=org_id,
        title="Open Old Incident",
        description="Open incident description",
        severity="Critical",
        status="Open",
        is_demo=False,
        created_at=old_ts,
        updated_at=old_ts,
    )
    inc_closed = Incident(
        organization_id=org_id,
        title="Closed Old Incident",
        description="Closed incident description",
        severity="Medium",
        status="Closed",
        is_demo=False,
        created_at=old_ts,
        updated_at=old_ts,
    )
    db_session.add_all([inc_open, inc_closed])
    db_session.flush()

    db_session.add(IncidentEvent(incident_id=inc_open.id, security_event_id=ev_linked.id))
    db_session.commit()
    ev_unlinked_id = ev_unlinked.id
    ev_linked_id = ev_linked.id
    inc_closed_id = inc_closed.id
    inc_open_id = inc_open.id

    res = client.post(
        "/api/v1/admin/retention/cleanup",
        headers=headers,
        json={"event_retention_days": 30, "incident_retention_days": 60},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["purged_events_count"] == 1
    assert body["preserved_incident_events"] == 1
    assert body["purged_incidents_count"] == 1

    db_session.expire_all()
    assert db_session.query(SecurityEvent).filter(SecurityEvent.id == ev_unlinked_id).first() is None
    assert db_session.query(SecurityEvent).filter(SecurityEvent.id == ev_linked_id).first() is not None
    assert db_session.query(Incident).filter(Incident.id == inc_closed_id).first() is None
    assert db_session.query(Incident).filter(Incident.id == inc_open_id).first() is not None


def test_m1_privacy_org_purge_clears_all_operational_tables_preserving_audit(client: TestClient, db_session):
    headers, org_id, uid = _register_and_login(client, "m1_purge@defense.org", "M1PurgeOrg")

    now = datetime.utcnow()
    sensor = Sensor(organization_id=org_id, name="purge-sensor", os_type="Windows", status="Online")
    aws_acc = AWSAccount(organization_id=org_id, account_id="123456789012", account_name="purge-aws", role_arn="arn:aws:iam::123456789012:role/SentinelReadOnly", external_id="ext-123")
    det_res = DetectionResult(organization_id=org_id, rule_name="r1", severity="High", title="det", description="d", evidence_json="{}")
    db_session.add_all([sensor, aws_acc, det_res])
    db_session.flush()
    db_session.add(SensorHeartbeat(sensor_id=sensor.id, status="Online"))
    db_session.add(Notification(organization_id=org_id, user_id=uid, title="N1", message="M1", severity="High"))
    db_session.add(NotificationPreference(organization_id=org_id, user_id=uid, min_severity="Medium"))
    db_session.add(OutboxJob(organization_id=org_id, job_type="process_security_event", payload_json="{}", status="PENDING"))
    db_session.add(ResponsePlaybook(organization_id=org_id, name="pb-1", action_type="investigation_checklist", description="d"))
    db_session.add(
        CorrelatedEventGroup(
            organization_id=org_id,
            rule_code="CORR_1",
            title="cg",
            description="d",
            severity="Medium",
            time_window_start=now,
            time_window_end=now,
            event_ids_json="[]",
            explanation="exp",
        )
    )
    db_session.add(
        AlertTransitionHistory(
            organization_id=org_id,
            detection_result_id=det_res.id,
            previous_state="Open",
            new_state="RESOLVED",
            changed_by_user_id=uid,
        )
    )
    db_session.add(
        AWSResource(
            organization_id=org_id,
            aws_account_id=aws_acc.id,
            resource_id="r1",
            resource_type="S3_BUCKET",
            resource_name="b1",
            region="us-east-1",
        )
    )
    db_session.add(
        DetectionRule(
            organization_id=org_id,
            name="custom-rule",
            rule_code="CUSTOM_M1_1",
            description="d",
            severity="High",
        )
    )
    db_session.add(ThreatIntelFeedRun(organization_id=org_id, feed_name="feodotracker", status="COMPLETED"))
    db_session.commit()

    res = client.delete("/api/v1/privacy/organization-data", headers=headers)
    assert res.status_code == 200, res.text
    deleted = res.json()["deleted"]

    assert deleted["notifications"] >= 1
    assert deleted["notification_preferences"] >= 1
    assert deleted["outbox_jobs"] >= 1
    assert deleted["response_playbooks"] >= 1
    assert deleted["correlated_event_groups"] >= 1
    assert deleted["alert_transition_history"] >= 1
    assert deleted["aws_resources"] >= 1
    assert deleted["detection_rules"] >= 1
    assert deleted["threat_intel_feed_runs"] >= 1
    assert deleted["sensor_heartbeats"] >= 1

    # AuditLog must be preserved
    assert db_session.query(AuditLog).filter(AuditLog.organization_id == org_id, AuditLog.action == "ORGANIZATION_DATA_PURGED").count() == 1
