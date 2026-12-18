from datetime import datetime
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.config import settings
from backend.app.core.notification_service import send_notification
from backend.app.core.worker import drain_due_outbox_jobs
from backend.app.models.detections import DetectionResult


def _register_org(client: TestClient, email: str, org_name: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "M09 Analyst",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200, reg.text
    data = reg.json()
    token = data["access_token"]
    org_id = data["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    user_id = me.json()["id"]
    return headers, org_id, user_id


def test_m09_alert_lifecycle_assign_escalate_and_history(client: TestClient, db_session):
    headers, org_id, user_id = _register_org(client, "m09_triage@defense.org", "OrgM09")

    alert = DetectionResult(
        organization_id=org_id,
        rule_name="Brute Force Burst",
        severity="High",
        title="Test Brute Force Alert",
        description="Multiple failed logins",
        evidence_json='{"source_ip":"198.51.100.5"}',
        confidence=90,
        related_ip="198.51.100.5",
        is_simulated=False,
        is_demo=False,
        status="Open",
        dedup_key="m09-test-1",
        hit_count=1,
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db_session.add(alert)
    db_session.commit()

    # Assign alert
    assign_res = client.post(
        f"/api/v1/detections/alerts/{alert.id}/assign",
        headers=headers,
        json={"assigned_to_user_id": user_id, "notes": "Taking ownership"},
    )
    assert assign_res.status_code == 200, assign_res.text
    assert assign_res.json()["assigned_to_user_id"] == user_id

    # Suppress without reason -> 422
    bad_sup = client.post(
        f"/api/v1/detections/alerts/{alert.id}/transition",
        headers=headers,
        json={"new_status": "SUPPRESSED"},
    )
    assert bad_sup.status_code == 422

    # Transition Open -> ACKNOWLEDGED -> INVESTIGATING -> RESOLVED -> OPEN (reopen)
    for target in ("ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "OPEN"):
        tr = client.post(
            f"/api/v1/detections/alerts/{alert.id}/transition",
            headers=headers,
            json={"new_status": target, "notes": f"Moving to {target}"},
        )
        assert tr.status_code == 200, tr.text
        assert tr.json()["status"] == target

    # Escalate to Incident
    esc = client.post(
        f"/api/v1/detections/alerts/{alert.id}/escalate",
        headers=headers,
        json={"notes": "Confirmed malicious"},
    )
    assert esc.status_code == 200, esc.text
    assert esc.json()["incident_id"] is not None

    # History contains all transitions
    hist = client.get(f"/api/v1/detections/alerts/{alert.id}/history", headers=headers)
    assert hist.status_code == 200
    assert len(hist.json()) >= 6


def test_m09_notification_preferences_suppression_and_smtp_outbox(client: TestClient, db_session, monkeypatch):
    headers, org_id, user_id = _register_org(client, "m09_notif@defense.org", "OrgM09Notif")

    pref_get = client.get("/api/v1/notifications/preferences", headers=headers)
    assert pref_get.status_code == 200
    assert pref_get.json()["email_enabled"] is False

    pref_put = client.put(
        "/api/v1/notifications/preferences",
        headers=headers,
        json={
            "min_severity": "High",
            "email_enabled": True,
            "recipient_email": "soc@defense.org",
            "suppression_window_seconds": 600,
        },
    )
    assert pref_put.status_code == 200
    assert pref_put.json()["email_enabled"] is True

    # Suppression window prevents storm (at or above configured min_severity="High")
    n1 = send_notification(
        db_session,
        organization_id=org_id,
        user_id=user_id,
        title="Repeated Alert",
        message="First",
        severity="High",
        dedup_key="storm-key-1",
        suppression_window_seconds=600,
    )
    n2 = send_notification(
        db_session,
        organization_id=org_id,
        user_id=user_id,
        title="Repeated Alert",
        message="Second",
        severity="High",
        dedup_key="storm-key-1",
        suppression_window_seconds=600,
    )
    assert n1 is not None and n2 is not None
    assert n1.id == n2.id

    # Optional SMTP TLS outbox delivery test (mocked SMTP, no real external traffic)
    monkeypatch.setattr(settings, "EMAIL_ENABLED", True, raising=False)
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.defense.org", raising=False)
    monkeypatch.setattr(settings, "SMTP_PORT", 587, raising=False)
    monkeypatch.setattr(settings, "SMTP_USER", "mailer", raising=False)
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "super-secret-smtp-pass", raising=False)

    with patch("backend.app.core.notification_service.smtplib.SMTP") as mock_smtp:
        n_crit = send_notification(
            db_session,
            organization_id=org_id,
            user_id=user_id,
            title="Critical Alert",
            message="Immediate triage required",
            severity="Critical",
            dedup_key="crit-key-1",
        )
        assert n_crit.delivery_status == "email_queued"
        drain_due_outbox_jobs(db_session, limit=10, worker_id="test-smtp")
        db_session.refresh(n_crit)
        assert n_crit.delivery_status == "email_sent"
        assert mock_smtp.return_value.__enter__.return_value.starttls.called


def test_m09_notification_preferences_enforce_severity_in_app_and_suppression(client: TestClient, db_session):
    """NotificationPreference min_severity, in_app_enabled, and suppression_window_seconds are enforced."""
    from backend.app.models.notifications import Notification

    headers, org_id, user_id = _register_org(client, "m09_pref_enforce@defense.org", "OrgM09PrefEnforce")

    # 1. min_severity="High" suppresses Low and Medium
    r_put = client.put(
        "/api/v1/notifications/preferences",
        headers=headers,
        json={"min_severity": "High", "in_app_enabled": True, "email_enabled": False, "suppression_window_seconds": 600},
    )
    assert r_put.status_code == 200

    assert send_notification(db_session, organization_id=org_id, user_id=user_id, title="Low", message="m", severity="Low") is None
    assert send_notification(db_session, organization_id=org_id, user_id=user_id, title="Med", message="m", severity="Medium") is None
    assert db_session.query(Notification).filter(Notification.organization_id == org_id).count() == 0

    # 2. Persisted suppression_window_seconds=600 is used even when caller omits suppression_window_seconds
    n_hi_1 = send_notification(db_session, organization_id=org_id, user_id=user_id, title="High1", message="m1", severity="High", dedup_key="pref-k1")
    n_hi_2 = send_notification(db_session, organization_id=org_id, user_id=user_id, title="High1", message="m2", severity="High", dedup_key="pref-k1")
    assert n_hi_1 is not None and n_hi_2 is not None and n_hi_1.id == n_hi_2.id

    # 3. in_app_enabled=False prevents creating in-app notifications
    r_put2 = client.put(
        "/api/v1/notifications/preferences",
        headers=headers,
        json={"min_severity": "Low", "in_app_enabled": False, "email_enabled": False, "suppression_window_seconds": 60},
    )
    assert r_put2.status_code == 200
    n_suppressed_in_app = send_notification(
        db_session, organization_id=org_id, user_id=user_id, title="CriticalMuted", message="m", severity="Critical", dedup_key="muted-in-app"
    )
    assert n_suppressed_in_app is None
    assert db_session.query(Notification).filter(Notification.organization_id == org_id, Notification.title == "CriticalMuted").count() == 0
