import json
import os
import sys
from datetime import datetime, timedelta
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "sensor")))

from backend.app.database import SessionLocal
from backend.app.models.auth import Organization
from backend.app.models.events import SecurityEvent
from backend.app.models.incidents import Incident, IncidentEvent
from backend.app.models.outbox import OutboxJob
from backend.app.core.worker import enqueue_outbox_job, process_outbox_job
from sentinel_sensor.storage import LocalBufferStorage
from sentinel_sensor.collectors.security_logs import collect_linux_security_events
from sentinel_sensor.collectors.windows.event_logs import collect_windows_security_events


def _register_and_enroll(client: TestClient, email: str, org_name: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "M08 Tester",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200, reg.text
    token = reg.json()["access_token"]
    org_id = reg.json()["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

    gen = client.post(
        "/api/v1/sensors/generate-token",
        headers=headers,
        json={"name": f"sensor-{org_name}", "os_type": "Windows"},
    )
    assert gen.status_code == 200, gen.text
    enroll = client.post(
        "/api/v1/sensors/enroll",
        json={
            "enrollment_token": gen.json()["enrollment_token"],
            "hostname": f"host-{org_name}",
            "os_type": "Windows",
            "os_version": "Windows 11",
        },
    )
    assert enroll.status_code == 200, enroll.text
    return headers, org_id, enroll.json()["api_key"], enroll.json()["asset_id"]


def test_m08_ingestion_dedup_redaction_search_and_isolation(client: TestClient, db_session):
    headers_a, org_a, sensor_key_a, asset_a = _register_and_enroll(client, "m08_a@defense.org", "OrgM08A")
    headers_b, org_b, _sensor_key_b, _asset_b = _register_and_enroll(client, "m08_b@defense.org", "OrgM08B")

    ts = datetime.utcnow().replace(microsecond=0).isoformat()
    batch = {
        "sensor_version": "1.2.0",
        "events": [
            {
                "event_type": "auth_failure",
                "severity": "High",
                "title": "Failed SSH login with Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig12345678",
                "description": "Attempted login password=SuperSecretPassword123 aws_key=AKIAIOSFODNN7EXAMPLE",
                "source_ip": "203.0.113.77",
                "source_type": "windows_event_log",
                "source_channel": "Security",
                "source_record_id": "9001",
                "external_event_id": "4625",
                "raw_payload": {
                    "channel": "Security",
                    "record_id": 9001,
                    "event_id": 4625,
                    "authorization": "Bearer top-secret-token-xyz",
                },
                "timestamp": ts,
            }
        ],
    }

    r1 = client.post("/api/v1/sensors/telemetry", headers={"X-Sensor-Key": sensor_key_a}, json=batch)
    assert r1.status_code == 200, r1.text
    assert r1.json()["events_ingested"] == 1
    assert r1.json()["events_deduplicated"] == 0

    # Replay identical batch -> must deduplicate
    r2 = client.post("/api/v1/sensors/telemetry", headers={"X-Sensor-Key": sensor_key_a}, json=batch)
    assert r2.status_code == 200, r2.text
    assert r2.json()["events_ingested"] == 0
    assert r2.json()["events_deduplicated"] == 1

    # Search via FTS5
    search_res = client.get("/api/v1/events/search?q=203.0.113.77&limit=10&offset=0", headers=headers_a)
    assert search_res.status_code == 200, search_res.text
    data = search_res.json()
    assert data["total"] == 1
    ev = data["items"][0]
    assert "SuperSecretPassword123" not in ev["description"]
    assert "AKIAIOSFODNN7EXAMPLE" not in ev["description"]
    assert "top-secret-token-xyz" not in (ev["raw_payload"] or "")
    assert ev["redacted_fields_json"] is not None
    assert ev["processing_status"] == "processed"
    assert ev["event_category"] == "authentication"

    # Summary endpoint
    sum_res = client.get("/api/v1/events/summary?hours=48", headers=headers_a)
    assert sum_res.status_code == 200
    assert sum_res.json()["total_events"] >= 1

    # Cross-tenant isolation
    cross = client.get(f"/api/v1/events/{ev['id']}", headers=headers_b)
    assert cross.status_code == 404
    cross_search = client.get("/api/v1/events/search?q=203.0.113.77", headers=headers_b)
    assert cross_search.status_code == 200
    assert cross_search.json()["total"] == 0

    # Demo Mode isolation on GET /events/{id}
    org_obj = db_session.query(Organization).filter(Organization.id == org_a).first()
    org_obj.demo_mode_enabled = True
    db_session.commit()

    demo_get = client.get(f"/api/v1/events/{ev['id']}", headers=headers_a)
    assert demo_get.status_code == 404


def test_m08_retention_preserves_incident_evidence_and_worker_dlq(client: TestClient, db_session):
    headers, org_id, _sk, _asset = _register_and_enroll(client, "m08_ret@defense.org", "OrgRet")

    old_ts = datetime.utcnow() - timedelta(days=120)
    ev_purge = SecurityEvent(
        organization_id=org_id,
        event_type="network_connection",
        severity="Low",
        title="Old disposable event",
        description="Old log",
        is_demo=False,
        timestamp=old_ts,
        created_at=old_ts,
    )
    ev_keep = SecurityEvent(
        organization_id=org_id,
        event_type="auth_failure",
        severity="High",
        title="Old incident evidence event",
        description="Linked to incident",
        is_demo=False,
        timestamp=old_ts,
        created_at=old_ts,
    )
    db_session.add_all([ev_purge, ev_keep])
    db_session.flush()

    inc = Incident(
        organization_id=org_id,
        title="Preserved Incident",
        description="Evidence hold",
        severity="High",
        status="Investigating",
        is_demo=False,
    )
    db_session.add(inc)
    db_session.flush()
    db_session.add(IncidentEvent(incident_id=inc.id, security_event_id=ev_keep.id))
    db_session.commit()

    # Worker retry & dead-letter test
    bad_job = enqueue_outbox_job(
        db_session,
        organization_id=org_id,
        is_demo=False,
        job_type="unsupported_test_job",
        payload={"x": 1},
        max_attempts=2,
    )
    db_session.commit()
    s1 = process_outbox_job(db_session, bad_job.id, worker_id="test-w")
    assert s1 == "RETRY"
    s2 = process_outbox_job(db_session, bad_job.id, worker_id="test-w")
    assert s2 == "DEAD_LETTER"
    db_job = db_session.query(OutboxJob).filter(OutboxJob.id == bad_job.id).first()
    assert db_job.status == "DEAD_LETTER"

    ret_res = client.post(
        "/api/v1/events/retention/run",
        headers=headers,
        json={"retention_days": 90, "batch_size": 100, "dry_run": False},
    )
    assert ret_res.status_code == 200, ret_res.text
    body = ret_res.json()
    assert body["deleted_count"] == 1
    assert body["preserved_incident_events"] == 1

    health_res = client.get("/api/v1/events/worker/health", headers=headers)
    assert health_res.status_code == 200
    assert health_res.json()["dead_letter_count"] >= 1


def test_m08_linux_and_windows_cursor_recovery(tmp_path):
    store = LocalBufferStorage(db_path=str(tmp_path / "buf.db"))
    log_file = tmp_path / "auth.log"
    log_file.write_text("Nov 29 10:00:00 host sshd[1]: Failed password for root from 10.0.0.5\n", encoding="utf-8")

    ev1, caps1 = collect_linux_security_events([str(log_file)], cursor_store=store)
    assert caps1["security_logs"] == "Available"
    assert len(ev1) == 1

    # Poll again with no new lines -> 0 events
    ev2, _ = collect_linux_security_events([str(log_file)], cursor_store=store)
    assert len(ev2) == 0

    # Append new line -> 1 new event
    with open(log_file, "a", encoding="utf-8") as f:
        f.write("Nov 29 10:01:00 host sshd[2]: authentication failure; user=admin\n")
    ev3, _ = collect_linux_security_events([str(log_file)], cursor_store=store)
    assert len(ev3) == 1

    # Truncate file -> resets cursor and reads new line
    log_file.write_text("Nov 29 10:02:00 host sshd[3]: Failed password for bob from 10.0.0.9\n", encoding="utf-8")
    ev4, _ = collect_linux_security_events([str(log_file)], cursor_store=store)
    assert len(ev4) == 1

    # Windows Event Log clear recovery
    store.set_cursor("win_evtx:Security", "5000")
    sample_xml = """<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-11-29T10:00:00Z'/><EventRecordID>12</EventRecordID><Channel>Security</Channel><Computer>WIN11</Computer></System><EventData><Data Name='IpAddress'>10.0.0.8</Data><Data Name='TargetUserName'>alice</Data></EventData></Event></Events>"""

    class FakeProc:
        def __init__(self, rc, stdout):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = ""

    with patch("sentinel_sensor.collectors.windows.event_logs.subprocess.run") as mock_run:
        mock_run.side_effect = [
            FakeProc(0, ""),           # Security query with EventRecordID>5000 returns empty
            FakeProc(0, sample_xml),   # Probe latest event returns RecordID=12 < 5000
            FakeProc(0, ""),           # Defender
            FakeProc(0, ""),           # System
        ]
        _wev, wcaps = collect_windows_security_events(allowed_ids=[4625], cursor_store=store)
        assert wcaps["security_logs"] == "Available"
        assert store.get_cursor("win_evtx:Security") == "12"
