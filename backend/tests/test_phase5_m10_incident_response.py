import os
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from backend.app.core.evidence_storage import _EVIDENCE_ROOT
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.incidents import IncidentEvidence
from backend.app.models.response import ResponseExecution


def _register_org(client: TestClient, email: str, org_name: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "M10 Owner",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200, reg.text
    data = reg.json()
    token = data["access_token"]
    org_id = data["organizations"][0]["id"]
    return {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}, org_id


def test_m10_incident_lifecycle_evidence_integrity_and_demo_isolation(client: TestClient, db_session):
    headers, org_id = _register_org(client, "m10_inc@defense.org", "OrgM10")

    inc_res = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={"title": "Ransomware Triage", "description": "Initial alert escalation", "severity": "Critical"},
    )
    assert inc_res.status_code == 200, inc_res.text
    inc_id = inc_res.json()["id"]

    # Lifecycle states
    for st in ("TRIAGED", "INVESTIGATING", "CONTAINMENT", "ERADICATION", "RECOVERY", "RESOLVED", "CLOSED"):
        upd = client.patch(f"/api/v1/incidents/{inc_id}", headers=headers, json={"status": st})
        assert upd.status_code == 200, upd.text
        assert upd.json()["status"] == st

    # Invalid status -> 422
    bad_upd = client.patch(f"/api/v1/incidents/{inc_id}", headers=headers, json={"status": "BOGUS_STATE"})
    assert bad_upd.status_code == 422

    # Attach evidence & verify SHA-256
    ev_res = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers=headers,
        json={
            "title": "Process Tree Snapshot",
            "evidence_source": "endpoint_sensor",
            "filename": "ps.txt",
            "content_text": "pid=1234 cmd=powershell.exe",
            "preservation_status": "LEGAL_HOLD",
        },
    )
    assert ev_res.status_code == 200, ev_res.text
    ev_id = ev_res.json()["id"]

    ver_ok = client.get(f"/api/v1/incidents/{inc_id}/evidence/{ev_id}/verify", headers=headers)
    assert ver_ok.status_code == 200
    assert ver_ok.json()["integrity_valid"] is True

    # Simulate tampering on disk -> integrity_valid must become False
    ev_row = db_session.query(IncidentEvidence).filter(IncidentEvidence.id == ev_id).first()
    abs_ev = os.path.join(_EVIDENCE_ROOT, ev_row.storage_path)
    with open(abs_ev, "wb") as f:
        f.write(b"tampered-content")
    ver_tampered = client.get(f"/api/v1/incidents/{inc_id}/evidence/{ev_id}/verify", headers=headers)
    assert ver_tampered.status_code == 200
    assert ver_tampered.json()["integrity_valid"] is False

    # Demo Mode isolation
    org_obj = db_session.query(Organization).filter(Organization.id == org_id).first()
    org_obj.demo_mode_enabled = True
    db_session.commit()
    assert client.get(f"/api/v1/incidents/{inc_id}", headers=headers).status_code == 404


def test_m10_playbook_approval_expiration_replay_and_self_approval_guard(client: TestClient, db_session):
    headers_owner1, org_id = _register_org(client, "m10_owner1@defense.org", "OrgM10Resp")

    # Register second user and add as second Admin in the same org
    reg2 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "m10_admin2@defense.org",
            "password": "Password123!",
            "full_name": "M10 Admin2",
            "organization_name": "TempOrg2",
        },
    )
    assert reg2.status_code == 200
    tok2 = reg2.json()["access_token"]
    u2 = db_session.query(User).filter(User.email == "m10_admin2@defense.org").first()
    db_session.add(
        OrganizationMembership(
            user_id=u2.id,
            organization_id=org_id,
            role="Organization Administrator",
        )
    )
    db_session.commit()
    headers_admin2 = {"Authorization": f"Bearer {tok2}", "X-Organization-Id": org_id}

    pbs = client.get("/api/v1/response/playbooks", headers=headers_owner1).json()
    probe_pb = next(p for p in pbs if p["action_type"] == "safe_diagnostic_probe")

    # Trigger playbook as Owner1
    trig = client.post(
        "/api/v1/response/trigger",
        headers=headers_owner1,
        json={"playbook_id": probe_pb["id"], "target_ip": "127.0.0.1", "reason": "Verify approval"},
    )
    assert trig.status_code == 200, trig.text
    exec_id = trig.json()["id"]

    # Self-approval must be blocked (403) because 2 eligible admins exist
    self_app = client.post(
        f"/api/v1/response/executions/{exec_id}/decision",
        headers=headers_owner1,
        json={"decision": "Approved", "notes": "Self-approve attempt"},
    )
    assert self_app.status_code == 403

    # Admin2 approves -> 200
    app_ok = client.post(
        f"/api/v1/response/executions/{exec_id}/decision",
        headers=headers_admin2,
        json={"decision": "Approved", "notes": "Peer approved"},
    )
    assert app_ok.status_code == 200, app_ok.text
    assert app_ok.json()["status"] == "Completed"

    # Replay attempt -> 409 Conflict
    replay = client.post(
        f"/api/v1/response/executions/{exec_id}/decision",
        headers=headers_admin2,
        json={"decision": "Approved", "notes": "Replay"},
    )
    assert replay.status_code == 409

    # Expiration test
    trig2 = client.post(
        "/api/v1/response/trigger",
        headers=headers_owner1,
        json={"playbook_id": probe_pb["id"], "target_ip": "127.0.0.1", "reason": "Expiry test"},
    )
    exec2_id = trig2.json()["id"]
    ex2 = db_session.query(ResponseExecution).filter(ResponseExecution.id == exec2_id).first()
    ex2.expires_at = datetime.utcnow() - timedelta(minutes=1)
    db_session.commit()

    expired_res = client.post(
        f"/api/v1/response/executions/{exec2_id}/decision",
        headers=headers_admin2,
        json={"decision": "Approved"},
    )
    assert expired_res.status_code == 410
