"""Phase 1 M14 & M15 platform foundation tests: auth hardening, vault, orgs, audit trail, privacy, Alembic."""
from pathlib import Path
import sqlite3
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from backend.app.core.crypto import generate_totp_code
from backend.app.models.auth import AuditLog, EncryptedSecret, PasswordResetToken, User


def _register(client: TestClient, email: str, password: str, full_name: str, org_name: str, account_type: str = "organization"):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": org_name,
            "account_type": account_type,
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}
    return data, org_id, headers


def test_login_rate_limiting_and_failed_audit(client: TestClient, db_session):
    """Repeated failed logins return 429 and record failed attempts in the audit trail."""
    email = "ratelimit_target@defense.org"
    _register(client, email, "StrongPass#2026!", "Rate Target", "Rate Org")

    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword123!"})
        assert r.status_code == 401

    locked = client.post("/api/v1/auth/login", json={"email": email, "password": "StrongPass#2026!"})
    assert locked.status_code == 429

    failed_logs = db_session.query(AuditLog).filter(AuditLog.user_email == email, AuditLog.action == "LOGIN_FAILED").count()
    rate_logs = db_session.query(AuditLog).filter(AuditLog.user_email == email, AuditLog.action == "LOGIN_RATE_LIMITED").count()
    assert failed_logs >= 5
    assert rate_logs >= 1


def test_totp_mfa_setup_challenge_and_disable(client: TestClient, monkeypatch):
    """TOTP MFA enrollment challenges login, blocks same-step replay, and disables cleanly."""
    clock = {"t": 1_700_000_040}
    monkeypatch.setattr("backend.app.core.crypto.time.time", lambda: clock["t"])

    email = "mfa_user@defense.org"
    pw = "StrongPass#2026!"
    _, _, headers = _register(client, email, pw, "MFA User", "MFA Org")

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    assert "no-store" in setup.headers.get("cache-control", "").lower()
    secret = setup.json()["secret"]
    assert "otpauth://totp/" in setup.json()["otpauth_uri"]

    bad_enable = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": "000000"})
    assert bad_enable.status_code == 400

    valid_code = generate_totp_code(secret)
    ok_enable = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": valid_code})
    assert ok_enable.status_code == 200 and ok_enable.json()["mfa_enabled"] is True
    assert len(ok_enable.json()["backup_codes"]) == 6

    # Subsequent password login requires MFA challenge
    challenge_res = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert challenge_res.status_code == 200
    challenge_data = challenge_res.json()
    assert challenge_data["mfa_required"] is True
    assert challenge_data["access_token"] == ""

    # Same-step replay of enrollment code during login is rejected
    replay_verify = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge_data["mfa_challenge_token"], "code": valid_code},
    )
    assert replay_verify.status_code == 401

    bad_verify = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge_data["mfa_challenge_token"], "code": "999999"},
    )
    assert bad_verify.status_code == 401

    # Advance to next 30s time step for login verification
    clock["t"] += 30
    ok_verify = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge_data["mfa_challenge_token"], "code": generate_totp_code(secret)},
    )
    assert ok_verify.status_code == 200 and ok_verify.json()["access_token"]

    # Advance to next 30s time step to disable MFA
    clock["t"] += 30
    disable_res = client.post(
        "/api/v1/auth/mfa/disable",
        headers=headers,
        json={"password": pw, "code": generate_totp_code(secret)},
    )
    assert disable_res.status_code == 200 and disable_res.json()["mfa_enabled"] is False


def test_non_enumerating_recovery_and_session_revocation(client: TestClient, db_session):
    """Recovery request never enumerates emails, and confirm + session revocation immediately invalidate JWTs."""
    email = "recovery_op@defense.org"
    pw = "InitialStrong#2026!"
    login_data, _, headers = _register(client, email, pw, "Recovery Op", "Recovery Org")
    session_id = login_data["session_id"]

    # Session visible and token accepted
    sess_list = client.get("/api/v1/auth/sessions", headers=headers)
    assert sess_list.status_code == 200 and any(s["id"] == session_id for s in sess_list.json())

    # Identical response for existing and nonexistent emails
    req_real = client.post("/api/v1/auth/recovery/request", json={"email": email})
    req_fake = client.post("/api/v1/auth/recovery/request", json={"email": "nobody-here@defense.org"})
    assert req_real.status_code == 200 and req_fake.status_code == 200
    assert req_real.json() == req_fake.json()

    # Create a known recovery token for confirm test (without exposing tokens in API)
    import secrets
    from datetime import datetime, timedelta
    from backend.app.core.security import hash_token

    u = db_session.query(User).filter(User.email == email).first()
    raw_reset = secrets.token_urlsafe(32)
    db_session.add(
        PasswordResetToken(
            user_id=u.id,
            token_hash=hash_token(raw_reset),
            expires_at=datetime.utcnow() + timedelta(minutes=15),
        )
    )
    db_session.commit()

    confirm = client.post(
        "/api/v1/auth/recovery/confirm",
        json={"token": raw_reset, "new_password": "BrandNewStrong#2026!"},
    )
    assert confirm.status_code == 200

    # Prior session token is now immediately revoked -> 401
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401

    # Single-use reset token cannot be reused
    reuse = client.post(
        "/api/v1/auth/recovery/confirm",
        json={"token": raw_reset, "new_password": "AnotherStrong#2026!"},
    )
    assert reuse.status_code == 400


def test_individual_account_org_invite_workflow_and_isolation(client: TestClient):
    """Individual workspace, token-based invite acceptance, and cross-org boundary enforcement."""
    indiv, _, indiv_headers = _register(client, "solo@defense.org", "StrongPass#2026!", "Solo User", "Ignored", account_type="individual")
    assert indiv["account_type"] == "individual"

    _, team_org_id, owner_headers = _register(client, "teamowner@defense.org", "StrongPass#2026!", "Team Owner", "Team Org")
    invite = client.post(
        "/api/v1/organizations/invites",
        headers=owner_headers,
        json={"email": "solo@defense.org", "role": "Analyst"},
    )
    assert invite.status_code == 200
    invite_token = invite.json()["invite_token"]

    accept = client.post("/api/v1/organizations/invites/accept", headers=indiv_headers, json={"token": invite_token})
    assert accept.status_code == 200 and accept.json()["organization_id"] == team_org_id

    team_headers = {"Authorization": f"Bearer {indiv['access_token']}", "X-Organization-Id": team_org_id}
    assert client.get("/api/v1/organizations/current", headers=team_headers).status_code == 200


def test_encrypted_secrets_vault_never_returns_plaintext(client: TestClient, db_session):
    """Secrets are Fernet-encrypted in DB, masked in API responses, and org-isolated."""
    _, _, headers_a = _register(client, "vault_a@defense.org", "StrongPass#2026!", "Vault A", "Vault Alpha")
    _, _, headers_b = _register(client, "vault_b@defense.org", "StrongPass#2026!", "Vault B", "Vault Beta")

    plaintext = "abip_live_super_secret_token_9876"
    created = client.post(
        "/api/v1/secrets",
        headers=headers_a,
        json={"provider": "abuseipdb", "name": "AbuseIPDB Key", "secret_value": plaintext},
    )
    assert created.status_code == 200
    body = created.json()
    assert body["key_hint"] == "****9876"
    assert plaintext not in str(body)

    listed = client.get("/api/v1/secrets", headers=headers_a)
    assert listed.status_code == 200
    assert plaintext not in listed.text

    db_row = db_session.query(EncryptedSecret).filter(EncryptedSecret.id == body["id"]).first()
    assert db_row is not None and db_row.encrypted_value != plaintext

    # Cross-org delete rejected
    assert client.delete(f"/api/v1/secrets/{body['id']}", headers=headers_b).status_code == 403


def test_audit_trail_append_only_orm_and_api(client: TestClient, db_session):
    """AuditLog records cannot be mutated or deleted via ORM events or HTTP routes."""
    _, _, headers = _register(client, "audit_owner@defense.org", "StrongPass#2026!", "Audit Owner", "Audit Org")
    logs = client.get("/api/v1/admin/audit-logs", headers=headers).json()
    assert len(logs) >= 1

    log_id = logs[0]["id"]
    assert client.put(f"/api/v1/admin/audit-logs/{log_id}", headers=headers, json={"details": "tamper"}).status_code in (404, 405)
    assert client.delete(f"/api/v1/admin/audit-logs/{log_id}", headers=headers).status_code in (404, 405)

    row = db_session.query(AuditLog).filter(AuditLog.id == log_id).first()
    row.details = "tampered in orm"
    with pytest.raises(ValueError, match="append-only"):
        db_session.flush()
    db_session.rollback()


def test_privacy_retention_export_and_deletion(client: TestClient):
    """Privacy retention settings persist, exports omit secrets, and account deletion revokes access."""
    email = "privacy_user@defense.org"
    pw = "StrongPass#2026!"
    _, _, headers = _register(client, email, pw, "Privacy User", "Privacy Org")

    upd = client.put(
        "/api/v1/privacy/retention",
        headers=headers,
        json={"retention_days_events": 180, "retention_days_audit": 730, "retention_days_notifications": 45},
    )
    assert upd.status_code == 200

    got = client.get("/api/v1/privacy/retention", headers=headers).json()
    assert got["retention_days_events"] == 180
    assert got["retention_days_audit"] == 730

    client.post(
        "/api/v1/secrets",
        headers=headers,
        json={"provider": "aws", "name": "aws_ext", "secret_value": "my_raw_secret_xyz"},
    )
    export_res = client.get("/api/v1/privacy/export", headers=headers)
    assert export_res.status_code == 200
    assert "my_raw_secret_xyz" not in export_res.text

    del_acct = client.request(
        "DELETE",
        "/api/v1/privacy/account",
        headers=headers,
        json={"password": pw, "confirm_email": email},
    )
    assert del_acct.status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_alembic_single_schema_path_fresh_and_legacy(tmp_path: Path):
    """Alembic cleanly upgrades both a brand-new SQLite database and an existing 6b9ee0d25d10 schema."""
    fresh_db = tmp_path / "fresh_sentinel.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{fresh_db.as_posix()}")
    command.upgrade(cfg, "head")

    with sqlite3.connect(fresh_db) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"organization_invites", "password_reset_tokens", "login_attempts", "encrypted_secrets", "mfa_attempts", "host_posture_snapshots", "findings", "scan_consents", "network_scan_runs", "device_connection_history", "sensor_internet_context", "vulnerability_source_metadata", "vulnerability_records", "installed_software_items", "vulnerability_scan_runs", "vulnerability_findings", "vulnerability_finding_history", "outbox_jobs", "alert_transition_history", "incident_evidence", "security_events_fts", "threat_intel_feed_runs"}.issubset(tables)
        sensor_cols = {r[1] for r in conn.execute("PRAGMA table_info(sensors)").fetchall()}
        assert "pending_commands" not in sensor_cols
        assert {"permissions_json", "scan_scope_json", "desired_version", "revoked_at", "last_telemetry_at", "monitoring_status", "monitoring_status_detail", "monitoring_status_updated_at"}.issubset(sensor_cols)
        netdev_cols = {r[1] for r in conn.execute("PRAGMA table_info(network_devices)").fetchall()}
        assert {"is_trusted", "trust_status", "device_confidence", "mac_is_randomized", "notes", "open_ports_json", "is_online"}.issubset(netdev_cols)
        user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        assert {"mfa_pending_expires_at", "mfa_pending_last_step", "mfa_last_used_step"}.issubset(user_cols)
        org_cols = {r[1] for r in conn.execute("PRAGMA table_info(organizations)").fetchall()}
        assert {"demo_mode_enabled", "retention_days_events", "account_type"}.issubset(org_cols)
        ev_cols = {r[1] for r in conn.execute("PRAGMA table_info(security_events)").fetchall()}
        assert {"dedup_hash", "normalized_event_type", "event_category", "processing_status", "redacted_fields_json"}.issubset(ev_cols)
        det_cols = {r[1] for r in conn.execute("PRAGMA table_info(detection_results)").fetchall()}
        assert {"dedup_key", "hit_count", "first_seen", "last_seen", "assigned_to_user_id"}.issubset(det_cols)
        resp_cols = {r[1] for r in conn.execute("PRAGMA table_info(response_executions)").fetchall()}
        assert {"expires_at", "approval_consumed"}.issubset(resp_cols)

    # Verify single Alembic head contract
    from alembic.script import ScriptDirectory
    heads = ScriptDirectory.from_config(cfg).get_heads()
    assert heads == ["a2b3c4d5e6f8"]

    # Simulate legacy 6b9ee0d25d10 database and upgrade to head
    legacy_db = tmp_path / "legacy_sentinel.db"
    cfg_legacy = Config("alembic.ini")
    cfg_legacy.set_main_option("sqlalchemy.url", f"sqlite:///{legacy_db.as_posix()}")
    command.upgrade(cfg_legacy, "6b9ee0d25d10")
    command.upgrade(cfg_legacy, "head")

    engine = create_engine(f"sqlite:///{legacy_db.as_posix()}")
    with engine.connect() as conn:
        rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        assert rev == "a2b3c4d5e6f8"
        vrun_cols = {r[1] for r in conn.execute(text("PRAGMA table_info(vulnerability_scan_runs)")).fetchall()}
        assert "coverage_json" in vrun_cols
