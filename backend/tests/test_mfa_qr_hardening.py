"""Focused security integration tests for MFA QR enrollment hardening and replay protection."""
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from backend.app.config import Settings, settings
from backend.app.core.crypto import decrypt_secret, generate_totp_code
from backend.app.models.auth import AuditLog, User


def _register_user(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "MFA Tester",
            "organization_name": f"MFA Org {email.split('@')[0]}",
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    return {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": data["organizations"][0]["id"]}


def test_encryption_key_alias_single_pending_secret_and_no_store(client: TestClient, db_session, monkeypatch):
    """ENCRYPTION_KEY env var works as alias; pending secret is encrypted, rotated on re-setup, and marked no-store."""
    custom_key = "test-encryption-key-material-at-least-32-chars!"
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("SECRET_KEY", "x" * 40)
    monkeypatch.setenv("INITIAL_ADMIN_PASSWORD", "StrongAdminPassword#2026!")
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("ENCRYPTION_KEY", custom_key)
    aliased = Settings(_env_file=None)
    assert aliased.SECRETS_ENCRYPTION_KEY == custom_key

    monkeypatch.setattr(settings, "SECRETS_ENCRYPTION_KEY", custom_key)
    email = "pending_rotate@defense.org"
    headers = _register_user(client, email, "StrongPass#2026!")

    first_setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert first_setup.status_code == 200
    assert "no-store" in first_setup.headers.get("cache-control", "").lower()
    first_data = first_setup.json()
    assert first_data["expires_in_seconds"] == 600
    assert first_data["expires_at"]
    secret_1 = first_data["secret"]

    user = db_session.query(User).filter(User.email == email).first()
    assert user.mfa_pending_secret and user.mfa_pending_secret != secret_1
    assert decrypt_secret(user.mfa_pending_secret) == secret_1

    # Starting another setup overwrites the single pending enrollment with a fresh secret
    second_setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert second_setup.status_code == 200
    secret_2 = second_setup.json()["secret"]
    assert secret_2 != secret_1
    db_session.refresh(user)
    assert decrypt_secret(user.mfa_pending_secret) == secret_2

    # Code for overwritten secret_1 must no longer activate enrollment
    stale_try = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(secret_1)})
    assert stale_try.status_code == 400


def test_expired_pending_enrollment_is_deleted_and_audited(client: TestClient, db_session):
    """Expired pending secret (10 min TTL) is deleted on attempt and writes MFA_ENROLLMENT_FAILED."""
    email = "expired_mfa@defense.org"
    headers = _register_user(client, email, "StrongPass#2026!")

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]

    user = db_session.query(User).filter(User.email == email).first()
    user.mfa_pending_expires_at = datetime.utcnow() - timedelta(seconds=5)
    db_session.commit()

    res = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(secret)})
    assert res.status_code == 400
    assert "expired" in res.json()["detail"].lower()

    db_session.expire_all()
    refreshed = db_session.query(User).filter(User.email == email).first()
    assert refreshed.mfa_pending_secret is None
    assert refreshed.mfa_pending_expires_at is None
    assert refreshed.mfa_pending_last_step is None

    failed_audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.user_email == email, AuditLog.action == "MFA_ENROLLMENT_FAILED")
        .first()
    )
    assert failed_audit is not None
    assert secret not in (failed_audit.details or "")


def test_reenroll_when_mfa_enabled_requires_password_and_totp(client: TestClient, db_session, monkeypatch):
    """When MFA is active, starting a new enrollment requires valid current password + non-replayed TOTP."""
    clock = {"t": 1_700_000_040}
    monkeypatch.setattr("backend.app.core.crypto.time.time", lambda: clock["t"])

    email = "reenroll@defense.org"
    pw = "StrongPass#2026!"
    headers = _register_user(client, email, pw)

    s1 = client.post("/api/v1/auth/mfa/setup", headers=headers).json()["secret"]
    en1 = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(s1)})
    assert en1.status_code == 200
    backup_code_1 = en1.json()["backup_codes"][0]

    clock["t"] += 30
    assert client.post("/api/v1/auth/mfa/setup", headers=headers).status_code == 400
    assert client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": "WrongPassword!9", "code": generate_totp_code(s1)}).status_code == 401
    assert client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": pw, "code": "000000"}).status_code == 401
    # Backup code alone is rejected for re-enrollment; live TOTP code required
    assert client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": pw, "code": backup_code_1}).status_code == 401

    s2_res = client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": pw, "code": generate_totp_code(s1)})
    assert s2_res.status_code == 200
    assert "no-store" in s2_res.headers.get("cache-control", "").lower()
    s2 = s2_res.json()["secret"]
    assert s2 != s1

    # Verify new secret in /mfa/enable clears pending and activates s2
    en2 = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(s2)})
    assert en2.status_code == 200 and "no-store" in en2.headers.get("cache-control", "").lower()

    user = db_session.query(User).filter(User.email == email).first()
    assert user.mfa_pending_secret is None
    assert decrypt_secret(user.mfa_secret) == s2


def test_enrollment_verification_rate_limiting(client: TestClient, db_session):
    """Repeated failed enrollment verification attempts return 429 and audit failure."""
    email = "ratelimit_mfa@defense.org"
    headers = _register_user(client, email, "StrongPass#2026!")

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    secret = setup.json()["secret"]

    for _ in range(settings.MFA_VERIFY_RATE_LIMIT_MAX_ATTEMPTS):
        res = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": "000000"})
        assert res.status_code == 400

    blocked = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": generate_totp_code(secret)})
    assert blocked.status_code == 429
    assert blocked.headers.get("retry-after")

    fail_count = (
        db_session.query(AuditLog)
        .filter(AuditLog.user_email == email, AuditLog.action == "MFA_ENROLLMENT_FAILED")
        .count()
    )
    assert fail_count >= settings.MFA_VERIFY_RATE_LIMIT_MAX_ATTEMPTS + 1


def test_totp_replay_blocked_and_backup_code_regeneration_reauth(client: TestClient, db_session, monkeypatch):
    """TOTP replay fails on enrollment/login/reauth; backup codes are hashed, single-use, and require re-auth to rotate."""
    clock = {"t": 1_700_000_040}
    monkeypatch.setattr("backend.app.core.crypto.time.time", lambda: clock["t"])

    email = "replay_backup@defense.org"
    pw = "StrongPass#2026!"
    headers = _register_user(client, email, pw)

    setup = client.post("/api/v1/auth/mfa/setup", headers=headers).json()
    secret = setup["secret"]
    enroll_code = generate_totp_code(secret)

    enable_res = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": enroll_code})
    assert enable_res.status_code == 200
    backup_codes = enable_res.json()["backup_codes"]
    assert len(backup_codes) == 6

    # Re-calling /mfa/enable in same step fails cleanly (pending cleared)
    assert client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": enroll_code}).status_code == 400

    # Same-step replay via inline login fails
    replay_inline = client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": enroll_code})
    assert replay_inline.status_code == 401

    # Advance step: login succeeds, and replaying that login code immediately fails
    clock["t"] += 30
    login_code = generate_totp_code(secret)
    ok_login = client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": login_code})
    assert ok_login.status_code == 200
    replay_login = client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": login_code})
    assert replay_login.status_code == 401

    # /auth/me reports count, never plaintext backup codes
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["mfa_enabled"] is True and me["backup_codes_remaining"] == 6

    user = db_session.query(User).filter(User.email == email).first()
    for plain in backup_codes:
        assert plain not in (user.mfa_backup_codes_hash or "")

    # Single-use backup code login consumes one code
    b0 = backup_codes[0]
    assert client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": b0}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": b0}).status_code == 401
    assert client.get("/api/v1/auth/me", headers=headers).json()["backup_codes_remaining"] == 5

    # Regenerating backup codes requires valid password + fresh-step TOTP
    clock["t"] += 30
    assert client.post("/api/v1/auth/mfa/backup-codes/regenerate", headers=headers, json={"password": "Wrong#Password99", "code": generate_totp_code(secret)}).status_code == 401
    assert client.post("/api/v1/auth/mfa/backup-codes/regenerate", headers=headers, json={"password": pw, "code": "000000"}).status_code == 401

    regen = client.post(
        "/api/v1/auth/mfa/backup-codes/regenerate",
        headers=headers,
        json={"password": pw, "code": generate_totp_code(secret)},
    )
    assert regen.status_code == 200
    assert "no-store" in regen.headers.get("cache-control", "").lower()
    new_codes = regen.json()["backup_codes"]
    assert len(new_codes) == 6 and set(new_codes) != set(backup_codes)

    # Previous unused backup code invalidated; new backup code works
    assert client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": backup_codes[1]}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": email, "password": pw, "mfa_code": new_codes[0]}).status_code == 200

    # Verify audit trail includes enrollment started/enabled/regenerated and contains ZERO secrets or codes
    audits = db_session.query(AuditLog).filter(AuditLog.user_email == email).all()
    actions = {a.action for a in audits}
    assert {"MFA_ENROLLMENT_STARTED", "MFA_ENABLED", "MFA_VERIFY_FAILED", "MFA_BACKUP_CODES_REGENERATED"}.issubset(actions)
    for entry in audits:
        details = entry.details or ""
        assert secret not in details
        assert "otpauth://" not in details
        assert enroll_code not in details
        assert login_code not in details
        for c in backup_codes + new_codes:
            assert c not in details
