import uuid
from fastapi.testclient import TestClient

from backend.app.config import settings
from backend.app.models.auth import AuditLog


def test_sec02_registration_rate_limit_redis_db_fallback_and_invite_only(client: TestClient, db_session, monkeypatch):
    # Clear any testclient key in Redis first
    import redis
    r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
    r.delete("sentinel:reg_rl:testclient")

    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_ENFORCE_LOCAL", True, raising=False)
    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS", 2, raising=False)
    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_WINDOW_SECONDS", 60, raising=False)

    # 1. Normal registration
    u1 = client.post(
        "/api/v1/auth/register",
        json={"email": f"reg1_{uuid.uuid4().hex[:6]}@defense.org", "password": "Password123!", "full_name": "Reg One", "organization_name": "RegOrg1"},
    )
    assert u1.status_code == 200, u1.text

    # 2. Duplicate email returns generic non-enumerating message
    dup_email = f"dup_{uuid.uuid4().hex[:6]}@defense.org"
    u2 = client.post(
        "/api/v1/auth/register",
        json={"email": dup_email, "password": "Password123!", "full_name": "Reg Two", "organization_name": "RegOrg2"},
    )
    assert u2.status_code == 200
    u_dup = client.post(
        "/api/v1/auth/register",
        json={"email": dup_email, "password": "Password123!", "full_name": "Reg Dup", "organization_name": "RegOrgDup"},
    )
    # 3rd attempt hits Redis limit=2 (429) or duplicate check (400 generic)
    assert u_dup.status_code in (400, 429)
    if u_dup.status_code == 400:
        assert "already exists" not in u_dup.json()["detail"].lower()

    # 3. Exceed Redis IP rate limit -> 429 + AuditLog
    u3 = client.post(
        "/api/v1/auth/register",
        json={"email": f"reg3_{uuid.uuid4().hex[:6]}@defense.org", "password": "Password123!", "full_name": "Reg Three", "organization_name": "RegOrg3"},
    )
    assert u3.status_code == 429
    assert db_session.query(AuditLog).filter(AuditLog.action == "REGISTRATION_RATE_LIMITED").count() >= 1

    r.delete("sentinel:reg_rl:testclient")

    # 4. DB fallback when Redis is unreachable
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:6399/0", raising=False)
    u4 = client.post(
        "/api/v1/auth/register",
        json={"email": f"reg4_{uuid.uuid4().hex[:6]}@defense.org", "password": "Password123!", "full_name": "Reg Four", "organization_name": "RegOrg4"},
    )
    assert u4.status_code == 429  # DB AuditLog already has >=2 attempts for 'testclient'

    # 5. Untrusted client cannot spoof X-Forwarded-For to bypass IP limit
    spoof = client.post(
        "/api/v1/auth/register",
        headers={"X-Forwarded-For": "198.51.100.200"},
        json={"email": f"spoof_{uuid.uuid4().hex[:6]}@defense.org", "password": "Password123!", "full_name": "Spoof", "organization_name": "SpoofOrg"},
    )
    assert spoof.status_code == 429

    # 6. Invite-only registration enforcement
    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_ENFORCE_LOCAL", False, raising=False)
    monkeypatch.setattr(settings, "INVITE_ONLY_REGISTRATION", True, raising=False)
    blocked = client.post(
        "/api/v1/auth/register",
        json={"email": f"uninv_{uuid.uuid4().hex[:6]}@defense.org", "password": "Password123!", "full_name": "Uninvited", "organization_name": "UninvOrg"},
    )
    assert blocked.status_code == 403
