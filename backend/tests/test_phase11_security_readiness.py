from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from backend.app.config import Settings, settings
from backend.app.core.audit import resolve_client_ip
from backend.app.main import app


def _fake_request(remote_host: str, headers: dict[str, str] | None = None):
    return SimpleNamespace(
        client=SimpleNamespace(host=remote_host),
        headers=headers or {},
        state=SimpleNamespace(),
    )


def test_trusted_proxies_fail_closed_on_invalid_or_wildcard():
    for bad_value in ["*", "0.0.0.0/0", "::/0", "", "   ", "not-an-ip", "127.0.0.1,*"]:
        with pytest.raises(ValidationError):
            Settings(ENVIRONMENT="development", TRUSTED_PROXIES=bad_value)


def test_trusted_proxies_accepts_explicit_ips_and_cidrs():
    cfg = Settings(ENVIRONMENT="development", TRUSTED_PROXIES="127.0.0.1,::1,10.24.0.0/16")
    assert cfg.TRUSTED_PROXIES == ["127.0.0.1", "::1", "10.24.0.0/16"]


def test_resolve_client_ip_rejects_untrusted_spoofed_headers(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["127.0.0.1"])
    req = _fake_request(
        "198.51.100.42",
        {"x-forwarded-for": "203.0.113.9", "x-real-ip": "203.0.113.10"},
    )
    assert resolve_client_ip(req) == "198.51.100.42"


def test_resolve_client_ip_uses_rightmost_untrusted_hop(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["127.0.0.1", "10.10.0.0/16"])
    # Client spoofed 1.2.3.4 on the left; proxy appended real client 203.0.113.99 and internal hop 10.10.1.5
    req = _fake_request(
        "10.10.1.2",
        {"x-forwarded-for": "1.2.3.4, 203.0.113.99, 10.10.1.5"},
    )
    assert resolve_client_ip(req) == "203.0.113.99"


def test_resolve_client_ip_handles_multiple_hops_and_malformed_values(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["10.10.0.0/16", "172.16.0.0/12"])
    # Multiple trusted hops on the right + malformed hop + real client IP
    req_multi = _fake_request(
        "10.10.2.8",
        {"x-forwarded-for": "spoofed, 198.51.100.77, not-an-ip, 172.16.0.4, 10.10.2.1"},
    )
    assert resolve_client_ip(req_multi) == "198.51.100.77"

    # All X-Forwarded-For entries malformed -> falls back to valid X-Real-IP, else direct peer
    req_malformed = _fake_request(
        "10.10.2.8",
        {"x-forwarded-for": "invalid1, 999.999.999.999", "x-real-ip": "bad-ip"},
    )
    assert resolve_client_ip(req_malformed) == "10.10.2.8"


def test_login_rate_limit_and_audit_log_use_resolved_client_ip(client: TestClient, db_session, monkeypatch):
    from backend.app.models.auth import AuditLog

    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["testclient", "10.10.0.0/16"])
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)

    # Spoofed leftmost IP 1.2.3.4 must be ignored; real rightmost untrusted IP 203.0.113.88 must be audited
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "nonexistent-proxy-audit@example.com", "password": "WrongPassword123!"},
        headers={"X-Forwarded-For": "1.2.3.4, 203.0.113.88, 10.10.1.9"},
    )
    assert res.status_code == 401

    latest_log = (
        db_session.query(AuditLog)
        .filter(AuditLog.user_email == "nonexistent-proxy-audit@example.com")
        .order_by(AuditLog.created_at.desc())
        .first()
    )
    assert latest_log is not None
    assert latest_log.ip_address == "203.0.113.88"

    # Second failed login from same resolved IP (even with a different spoofed leftmost IP)
    res2 = client.post(
        "/api/v1/auth/login",
        json={"email": "nonexistent-proxy-audit@example.com", "password": "WrongPassword123!"},
        headers={"X-Forwarded-For": "5.6.7.8, 203.0.113.88, 10.10.1.9"},
    )
    assert res2.status_code == 401

    # Third attempt hits rate limit (429) keyed on resolved IP/email
    res3 = client.post(
        "/api/v1/auth/login",
        json={"email": "nonexistent-proxy-audit@example.com", "password": "WrongPassword123!"},
        headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.88, 10.10.1.9"},
    )
    assert res3.status_code == 429


def test_staging_token_no_path_bypass_and_demo_invite_locks(client: TestClient, monkeypatch):
    token = "staging-gate-token-with-sufficient-length-32"
    monkeypatch.setattr(settings, "STAGING_ACCESS_PROTECTION_ENABLED", True)
    monkeypatch.setattr(settings, "STAGING_ACCESS_TOKEN", token)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "PUBLIC_DEMO_ENABLED", False)
    monkeypatch.setattr(settings, "INVITE_ONLY_REGISTRATION", True)

    # Alternate paths cannot bypass staging token
    for path in [
        "/health/",
        "/docs",
        "/openapi.json",
        "/redoc",
        "/api/v1/public-demo/overview",
        "/api/v1/auth/me",
    ]:
        assert client.get(path).status_code == 401, f"Expected 401 on {path}"

    # With valid staging token: PUBLIC_DEMO_ENABLED=false returns 503 and invite-only blocks uninvited signup
    headers = {"X-Staging-Access-Key": token}
    demo_res = client.get("/api/v1/public-demo/overview", headers=headers)
    assert demo_res.status_code == 503

    reg_res = client.post(
        "/api/v1/auth/register",
        headers=headers,
        json={
            "email": "uninvited-staging@example.com",
            "password": "StrongPassword!123",
            "full_name": "Uninvited User",
            "organization_name": "Uninvited Org",
        },
    )
    assert reg_res.status_code == 403


def test_staging_access_protection_requires_token_to_start():
    with pytest.raises(ValidationError):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            SECRETS_ENCRYPTION_KEY="k" * 44,
            INITIAL_ADMIN_PASSWORD="StrongStagingPassword123!",
            STAGING_ACCESS_PROTECTION_ENABLED=True,
            STAGING_ACCESS_TOKEN="too-short",
        )


def test_staging_access_gate_protects_apis_while_allowing_health(monkeypatch):
    token = "staging-gate-token-with-sufficient-length-32"
    monkeypatch.setattr(settings, "STAGING_ACCESS_PROTECTION_ENABLED", True)
    monkeypatch.setattr(settings, "STAGING_ACCESS_TOKEN", token)
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    client = TestClient(app)

    # /health remains reachable for platform health checks without leaking dialect/environment
    health_res = client.get("/health")
    assert health_res.status_code == 200
    health_json = health_res.json()
    assert health_json["status"] == "healthy"
    assert health_json["database"] == {"status": "connected"}
    assert "dialect" not in health_json["database"]
    assert "environment" not in health_json

    # Unauthenticated / and /api/v1/* are blocked without X-Staging-Access-Key
    assert client.get("/").status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": "a@b.com", "password": "x"}).status_code == 401
    assert client.get("/api/v1/dashboard/stats").status_code == 401

    # Valid X-Staging-Access-Key passes the staging gate, while normal JWT auth still enforces 401 on protected routes
    assert client.get("/", headers={"X-Staging-Access-Key": token}).status_code == 200
    assert (
        client.get("/api/v1/dashboard/stats", headers={"X-Staging-Access-Key": token}).status_code
        == 401
    )
