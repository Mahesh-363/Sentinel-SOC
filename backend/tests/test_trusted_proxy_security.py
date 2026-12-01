from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings, settings
from backend.app.core.audit import get_client_ip, resolve_client_ip
from backend.app.core.ip_utils import is_trusted_proxy


def _make_request(peer_host: str, headers: dict[str, str] | None = None):
    return SimpleNamespace(
        client=SimpleNamespace(host=peer_host),
        headers={k.lower(): v for k, v in (headers or {}).items()},
        state=SimpleNamespace(),
    )


def test_dockerfile_disallows_wildcard_forwarded_allow_ips():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "--forwarded-allow-ips=*" not in dockerfile
    assert "--forwarded-allow-ips=" in dockerfile
    assert "TRUSTED_PROXIES" in dockerfile


def test_settings_rejects_wildcard_trusted_proxies():
    with pytest.raises(ValueError, match="Wildcard '\\*' is disallowed in TRUSTED_PROXIES"):
        Settings(TRUSTED_PROXIES="*")


def test_trusted_proxy_exact_and_cidr_matching():
    proxies = ["127.0.0.1", "10.20.0.0/16", "::1"]
    assert is_trusted_proxy("127.0.0.1", proxies) is True
    assert is_trusted_proxy("10.20.5.42", proxies) is True
    assert is_trusted_proxy("::1", proxies) is True
    assert is_trusted_proxy("192.168.1.10", proxies) is False
    assert is_trusted_proxy("testclient", proxies) is False


def test_untrusted_peer_cannot_spoof_forwarded_headers(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["127.0.0.1", "10.0.0.0/8"])
    req = _make_request(
        "198.51.100.25",
        {"X-Forwarded-For": "203.0.113.99, 10.0.0.1", "X-Real-IP": "203.0.113.99"},
    )
    assert resolve_client_ip(req) == "198.51.100.25"
    assert get_client_ip(req) == "198.51.100.25"


def test_trusted_proxy_resolves_valid_forwarded_ip_and_rejects_garbage(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["127.0.0.1", "10.0.0.0/8"])

    req_xff = _make_request(
        "10.0.1.5",
        {"X-Forwarded-For": "203.0.113.50, 10.0.1.5", "X-Real-IP": "203.0.113.51"},
    )
    assert resolve_client_ip(req_xff) == "203.0.113.50"

    req_invalid_xff = _make_request(
        "10.0.1.5",
        {"X-Forwarded-For": "not-an-ip", "X-Real-IP": "203.0.113.51"},
    )
    assert resolve_client_ip(req_invalid_xff) == "203.0.113.51"

    req_all_invalid = _make_request(
        "10.0.1.5",
        {"X-Forwarded-For": "bad-value", "X-Real-IP": "also-bad"},
    )
    assert resolve_client_ip(req_all_invalid) == "10.0.1.5"


def test_registration_rate_limit_respects_trusted_proxy_only(
    client: TestClient, db_session, monkeypatch
):
    from backend.app.models.auth import AuditLog
    db_session.query(AuditLog).filter(
        AuditLog.ip_address.in_(["testclient", "198.51.100.10", "198.51.100.11", "198.51.100.12"])
    ).delete(synchronize_session=False)
    db_session.commit()

    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_ENFORCE_LOCAL", True)
    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS", 1)
    monkeypatch.setattr(settings, "REGISTRATION_RATE_LIMIT_WINDOW_SECONDS", 300)
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["127.0.0.1", "::1"])

    # First registration from untrusted TestClient peer succeeds
    r1 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "proxytest1@example.com",
            "password": "StrongPassword!123",
            "full_name": "Proxy Test 1",
            "organization_name": "Proxy Org 1",
        },
        headers={"X-Forwarded-For": "198.51.100.10"},
    )
    assert r1.status_code == 200

    # Second registration from same untrusted peer with DIFFERENT spoofed X-Forwarded-For is still rate-limited
    r2 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "proxytest2@example.com",
            "password": "StrongPassword!123",
            "full_name": "Proxy Test 2",
            "organization_name": "Proxy Org 2",
        },
        headers={"X-Forwarded-For": "198.51.100.11"},
    )
    assert r2.status_code == 429

    # Now trust "testclient" (simulating a configured reverse proxy) and verify per-forwarded-IP rate limit
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", ["testclient"])
    r3 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "proxytest3@example.com",
            "password": "StrongPassword!123",
            "full_name": "Proxy Test 3",
            "organization_name": "Proxy Org 3",
        },
        headers={"X-Forwarded-For": "198.51.100.12"},
    )
    assert r3.status_code == 200

    r4 = client.post(
        "/api/v1/auth/register",
        json={
            "email": "proxytest4@example.com",
            "password": "StrongPassword!123",
            "full_name": "Proxy Test 4",
            "organization_name": "Proxy Org 4",
        },
        headers={"X-Forwarded-For": "198.51.100.12"},
    )
    assert r4.status_code == 429
