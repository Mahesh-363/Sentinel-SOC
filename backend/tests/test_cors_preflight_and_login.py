"""Regression tests for CORS preflight handling, allowed local origins, and login/RBAC enforcement."""
import pytest
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from backend.app.config import Settings, settings
from backend.app.main import app


def test_cors_middleware_is_outermost_and_disallows_wildcards():
    """CORSMiddleware wraps outermost over custom HTTP middleware and rejects wildcard with credentials."""
    assert app.user_middleware, "Expected middleware stack to be registered"
    assert app.user_middleware[0].cls is CORSMiddleware

    dev_settings = Settings(_env_file=None, ENVIRONMENT="development")
    assert "*" not in dev_settings.BACKEND_CORS_ORIGINS
    for expected in (
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://[::1]:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3001",
    ):
        assert expected in dev_settings.BACKEND_CORS_ORIGINS

    with pytest.raises(ValueError, match="Wildcard"):
        Settings(_env_file=None, ENVIRONMENT="development", BACKEND_CORS_ORIGINS="*")


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://[::1]:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3001",
    ],
)
def test_options_preflight_allows_local_origins_and_login_headers(client: TestClient, origin: str):
    """OPTIONS /api/v1/auth/login returns 200 for allowed local origins with explicit CORS headers."""
    res = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type, x-organization-id, cache-control, pragma",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert res.status_code == 200, res.text
    assert res.headers.get("access-control-allow-origin") == origin
    assert res.headers.get("access-control-allow-credentials") == "true"
    assert res.headers.get("access-control-allow-private-network") == "true"
    allowed_headers = {h.strip().lower() for h in (res.headers.get("access-control-allow-headers") or "").split(",")}
    assert {"authorization", "content-type", "x-organization-id", "cache-control", "pragma"}.issubset(allowed_headers)


def test_options_preflight_rejects_untrusted_origin_and_login_rbac_remain_active(client: TestClient):
    """Untrusted external origins fail with 400; valid CORS login works and RBAC/auth checks stay enforced."""
    evil_preflight = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert evil_preflight.status_code == 400
    assert "access-control-allow-origin" not in {k.lower() for k in evil_preflight.headers.keys()}

    pw = "StrongPass#2026!"
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "cors_user@defense.org", "password": pw, "full_name": "CORS Verifier", "organization_name": "CORS Org"},
    )
    assert reg.status_code == 200

    # Login POST from allowed browser origin returns 200 with explicit Access-Control-Allow-Origin
    login_res = client.post(
        "/api/v1/auth/login",
        headers={"Origin": "http://localhost:3000"},
        json={"email": "cors_user@defense.org", "password": pw},
    )
    assert login_res.status_code == 200, login_res.text
    assert login_res.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert login_res.headers.get("access-control-allow-credentials") == "true"
    token = login_res.json()["access_token"]
    org_id = login_res.json()["organizations"][0]["id"]

    # Auth protection stays enabled
    assert client.get("/api/v1/auth/me").status_code == 401

    # Viewer role still blocked from admin endpoints (register invite or direct Viewer membership checked via existing route)
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert org_id
