from fastapi.testclient import TestClient

from backend.app.api.v1 import public_demo
from backend.app.config import settings
from backend.app.models.assets import Asset


def test_public_demo_readonly_isolation_hardening_and_killswitch(
    client: TestClient, db_session, monkeypatch
):
    public_demo._RL_BUCKETS.clear()

    # 1. Create a real tenant with real private asset (must NEVER leak to public demo)
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "real_tenant@defense.org",
            "password": "StrongPassword!123",
            "full_name": "Real Admin",
            "organization_name": "Real Private Corp",
        },
    )
    assert reg.status_code == 200
    real_org_id = reg.json()["organizations"][0]["id"]
    real_token = reg.json()["access_token"]
    db_session.add(
        Asset(
            organization_id=real_org_id,
            hostname="SECRET-REAL-FINANCE-DB",
            os_family="Linux",
            asset_type="Server",
            is_demo=False,
        )
    )
    db_session.commit()

    # 2. Anonymous visitor can read all public-demo GET endpoints without auth
    for path in (
        "/api/v1/public-demo/status",
        "/api/v1/public-demo/overview",
        "/api/v1/public-demo/assets",
        "/api/v1/public-demo/network",
        "/api/v1/public-demo/events",
        "/api/v1/public-demo/vulnerabilities",
        "/api/v1/public-demo/threat-intel",
        "/api/v1/public-demo/detections",
        "/api/v1/public-demo/incidents",
        "/api/v1/public-demo/aws",
        "/api/v1/public-demo/ai-briefing",
    ):
        res = client.get(path)
        assert res.status_code == 200, f"{path} failed: {res.text}"
        assert res.headers.get("X-Content-Type-Options") == "nosniff"
        assert res.headers.get("X-Frame-Options") == "DENY"

    # 3. Manipulated X-Organization-Id header cannot access real tenant data
    spoofed = client.get(
        "/api/v1/public-demo/assets",
        headers={"X-Organization-Id": real_org_id},
    )
    assert spoofed.status_code == 200
    hostnames = {a["hostname"] for a in spoofed.json()}
    assert "SECRET-REAL-FINANCE-DB" not in hostnames
    assert "demo-edge-web01" in hostnames

    # 4. Non-GET methods on public-demo are rejected (405)
    assert client.post("/api/v1/public-demo/assets", json={"hostname": "x"}).status_code == 405
    assert client.delete("/api/v1/public-demo/assets").status_code == 405

    # 5. Dangerous real endpoints require authentication (401)
    for method, ep, body in (
        ("POST", "/api/v1/network/scans", {"cidr": "192.168.1.0/24"}),
        ("GET", "/api/v1/sensors", None),
        ("POST", "/api/v1/sensors/enroll", {"enrollment_token": "bogus", "hostname": "x", "os_type": "Linux", "os_version": "1"}),
        ("POST", "/api/v1/aws/accounts", {"account_id": "123456789012"}),
        ("POST", "/api/v1/response/trigger", {"playbook_id": "1"}),
        ("GET", "/api/v1/secrets", None),
        ("GET", "/api/v1/admin/users", None),
    ):
        r = client.request(method, ep, json=body, headers={"X-Organization-Id": real_org_id})
        assert r.status_code in (401, 403), f"{method} {ep} returned {r.status_code}"

    # 6. Oversized payload rejected (413)
    oversized = client.post(
        "/api/v1/auth/login",
        content=b"x" * 100,
        headers={"Content-Length": str(settings.MAX_REQUEST_BODY_BYTES + 1)},
    )
    assert oversized.status_code == 413

    # 7. Rate limiting on anonymous public demo endpoints works (429)
    monkeypatch.setattr(settings, "REDIS_URL", None)
    monkeypatch.setattr(settings, "PUBLIC_DEMO_RATE_LIMIT_MAX_REQUESTS", 5)
    public_demo._RL_BUCKETS.clear()
    for _ in range(5):
        assert client.get("/api/v1/public-demo/status").status_code == 200
    limited = client.get("/api/v1/public-demo/status")
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers

    # 8. Emergency kill-switch disables public demo immediately without DB reset
    monkeypatch.setattr(settings, "PUBLIC_DEMO_ENABLED", False)
    disabled = client.get("/api/v1/public-demo/status")
    assert disabled.status_code == 503

    # 9. Real authenticated admin still works while public demo is disabled
    real_assets = client.get(
        "/api/v1/assets",
        headers={"Authorization": f"Bearer {real_token}", "X-Organization-Id": real_org_id},
    )
    assert real_assets.status_code == 200
    assert any(a["hostname"] == "SECRET-REAL-FINANCE-DB" for a in real_assets.json())
