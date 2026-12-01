"""Comprehensive Auth Lifecycle, Session Revocation, Dashboard & Public Demo Verification Tests."""
from datetime import timedelta
import uuid

from fastapi.testclient import TestClient

from backend.app.core.security import create_access_token, decode_token
from backend.app.main import app


def _register_user(client: TestClient, email: str, password: str = "StrongPass123!@#", org: str = "Alpha Sec"):
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": "Sec Tester",
            "organization_name": org,
            "account_type": "organization",
        },
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_full_auth_dashboard_and_session_lifecycle(db_session):
    client = TestClient(app)
    uid = uuid.uuid4().hex[:8]
    email1 = f"lifecycle-{uid}@alpha.org"
    email2 = f"other-{uid}@beta.org"

    # 1. Register + valid login
    _register_user(client, email1, org=f"Alpha Corp {uid}")
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email1, "password": "StrongPass123!@#"},
    )
    assert login_res.status_code == 200
    data = login_res.json()
    token = data["access_token"]
    org_id = data["organizations"][0]["id"]
    payload = decode_token(token)
    assert payload is not None
    assert payload["sub"] == data["user_id"]
    assert "sid" in payload
    assert data["session_id"] == payload["sid"]

    # 2. Invalid credentials rejected
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": email1, "password": "WrongPassword999!"},
    )
    assert bad_login.status_code == 401

    # 3. Valid JWT works on /auth/me, /demo-mode, /notifications, /dashboard/stats
    headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert client.get("/api/v1/demo-mode", headers=headers).status_code == 200
    notif_res = client.get("/api/v1/notifications?unread_only=true", headers=headers)
    assert notif_res.status_code == 200
    assert isinstance(notif_res.json(), list)

    dash_res = client.get("/api/v1/dashboard/stats", headers=headers)
    assert dash_res.status_code == 200
    dash = dash_res.json()
    # Genuine empty dataset for fresh org
    assert dash["total_assets"] == 0
    assert dash["total_events_24h"] == 0
    assert dash["open_incidents"] == 0

    # 4. Expired JWT rejected
    expired_jwt = create_access_token(
        {"sub": data["user_id"], "email": email1, "sid": payload["sid"]},
        expires_delta=timedelta(minutes=-5),
    )
    assert client.get("/api/v1/dashboard/stats", headers={"Authorization": f"Bearer {expired_jwt}"}).status_code == 401

    # 5. Invalid/tampered JWT rejected
    assert client.get("/api/v1/dashboard/stats", headers={"Authorization": "Bearer invalid.jwt.token"}).status_code == 401

    # 6. Unauthenticated access to private routes rejected
    assert client.get("/api/v1/dashboard/stats").status_code == 401
    assert client.get("/api/v1/demo-mode").status_code == 401

    # 7. Organization isolation enforced
    other_reg = _register_user(client, email2, org=f"Beta Corp {uid}")
    other_org_id = other_reg["organizations"][0]["id"]
    assert client.get(
        "/api/v1/dashboard/stats",
        headers={"Authorization": f"Bearer {token}", "X-Organization-Id": other_org_id},
    ).status_code == 403

    # 8. Logout invalidates server-side session
    logout_res = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_res.status_code == 200

    # 9. Revoked session token rejected
    assert client.get("/api/v1/dashboard/stats", headers=headers).status_code == 401
    assert client.get("/api/v1/demo-mode", headers=headers).status_code == 401

    # 10. Public demo works without any private JWT
    pub_res = client.get("/api/v1/public-demo/overview")
    assert pub_res.status_code == 200
    assert pub_res.json()["is_demo"] is True
    assert pub_res.json()["read_only"] is True
