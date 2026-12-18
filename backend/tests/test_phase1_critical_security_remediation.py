"""Phase 1 Critical Security Remediation regression tests."""
from datetime import datetime, timedelta, timezone
import jwt
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.auth_service import create_user_session
from backend.app.core.crypto import encrypt_secret, generate_totp_code, generate_totp_secret
from backend.app.core.security import (
    JWT_AUDIENCE,
    JWT_ISSUER,
    create_access_token,
    hash_password,
    hash_token,
)
from backend.app.models.ai import HelpdeskConversation, HelpdeskFeedback, HelpdeskMessage
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, OrganizationMembership, User, UserSession
from backend.app.models.incidents import Incident


def _seed_org_user(
    db: Session,
    email: str,
    org_name: str,
    role: str = "Organization Owner",
    *,
    password: str = "StrongPassword123!",
    mfa_enabled: bool = False,
    is_active: bool = True,
) -> tuple[User, Organization, str]:
    user = User(
        email=email,
        hashed_password=hash_password(password),
        full_name=email.split("@")[0],
        is_active=is_active,
        must_change_password=False,
        mfa_enabled=mfa_enabled,
    )
    totp_secret = None
    if mfa_enabled:
        totp_secret = generate_totp_secret()
        user.mfa_secret = encrypt_secret(totp_secret)
    db.add(user)
    db.flush()

    org = Organization(
        name=org_name,
        slug=org_name.lower().replace(" ", "-"),
        account_type="organization",
        is_active=True,
    )
    db.add(org)
    db.flush()

    db.add(OrganizationMembership(user_id=user.id, organization_id=org.id, role=role))
    db.commit()
    db.refresh(user)
    db.refresh(org)
    return user, org, totp_secret or ""


def _add_member(db: Session, email: str, org: Organization, role: str, *, is_active: bool = True) -> tuple[User, dict]:
    user = User(
        email=email,
        hashed_password=hash_password("StrongPassword123!"),
        full_name=email.split("@")[0],
        is_active=is_active,
        must_change_password=False,
    )
    db.add(user)
    db.flush()
    db.add(OrganizationMembership(user_id=user.id, organization_id=org.id, role=role))
    _, token = create_user_session(db, user)
    db.commit()
    return user, {"Authorization": f"Bearer {token}", "X-Organization-Id": org.id}


def test_mfa_challenge_token_rejected_on_me_protected_and_change_password(client: TestClient, db_session: Session):
    user, org, totp_secret = _seed_org_user(
        db_session, "mfa-bypass@sentinelsoc.com", "MFA Org", mfa_enabled=True
    )

    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "StrongPassword123!"},
    )
    assert login_res.status_code == 200
    body = login_res.json()
    assert body["mfa_required"] is True
    challenge = body["mfa_challenge_token"]
    assert challenge

    bad_headers = {"Authorization": f"Bearer {challenge}", "X-Organization-Id": org.id}
    assert client.get("/api/v1/auth/me", headers=bad_headers).status_code == 401
    assert client.get("/api/v1/assets", headers=bad_headers).status_code == 401
    assert client.get("/api/v1/incidents", headers=bad_headers).status_code == 401
    assert client.get("/api/v1/organizations/current", headers=bad_headers).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/change-password",
            headers=bad_headers,
            json={"current_password": "StrongPassword123!", "new_password": "NewStrongPassword456!"},
        ).status_code
        == 401
    )

    # Sessionless token without sid/UserSession is also rejected
    sessionless = create_access_token({"sub": user.id, "purpose": "access"})
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {sessionless}"}).status_code == 401

    # Wrong issuer/audience token is rejected
    wrong_aud = jwt.encode(
        {
            "sub": user.id,
            "purpose": "access",
            "sid": "fake-sid",
            "iss": JWT_ISSUER,
            "aud": "wrong-audience",
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {wrong_aud}"}).status_code == 401

    # Valid MFA challenge works only on /mfa/verify-login and mints a real session token
    code = generate_totp_code(totp_secret)
    verify_res = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge, "code": code},
    )
    assert verify_res.status_code == 200
    full_token = verify_res.json()["access_token"]
    assert full_token
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {full_token}"}).status_code == 200

    # Normal access_token cannot be used as an MFA challenge_token
    assert (
        client.post(
            "/api/v1/auth/mfa/verify-login",
            json={"challenge_token": full_token, "code": code},
        ).status_code
        == 401
    )


def test_mfa_challenge_token_expired_and_replay_rejected(client: TestClient, db_session: Session):
    user, _, totp_secret = _seed_org_user(
        db_session, "mfa-replay@sentinelsoc.com", "MFA Replay Org", mfa_enabled=True
    )

    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "StrongPassword123!"},
    )
    challenge = login_res.json()["mfa_challenge_token"]
    code = generate_totp_code(totp_secret)

    # First use succeeds
    ok_res = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge, "code": code},
    )
    assert ok_res.status_code == 200

    # Replay of the same challenge token is rejected even with a fresh TOTP step
    next_code = generate_totp_code(totp_secret, for_time=int(datetime.now(timezone.utc).timestamp()) + 30)
    replay_res = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"challenge_token": challenge, "code": next_code},
    )
    assert replay_res.status_code == 401

    # Expired challenge token is rejected
    expired_challenge = create_access_token(
        {"sub": user.id, "purpose": "mfa_login_challenge", "cid": "expired-cid"},
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.post(
            "/api/v1/auth/mfa/verify-login",
            json={"challenge_token": expired_challenge, "code": next_code},
        ).status_code
        == 401
    )


def test_cross_tenant_ai_helpdesk_feedback_rejected(client: TestClient, db_session: Session):
    user_a, org_a, _ = _seed_org_user(db_session, "hd-a@sentinelsoc.com", "Helpdesk Org A")
    user_b, org_b, _ = _seed_org_user(db_session, "hd-b@sentinelsoc.com", "Helpdesk Org B")

    conv_a = HelpdeskConversation(organization_id=org_a.id, user_id=user_a.id, title="Org A Thread")
    db_session.add(conv_a)
    db_session.flush()
    msg_a = HelpdeskMessage(conversation_id=conv_a.id, sender_role="assistant", message="Org A secret answer")
    db_session.add(msg_a)
    _, token_b = create_user_session(db_session, user_b)
    db_session.commit()

    res = client.post(
        "/api/v1/ai-helpdesk/feedback",
        headers={"Authorization": f"Bearer {token_b}", "X-Organization-Id": org_b.id},
        json={"message_id": msg_a.id, "rating": -1, "feedback_text": "cross-tenant probe"},
    )
    assert res.status_code == 404
    assert db_session.query(HelpdeskFeedback).filter(HelpdeskFeedback.message_id == msg_a.id).count() == 0


def test_cross_tenant_sensor_asset_idor_rejected_on_enroll_heartbeat_and_telemetry(
    client: TestClient, db_session: Session
):
    owner_a, org_a, _ = _seed_org_user(db_session, "sen-a@sentinelsoc.com", "Sensor Org A")
    owner_b, org_b, _ = _seed_org_user(db_session, "sen-b@sentinelsoc.com", "Sensor Org B")

    initial_last_seen = datetime(2025, 1, 1, 0, 0, 0)
    asset_b = Asset(
        organization_id=org_b.id,
        hostname="victim-host-b",
        os_family="Linux",
        private_ips='["10.20.0.50"]',
        asset_type="Server",
        os_version="Ubuntu 22.04",
        health_status="offline",
        last_seen=initial_last_seen,
    )
    db_session.add(asset_b)
    _, token_a = create_user_session(db_session, owner_a)
    db_session.commit()

    # 1. Cross-tenant asset_id in /sensors/generate-token is rejected
    gen_res = client.post(
        "/api/v1/sensors/generate-token",
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-Id": org_a.id},
        json={"name": "rogue-sensor-a", "os_type": "linux", "asset_id": asset_b.id},
    )
    assert gen_res.status_code == 404
    assert db_session.query(Sensor).filter(Sensor.organization_id == org_a.id).count() == 0

    # 2. Even if a legacy sensor row in Org A references foreign asset_b.id, heartbeat/telemetry cannot mutate asset_b
    raw_key = "sak_cross_tenant_test_key_1234567890"
    sensor_a = Sensor(
        organization_id=org_a.id,
        asset_id=asset_b.id,
        name="legacy-mismatched-sensor",
        os_type="linux",
        status="Online",
        api_key_hash=hash_token(raw_key),
        is_token_used=True,
    )
    db_session.add(sensor_a)
    db_session.commit()

    hb_res = client.post(
        "/api/v1/sensors/heartbeat",
        headers={"X-Sensor-Key": raw_key, "X-Organization-Id": org_a.id},
        json={"sensor_version": "2.1.0", "os_version": "TamperedOS"},
    )
    assert hb_res.status_code == 200
    db_session.refresh(asset_b)
    assert asset_b.health_status == "offline"
    assert asset_b.os_version == "Ubuntu 22.04"
    assert asset_b.last_seen == initial_last_seen

    tel_res = client.post(
        "/api/v1/sensors/telemetry",
        headers={"X-Sensor-Key": raw_key, "X-Organization-Id": org_a.id},
        json={"metrics": {"cpu_percent": 12.0}},
    )
    assert tel_res.status_code == 200
    db_session.refresh(asset_b)
    assert asset_b.last_seen == initial_last_seen


def test_org_admin_cannot_invite_or_promote_owner_and_unauthorized_role_changes_rejected(
    client: TestClient, db_session: Session
):
    owner, org, _ = _seed_org_user(db_session, "owner@sentinelsoc.com", "RBAC Org")
    admin_user, admin_headers = _add_member(db_session, "admin@sentinelsoc.com", org, "Organization Administrator")
    analyst_user, analyst_headers = _add_member(db_session, "analyst@sentinelsoc.com", org, "Security Analyst")
    viewer_user, viewer_headers = _add_member(db_session, "viewer@sentinelsoc.com", org, "Viewer")
    _, owner_token = create_user_session(db_session, owner)
    db_session.commit()
    owner_headers = {"Authorization": f"Bearer {owner_token}", "X-Organization-Id": org.id}

    # Admin cannot invite or promote to Owner via /organizations/invite or /organizations/invites
    assert (
        client.post(
            "/api/v1/organizations/invite",
            headers=admin_headers,
            json={"email": admin_user.email, "role": "Owner"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/organizations/invite",
            headers=admin_headers,
            json={"email": analyst_user.email, "role": "Organization Owner"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/organizations/invites",
            headers=admin_headers,
            json={"email": "new-owner@sentinelsoc.com", "role": "Owner"},
        ).status_code
        == 403
    )
    # Admin cannot downgrade an existing Owner
    assert (
        client.post(
            "/api/v1/organizations/invite",
            headers=admin_headers,
            json={"email": owner.email, "role": "Viewer"},
        ).status_code
        == 403
    )

    # Admin, Analyst, and Viewer cannot call /admin/users/{id}/role
    for hdrs in (admin_headers, analyst_headers, viewer_headers):
        assert (
            client.patch(
                f"/api/v1/admin/users/{analyst_user.id}/role",
                headers=hdrs,
                json={"role": "Owner"},
            ).status_code
            == 403
        )

    # Owner cannot assign Platform Administrator via org role endpoints
    assert (
        client.patch(
            f"/api/v1/admin/users/{analyst_user.id}/role",
            headers=owner_headers,
            json={"role": "Platform Administrator"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/organizations/invite",
            headers=owner_headers,
            json={"email": analyst_user.email, "role": "Platform Administrator"},
        ).status_code
        == 400
    )

    # Owner CAN invite/promote to Owner legitimately
    ok_res = client.post(
        "/api/v1/organizations/invite",
        headers=owner_headers,
        json={"email": analyst_user.email, "role": "Owner"},
    )
    assert ok_res.status_code == 200


def test_incident_assignee_must_be_active_member_of_same_organization(client: TestClient, db_session: Session):
    owner_a, org_a, _ = _seed_org_user(db_session, "inc-a@sentinelsoc.com", "Incident Org A")
    user_b, org_b, _ = _seed_org_user(db_session, "inc-b@sentinelsoc.com", "Incident Org B")
    inactive_a, _ = _add_member(db_session, "inactive-a@sentinelsoc.com", org_a, "Security Analyst", is_active=False)
    active_a, _ = _add_member(db_session, "active-a@sentinelsoc.com", org_a, "Security Analyst", is_active=True)

    inc = Incident(
        organization_id=org_a.id,
        title="Suspicious Process",
        description="Test incident",
        severity="High",
        status="Open",
    )
    db_session.add(inc)
    _, token_a = create_user_session(db_session, owner_a)
    db_session.commit()
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Organization-Id": org_a.id}

    # Foreign org user rejected
    assert (
        client.patch(
            f"/api/v1/incidents/{inc.id}",
            headers=headers_a,
            json={"assigned_to_user_id": user_b.id},
        ).status_code
        == 400
    )

    # Inactive same-org user rejected
    assert (
        client.patch(
            f"/api/v1/incidents/{inc.id}",
            headers=headers_a,
            json={"assigned_to_user_id": inactive_a.id},
        ).status_code
        == 400
    )

    # Active same-org user succeeds
    ok_res = client.patch(
        f"/api/v1/incidents/{inc.id}",
        headers=headers_a,
        json={"assigned_to_user_id": active_a.id},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["assigned_to_user_id"] == active_a.id
