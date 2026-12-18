"""Non-enumerating account recovery and session lifecycle routes."""
from datetime import datetime
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_, text
from sqlalchemy.orm import Session

from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.auth_service import (
    dispatch_recovery_email,
    enforce_recovery_rate_limit,
    issue_password_recovery_token,
    revoke_all_user_sessions,
)
from backend.app.core.dependencies import get_current_user
from backend.app.core.rls_context import is_rls_enforced, set_rls_context
from backend.app.core.security import hash_password, hash_token
from backend.app.database import get_db
from backend.app.models.auth import Organization, OrganizationMembership, PasswordResetToken, User, UserSession
from backend.app.schemas.auth import RecoveryConfirmIn, RecoveryRequestIn, SessionOut

security_router = APIRouter()


def get_user_org_summaries(db: Session, user_id: str) -> List[dict]:
    if is_rls_enforced(db):
        set_rls_context(db, user_id=user_id, apply_now=True)
        rows = db.execute(
            text("SELECT organization_id, name, slug, account_type, role FROM public.auth_get_user_orgs()")
        ).fetchall()
        return [
            {
                "id": r[0],
                "name": r[1],
                "slug": r[2],
                "account_type": r[3],
                "role": r[4],
            }
            for r in rows
        ]
    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user_id).all()
    org_list = []
    for m in memberships:
        org = db.query(Organization).filter(Organization.id == m.organization_id, Organization.is_active == True).first()
        if org:
            org_list.append(
                {
                    "id": org.id,
                    "name": org.name,
                    "slug": org.slug,
                    "role": m.role,
                    "account_type": org.account_type,
                    "demo_mode_enabled": bool(org.demo_mode_enabled),
                }
            )
    return org_list


@security_router.post("/recovery/request")
def request_account_recovery(payload: RecoveryRequestIn, request: Request, db: Session = Depends(get_db)):
    """Always return a generic response so callers cannot enumerate existing accounts."""
    clean_email = payload.email.lower().strip()
    client_ip = get_client_ip(request)
    enforce_recovery_rate_limit(db, clean_email, client_ip)
    if is_rls_enforced(db):
        u_row = db.execute(
            text("SELECT id, is_active FROM public.auth_check_user_exists(:email)"),
            {"email": clean_email},
        ).fetchone()
        if u_row and u_row[1]:
            set_rls_context(db, user_id=u_row[0], apply_now=True)
            user = db.query(User).filter(User.id == u_row[0], User.is_active == True).first()
        else:
            user = None
    else:
        user = db.query(User).filter(User.email == clean_email, User.is_active == True).first()
    if user:
        raw_token = issue_password_recovery_token(db, user)
        orgs = get_user_org_summaries(db, user.id)
        record_audit_log(
            db,
            action="ACCOUNT_RECOVERY_REQUESTED",
            organization_id=orgs[0]["id"] if orgs else None,
            user_id=user.id,
            user_email=user.email,
            target_type="User",
            target_id=user.id,
            details="Single-use password recovery token generated",
            ip_address=get_client_ip(request),
        )
        db.commit()
        dispatch_recovery_email(user.email, raw_token)
    return {"status": "accepted", "message": "If an active account matches that email address, recovery instructions have been sent."}


@security_router.post("/recovery/confirm")
def confirm_account_recovery(payload: RecoveryConfirmIn, request: Request, db: Session = Depends(get_db)):
    now = datetime.utcnow()
    new_pass = payload.new_password.strip()
    if len(new_pass) < 12:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password must be at least 12 characters long")

    token_hash = hash_token(payload.token.strip())
    if is_rls_enforced(db):
        uid = db.execute(
            text("SELECT public.auth_consume_recovery_token(:th)"),
            {"th": token_hash},
        ).scalar_one_or_none()
        if not uid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired recovery token")
        set_rls_context(db, user_id=uid, apply_now=True)
        user = db.query(User).filter(User.id == uid, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Account unavailable")
    else:
        token_row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == token_hash).first()
        if not token_row or token_row.used_at is not None or token_row.expires_at <= now:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired recovery token")
        user = db.query(User).filter(User.id == token_row.user_id, User.is_active == True).first()
        if not user:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Account unavailable")
        token_row.used_at = now

    user.hashed_password = hash_password(new_pass)
    user.must_change_password = False
    user.updated_at = now
    revoke_all_user_sessions(db, user.id)
    orgs = get_user_org_summaries(db, user.id)
    record_audit_log(
        db,
        action="ACCOUNT_RECOVERY_COMPLETED",
        organization_id=orgs[0]["id"] if orgs else None,
        user_id=user.id,
        user_email=user.email,
        target_type="User",
        target_id=user.id,
        details="Password reset completed and active sessions revoked",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "message": "Password reset complete. Please sign in with your new password."}


@security_router.post("/logout")
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sid = getattr(request.state, "session_id", None)
    if sid:
        sess = db.query(UserSession).filter(UserSession.id == sid, UserSession.user_id == user.id).first()
        if sess:
            sess.is_revoked = True
            sess.revoked_at = datetime.utcnow()
    else:
        revoke_all_user_sessions(db, user.id)
    record_audit_log(
        db,
        action="USER_LOGOUT",
        user_id=user.id,
        user_email=user.email,
        target_type="UserSession",
        target_id=sid,
        details="User signed out and session revoked",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "message": "Signed out"}


@security_router.get("/sessions", response_model=List[SessionOut])
def list_my_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return (
        db.query(UserSession)
        .filter(
            UserSession.user_id == user.id,
            or_(UserSession.user_agent.is_(None), UserSession.user_agent != "mfa_login_challenge"),
        )
        .order_by(UserSession.created_at.desc())
        .limit(25)
        .all()
    )


@security_router.delete("/sessions/{session_id}")
def revoke_my_session(session_id: str, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sess = db.query(UserSession).filter(UserSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if sess.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's session")
    sess.is_revoked = True
    sess.revoked_at = datetime.utcnow()
    record_audit_log(
        db,
        action="SESSION_REVOKED",
        user_id=user.id,
        user_email=user.email,
        target_type="UserSession",
        target_id=session_id,
        details="User revoked active session",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "revoked_session_id": session_id}
