"""Core authentication routes: registration, rate-limited login, password change, profile, memberships."""
import re
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.api.v1.auth_mfa import mfa_router
from backend.app.api.v1.auth_security import get_user_org_summaries, security_router
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.auth_service import (
    create_mfa_challenge_token,
    create_user_session,
    enforce_login_rate_limit,
    enforce_registration_rate_limit,
    record_login_attempt,
    revoke_all_user_sessions,
)
from backend.app.config import settings
from backend.app.core.dependencies import get_current_user
from backend.app.core.detection_engine import seed_default_detection_rules
from backend.app.core.rls_context import is_rls_enforced, set_rls_context
from backend.app.core.mfa_service import (
    clear_pending_mfa,
    enforce_mfa_rate_limit,
    fail_mfa_verification,
    record_mfa_attempt,
    set_no_store_headers,
    verify_user_mfa_with_status,
)
from backend.app.core.security import create_access_token, hash_password, hash_token, verify_password
from backend.app.database import get_db
from backend.app.models.auth import Organization, OrganizationInvite, OrganizationMembership, User
from backend.app.schemas.auth import (
    MembershipOut,
    PasswordChangeRequest,
    PasswordChangeResponse,
    TokenResponse,
    UserOut,
    UserRegister,
)

email_validator = TypeAdapter(EmailStr)
router = APIRouter(prefix="/auth", tags=["Authentication"])
router.include_router(security_router)
router.include_router(mfa_router)


@router.post("/register", response_model=TokenResponse)
def register(payload: UserRegister, request: Request, db: Session = Depends(get_db)):
    client_ip = get_client_ip(request)
    enforce_registration_rate_limit(db, client_ip)

    if settings.INVITE_ONLY_REGISTRATION and not (payload.invite_token and payload.invite_token.strip()):
        record_audit_log(
            db,
            action="REGISTRATION_BLOCKED_INVITE_ONLY",
            target_type="Authentication",
            ip_address=client_ip,
            details="Blocked uninvited registration while INVITE_ONLY_REGISTRATION=True.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Registration requires a valid organization invitation.",
        )

    clean_email = payload.email.lower().strip()
    rls_on = is_rls_enforced(db)
    if rls_on:
        existing_row = db.execute(
            text("SELECT id FROM public.auth_check_user_exists(:email)"),
            {"email": clean_email},
        ).fetchone()
    else:
        existing_row = db.query(User).filter(User.email == clean_email).first()
    if existing_row:
        record_audit_log(
            db,
            action="REGISTRATION_DUPLICATE_ATTEMPT",
            target_type="Authentication",
            ip_address=client_ip,
            details="Blocked registration attempt using an existing email address.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unable to complete registration with the provided details.",
        )

    acct_type = payload.account_type.strip().lower()
    if acct_type not in ("individual", "organization"):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="account_type must be 'individual' or 'organization'")

    if rls_on:
        new_uid = db.execute(
            text("SELECT public.auth_register_user(:email, :hpw, :fn, :at, false)"),
            {
                "email": clean_email,
                "hpw": hash_password(payload.password),
                "fn": payload.full_name.strip(),
                "at": acct_type,
            },
        ).scalar_one()
        set_rls_context(db, user_id=new_uid, apply_now=True)
        user = db.query(User).filter(User.id == new_uid).first()
    else:
        is_admin = db.query(User).count() == 0
        user = User(
            email=clean_email,
            hashed_password=hash_password(payload.password),
            full_name=payload.full_name.strip(),
            account_type=acct_type,
            is_active=True,
            is_platform_admin=is_admin,
        )
        db.add(user)
        db.flush()

    primary_org_id: Optional[str] = None
    if payload.invite_token:
        inv_hash = hash_token(payload.invite_token.strip())
        now_inv = datetime.utcnow()
        if rls_on:
            inv_row = db.execute(
                text("SELECT id, organization_id, email, status, expires_at FROM public.org_lookup_invite_by_hash(:th)"),
                {"th": inv_hash},
            ).fetchone()
            if not inv_row or inv_row[3] != "pending" or inv_row[4] <= now_inv or inv_row[2].lower() != clean_email:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid, expired, or mismatched invite token")
            set_rls_context(db, org_id=inv_row[1], user_id=user.id, apply_now=True)
        invite = (
            db.query(OrganizationInvite)
            .filter(
                OrganizationInvite.token_hash == inv_hash,
                OrganizationInvite.status == "pending",
            )
            .with_for_update()
            .first()
        )
        if not invite or invite.expires_at <= now_inv or invite.email.lower() != clean_email:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid, expired, or mismatched invite token")
        claimed_inv = (
            db.query(OrganizationInvite)
            .filter(
                OrganizationInvite.id == invite.id,
                OrganizationInvite.organization_id == invite.organization_id,
                OrganizationInvite.status == "pending",
                OrganizationInvite.expires_at > now_inv,
            )
            .update(
                {OrganizationInvite.status: "accepted", OrganizationInvite.accepted_at: now_inv},
                synchronize_session=False,
            )
        )
        if claimed_inv != 1:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid, expired, or mismatched invite token")
        db.add(OrganizationMembership(user_id=user.id, organization_id=invite.organization_id, role=invite.role))
        primary_org_id = invite.organization_id
        record_audit_log(
            db,
            action="ORG_INVITE_ACCEPTED",
            organization_id=invite.organization_id,
            user_id=user.id,
            user_email=user.email,
            target_type="OrganizationInvite",
            target_id=invite.id,
            details=f"{user.email} registered and accepted invite with role {invite.role}.",
            ip_address=get_client_ip(request),
        )
    else:
        org_name = (
            f"{user.full_name} Personal Workspace"
            if acct_type == "individual" and payload.organization_name == "Primary Security Operations"
            else (payload.organization_name or f"{user.full_name}'s Org")
        )
        slug = re.sub(r"[^a-z0-9]+", "-", org_name.lower()).strip("-") or f"org-{user.id[:8]}"
        if not rls_on and db.query(Organization).filter(Organization.slug == slug).first():
            slug = f"{slug}-{user.id[:4]}"
        elif rls_on:
            slug = f"{slug}-{user.id[:4]}"

        org = Organization(name=org_name, slug=slug, account_type=acct_type, demo_mode_enabled=False, is_active=True)
        db.add(org)
        db.flush()
        if rls_on:
            set_rls_context(db, org_id=org.id, user_id=user.id, apply_now=True)
        db.add(OrganizationMembership(user_id=user.id, organization_id=org.id, role="Organization Owner"))
        seed_default_detection_rules(db, org.id)
        primary_org_id = org.id

    record_audit_log(
        db,
        action="USER_REGISTERED",
        organization_id=primary_org_id,
        user_id=user.id,
        user_email=user.email,
        target_type="user",
        target_id=user.id,
        details=f"Registered {acct_type} account.",
        ip_address=get_client_ip(request),
    )
    session, token = create_user_session(db, user, request=request)
    db.commit()
    db.refresh(user)
    org_list = get_user_org_summaries(db, user.id)

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        account_type=user.account_type,
        is_platform_admin=user.is_platform_admin,
        must_change_password=user.must_change_password,
        mfa_enabled=user.mfa_enabled,
        session_id=session.id,
        organizations=org_list,
    )


@router.post("/login", response_model=TokenResponse)
async def login(request: Request, response: Response, db: Session = Depends(get_db)):
    set_no_store_headers(response)
    content_type = request.headers.get("content-type", "")
    raw_email = raw_password = raw_mfa_code = None

    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        form = await request.form()
        raw_email = form.get("username") or form.get("email")
        raw_password = form.get("password")
        raw_mfa_code = form.get("mfa_code")
    else:
        try:
            body = await request.json()
            raw_email = body.get("email") or body.get("username")
            raw_password = body.get("password")
            raw_mfa_code = body.get("mfa_code")
        except Exception:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid request payload format")

    if not raw_email or raw_password is None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Both email and password are required")

    try:
        validated_email = email_validator.validate_python(str(raw_email).strip()).lower()
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Invalid email address format: {exc.errors()[0]['msg']}")

    client_ip = get_client_ip(request)
    enforce_login_rate_limit(db, validated_email, client_ip)

    if is_rls_enforced(db):
        u_row = db.execute(
            text("SELECT id, hashed_password, is_active FROM public.auth_lookup_user_for_login(:email)"),
            {"email": validated_email},
        ).fetchone()
        if not u_row or not verify_password(raw_password, u_row[1]):
            record_login_attempt(db, email=validated_email, ip_address=client_ip, succeeded=False, reason="Incorrect email or password", user=None)
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect email or password", headers={"WWW-Authenticate": "Bearer"})
        set_rls_context(db, user_id=u_row[0], apply_now=True)
        user = db.query(User).filter(User.id == u_row[0]).first()
    else:
        user = db.query(User).filter(User.email == validated_email).first()
        if not user or not verify_password(raw_password, user.hashed_password):
            record_login_attempt(db, email=validated_email, ip_address=client_ip, succeeded=False, reason="Incorrect email or password", user=user)
            db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect email or password", headers={"WWW-Authenticate": "Bearer"})

    if not user.is_active:
        record_login_attempt(db, email=validated_email, ip_address=client_ip, succeeded=False, reason="Deactivated account", user=user)
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account has been suspended or deactivated")

    org_list = get_user_org_summaries(db, user.id)
    first_org_id = org_list[0]["id"] if org_list else None
    if first_org_id and is_rls_enforced(db):
        set_rls_context(db, org_id=first_org_id, apply_now=True)

    if user.mfa_enabled:
        if not raw_mfa_code:
            challenge = create_mfa_challenge_token(db, user, request=request, expires_minutes=5)
            db.commit()
            return TokenResponse(
                access_token="",
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                account_type=user.account_type,
                is_platform_admin=user.is_platform_admin,
                must_change_password=user.must_change_password,
                mfa_enabled=True,
                mfa_required=True,
                mfa_challenge_token=challenge,
                organizations=org_list,
            )
        enforce_mfa_rate_limit(db, user, action="login_verify", ip_address=client_ip, organization_id=first_org_id)
        ok, err_reason, err_status, err_audit = verify_user_mfa_with_status(
            user, str(raw_mfa_code), allow_backup=True, db=db
        )
        if not ok:
            record_login_attempt(db, email=validated_email, ip_address=client_ip, succeeded=False, reason=err_reason or "Invalid MFA code", user=user, organization_id=first_org_id)
            fail_mfa_verification(
                db, user=user, action="login_verify", ip_address=client_ip,
                reason=err_reason or "Invalid MFA code", status_code=err_status,
                detail=err_reason or "Invalid MFA verification code",
                organization_id=first_org_id, audit_action=err_audit,
            )
        record_mfa_attempt(
            db,
            user=user,
            action="login_verify",
            ip_address=client_ip,
            succeeded=True,
            reason="MFA login verified",
            organization_id=first_org_id,
        )

    record_login_attempt(db, email=validated_email, ip_address=client_ip, succeeded=True, reason="Authenticated", user=user, organization_id=first_org_id)
    session, token = create_user_session(db, user, request=request)
    record_audit_log(
        db,
        action="USER_LOGIN",
        organization_id=first_org_id,
        user_id=user.id,
        user_email=user.email,
        target_type="user",
        target_id=user.id,
        details="Successful login session created",
        ip_address=client_ip,
    )
    db.commit()

    return TokenResponse(
        access_token=token,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        account_type=user.account_type,
        is_platform_admin=user.is_platform_admin,
        must_change_password=user.must_change_password,
        mfa_enabled=user.mfa_enabled,
        session_id=session.id,
        organizations=org_list,
    )


@router.post("/token", response_model=TokenResponse, include_in_schema=False)
async def token_endpoint(request: Request, response: Response, db: Session = Depends(get_db)):
    return await login(request, response, db)


@router.post("/change-password", response_model=PasswordChangeResponse)
def change_password(payload: PasswordChangeRequest, request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not payload.current_password or not payload.new_password:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Both current password and new password are required")
    if not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password verification failed")
    new_pass = payload.new_password.strip()
    if len(new_pass) < 12:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password must be at least 12 characters long")
    if verify_password(new_pass, current_user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New password cannot be identical to the current password")

    current_user.hashed_password = hash_password(new_pass)
    current_user.must_change_password = False
    current_user.updated_at = datetime.utcnow()
    revoke_all_user_sessions(db, current_user.id)
    _, new_token = create_user_session(db, current_user, request=request)
    record_audit_log(
        db,
        action="USER_PASSWORD_CHANGED",
        user_id=current_user.id,
        user_email=current_user.email,
        target_type="user",
        target_id=current_user.id,
        details="User password updated and previous sessions revoked",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(current_user)
    return PasswordChangeResponse(status="success", message="Password changed successfully", must_change_password=False, access_token=new_token)


@router.get("/me", response_model=UserOut)
def get_current_user_profile(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.mfa_pending_secret and (
        not user.mfa_pending_expires_at or user.mfa_pending_expires_at <= datetime.utcnow()
    ):
        clear_pending_mfa(user)
        user.updated_at = datetime.utcnow()
        db.commit()
    return user


@router.get("/memberships", response_model=List[MembershipOut])
def get_user_memberships(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
    results = []
    for m in memberships:
        org = db.query(Organization).filter(Organization.id == m.organization_id).first()
        if org:
            results.append(MembershipOut(id=m.id, user_id=user.id, organization_id=org.id, organization_name=org.name, role=m.role))
    return results
