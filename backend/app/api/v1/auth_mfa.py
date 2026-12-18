"""TOTP MFA enrollment, re-authentication, challenge verification, and backup code routes."""
import json
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from backend.app.api.v1.auth_security import get_user_org_summaries
from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.auth_service import (
    consume_mfa_challenge_token,
    create_user_session,
    validate_mfa_challenge_token,
)
from backend.app.core.crypto import (
    build_totp_uri,
    encrypt_secret,
    generate_backup_codes,
    generate_totp_secret,
)
from backend.app.core.dependencies import get_current_user
from backend.app.core.mfa_service import (
    MFA_NO_STORE_HEADERS,
    clear_pending_mfa,
    enforce_mfa_rate_limit,
    fail_mfa_verification,
    record_mfa_attempt,
    set_no_store_headers,
    verify_and_activate_pending_mfa,
    verify_user_mfa_with_status,
)
from backend.app.core.security import decode_token, verify_password
from backend.app.database import get_db
from backend.app.models.auth import User
from backend.app.schemas.auth import (
    BackupCodesRegenerateRequest,
    MFADisableRequest,
    MFALoginVerifyRequest,
    MFASetupOut,
    MFASetupRequest,
    MFAVerifyRequest,
    TokenResponse,
)

mfa_router = APIRouter()


@mfa_router.post("/mfa/verify-login", response_model=TokenResponse)
def verify_mfa_login(
    payload: MFALoginVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    set_no_store_headers(response)
    validated = validate_mfa_challenge_token(db, payload.challenge_token)
    if not validated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge token",
            headers=MFA_NO_STORE_HEADERS,
        )
    user, challenge_id = validated

    client_ip = get_client_ip(request)
    org_list = get_user_org_summaries(db, user.id)
    first_org_id = org_list[0]["id"] if org_list else None
    enforce_mfa_rate_limit(db, user, action="login_verify", ip_address=client_ip, organization_id=first_org_id)

    ok, err_reason, err_status, err_audit = verify_user_mfa_with_status(user, payload.code, allow_backup=True, db=db)
    if not ok:
        fail_mfa_verification(
            db, user=user, action="login_verify", ip_address=client_ip,
            reason=err_reason or "Invalid MFA code", status_code=err_status,
            organization_id=first_org_id, audit_action=err_audit,
        )

    if not consume_mfa_challenge_token(db, payload.challenge_token, user.id, challenge_id):
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge token",
            headers=MFA_NO_STORE_HEADERS,
        )

    record_mfa_attempt(
        db, user=user, action="login_verify", ip_address=client_ip,
        succeeded=True, reason="MFA challenge verified", organization_id=first_org_id,
    )
    session, token = create_user_session(db, user, request=request)
    record_audit_log(
        db, action="MFA_LOGIN_VERIFIED", organization_id=first_org_id,
        user_id=user.id, user_email=user.email, target_type="Authentication",
        details="MFA challenge completed", ip_address=client_ip,
    )
    db.commit()
    return TokenResponse(
        access_token=token, user_id=user.id, email=user.email, full_name=user.full_name,
        account_type=user.account_type, is_platform_admin=user.is_platform_admin,
        must_change_password=user.must_change_password, mfa_enabled=True,
        session_id=session.id, organizations=org_list,
    )


@mfa_router.post("/mfa/setup", response_model=MFASetupOut)
def setup_mfa(
    request: Request,
    response: Response,
    payload: Optional[MFASetupRequest] = Body(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    set_no_store_headers(response)
    client_ip = get_client_ip(request)
    orgs = get_user_org_summaries(db, user.id)
    first_org_id = orgs[0]["id"] if orgs else None

    if user.mfa_enabled:
        enforce_mfa_rate_limit(
            db, user, action="reauth_verify", ip_address=client_ip,
            organization_id=first_org_id, audit_action="MFA_ENROLLMENT_FAILED",
        )
        if not payload or not payload.password or not payload.code:
            fail_mfa_verification(
                db, user=user, action="reauth_verify", ip_address=client_ip,
                reason="Missing password or TOTP code before MFA re-enrollment",
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password and a valid TOTP code are required before starting a new MFA enrollment.",
                organization_id=first_org_id, audit_action="MFA_ENROLLMENT_FAILED",
            )
        if not verify_password(payload.password, user.hashed_password):
            fail_mfa_verification(
                db, user=user, action="reauth_verify", ip_address=client_ip,
                reason="Password verification failed before MFA re-enrollment",
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password verification failed",
                organization_id=first_org_id, audit_action="MFA_ENROLLMENT_FAILED",
            )
        ok, err_reason, err_status, err_audit = verify_user_mfa_with_status(user, payload.code, allow_backup=False)
        if not ok:
            fail_mfa_verification(
                db, user=user, action="reauth_verify", ip_address=client_ip,
                reason=err_reason or "Invalid TOTP code before MFA re-enrollment",
                status_code=err_status,
                detail=err_reason or "Valid TOTP code required before starting a new MFA enrollment",
                organization_id=first_org_id,
                audit_action="MFA_ENROLLMENT_FAILED" if err_audit != "MFA_SECRET_DECRYPTION_FAILED" else err_audit,
            )
        record_mfa_attempt(
            db, user=user, action="reauth_verify", ip_address=client_ip,
            succeeded=True, reason="MFA re-enrollment authorized", organization_id=first_org_id,
        )

    now = datetime.utcnow()
    ttl_seconds = settings.MFA_PENDING_EXPIRY_MINUTES * 60
    expires_at = now + timedelta(minutes=settings.MFA_PENDING_EXPIRY_MINUTES)
    secret = generate_totp_secret()
    user.mfa_pending_secret = encrypt_secret(secret)
    user.mfa_pending_expires_at = expires_at
    user.mfa_pending_last_step = None
    user.updated_at = now

    record_audit_log(
        db, action="MFA_ENROLLMENT_STARTED", organization_id=first_org_id,
        user_id=user.id, user_email=user.email, target_type="User", target_id=user.id,
        details=f"TOTP MFA enrollment started (expires in {settings.MFA_PENDING_EXPIRY_MINUTES} minutes)",
        ip_address=client_ip,
    )
    db.commit()
    return MFASetupOut(
        secret=secret,
        otpauth_uri=build_totp_uri(secret, user.email),
        expires_at=expires_at,
        expires_in_seconds=ttl_seconds,
    )


@mfa_router.post("/mfa/enable")
def enable_mfa(
    payload: MFAVerifyRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    set_no_store_headers(response)
    client_ip = get_client_ip(request)
    orgs = get_user_org_summaries(db, user.id)
    first_org_id = orgs[0]["id"] if orgs else None
    enforce_mfa_rate_limit(
        db, user, action="enroll_verify", ip_address=client_ip,
        organization_id=first_org_id, audit_action="MFA_ENROLLMENT_FAILED",
    )

    ok, err_reason, backup_plain = verify_and_activate_pending_mfa(user, payload.code)
    if not ok:
        is_decrypt_err = bool(err_reason and "could not be decrypted" in err_reason.lower())
        fail_mfa_verification(
            db, user=user, action="enroll_verify", ip_address=client_ip,
            reason=err_reason or "Invalid TOTP verification code",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE if is_decrypt_err else status.HTTP_400_BAD_REQUEST,
            organization_id=first_org_id,
            audit_action="MFA_SECRET_DECRYPTION_FAILED" if is_decrypt_err else "MFA_ENROLLMENT_FAILED",
        )

    record_mfa_attempt(
        db, user=user, action="enroll_verify", ip_address=client_ip,
        succeeded=True, reason="TOTP MFA enrollment verified", organization_id=first_org_id,
    )
    record_audit_log(
        db, action="MFA_ENABLED", organization_id=first_org_id,
        user_id=user.id, user_email=user.email, target_type="User", target_id=user.id,
        details="TOTP MFA enabled and backup codes generated", ip_address=client_ip,
    )
    db.commit()
    return {
        "status": "success",
        "mfa_enabled": True,
        "backup_codes": backup_plain,
        "backup_codes_remaining": len(backup_plain or []),
    }


@mfa_router.post("/mfa/backup-codes/regenerate")
def regenerate_backup_codes(
    payload: BackupCodesRegenerateRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    set_no_store_headers(response)
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enable MFA before regenerating backup codes",
            headers=MFA_NO_STORE_HEADERS,
        )

    client_ip = get_client_ip(request)
    orgs = get_user_org_summaries(db, user.id)
    first_org_id = orgs[0]["id"] if orgs else None
    enforce_mfa_rate_limit(
        db, user, action="reauth_verify", ip_address=client_ip,
        organization_id=first_org_id, audit_action="MFA_BACKUP_CODES_REGENERATION_FAILED",
    )

    if not verify_password(payload.password, user.hashed_password):
        fail_mfa_verification(
            db, user=user, action="reauth_verify", ip_address=client_ip,
            reason="Password verification failed for backup code regeneration",
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Password verification failed",
            organization_id=first_org_id, audit_action="MFA_BACKUP_CODES_REGENERATION_FAILED",
        )

    ok, err_reason, err_status, err_audit = verify_user_mfa_with_status(user, payload.code, allow_backup=False)
    if not ok:
        fail_mfa_verification(
            db, user=user, action="reauth_verify", ip_address=client_ip,
            reason=err_reason or "Invalid TOTP code for backup code regeneration",
            status_code=err_status,
            detail=err_reason or "Valid TOTP code required to regenerate backup codes",
            organization_id=first_org_id,
            audit_action="MFA_BACKUP_CODES_REGENERATION_FAILED" if err_audit != "MFA_SECRET_DECRYPTION_FAILED" else err_audit,
        )

    backup_plain, backup_hashes = generate_backup_codes()
    user.mfa_backup_codes_hash = json.dumps(backup_hashes)
    user.updated_at = datetime.utcnow()
    record_mfa_attempt(
        db, user=user, action="reauth_verify", ip_address=client_ip,
        succeeded=True, reason="Backup code regeneration authorized", organization_id=first_org_id,
    )
    record_audit_log(
        db, action="MFA_BACKUP_CODES_REGENERATED", organization_id=first_org_id,
        user_id=user.id, user_email=user.email, target_type="User", target_id=user.id,
        details="MFA backup codes regenerated and previous codes invalidated", ip_address=client_ip,
    )
    db.commit()
    return {
        "status": "success",
        "backup_codes": backup_plain,
        "backup_codes_remaining": len(backup_plain),
    }


@mfa_router.post("/mfa/disable")
def disable_mfa(
    payload: MFADisableRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    set_no_store_headers(response)
    client_ip = get_client_ip(request)
    orgs = get_user_org_summaries(db, user.id)
    first_org_id = orgs[0]["id"] if orgs else None
    enforce_mfa_rate_limit(db, user, action="reauth_verify", ip_address=client_ip, organization_id=first_org_id)

    if not verify_password(payload.password, user.hashed_password):
        fail_mfa_verification(
            db, user=user, action="reauth_verify", ip_address=client_ip,
            reason="Password verification failed when disabling MFA",
            status_code=status.HTTP_403_FORBIDDEN, detail="Password verification failed",
            organization_id=first_org_id, audit_action="MFA_VERIFY_FAILED",
        )
    if user.mfa_enabled:
        ok, err_reason, err_status, err_audit = verify_user_mfa_with_status(user, payload.code, allow_backup=True, db=db)
        if not ok:
            fail_mfa_verification(
                db, user=user, action="reauth_verify", ip_address=client_ip,
                reason=err_reason or "Invalid MFA code when disabling MFA",
                status_code=err_status,
                detail=err_reason or "Valid TOTP code required to disable MFA",
                organization_id=first_org_id, audit_action=err_audit,
            )

    user.mfa_enabled = False
    user.mfa_secret = None
    clear_pending_mfa(user)
    user.mfa_last_used_step = None
    user.mfa_backup_codes_hash = None
    user.updated_at = datetime.utcnow()
    record_audit_log(
        db, action="MFA_DISABLED", organization_id=first_org_id,
        user_id=user.id, user_email=user.email, target_type="User", target_id=user.id,
        details="TOTP MFA disabled", ip_address=client_ip,
    )
    db.commit()
    return {"status": "success", "mfa_enabled": False}
