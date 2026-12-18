"""MFA verification, rate limiting, pending enrollment TTL, and step-replay protection."""
import hashlib
import json
from datetime import datetime, timedelta
from typing import List, NoReturn, Optional, Tuple

from fastapi import HTTPException, Response, status
from sqlalchemy.orm import Session, object_session

from backend.app.config import settings
from backend.app.core.audit import record_audit_log
from backend.app.core.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    generate_backup_codes,
    verify_totp_code_with_step,
)
from backend.app.models.auth import MFAAttempt, User

MFA_NO_STORE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
}


def set_no_store_headers(response: Response) -> None:
    """Prevent intermediaries and browser caches from persisting MFA secrets or codes."""
    for header_name, header_value in MFA_NO_STORE_HEADERS.items():
        response.headers[header_name] = header_value


def clear_pending_mfa(user: User) -> None:
    """Delete any pending encrypted MFA enrollment secret and expiry metadata."""
    user.mfa_pending_secret = None
    user.mfa_pending_expires_at = None
    user.mfa_pending_last_step = None


def enforce_mfa_rate_limit(
    db: Session,
    user: User,
    *,
    action: str,
    ip_address: Optional[str],
    organization_id: Optional[str] = None,
    audit_action: str = "MFA_RATE_LIMITED",
) -> None:
    """Reject brute-force MFA verification attempts once recent failures reach the threshold."""
    window_start = datetime.utcnow() - timedelta(seconds=settings.MFA_VERIFY_RATE_LIMIT_WINDOW_SECONDS)
    recent_failures = (
        db.query(MFAAttempt)
        .filter(
            MFAAttempt.user_id == user.id,
            MFAAttempt.action == action,
            MFAAttempt.succeeded == False,
            MFAAttempt.created_at >= window_start,
        )
        .count()
    )
    if recent_failures >= settings.MFA_VERIFY_RATE_LIMIT_MAX_ATTEMPTS:
        record_audit_log(
            db,
            action=audit_action,
            organization_id=organization_id,
            user_id=user.id,
            user_email=user.email,
            target_type="User",
            target_id=user.id,
            details=f"MFA verification rate limit exceeded for {action}",
            ip_address=ip_address,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed MFA verification attempts. Please wait before retrying.",
            headers={
                "Retry-After": str(settings.MFA_VERIFY_RATE_LIMIT_WINDOW_SECONDS),
                **MFA_NO_STORE_HEADERS,
            },
        )


def record_mfa_attempt(
    db: Session,
    *,
    user: User,
    action: str,
    ip_address: Optional[str],
    succeeded: bool,
    reason: Optional[str] = None,
    organization_id: Optional[str] = None,
    audit_action: Optional[str] = None,
) -> None:
    """Persist an MFA attempt row and optionally record a secret-free security audit entry."""
    db.add(
        MFAAttempt(
            user_id=user.id,
            action=action,
            ip_address=ip_address,
            succeeded=succeeded,
            reason=reason,
        )
    )
    if not succeeded and audit_action:
        record_audit_log(
            db,
            action=audit_action,
            organization_id=organization_id,
            user_id=user.id,
            user_email=user.email,
            target_type="User",
            target_id=user.id,
            details=reason or "MFA verification failed",
            ip_address=ip_address,
        )


def fail_mfa_verification(
    db: Session,
    *,
    user: User,
    action: str,
    ip_address: Optional[str],
    reason: str,
    status_code: int,
    detail: Optional[str] = None,
    organization_id: Optional[str] = None,
    audit_action: str = "MFA_VERIFY_FAILED",
) -> NoReturn:
    """Persist failed MFA attempt and audit entry (no secrets), then raise with no-store headers."""
    record_mfa_attempt(
        db,
        user=user,
        action=action,
        ip_address=ip_address,
        succeeded=False,
        reason=reason,
        organization_id=organization_id,
        audit_action=audit_action,
    )
    db.commit()
    raise HTTPException(
        status_code=status_code,
        detail=detail or reason,
        headers=MFA_NO_STORE_HEADERS,
    )


def _consume_backup_code_if_valid(
    user: User, candidate: str, db: Optional[Session] = None
) -> bool:
    if not candidate:
        return False
    session = db or object_session(user)
    if session is None:
        raise RuntimeError("Active SQLAlchemy Session is required for atomic backup-code consumption")

    digest = hashlib.sha256(candidate.upper().encode("utf-8")).hexdigest()
    locked_user = (
        session.query(User)
        .filter(User.id == user.id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if not locked_user or not locked_user.mfa_backup_codes_hash:
        return False

    try:
        stored = json.loads(locked_user.mfa_backup_codes_hash)
    except Exception:
        return False
    if isinstance(stored, list) and digest in stored:
        stored.remove(digest)
        locked_user.mfa_backup_codes_hash = json.dumps(stored)
        session.flush()
        return True
    return False


def verify_user_mfa_with_status(
    user: User,
    raw_code: Optional[str],
    *,
    allow_backup: bool = True,
    db: Optional[Session] = None,
) -> Tuple[bool, Optional[str], int, str]:
    """Verify TOTP or backup code, returning (ok, reason, http_status, audit_action) cleanly."""
    candidate = (raw_code or "").strip()
    if not candidate or not user.mfa_secret:
        return False, "Missing or unconfigured MFA verification code", status.HTTP_401_UNAUTHORIZED, "MFA_VERIFY_FAILED"

    if allow_backup:
        session = db or object_session(user)
        if session is None:
            raise RuntimeError("Active SQLAlchemy Session is required when allow_backup=True")
        # Check hashed single-use backup codes first so key mismatch never locks out users with backup codes
        if _consume_backup_code_if_valid(user, candidate, db=session):
            return True, None, status.HTTP_200_OK, "MFA_LOGIN_VERIFIED"

    try:
        secret = decrypt_secret(user.mfa_secret)
    except (SecretDecryptionError, RuntimeError):
        return (
            False,
            "MFA verification unavailable due to an encryption key mismatch. Use a one-time backup recovery code or ask an administrator to reset MFA.",
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "MFA_SECRET_DECRYPTION_FAILED",
        )

    ok, matched_step = verify_totp_code_with_step(
        secret,
        candidate,
        min_valid_step=user.mfa_last_used_step,
    )
    if ok:
        user.mfa_last_used_step = matched_step
        return True, None, status.HTTP_200_OK, "MFA_LOGIN_VERIFIED"
    if matched_step is not None:
        return False, "TOTP code already used in this time step; wait for the next code", status.HTTP_401_UNAUTHORIZED, "MFA_VERIFY_FAILED"

    return False, "Invalid MFA verification code", status.HTTP_401_UNAUTHORIZED, "MFA_VERIFY_FAILED"


def verify_user_totp_or_backup(
    user: User,
    raw_code: Optional[str],
    *,
    allow_backup: bool = True,
    db: Optional[Session] = None,
) -> Tuple[bool, Optional[str]]:
    """Backwards-compatible wrapper returning (ok, reason)."""
    ok, reason, _, _ = verify_user_mfa_with_status(user, raw_code, allow_backup=allow_backup, db=db)
    return ok, reason


def verify_and_activate_pending_mfa(
    user: User,
    raw_code: Optional[str],
    *,
    now: Optional[datetime] = None,
) -> Tuple[bool, Optional[str], Optional[List[str]]]:
    """Verify the single pending MFA secret (deleting expired state) and promote it on success."""
    if not user.mfa_pending_secret:
        return False, "Initialize MFA setup before verifying", None

    current_time = now or datetime.utcnow()
    if not user.mfa_pending_expires_at or user.mfa_pending_expires_at <= current_time:
        clear_pending_mfa(user)
        user.updated_at = current_time
        return False, "Pending MFA enrollment has expired. Start MFA setup again.", None

    try:
        pending_secret = decrypt_secret(user.mfa_pending_secret)
    except (SecretDecryptionError, RuntimeError):
        clear_pending_mfa(user)
        user.updated_at = current_time
        return False, "Pending MFA enrollment could not be decrypted with active key; please start MFA setup again.", None
    ok, matched_step = verify_totp_code_with_step(
        pending_secret,
        (raw_code or "").strip(),
        min_valid_step=user.mfa_pending_last_step,
    )
    if not ok:
        reason = (
            "TOTP code already used in this time step; wait for the next code"
            if matched_step is not None
            else "Invalid TOTP verification code"
        )
        return False, reason, None

    backup_plain, backup_hashes = generate_backup_codes()
    user.mfa_secret = encrypt_secret(pending_secret)
    clear_pending_mfa(user)
    user.mfa_last_used_step = matched_step
    user.mfa_backup_codes_hash = json.dumps(backup_hashes)
    user.mfa_enabled = True
    user.updated_at = current_time
    return True, None, backup_plain
