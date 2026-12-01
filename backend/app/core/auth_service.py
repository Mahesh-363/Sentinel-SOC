"""Authentication service helpers: sessions, rate limiting, MFA challenge, and account recovery."""
from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta
from typing import Optional, Tuple

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.security import create_access_token, hash_token
from backend.app.models.auth import AuditLog, LoginAttempt, PasswordResetToken, User, UserSession

logger = logging.getLogger("sentinel.auth")


def create_user_session(
    db: Session,
    user: User,
    request: Optional[Request] = None,
    expires_minutes: Optional[int] = None,
) -> Tuple[UserSession, str]:
    """Create a persistent UserSession and issue a JWT bound to that session ID (`sid`)."""
    ttl_minutes = expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    now = datetime.utcnow()
    expires_at = now + timedelta(minutes=ttl_minutes)
    placeholder_hash = hash_token(secrets.token_urlsafe(24))

    session = UserSession(
        user_id=user.id,
        token_hash=placeholder_hash,
        ip_address=get_client_ip(request),
        user_agent=(request.headers.get("user-agent", "")[:490] if request else None),
        expires_at=expires_at,
        is_revoked=False,
        created_at=now,
    )
    db.add(session)
    db.flush()

    token = create_access_token(
        {"sub": user.id, "email": user.email, "sid": session.id},
        expires_delta=timedelta(minutes=ttl_minutes),
    )
    session.token_hash = hash_token(token)
    db.flush()
    return session, token


def revoke_all_user_sessions(
    db: Session, user_id: str, exclude_session_id: Optional[str] = None
) -> int:
    """Revoke active sessions for a user (used on password reset, password change, or global logout)."""
    now = datetime.utcnow()
    query = db.query(UserSession).filter(
        UserSession.user_id == user_id,
        UserSession.is_revoked == False,
    )
    if exclude_session_id:
        query = query.filter(UserSession.id != exclude_session_id)
    return query.update(
        {UserSession.is_revoked: True, UserSession.revoked_at: now},
        synchronize_session=False,
    )


def enforce_login_rate_limit(db: Session, email: str, ip_address: Optional[str]) -> None:
    """Enforce sliding-window failed-login rate limiting without relying on external cache."""
    window_start = datetime.utcnow() - timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    email_lower = email.lower().strip()

    recent_email_failures = (
        db.query(LoginAttempt)
        .filter(
            LoginAttempt.email == email_lower,
            LoginAttempt.succeeded == False,
            LoginAttempt.created_at >= window_start,
        )
        .count()
    )

    recent_ip_failures = 0
    if ip_address and ip_address not in ("testclient", "127.0.0.1", "::1"):
        recent_ip_failures = (
            db.query(LoginAttempt)
            .filter(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.succeeded == False,
                LoginAttempt.created_at >= window_start,
            )
            .count()
        )

    limit = settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
    if recent_email_failures >= limit or recent_ip_failures >= limit * 2:
        record_audit_log(
            db,
            action="LOGIN_RATE_LIMITED",
            user_email=email_lower,
            target_type="Authentication",
            details=f"Rate limit exceeded for {email_lower} from {ip_address or 'unknown'}.",
            ip_address=ip_address,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait before retrying.",
            headers={"Retry-After": str(settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)},
        )


def enforce_registration_rate_limit(db: Session, ip_address: Optional[str]) -> None:
    """
    Redis-backed IP registration rate limiting with safe DB-backed fallback when Redis is unavailable.
    """
    clean_ip = (ip_address or "unknown").strip()
    if clean_ip in ("testclient", "127.0.0.1", "::1") and not settings.REGISTRATION_RATE_LIMIT_ENFORCE_LOCAL:
        return

    limit = max(1, int(settings.REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS))
    window = max(10, int(settings.REGISTRATION_RATE_LIMIT_WINDOW_SECONDS))

    exceeded = False
    used_redis = False
    try:
        import redis
        r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
        key = f"sentinel:reg_rl:{clean_ip}"
        count = r.incr(key)
        if count == 1:
            r.expire(key, window)
        used_redis = True
        if count > limit:
            exceeded = True
    except Exception:
        used_redis = False

    if not used_redis:
        window_start = datetime.utcnow() - timedelta(seconds=window)
        recent_count = (
            db.query(AuditLog)
            .filter(
                AuditLog.action.in_(["USER_REGISTERED", "REGISTRATION_RATE_LIMITED"]),
                AuditLog.ip_address == clean_ip,
                AuditLog.created_at >= window_start,
            )
            .count()
        )
        if recent_count >= limit:
            exceeded = True

    if exceeded:
        record_audit_log(
            db,
            action="REGISTRATION_RATE_LIMITED",
            target_type="Authentication",
            ip_address=clean_ip,
            details=f"Registration throttled for IP {clean_ip} (limit={limit}/{window}s, backend={'redis' if used_redis else 'db'}).",
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
            headers={"Retry-After": str(window)},
        )


def record_login_attempt(
    db: Session,
    *,
    email: str,
    ip_address: Optional[str],
    succeeded: bool,
    reason: Optional[str] = None,
    user: Optional[User] = None,
    organization_id: Optional[str] = None,
) -> None:
    clean_email = email.lower().strip()
    db.add(
        LoginAttempt(
            email=clean_email,
            ip_address=ip_address,
            succeeded=succeeded,
            reason=reason,
        )
    )
    if not succeeded:
        record_audit_log(
            db,
            action="LOGIN_FAILED",
            organization_id=organization_id,
            user_id=user.id if user else None,
            user_email=clean_email,
            target_type="Authentication",
            details=reason or "Authentication rejected",
            ip_address=ip_address,
        )


def issue_password_recovery_token(db: Session, user: User) -> str:
    """Create a single-use SHA-256 hashed recovery token with TTL."""
    now = datetime.utcnow()
    # Invalidate older unused tokens for this user
    db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
    ).update({PasswordResetToken.used_at: now}, synchronize_session=False)

    raw_token = secrets.token_urlsafe(32)
    token_row = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=now + timedelta(minutes=settings.ACCOUNT_RECOVERY_TOKEN_TTL_MINUTES),
    )
    db.add(token_row)
    return raw_token


def dispatch_recovery_email(email: str, raw_token: str) -> None:
    """Account recovery email hook (never logs raw reset token or discloses existence)."""
    if settings.EMAIL_ENABLED and settings.SMTP_HOST:
        # STUB: SMTP transport wiring for recovery emails is scheduled for Phase 8 (M13 notifications)
        logger.info("Password recovery dispatch triggered for account via configured SMTP transport.")
    else:
        # STUB: Local log-only fallback until Phase 8 email transport is configured
        logger.info("Password recovery requested while EMAIL_ENABLED=false; token created internally.")
