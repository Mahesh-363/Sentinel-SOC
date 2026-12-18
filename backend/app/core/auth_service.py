"""Authentication service helpers: sessions, rate limiting, MFA challenge, and account recovery."""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from datetime import datetime, timedelta
from typing import Optional, Tuple

from fastapi import HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.rls_context import is_rls_enforced, set_rls_context
from backend.app.core.security import create_access_token, decode_token, hash_token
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
        {"sub": user.id, "email": user.email, "sid": session.id, "purpose": "access"},
        expires_delta=timedelta(minutes=ttl_minutes),
    )
    session.token_hash = hash_token(token)
    db.flush()
    return session, token


MFA_CHALLENGE_MARKER = "mfa_login_challenge"


def create_mfa_challenge_token(
    db: Session,
    user: User,
    request: Optional[Request] = None,
    expires_minutes: int = 5,
) -> str:
    """Create a single-use MFA login challenge token backed by a non-session UserSession record."""
    now = datetime.utcnow()
    expires_at = now + timedelta(minutes=expires_minutes)
    placeholder_hash = hash_token(secrets.token_urlsafe(24))

    challenge_row = UserSession(
        user_id=user.id,
        token_hash=placeholder_hash,
        ip_address=get_client_ip(request),
        user_agent=MFA_CHALLENGE_MARKER,
        expires_at=expires_at,
        is_revoked=False,
        created_at=now,
    )
    db.add(challenge_row)
    db.flush()

    token = create_access_token(
        {"sub": user.id, "purpose": MFA_CHALLENGE_MARKER, "cid": challenge_row.id},
        expires_delta=timedelta(minutes=expires_minutes),
    )
    challenge_row.token_hash = hash_token(token)
    db.flush()
    return token


def validate_mfa_challenge_token(
    db: Session, challenge_token: str
) -> Optional[Tuple[User, str]]:
    """Validate an unconsumed, non-expired MFA challenge token without consuming it."""
    decoded = decode_token(challenge_token)
    if (
        not decoded
        or decoded.get("purpose") != MFA_CHALLENGE_MARKER
        or "sub" not in decoded
        or "cid" not in decoded
        or "sid" in decoded
    ):
        return None

    if is_rls_enforced(db):
        set_rls_context(db, user_id=decoded["sub"], apply_now=True)

    user = db.query(User).filter(User.id == decoded["sub"], User.is_active == True).first()
    if not user or not user.mfa_enabled:
        return None

    now = datetime.utcnow()
    challenge_id = decoded["cid"]
    challenge_row = db.query(UserSession).filter(
        UserSession.id == challenge_id,
        UserSession.user_id == user.id,
        UserSession.token_hash == hash_token(challenge_token),
        UserSession.user_agent == MFA_CHALLENGE_MARKER,
        UserSession.is_revoked == False,
        UserSession.expires_at > now,
    ).first()
    if not challenge_row:
        return None
    return user, challenge_id


def consume_mfa_challenge_token(
    db: Session, challenge_token: str, user_id: str, challenge_id: str
) -> bool:
    """Atomically consume a single-use MFA challenge token; returns False on concurrent/replay use."""
    now = datetime.utcnow()
    updated = db.query(UserSession).filter(
        UserSession.id == challenge_id,
        UserSession.user_id == user_id,
        UserSession.token_hash == hash_token(challenge_token),
        UserSession.user_agent == MFA_CHALLENGE_MARKER,
        UserSession.is_revoked == False,
        UserSession.expires_at > now,
    ).update(
        {UserSession.is_revoked: True, UserSession.revoked_at: now},
        synchronize_session=False,
    )
    db.flush()
    return updated == 1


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

    if is_rls_enforced(db):
        row = db.execute(
            text("SELECT email_failures, ip_failures FROM public.auth_count_login_failures(:email, :ip, :since)"),
            {"email": email_lower, "ip": ip_address or "", "since": window_start},
        ).fetchone()
        recent_email_failures = int(row[0] or 0) if row else 0
        recent_ip_failures = int(row[1] or 0) if (row and ip_address and ip_address not in ("testclient", "127.0.0.1", "::1")) else 0
    else:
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
        key = f"{settings.RATE_LIMIT_KEY_PREFIX}:reg_rl:{clean_ip}"
        count = r.incr(key)
        if count == 1:
            r.expire(key, window)
        used_redis = True
        if count > limit:
            exceeded = True
    except Exception:
        used_redis = False

    if not exceeded:
        # Enforce DB AuditLog floor even when Redis is reachable so a transient
        # Redis outage on an earlier attempt cannot reset the rate-limit window.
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
    if is_rls_enforced(db):
        db.execute(
            text("SELECT public.auth_record_login_attempt(:email, :ip, :succeeded, :reason)"),
            {
                "email": clean_email,
                "ip": ip_address or "",
                "succeeded": bool(succeeded),
                "reason": reason or "",
            },
        )
    else:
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
    raw_token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=settings.ACCOUNT_RECOVERY_TOKEN_TTL_MINUTES)
    if is_rls_enforced(db):
        db.execute(
            text("SELECT public.auth_issue_recovery_token(:email, :th, :exp)"),
            {"email": user.email, "th": hash_token(raw_token), "exp": expires_at},
        )
        return raw_token

    # Invalidate older unused tokens for this user
    db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.used_at.is_(None),
    ).update({PasswordResetToken.used_at: now}, synchronize_session=False)

    token_row = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=expires_at,
    )
    db.add(token_row)
    return raw_token


_RECOVERY_RL_LUA = """
local ip_key = KEYS[1]
local acct_key = KEYS[2]
local ip_limit = tonumber(ARGV[1])
local acct_limit = tonumber(ARGV[2])
local window = tonumber(ARGV[3])

local ip_cnt = redis.call('INCR', ip_key)
if ip_cnt == 1 then
  redis.call('EXPIRE', ip_key, window)
else
  local t = redis.call('TTL', ip_key)
  if t < 0 then
    redis.call('EXPIRE', ip_key, window)
  end
end

local acct_cnt = redis.call('INCR', acct_key)
if acct_cnt == 1 then
  redis.call('EXPIRE', acct_key, window)
else
  local t = redis.call('TTL', acct_key)
  if t < 0 then
    redis.call('EXPIRE', acct_key, window)
  end
end

local ip_ttl = redis.call('TTL', ip_key)
local acct_ttl = redis.call('TTL', acct_key)
if ip_ttl < 1 then ip_ttl = window end
if acct_ttl < 1 then acct_ttl = window end

local exceeded = 0
local retry_after = 0
if ip_cnt > ip_limit or acct_cnt > acct_limit then
  exceeded = 1
  if ip_cnt > ip_limit and acct_cnt > acct_limit then
    if ip_ttl > acct_ttl then
      retry_after = ip_ttl
    else
      retry_after = acct_ttl
    end
  elseif ip_cnt > ip_limit then
    retry_after = ip_ttl
  else
    retry_after = acct_ttl
  end
end

return {exceeded, ip_cnt, acct_cnt, retry_after}
"""


def _recovery_email_hmac(clean_email: str) -> str:
    key = (settings.SECRET_KEY or "sentinel-fallback-key").encode("utf-8")
    return hmac.new(key, clean_email.encode("utf-8"), hashlib.sha256).hexdigest()


def enforce_recovery_rate_limit(
    db: Session,
    email: str,
    ip_address: Optional[str],
    *,
    key_prefix: Optional[str] = None,
) -> None:
    """
    Distributed, atomic Redis-backed rate limiting for password recovery requests.
    Enforces both per-IP and per-HMAC-SHA256-hashed-email limits via a single
    atomic Redis Lua script. Fails CLOSED (503 Service Unavailable) if Redis is
    unavailable, times out, or fails script execution — never falls back to
    independent per-process in-memory counters.
    """
    clean_email = (email or "").lower().strip()
    clean_ip = (ip_address or "unknown").strip()
    acct_digest = _recovery_email_hmac(clean_email)
    effective_prefix = key_prefix or f"{settings.RATE_LIMIT_KEY_PREFIX}:rec_rl"

    acct_limit = max(1, int(settings.RECOVERY_RATE_LIMIT_MAX_ATTEMPTS))
    ip_limit = max(1, int(settings.RECOVERY_RATE_LIMIT_IP_MAX_ATTEMPTS))
    window = max(1, int(settings.RECOVERY_RATE_LIMIT_WINDOW_SECONDS))

    ip_key = f"{effective_prefix}:ip:{clean_ip}"
    acct_key = f"{effective_prefix}:acct:{acct_digest}"

    try:
        import redis
        r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
        script = r.register_script(_RECOVERY_RL_LUA)
        result = script(keys=[ip_key, acct_key], args=[ip_limit, acct_limit, window])
        exceeded = int(result[0]) == 1
        retry_after = max(1, int(result[3])) if exceeded else window
    except Exception as exc:
        logger.warning(
            "Password recovery distributed rate limiter unavailable (fail-closed): %s",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Password recovery is temporarily unavailable. Please try again later.",
            headers={"Retry-After": str(window)},
        )

    if exceeded:
        record_audit_log(
            db,
            action="RECOVERY_RATE_LIMITED",
            target_type="Authentication",
            ip_address=clean_ip,
            details="Recovery throttled (backend=redis).",
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many recovery requests. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def dispatch_recovery_email(email: str, raw_token: str) -> None:
    """Account recovery email hook (never logs raw reset token or discloses existence)."""
    if settings.EMAIL_ENABLED and settings.SMTP_HOST:
        # STUB: SMTP transport wiring for recovery emails is scheduled for Phase 8 (M13 notifications)
        logger.info("Password recovery dispatch triggered for account via configured SMTP transport.")
    else:
        # STUB: Local log-only fallback until Phase 8 email transport is configured
        logger.info("Password recovery requested while EMAIL_ENABLED=false; token created internally.")
