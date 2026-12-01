"""Central append-only audit trail helpers for security-relevant actions."""
from __future__ import annotations

from typing import Optional
from fastapi import Request
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.ip_utils import is_trusted_proxy, parse_valid_ip
from backend.app.models.auth import AuditLog


def resolve_client_ip(request: Optional[Request]) -> Optional[str]:
    """Resolve client IP from direct peer or forwarded headers only when peer is a trusted proxy.

    Walks X-Forwarded-For from right to left so client-supplied leftmost hops cannot spoof
    the real peer IP seen by the trusted reverse proxy.
    """
    if not request or not request.client:
        return None
    remote_host = request.client.host
    if not remote_host:
        return None
    if is_trusted_proxy(remote_host, settings.TRUSTED_PROXIES):
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            for hop in reversed(hops):
                parsed_hop = parse_valid_ip(hop)
                if not parsed_hop:
                    continue
                if not is_trusted_proxy(parsed_hop, settings.TRUSTED_PROXIES):
                    return parsed_hop
        real_ip = parse_valid_ip(request.headers.get("x-real-ip"))
        if real_ip and not is_trusted_proxy(real_ip, settings.TRUSTED_PROXIES):
            return real_ip
    return remote_host


def get_client_ip(request: Optional[Request]) -> Optional[str]:
    """Extract trusted client IP without trusting spoofed headers from untrusted peers."""
    if not request:
        return None
    cached = getattr(request.state, "client_ip", None)
    if cached:
        return cached
    return resolve_client_ip(request)


def record_audit_log(
    db: Session,
    *,
    action: str,
    organization_id: Optional[str] = None,
    user_id: Optional[str] = None,
    user_email: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
    commit: bool = False,
) -> AuditLog:
    """Append an immutable entry to the audit trail."""
    entry = AuditLog(
        organization_id=organization_id,
        user_id=user_id,
        user_email=user_email,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
        ip_address=ip_address,
    )
    db.add(entry)
    if commit:
        db.commit()
    return entry
