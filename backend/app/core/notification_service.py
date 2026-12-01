"""Notification dispatch service with suppression windows and optional TLS SMTP outbox delivery."""
import logging
import smtplib
from datetime import datetime, timedelta
from email.message import EmailMessage
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models.notifications import Notification, NotificationPreference

logger = logging.getLogger("sentinel.notifications")


def send_notification(
    db: Session,
    organization_id: str,
    title: str,
    message: str,
    severity: str = "Medium",
    notification_type: str = "alert",
    link_url: Optional[str] = None,
    user_id: Optional[str] = None,
    dedup_key: Optional[str] = None,
    suppression_window_seconds: int = 300,
) -> Notification:
    """
    Create an in-app notification (with optional storm suppression) and queue optional
    SMTP TLS delivery via the durable outbox when explicitly enabled.
    """
    now = datetime.utcnow()
    if dedup_key and suppression_window_seconds > 0:
        cutoff = now - timedelta(seconds=suppression_window_seconds)
        suppressed = (
            db.query(Notification)
            .filter(
                Notification.organization_id == organization_id,
                Notification.dedup_key == dedup_key,
                Notification.created_at >= cutoff,
            )
            .order_by(Notification.created_at.desc())
            .first()
        )
        if suppressed:
            return suppressed

    notif = Notification(
        organization_id=organization_id,
        user_id=user_id,
        title=title[:255],
        message=message,
        severity=severity,
        notification_type=notification_type,
        link_url=link_url,
        is_read=False,
        delivery_status="in_app_delivered",
        dedup_key=dedup_key,
        created_at=now,
    )
    db.add(notif)
    db.flush()

    email_enabled = bool(getattr(settings, "EMAIL_ENABLED", False))
    smtp_host = getattr(settings, "SMTP_HOST", None)
    if severity in ("High", "Critical") and email_enabled and smtp_host:
        pref_q = db.query(NotificationPreference).filter(
            NotificationPreference.organization_id == organization_id,
            NotificationPreference.email_enabled == True,
        )
        if user_id:
            pref_q = pref_q.filter(NotificationPreference.user_id == user_id)
        prefs = [p for p in pref_q.all() if p.recipient_email]
        if prefs:
            from backend.app.core.worker import enqueue_outbox_job, publish_outbox_hint

            notif.delivery_status = "email_queued"
            job = enqueue_outbox_job(
                db,
                organization_id=organization_id,
                is_demo=False,
                job_type="send_email_notification",
                payload={
                    "notification_id": notif.id,
                    "recipients": [p.recipient_email for p in prefs],
                    "subject": f"[Sentinel SOC {severity}] {title[:120]}",
                    "body": message,
                },
                dedup_key=f"email:{notif.id}",
                max_attempts=3,
            )
            db.commit()
            db.refresh(notif)
            publish_outbox_hint(job.id)
            return notif

    db.commit()
    db.refresh(notif)
    return notif


def deliver_email_outbox_job(db: Session, job: Any, payload: Dict[str, Any]) -> None:
    """
    Execute TLS SMTP email delivery from the outbox worker.
    Never logs SMTP passwords, tokens, or credentials.
    """
    notif_id = payload.get("notification_id")
    notif = db.query(Notification).filter(Notification.id == notif_id).first() if notif_id else None

    smtp_host = getattr(settings, "SMTP_HOST", None)
    smtp_port = int(getattr(settings, "SMTP_PORT", 587) or 587)
    smtp_user = getattr(settings, "SMTP_USER", None)
    smtp_password = getattr(settings, "SMTP_PASSWORD", None)
    smtp_sender = getattr(settings, "SMTP_FROM", None) or smtp_user or "noreply@sentinel.local"
    recipients = payload.get("recipients") or []

    if not getattr(settings, "EMAIL_ENABLED", False) or not smtp_host or not recipients:
        if notif:
            notif.delivery_status = "email_skipped"
            db.flush()
        return

    msg = EmailMessage()
    msg["Subject"] = payload.get("subject", "Sentinel SOC Alert")
    msg["From"] = smtp_sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(payload.get("body", ""))

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            server.starttls()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)
        if notif:
            notif.delivery_status = "email_sent"
            notif.delivery_error = None
            db.flush()
    except Exception as exc:
        err_safe = type(exc).__name__
        if notif:
            notif.delivery_status = "email_failed"
            notif.delivery_error = f"SMTP delivery error: {err_safe}"
            db.flush()
        raise RuntimeError(f"SMTP delivery failed ({err_safe})") from exc
