from typing import List
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.config import settings
from backend.app.core.dependencies import get_current_org, get_current_user
from backend.app.models.auth import Organization, User
from backend.app.models.notifications import Notification, NotificationPreference
from backend.app.schemas.notifications import (
    NotificationOut,
    NotificationPreferenceOut,
    NotificationPreferenceUpdate,
)

router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get("", response_model=List[NotificationOut])
def list_notifications(
    unread_only: bool = False,
    limit: int = 50,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Notification).filter(
        Notification.organization_id == org.id,
        (Notification.user_id == None) | (Notification.user_id == user.id),
    )
    if unread_only:
        query = query.filter(Notification.is_read == False)
    return query.order_by(Notification.created_at.desc()).limit(max(1, min(limit, 200))).all()


@router.get("/smtp-status")
def get_smtp_status(
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
):
    """Return read-only SMTP configuration status without exposing any credentials."""
    email_enabled = bool(getattr(settings, "EMAIL_ENABLED", False))
    smtp_host = getattr(settings, "SMTP_HOST", None)
    smtp_port = int(getattr(settings, "SMTP_PORT", 587) or 587) if smtp_host else None
    return {
        "email_enabled": email_enabled,
        "smtp_configured": bool(smtp_host),
        "smtp_host": smtp_host if smtp_host else None,
        "smtp_port": smtp_port,
        "tls_required": True,
    }


@router.get("/preferences", response_model=NotificationPreferenceOut)
def get_notification_preferences(
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = (
        db.query(NotificationPreference)
        .filter(
            NotificationPreference.organization_id == org.id,
            NotificationPreference.user_id == user.id,
        )
        .first()
    )
    if not pref:
        pref = NotificationPreference(
            organization_id=org.id,
            user_id=user.id,
            min_severity="Medium",
            in_app_enabled=True,
            email_enabled=False,
            recipient_email=user.email,
            suppression_window_seconds=300,
        )
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


@router.put("/preferences", response_model=NotificationPreferenceOut)
def update_notification_preferences(
    payload: NotificationPreferenceUpdate,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = (
        db.query(NotificationPreference)
        .filter(
            NotificationPreference.organization_id == org.id,
            NotificationPreference.user_id == user.id,
        )
        .first()
    )
    if not pref:
        pref = NotificationPreference(
            organization_id=org.id,
            user_id=user.id,
        )
        db.add(pref)

    if payload.min_severity is not None:
        if payload.min_severity not in ("Informational", "Low", "Medium", "High", "Critical"):
            raise HTTPException(status_code=422, detail="Invalid min_severity")
        pref.min_severity = payload.min_severity
    if payload.in_app_enabled is not None:
        pref.in_app_enabled = payload.in_app_enabled
    if payload.email_enabled is not None:
        pref.email_enabled = payload.email_enabled
    if payload.recipient_email is not None:
        pref.recipient_email = payload.recipient_email
    if payload.suppression_window_seconds is not None:
        pref.suppression_window_seconds = payload.suppression_window_seconds

    db.commit()
    db.refresh(pref)
    return pref


@router.patch("/{notification_id}/read")
def mark_read(
    notification_id: str,
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    notif = db.query(Notification).filter(
        Notification.id == notification_id,
        Notification.organization_id == org.id,
        (Notification.user_id == None) | (Notification.user_id == user.id),
    ).first()
    if not notif:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")

    notif.is_read = True
    notif.read_at = datetime.utcnow()
    db.commit()
    return {"status": "success", "id": notif.id, "is_read": True}


@router.post("/mark-all-read")
def mark_all_read(
    org: Organization = Depends(get_current_org),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db.query(Notification).filter(
        Notification.organization_id == org.id,
        (Notification.user_id == None) | (Notification.user_id == user.id),
        Notification.is_read == False,
    ).update({Notification.is_read: True, Notification.read_at: datetime.utcnow()}, synchronize_session=False)
    db.commit()
    return {"status": "success", "message": "All notifications marked as read"}
