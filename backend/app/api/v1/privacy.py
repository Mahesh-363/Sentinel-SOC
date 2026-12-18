"""Privacy controls: user/org data export, retention settings, and account/data deletion."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.security import verify_password
from backend.app.database import get_db
from backend.app.models.assets import Asset, Sensor, SensorHeartbeat
from backend.app.models.ai import (
    AIInvestigation,
    AIUsageRecord,
    DiagnosticShare,
    HelpdeskConversation,
    HelpdeskFeedback,
    HelpdeskMessage,
)
from backend.app.models.auth import (
    AuditLog,
    EncryptedSecret,
    Organization,
    OrganizationInvite,
    OrganizationMembership,
    User,
    UserSession,
)
from backend.app.models.aws import AWSAccount, AWSFinding, AWSResource
from backend.app.models.detections import (
    AlertTransitionHistory,
    CorrelatedEventGroup,
    DetectionResult,
    DetectionRule,
)
from backend.app.models.events import IPInvestigation, SecurityEvent, ThreatIndicator, ThreatIntelFeedRun
from backend.app.models.findings import Finding, HostPostureSnapshot
from backend.app.models.incidents import Incident, IncidentComment, IncidentEvent, IncidentEvidence, IncidentTimelineEntry
from backend.app.models.network import (
    DeviceConnectionHistory,
    IPObservation,
    Network,
    NetworkDevice,
    NetworkIntegration,
    NetworkScanRun,
    NetworkTopologyLink,
    ScanConsent,
    SensorInternetContext,
)
from backend.app.models.notifications import Notification, NotificationPreference
from backend.app.models.outbox import OutboxJob
from backend.app.models.response import ResponseExecution, ResponsePlaybook, SensorCommand
from backend.app.models.vulnerabilities import (
    InstalledSoftwareItem,
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityScanRun,
)

router = APIRouter(prefix="/privacy", tags=["Privacy & Retention"])


class RetentionSettingsUpdate(BaseModel):
    retention_days_events: int = Field(..., ge=7, le=3650)
    retention_days_audit: int = Field(..., ge=30, le=3650)
    retention_days_notifications: int = Field(..., ge=7, le=1825)


class AccountDeleteRequest(BaseModel):
    password: str = Field(..., min_length=1)
    confirm_email: str = Field(..., min_length=3)


@router.get("/retention")
def get_privacy_retention(org: Organization = Depends(get_current_org)):
    return {
        "organization_id": org.id,
        "retention_days_events": org.retention_days_events,
        "retention_days_audit": org.retention_days_audit,
        "retention_days_notifications": org.retention_days_notifications,
    }


@router.put("/retention", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def update_privacy_retention(
    payload: RetentionSettingsUpdate,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    org.retention_days_events = payload.retention_days_events
    org.retention_days_audit = payload.retention_days_audit
    org.retention_days_notifications = payload.retention_days_notifications
    org.updated_at = datetime.utcnow()
    record_audit_log(
        db,
        action="RETENTION_SETTINGS_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Organization",
        target_id=org.id,
        details=(
            f"Retention updated: events={payload.retention_days_events}d, "
            f"audit={payload.retention_days_audit}d, notifications={payload.retention_days_notifications}d."
        ),
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {
        "status": "success",
        "organization_id": org.id,
        "retention_days_events": org.retention_days_events,
        "retention_days_audit": org.retention_days_audit,
        "retention_days_notifications": org.retention_days_notifications,
    }


@router.get("/export")
def export_my_and_org_data(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Export user profile and active organization non-secret data for portability."""
    membership = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.user_id == user.id,
            OrganizationMembership.organization_id == org.id,
        )
        .first()
    )
    assets = db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == False).all()
    incidents = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == False).all()
    events_count = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == False).count()
    investigations = (
        db.query(IPInvestigation)
        .filter(IPInvestigation.organization_id == org.id, IPInvestigation.is_demo == False)
        .all()
    )
    secret_names = [
        {"name": s.name, "provider": s.provider, "key_hint": s.key_hint}
        for s in db.query(EncryptedSecret).filter(EncryptedSecret.organization_id == org.id).all()
    ]

    record_audit_log(
        db,
        action="PRIVACY_DATA_EXPORTED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Organization",
        target_id=org.id,
        details=f"User {user.email} exported personal & organization privacy bundle.",
        ip_address=get_client_ip(request),
        commit=True,
    )

    return {
        "exported_at": serialize_utc_datetime(datetime.utcnow()),
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "account_type": user.account_type,
            "mfa_enabled": user.mfa_enabled,
            "created_at": serialize_utc_datetime(user.created_at),
        },
        "organization": {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "role": membership.role if membership else "Viewer",
            "retention_days_events": org.retention_days_events,
            "retention_days_audit": org.retention_days_audit,
            "retention_days_notifications": org.retention_days_notifications,
        },
        "data": {
            "assets": [{"id": a.id, "hostname": a.hostname, "asset_type": a.asset_type} for a in assets],
            "incidents": [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status} for i in incidents],
            "security_events_count": events_count,
            "ip_investigations": [
                {"id": inv.id, "ip_address": inv.ip_address, "verdict": inv.verdict, "notes": inv.notes}
                for inv in investigations
            ],
            "configured_secrets_metadata": secret_names,
        },
    }


@router.delete("/organization-data", dependencies=[Depends(require_role(["Owner"]))])
def purge_organization_telemetry_data(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Owner-only deletion of operational telemetry/findings/assets inside an organization (audit trail preserved)."""
    deleted_counts: Dict[str, int] = {}

    inc_ids = [row[0] for row in db.query(Incident.id).filter(Incident.organization_id == org.id).all()]
    if inc_ids:
        deleted_counts["incident_comments"] = db.query(IncidentComment).filter(IncidentComment.incident_id.in_(inc_ids)).delete(synchronize_session=False)
        deleted_counts["incident_timeline_entries"] = db.query(IncidentTimelineEntry).filter(IncidentTimelineEntry.incident_id.in_(inc_ids)).delete(synchronize_session=False)
        deleted_counts["incident_evidence"] = db.query(IncidentEvidence).filter(IncidentEvidence.incident_id.in_(inc_ids)).delete(synchronize_session=False)
        deleted_counts["incident_events"] = db.query(IncidentEvent).filter(IncidentEvent.incident_id.in_(inc_ids)).delete(synchronize_session=False)

    conv_ids = [row[0] for row in db.query(HelpdeskConversation.id).filter(HelpdeskConversation.organization_id == org.id).all()]
    if conv_ids:
        msg_ids = [row[0] for row in db.query(HelpdeskMessage.id).filter(HelpdeskMessage.conversation_id.in_(conv_ids)).all()]
        if msg_ids:
            deleted_counts["helpdesk_feedbacks"] = db.query(HelpdeskFeedback).filter(HelpdeskFeedback.message_id.in_(msg_ids)).delete(synchronize_session=False)
        deleted_counts["diagnostic_shares"] = db.query(DiagnosticShare).filter(DiagnosticShare.conversation_id.in_(conv_ids)).delete(synchronize_session=False)
        deleted_counts["helpdesk_messages"] = db.query(HelpdeskMessage).filter(HelpdeskMessage.conversation_id.in_(conv_ids)).delete(synchronize_session=False)

    sensor_ids = [row[0] for row in db.query(Sensor.id).filter(Sensor.organization_id == org.id).all()]
    if sensor_ids:
        deleted_counts["sensor_heartbeats"] = db.query(SensorHeartbeat).filter(SensorHeartbeat.sensor_id.in_(sensor_ids)).delete(synchronize_session=False)

    for model in (
        OutboxJob,
        Notification,
        NotificationPreference,
        AIInvestigation,
        AIUsageRecord,
        HelpdeskConversation,
        ResponseExecution,
        ResponsePlaybook,
        SensorCommand,
        AlertTransitionHistory,
        CorrelatedEventGroup,
        DetectionResult,
        DetectionRule,
        SecurityEvent,
        ThreatIndicator,
        ThreatIntelFeedRun,
        IPObservation,
        IPInvestigation,
        DeviceConnectionHistory,
        NetworkScanRun,
        ScanConsent,
        SensorInternetContext,
        NetworkTopologyLink,
        NetworkDevice,
        Network,
        NetworkIntegration,
        VulnerabilityFindingHistory,
        VulnerabilityFinding,
        VulnerabilityScanRun,
        InstalledSoftwareItem,
        Finding,
        HostPostureSnapshot,
        AWSFinding,
        AWSResource,
        AWSAccount,
        Sensor,
        Asset,
        Incident,
        EncryptedSecret,
        OrganizationInvite,
    ):
        cnt = db.query(model).filter(model.organization_id == org.id).delete(synchronize_session=False)
        deleted_counts[model.__tablename__] = cnt

    record_audit_log(
        db,
        action="ORGANIZATION_DATA_PURGED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Organization",
        target_id=org.id,
        details=f"Organization operational data purged by {user.email}: {json.dumps(deleted_counts)}",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "organization_id": org.id, "deleted": deleted_counts}


@router.delete("/account")
def delete_my_account(
    payload: AccountDeleteRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Permanently deactivate/anonymize account and revoke all active sessions upon password confirmation."""
    if payload.confirm_email.lower().strip() != user.email.lower().strip():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Confirmation email does not match your account")
    if not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid password confirmation")

    original_email = user.email
    now = datetime.utcnow()
    memberships = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == user.id).all()
    first_org_id = memberships[0].organization_id if memberships else None

    # Revoke all active sessions and scrub personal identity while keeping append-only audit compliance
    db.query(UserSession).filter(UserSession.user_id == user.id).update(
        {UserSession.is_revoked: True, UserSession.revoked_at: now},
        synchronize_session=False,
    )
    user.is_active = False
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_pending_secret = None
    user.mfa_backup_codes_hash = None
    user.full_name = "Deleted User"
    user.email = f"deleted_{user.id}@deleted.invalid"
    user.updated_at = now

    record_audit_log(
        db,
        action="ACCOUNT_DELETED",
        organization_id=first_org_id,
        user_id=user.id,
        user_email=original_email,
        target_type="User",
        target_id=user.id,
        details=f"User {original_email} deleted/anonymized their account and revoked all sessions.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "message": "Your account has been deleted and all active sessions revoked."}
