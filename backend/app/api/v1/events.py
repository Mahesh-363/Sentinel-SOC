from typing import List, Optional
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, Query, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.event_search import EventSearchService
from backend.app.core.retention import run_event_retention
from backend.app.core.worker import get_worker_health
from backend.app.models.auth import Organization, User
from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.schemas.events import (
    SecurityEventOut,
    SecurityEventSearchResponse,
    SecurityEventSummaryOut,
    ThreatIndicatorOut,
)

router = APIRouter(prefix="/events", tags=["Security Events"])


class RetentionRunRequest(BaseModel):
    retention_days: Optional[int] = None
    batch_size: int = 500
    dry_run: bool = False


@router.get("", response_model=List[SecurityEventOut])
def list_events(
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    asset_id: Optional[str] = None,
    is_simulated: Optional[bool] = None,
    hours: int = 48,
    limit: int = 100,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    since = datetime.utcnow() - timedelta(hours=hours)
    query = db.query(SecurityEvent).filter(
        SecurityEvent.organization_id == org.id,
        SecurityEvent.is_demo == org.demo_mode_enabled,
        SecurityEvent.timestamp >= since,
    )
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if event_type:
        query = query.filter(SecurityEvent.event_type == event_type)
    if source_ip:
        query = query.filter(SecurityEvent.source_ip == source_ip)
    if asset_id:
        query = query.filter(SecurityEvent.asset_id == asset_id)
    if is_simulated is not None:
        query = query.filter(SecurityEvent.is_simulated == is_simulated)

    return query.order_by(SecurityEvent.timestamp.desc()).limit(max(1, min(limit, 500))).all()


@router.get("/search", response_model=SecurityEventSearchResponse)
def search_events(
    q: Optional[str] = Query(default=None, max_length=256),
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    event_category: Optional[str] = None,
    source_type: Optional[str] = None,
    source_channel: Optional[str] = None,
    source_ip: Optional[str] = None,
    asset_id: Optional[str] = None,
    is_simulated: Optional[bool] = None,
    hours: int = Query(default=48, ge=1, le=24 * 365),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return EventSearchService.search_events(
        db,
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        q=q,
        severity=severity,
        event_type=event_type,
        event_category=event_category,
        source_type=source_type,
        source_channel=source_channel,
        source_ip=source_ip,
        asset_id=asset_id,
        is_simulated=is_simulated,
        hours=hours,
        limit=limit,
        offset=offset,
        sort_order=sort_order,
    )


@router.get("/summary", response_model=SecurityEventSummaryOut)
def get_events_summary(
    hours: int = Query(default=48, ge=1, le=24 * 365),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return EventSearchService.get_summary_metrics(
        db,
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        hours=hours,
    )


@router.get("/worker/health")
def worker_health(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return get_worker_health(db, organization_id=org.id, is_demo=org.demo_mode_enabled)


@router.post(
    "/retention/run",
    dependencies=[Depends(require_role(["Organization Owner", "Organization Administrator"]))],
)
def trigger_event_retention(
    payload: RetentionRunRequest,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return run_event_retention(
        db,
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        retention_days=payload.retention_days,
        batch_size=payload.batch_size,
        dry_run=payload.dry_run,
        actor_user_id=user.id,
        actor_email=user.email,
    )


@router.get("/threat/indicators", response_model=List[ThreatIndicatorOut])
def list_threat_indicators(
    limit: int = 50,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    from sqlalchemy import or_

    query = db.query(ThreatIndicator).filter(
        ThreatIndicator.is_demo == org.demo_mode_enabled,
        or_(
            ThreatIndicator.organization_id == org.id,
            ThreatIndicator.organization_id.is_(None),
        ),
    )
    return query.order_by(ThreatIndicator.created_at.desc()).limit(limit).all()


@router.get("/{event_id}", response_model=SecurityEventOut)
def get_event(
    event_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    ev = db.query(SecurityEvent).filter(
        SecurityEvent.id == event_id,
        SecurityEvent.organization_id == org.id,
        SecurityEvent.is_demo == org.demo_mode_enabled,
    ).first()
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found")
    return ev
