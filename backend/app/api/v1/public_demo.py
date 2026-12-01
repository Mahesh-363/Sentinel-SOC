"""Narrowly scoped, GET-only Public Demo API (no visitor accounts, strict tenant isolation)."""
from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.pagination import MAX_PAGE_LIMIT, set_pagination_headers
from backend.app.database import get_db
from backend.app.db.public_demo import (
    PUBLIC_DEMO_ORG_NAME,
    get_public_demo_ai_briefing,
    seed_public_demo_dataset,
)
from backend.app.models.assets import Asset
from backend.app.models.auth import Organization
from backend.app.models.aws import AWSFinding, AWSResource
from backend.app.models.detections import DetectionResult
from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.models.incidents import Incident
from backend.app.models.network import Network, NetworkDevice
from backend.app.models.vulnerabilities import VulnerabilityFinding

_RL_LOCK = threading.Lock()
_RL_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)

DISABLED_DEMO_OPERATIONS: List[Dict[str, str]] = [
    {"action": "network_scan", "label": "Network Scanning", "reason": "Active LAN/port scanning is disabled in the public read-only demo. Requires an enrolled sensor and explicit admin consent."},
    {"action": "sensor_enroll", "label": "Sensor Enrollment & Commands", "reason": "Enrolling endpoints or dispatching sensor commands is disabled in the public demo."},
    {"action": "aws_connect", "label": "AWS Connections & Cloud Scans", "reason": "Connecting AWS IAM roles or running cloud scans is disabled in the public demo."},
    {"action": "incident_response", "label": "Incident Response & Playbooks", "reason": "Executing containment playbooks requires authenticated Analyst/Admin approval gates."},
    {"action": "secrets_vault", "label": "Secrets Vault", "reason": "Encrypted secrets management is restricted to authenticated Organization Owners and Admins."},
    {"action": "admin_mfa", "label": "MFA & Account Administration", "reason": "User administration, RBAC, and MFA settings are unavailable in the anonymous demo."},
]


def _require_public_demo_enabled() -> None:
    if not settings.PUBLIC_DEMO_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Public demo is temporarily disabled by the administrator.",
        )


def _enforce_public_demo_rate_limit(request: Request) -> None:
    ip = (get_client_ip(request) or "unknown").strip()
    limit = max(5, int(settings.PUBLIC_DEMO_RATE_LIMIT_MAX_REQUESTS))
    window = max(10, int(settings.PUBLIC_DEMO_RATE_LIMIT_WINDOW_SECONDS))

    if settings.REDIS_URL:
        try:
            import redis
            r = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1)
            key = f"sentinel:pubdemo_rl:{ip}"
            count = r.incr(key)
            if count == 1:
                r.expire(key, window)
            if count > limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Public demo rate limit exceeded. Please retry shortly.",
                    headers={"Retry-After": str(window)},
                )
            return
        except HTTPException:
            raise
        except Exception:
            pass

    now = time.monotonic()
    with _RL_LOCK:
        bucket = _RL_BUCKETS[ip]
        cutoff = now - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Public demo rate limit exceeded. Please retry shortly.",
                headers={"Retry-After": str(window)},
            )
        bucket.append(now)


def _get_demo_org(db: Session) -> Organization:
    return seed_public_demo_dataset(db)


router = APIRouter(
    prefix="/public-demo",
    tags=["Public Demo (Read-Only)"],
    dependencies=[Depends(_require_public_demo_enabled), Depends(_enforce_public_demo_rate_limit)],
)


@router.get("/status")
def public_demo_status():
    return {
        "enabled": True,
        "demo_mode": True,
        "read_only": True,
        "no_account_required": True,
        "organization_name": PUBLIC_DEMO_ORG_NAME,
        "disabled_operations": DISABLED_DEMO_OPERATIONS,
    }


@router.get("/overview")
def public_demo_overview(db: Session = Depends(get_db)):
    org = _get_demo_org(db)
    assets_count = db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == True).count()
    events_count = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == True).count()
    vulns_count = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.organization_id == org.id, VulnerabilityFinding.is_demo == True).count()
    alerts_count = db.query(DetectionResult).filter(DetectionResult.organization_id == org.id, DetectionResult.is_demo == True).count()
    incidents_count = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == True).count()
    ti_count = db.query(ThreatIndicator).filter(ThreatIndicator.organization_id == org.id, ThreatIndicator.is_demo == True).count()
    return {
        "organization_name": org.name,
        "is_demo": True,
        "read_only": True,
        "kpis": {
            "assets": assets_count,
            "security_events": events_count,
            "open_vulnerabilities": vulns_count,
            "detection_alerts": alerts_count,
            "active_incidents": incidents_count,
            "threat_indicators": ti_count,
        },
        "disabled_operations": DISABLED_DEMO_OPERATIONS,
    }


@router.get("/assets")
def public_demo_assets(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(Asset.risk_score.desc(), Asset.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": a.id,
            "hostname": a.hostname,
            "os_family": a.os_family,
            "os_version": a.os_version,
            "asset_type": a.asset_type,
            "private_ips": a.private_ips,
            "public_ip": a.public_ip,
            "health_status": a.health_status,
            "risk_level": a.risk_level,
            "risk_score": a.risk_score,
            "is_demo": True,
            "last_seen": serialize_utc_datetime(a.last_seen),
        }
        for a in rows
    ]


@router.get("/network")
def public_demo_network(db: Session = Depends(get_db)):
    org = _get_demo_org(db)
    nets = db.query(Network).filter(Network.organization_id == org.id, Network.is_demo == True).all()
    devs = db.query(NetworkDevice).filter(NetworkDevice.organization_id == org.id, NetworkDevice.is_demo == True).all()
    return {
        "is_demo": True,
        "networks": [
            {"id": n.id, "name": n.name, "cidr": n.cidr, "gateway_ip": n.gateway_ip, "is_authorized": n.is_authorized}
            for n in nets
        ],
        "devices": [
            {
                "id": d.id,
                "ip_address": d.ip_address,
                "mac_address": d.mac_address,
                "hostname": d.hostname,
                "vendor": d.vendor,
                "device_type": d.device_type,
                "trust_status": d.trust_status,
                "is_authorized": d.is_authorized,
                "open_ports_json": d.open_ports_json,
                "is_demo": True,
            }
            for d in devs
        ],
    }


@router.get("/events")
def public_demo_events(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "title": e.title,
            "description": e.description,
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "destination_port": e.destination_port,
            "protocol": e.protocol,
            "is_simulated": True,
            "is_demo": True,
            "timestamp": serialize_utc_datetime(e.timestamp),
        }
        for e in rows
    ]


@router.get("/vulnerabilities")
def public_demo_vulnerabilities(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.organization_id == org.id, VulnerabilityFinding.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(VulnerabilityFinding.priority_score.desc(), VulnerabilityFinding.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": v.id,
            "cve_id": v.cve_id,
            "title": v.title,
            "description": v.description,
            "cvss_score": v.cvss_score,
            "severity": v.severity,
            "is_kev": v.is_kev,
            "affected_product": v.affected_product,
            "installed_version": v.installed_version,
            "fixed_version": v.fixed_version,
            "priority_tier": v.priority_rank,
            "data_source": v.data_source,
            "remediation_steps": json.loads(v.remediation_steps_json) if v.remediation_steps_json else [],
            "is_demo": True,
        }
        for v in rows
    ]


@router.get("/threat-intel")
def public_demo_threat_intel(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(ThreatIndicator).filter(ThreatIndicator.organization_id == org.id, ThreatIndicator.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": t.id,
            "indicator_type": t.indicator_type,
            "indicator_value": t.indicator_value,
            "threat_type": t.threat_type,
            "severity": t.severity,
            "reputation_tier": t.reputation_tier,
            "confidence": t.confidence,
            "source": t.source,
            "description": t.description,
            "is_demo": True,
        }
        for t in rows
    ]


@router.get("/detections")
def public_demo_detections(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(DetectionResult).filter(DetectionResult.organization_id == org.id, DetectionResult.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(DetectionResult.timestamp.desc(), DetectionResult.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": d.id,
            "rule_name": d.rule_name,
            "severity": d.severity,
            "title": d.title,
            "description": d.description,
            "confidence": d.confidence,
            "related_ip": d.related_ip,
            "status": d.status,
            "is_simulated": True,
            "is_demo": True,
            "timestamp": serialize_utc_datetime(d.timestamp),
        }
        for d in rows
    ]


@router.get("/incidents")
def public_demo_incidents(
    response: Response,
    limit: int = Query(default=25, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    org = _get_demo_org(db)
    q = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == True)
    total = q.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    rows = q.order_by(Incident.created_at.desc(), Incident.id.asc()).offset(offset).limit(limit).all()
    return [
        {
            "id": i.id,
            "title": i.title,
            "description": i.description,
            "severity": i.severity,
            "status": i.status,
            "is_simulated": True,
            "is_demo": True,
            "created_at": serialize_utc_datetime(i.created_at),
        }
        for i in rows
    ]


@router.get("/aws")
def public_demo_aws(db: Session = Depends(get_db)):
    org = _get_demo_org(db)
    findings = db.query(AWSFinding).filter(AWSFinding.organization_id == org.id, AWSFinding.is_demo == True).all()
    resources = db.query(AWSResource).filter(AWSResource.organization_id == org.id, AWSResource.is_demo == True).all()
    return {
        "is_demo": True,
        "findings": [
            {
                "id": f.id,
                "service": f.service,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "resource_id": f.resource_id,
                "description": f.description,
                "remediation_guidance": f.remediation_guidance,
                "is_simulated": True,
            }
            for f in findings
        ],
        "resources": [
            {
                "id": r.id,
                "resource_type": r.resource_type,
                "resource_name": r.resource_name,
                "region": r.region,
                "compliance_status": r.compliance_status,
                "is_simulated": True,
            }
            for r in resources
        ],
    }


@router.get("/ai-briefing")
def public_demo_ai_briefing():
    return get_public_demo_ai_briefing()
