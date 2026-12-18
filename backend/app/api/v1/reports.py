"""Report export and executive summary endpoints with strict Demo Mode and RBAC enforcement."""
import csv
import io
import json
from datetime import datetime, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.models.auth import Organization, User, AuditLog
from backend.app.models.detections import DetectionResult
from backend.app.models.incidents import Incident
from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.models.assets import Asset
from backend.app.models.network import NetworkDevice
from backend.app.models.aws import AWSFinding
from backend.app.models.vulnerabilities import VulnerabilityFinding

router = APIRouter(prefix="/reports", tags=["Reports & Analytics"])


def _record_export_audit(db: Session, org: Organization, user: User, request: Request, target_id: str, count: int) -> None:
    record_audit_log(
        db,
        action="REPORT_EXPORTED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Report",
        target_id=target_id,
        details=f"Exported {count} records via {target_id} (demo_mode={org.demo_mode_enabled}).",
        ip_address=get_client_ip(request),
        commit=True,
    )


@router.get("/incidents/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_incidents_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    incidents = (
        db.query(Incident)
        .filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled)
        .order_by(Incident.created_at.desc())
        .all()
    )
    _record_export_audit(db, org, user, request, "incidents/csv", len(incidents))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Incident ID", "Title", "Severity", "Status", "Simulated", "Created At", "Closed At", "Description"])
    for inc in incidents:
        writer.writerow([
            inc.id,
            inc.title,
            inc.severity,
            inc.status,
            "Yes" if inc.is_simulated else "No",
            serialize_utc_datetime(inc.created_at),
            serialize_utc_datetime(inc.closed_at) or "",
            inc.description,
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_incidents_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/incidents/json", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_incidents_json(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    incidents = (
        db.query(Incident)
        .filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled)
        .order_by(Incident.created_at.desc())
        .all()
    )
    _record_export_audit(db, org, user, request, "incidents/json", len(incidents))

    data = [
        {
            "id": inc.id,
            "title": inc.title,
            "severity": inc.severity,
            "status": inc.status,
            "is_simulated": inc.is_simulated,
            "is_demo": inc.is_demo,
            "created_at": serialize_utc_datetime(inc.created_at),
            "closed_at": serialize_utc_datetime(inc.closed_at),
            "description": inc.description,
            "resolution_notes": inc.resolution_notes,
        }
        for inc in incidents
    ]
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=sentinel_incidents_{datetime.utcnow().strftime('%Y%m%d')}.json"},
    )


@router.get("/events/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_events_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == org.demo_mode_enabled)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(1000)
        .all()
    )
    _record_export_audit(db, org, user, request, "events/csv", len(events))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Event ID", "Timestamp", "Type", "Severity", "Title", "Source IP", "Destination IP", "Destination Port", "Protocol", "Simulated"])
    for e in events:
        writer.writerow([
            e.id,
            serialize_utc_datetime(e.timestamp),
            e.event_type,
            e.severity,
            e.title,
            e.source_ip or "",
            e.destination_ip or "",
            e.destination_port or "",
            e.protocol or "",
            e.is_simulated,
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_events_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/events/json", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_events_json(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == org.demo_mode_enabled)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(1000)
        .all()
    )
    _record_export_audit(db, org, user, request, "events/json", len(events))

    data = [
        {
            "id": e.id,
            "timestamp": serialize_utc_datetime(e.timestamp),
            "event_type": e.event_type,
            "severity": e.severity,
            "title": e.title,
            "source_ip": e.source_ip,
            "destination_ip": e.destination_ip,
            "destination_port": e.destination_port,
            "protocol": e.protocol,
            "is_simulated": e.is_simulated,
            "is_demo": e.is_demo,
        }
        for e in events
    ]
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=sentinel_events_{datetime.utcnow().strftime('%Y%m%d')}.json"},
    )


@router.get("/threat-intel/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_threat_intel_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    indicators = (
        db.query(ThreatIndicator)
        .filter(
            ThreatIndicator.is_demo == org.demo_mode_enabled,
            or_(ThreatIndicator.organization_id == org.id, ThreatIndicator.organization_id.is_(None)),
        )
        .order_by(ThreatIndicator.created_at.desc())
        .all()
    )
    _record_export_audit(db, org, user, request, "threat-intel/csv", len(indicators))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Indicator Value", "Type", "Threat Category", "Severity", "Source", "Confidence", "First Seen", "Last Seen"])
    for ind in indicators:
        writer.writerow([
            ind.indicator_value,
            ind.indicator_type,
            ind.threat_type,
            ind.severity,
            ind.source,
            ind.confidence,
            serialize_utc_datetime(ind.first_seen) or "",
            serialize_utc_datetime(ind.last_seen) or "",
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_threat_indicators_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/network/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_network_inventory_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    devices = (
        db.query(NetworkDevice)
        .filter(NetworkDevice.organization_id == org.id, NetworkDevice.is_demo == org.demo_mode_enabled)
        .order_by(NetworkDevice.last_seen.desc())
        .all()
    )
    _record_export_audit(db, org, user, request, "network/csv", len(devices))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["IP Address", "MAC Address", "Hostname", "Vendor", "Device Type", "Discovery Method", "Authorized", "First Seen", "Last Seen"])
    for d in devices:
        writer.writerow([
            d.ip_address,
            d.mac_address or "N/A",
            d.hostname or "N/A",
            d.vendor or "N/A",
            d.device_type,
            d.discovery_method,
            "Yes" if d.is_authorized else "No",
            serialize_utc_datetime(d.first_seen),
            serialize_utc_datetime(d.last_seen),
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_network_devices_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/aws/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_aws_findings_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    findings = (
        db.query(AWSFinding)
        .filter(AWSFinding.organization_id == org.id, AWSFinding.is_demo == org.demo_mode_enabled)
        .order_by(AWSFinding.created_at.desc())
        .all()
    )
    _record_export_audit(db, org, user, request, "aws/csv", len(findings))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Service", "Finding Type", "Severity", "Resource ID", "Description", "Remediation", "Simulated", "Created At"])
    for f in findings:
        writer.writerow([
            f.service,
            f.finding_type,
            f.severity,
            f.resource_id or "N/A",
            f.description,
            f.remediation_guidance or "N/A",
            "Yes" if f.is_simulated else "No",
            serialize_utc_datetime(f.created_at),
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_aws_findings_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/summary")
def get_executive_summary(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    total_assets = db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == org.demo_mode_enabled).count()
    total_events = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == org.demo_mode_enabled).count()
    simulated_events = db.query(SecurityEvent).filter(SecurityEvent.organization_id == org.id, SecurityEvent.is_demo == org.demo_mode_enabled, SecurityEvent.is_simulated == True).count()
    genuine_events = total_events - simulated_events

    total_incidents = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled).count()
    simulated_incidents = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled, Incident.is_simulated == True).count()
    genuine_incidents = total_incidents - simulated_incidents

    resolved_incidents = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled, Incident.status.in_(["Resolved", "Closed", "RESOLVED", "CLOSED"])).count()
    total_devices = db.query(NetworkDevice).filter(NetworkDevice.organization_id == org.id, NetworkDevice.is_demo == org.demo_mode_enabled).count()
    total_aws = db.query(AWSFinding).filter(AWSFinding.organization_id == org.id, AWSFinding.is_demo == org.demo_mode_enabled).count()

    return {
        "organization_id": org.id,
        "organization_name": org.name,
        "is_demo": org.demo_mode_enabled,
        "generated_at": serialize_utc_datetime(datetime.utcnow()),
        "total_assets_monitored": total_assets,
        "total_network_devices_discovered": total_devices,
        "total_security_events_recorded": total_events,
        "genuine_security_events": genuine_events,
        "simulated_security_events": simulated_events,
        "total_incidents": total_incidents,
        "genuine_incidents": genuine_incidents,
        "simulated_incidents": simulated_incidents,
        "resolved_incidents": resolved_incidents,
        "active_aws_findings": total_aws,
        "incident_resolution_rate": f"{(resolved_incidents / total_incidents * 100):.1f}%" if total_incidents > 0 else "N/A",
    }


@router.get("/vulnerabilities/csv", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def export_vulnerabilities_csv(
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == org.demo_mode_enabled,
            VulnerabilityFinding.match_classification == "CONFIRMED",
        )
        .order_by(VulnerabilityFinding.priority_score.desc())
        .all()
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Finding ID", "CVE", "Severity", "KEV", "Product", "Installed Version", "Fixed Version", "Status", "First Seen (UTC)"])
    for v in rows:
        writer.writerow([
            v.id,
            v.cve_id or v.vuln_key,
            v.severity,
            "Yes" if v.is_kev else "No",
            v.affected_product,
            v.installed_version or "Unknown",
            v.fixed_version or "Pending",
            v.remediation_status,
            serialize_utc_datetime(v.first_seen_at),
        ])
    _record_export_audit(db, org, user, request, "vulnerabilities_csv", len(rows))
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_vulnerabilities_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/analytics")
def get_analytics_dashboard(
    days: int = Query(default=30, ge=1, le=365),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Real SQL-aggregated M13 analytics across posture, vulnerabilities, threat intel, alerts, and incidents."""
    now = datetime.utcnow()
    cutoff = now - timedelta(days=days)

    vuln_confirmed_active = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.organization_id == org.id,
        VulnerabilityFinding.is_demo == org.demo_mode_enabled,
        VulnerabilityFinding.match_classification == "CONFIRMED",
        VulnerabilityFinding.is_fixed == False,
    )
    vuln_by_sev = (
        db.query(VulnerabilityFinding.severity, func.count(VulnerabilityFinding.id))
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == org.demo_mode_enabled,
            VulnerabilityFinding.match_classification == "CONFIRMED",
            VulnerabilityFinding.is_fixed == False,
        )
        .group_by(VulnerabilityFinding.severity)
        .all()
    )

    alerts_q = db.query(DetectionResult).filter(
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
        DetectionResult.timestamp >= cutoff,
    )
    alerts_by_status = (
        db.query(DetectionResult.status, func.count(DetectionResult.id))
        .filter(
            DetectionResult.organization_id == org.id,
            DetectionResult.is_demo == org.demo_mode_enabled,
            DetectionResult.timestamp >= cutoff,
        )
        .group_by(DetectionResult.status)
        .all()
    )

    ti_q = db.query(ThreatIndicator).filter(
        ThreatIndicator.is_demo == org.demo_mode_enabled,
        or_(ThreatIndicator.organization_id == org.id, ThreatIndicator.organization_id.is_(None)),
        or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at >= now),
    )
    ti_by_tier = (
        db.query(ThreatIndicator.reputation_tier, func.count(ThreatIndicator.id))
        .filter(
            ThreatIndicator.is_demo == org.demo_mode_enabled,
            or_(ThreatIndicator.organization_id == org.id, ThreatIndicator.organization_id.is_(None)),
            or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at >= now),
        )
        .group_by(ThreatIndicator.reputation_tier)
        .all()
    )

    dialect = db.bind.dialect.name if db.bind else "sqlite"
    day_expr = func.to_char(func.date_trunc("day", SecurityEvent.timestamp), "YYYY-MM-DD") if dialect == "postgresql" else func.strftime("%Y-%m-%d", SecurityEvent.timestamp)
    event_trend = (
        db.query(day_expr.label("day"), func.count(SecurityEvent.id))
        .filter(
            SecurityEvent.organization_id == org.id,
            SecurityEvent.is_demo == org.demo_mode_enabled,
            SecurityEvent.timestamp >= cutoff,
        )
        .group_by("day")
        .order_by("day")
        .all()
    )

    inc_total = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled, Incident.created_at >= cutoff).count()
    inc_resolved = db.query(Incident).filter(Incident.organization_id == org.id, Incident.is_demo == org.demo_mode_enabled, Incident.created_at >= cutoff, Incident.status.in_(["Resolved", "Closed", "RESOLVED", "CLOSED"])).count()

    return {
        "window_days": days,
        "generated_at": serialize_utc_datetime(now),
        "is_demo": org.demo_mode_enabled,
        "vulnerabilities": {
            "active_confirmed_total": vuln_confirmed_active.count(),
            "active_kev_total": vuln_confirmed_active.filter(VulnerabilityFinding.is_kev == True).count(),
            "by_severity": [{"name": s or "Unknown", "count": c} for s, c in vuln_by_sev],
        },
        "threat_intelligence": {
            "active_indicators_total": ti_q.count(),
            "by_reputation_tier": [{"name": t or "UNCERTAIN", "count": c} for t, c in ti_by_tier],
        },
        "alerts": {
            "total_in_window": alerts_q.count(),
            "by_status": [{"name": st or "OPEN", "count": c} for st, c in alerts_by_status],
        },
        "incidents": {
            "total_in_window": inc_total,
            "resolved_in_window": inc_resolved,
            "resolution_rate_pct": round((inc_resolved / inc_total) * 100, 1) if inc_total > 0 else None,
        },
        "event_daily_trend": [{"date": d, "count": c} for d, c in event_trend if d],
    }


def _query_audit_logs(
    db: Session,
    org_id: str,
    action: Optional[str],
    user_id: Optional[str],
    start_date: Optional[datetime],
    end_date: Optional[datetime],
    limit: int,
    offset: int,
):
    q = db.query(AuditLog).filter(AuditLog.organization_id == org_id)
    if action:
        q = q.filter(AuditLog.action == action)
    if user_id:
        q = q.filter(AuditLog.user_id == user_id)
    if start_date:
        q = q.filter(AuditLog.created_at >= start_date)
    if end_date:
        q = q.filter(AuditLog.created_at <= end_date)
    return (
        q.order_by(AuditLog.created_at.desc())
        .offset(max(0, offset))
        .limit(max(1, min(limit, 5000)))
        .all()
    )


@router.get("/audit-logs/csv", dependencies=[Depends(require_role(["Platform Administrator", "Organization Owner", "Organization Administrator"]))])
def export_audit_logs_csv(
    request: Request,
    action: Optional[str] = None,
    user_id: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: int = Query(1000, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    logs = _query_audit_logs(db, org.id, action, user_id, start_date, end_date, limit, offset)
    _record_export_audit(db, org, user, request, "audit-logs/csv", len(logs))

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Audit ID", "Timestamp", "User Email", "User ID", "Action", "Target Type", "Target ID", "IP Address", "Details"])
    for entry in logs:
        writer.writerow([
            entry.id,
            serialize_utc_datetime(entry.created_at),
            entry.user_email or "",
            entry.user_id or "",
            entry.action,
            entry.target_type,
            entry.target_id or "",
            entry.ip_address or "",
            entry.details or "",
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=sentinel_audit_logs_{datetime.utcnow().strftime('%Y%m%d')}.csv"},
    )


@router.get("/audit-logs/json", dependencies=[Depends(require_role(["Platform Administrator", "Organization Owner", "Organization Administrator"]))])
def export_audit_logs_json(
    request: Request,
    action: Optional[str] = None,
    user_id: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: int = Query(1000, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    logs = _query_audit_logs(db, org.id, action, user_id, start_date, end_date, limit, offset)
    _record_export_audit(db, org, user, request, "audit-logs/json", len(logs))

    data = [
        {
            "id": entry.id,
            "created_at": serialize_utc_datetime(entry.created_at),
            "user_email": entry.user_email,
            "user_id": entry.user_id,
            "action": entry.action,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            "ip_address": entry.ip_address,
            "details": entry.details,
        }
        for entry in logs
    ]
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=sentinel_audit_logs_{datetime.utcnow().strftime('%Y%m%d')}.json"},
    )
