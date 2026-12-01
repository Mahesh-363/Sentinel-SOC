import json
from typing import List, Optional, Dict, Any
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status, Query
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.detection_engine import seed_default_detection_rules, run_event_correlation, create_or_link_incident
from backend.app.core.pagination import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, set_pagination_headers
from backend.app.core.sigma_importer import parse_and_validate_sigma_yaml, SigmaValidationError
from backend.app.models.auth import Organization, OrganizationMembership, User
from backend.app.models.detections import DetectionRule, DetectionResult, CorrelatedEventGroup, AlertTransitionHistory
from backend.app.schemas.detections import (
    DetectionRuleOut,
    DetectionResultOut,
    CorrelatedEventGroupOut,
    RuleParametersUpdate,
    SigmaImportRequest,
    AlertAssignRequest,
    AlertTransitionRequest,
    AlertEscalateRequest,
    AlertTransitionHistoryOut,
)

router = APIRouter(prefix="/detections", tags=["Detection Center"])

@router.get("/rules", response_model=List[DetectionRuleOut])
def list_detection_rules(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    """
    Returns the complete catalog of all 13 detection and correlation rules for the active organization.
    """
    seed_default_detection_rules(db, org.id)
    return (
        db.query(DetectionRule)
        .filter(DetectionRule.organization_id == org.id)
        .order_by(DetectionRule.is_correlation_rule.desc(), DetectionRule.name.asc())
        .all()
    )

@router.patch("/rules/{rule_id}/toggle", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def toggle_detection_rule(
    rule_id: str,
    enabled: bool,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    if rule.organization_id != org.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to modify detection rules outside your organization",
        )
    rule.is_enabled = enabled
    rule.updated_at = datetime.utcnow()
    rule.rule_version = (rule.rule_version or 1) + 1
    record_audit_log(
        db,
        action="DETECTION_RULE_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionRule",
        target_id=rule.id,
        details=f"Rule '{rule.rule_code}' toggled is_enabled={enabled}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "rule_id": rule.id, "is_enabled": rule.is_enabled}

@router.put("/rules/{rule_id}/parameters", dependencies=[Depends(require_role(["Owner", "Admin"]))])
@router.patch("/rules/{rule_id}/parameters", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def update_rule_parameters(
    rule_id: str,
    payload: RuleParametersUpdate,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found")
    if rule.organization_id != org.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to modify detection rules outside your organization",
        )
    if payload.threshold is not None:
        rule.threshold = payload.threshold
    if payload.time_window_seconds is not None:
        rule.time_window_seconds = payload.time_window_seconds
    if payload.severity is not None:
        rule.severity = payload.severity
    if payload.is_enabled is not None:
        rule.is_enabled = payload.is_enabled
    rule.updated_at = datetime.utcnow()
    rule.rule_version = (rule.rule_version or 1) + 1
    record_audit_log(
        db,
        action="DETECTION_RULE_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionRule",
        target_id=rule.id,
        details=f"Updated parameters for rule '{rule.rule_code}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(rule)
    return {
        "status": "success",
        "rule_id": rule.id,
        "threshold": rule.threshold,
        "time_window_seconds": rule.time_window_seconds,
        "severity": rule.severity,
        "is_enabled": rule.is_enabled
    }

@router.get("/alerts", response_model=List[DetectionResultOut])
def list_detection_alerts(
    response: Response,
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    is_simulated: Optional[bool] = None,
    limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
    offset: int = Query(default=0, ge=0),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    query = db.query(DetectionResult).filter(
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    )
    if severity:
        query = query.filter(DetectionResult.severity == severity)
    if status_filter:
        query = query.filter(DetectionResult.status == status_filter)
    if is_simulated is not None:
        query = query.filter(DetectionResult.is_simulated == is_simulated)
    total = query.count()
    set_pagination_headers(response, total=total, limit=limit, offset=offset)
    return (
        query.order_by(DetectionResult.timestamp.desc(), DetectionResult.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )

@router.patch("/alerts/{alert_id}/status", dependencies=[Depends(require_role(["Organization Owner", "Organization Administrator", "Security Analyst"]))])
def update_alert_status(
    alert_id: str,
    new_status: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    alert = db.query(DetectionResult).filter(
        DetectionResult.id == alert_id,
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    ).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
        
    alert.status = new_status
    db.commit()
    return {"status": "success", "alert_id": alert.id, "new_status": alert.status}


_CANONICAL_ALERT_STATES = {
    "NEW": "NEW",
    "OPEN": "OPEN",
    "Open": "OPEN",
    "ACKNOWLEDGED": "ACKNOWLEDGED",
    "INVESTIGATING": "INVESTIGATING",
    "In Review": "INVESTIGATING",
    "SUPPRESSED": "SUPPRESSED",
    "FALSE_POSITIVE": "FALSE_POSITIVE",
    "False Positive": "FALSE_POSITIVE",
    "RESOLVED": "RESOLVED",
    "Resolved": "RESOLVED",
    "Converted to Incident": "INVESTIGATING",
}

_ALLOWED_ALERT_TRANSITIONS = {
    "NEW": {"OPEN", "ACKNOWLEDGED", "INVESTIGATING", "SUPPRESSED", "FALSE_POSITIVE", "RESOLVED"},
    "OPEN": {"ACKNOWLEDGED", "INVESTIGATING", "SUPPRESSED", "FALSE_POSITIVE", "RESOLVED"},
    "ACKNOWLEDGED": {"INVESTIGATING", "SUPPRESSED", "FALSE_POSITIVE", "RESOLVED", "OPEN"},
    "INVESTIGATING": {"SUPPRESSED", "FALSE_POSITIVE", "RESOLVED", "OPEN"},
    "SUPPRESSED": {"OPEN", "INVESTIGATING", "RESOLVED"},
    "FALSE_POSITIVE": {"OPEN", "RESOLVED"},
    "RESOLVED": {"OPEN"},  # Allow re-opening when condition genuinely recurs
}


@router.post("/alerts/{alert_id}/assign", response_model=DetectionResultOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def assign_alert(
    alert_id: str,
    payload: AlertAssignRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    alert = db.query(DetectionResult).filter(
        DetectionResult.id == alert_id,
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if payload.assigned_to_user_id:
        member = db.query(OrganizationMembership).filter(
            OrganizationMembership.organization_id == org.id,
            OrganizationMembership.user_id == payload.assigned_to_user_id,
        ).first()
        if not member:
            raise HTTPException(status_code=404, detail="Assignee is not a member of this organization")

    alert.assigned_to_user_id = payload.assigned_to_user_id
    db.add(AlertTransitionHistory(
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        detection_result_id=alert.id,
        changed_by_user_id=user.id,
        changed_by_email=user.email,
        previous_state=alert.status,
        new_state=alert.status,
        reason="ANALYST_ASSIGNED",
        notes=payload.notes or f"Assigned to {payload.assigned_to_user_id or 'unassigned'}",
    ))
    record_audit_log(
        db,
        action="ALERT_ASSIGNED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionResult",
        target_id=alert.id,
        details=f"Alert assigned to {payload.assigned_to_user_id}",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/alerts/{alert_id}/transition", response_model=DetectionResultOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def transition_alert(
    alert_id: str,
    payload: AlertTransitionRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    alert = db.query(DetectionResult).filter(
        DetectionResult.id == alert_id,
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    cur_state = _CANONICAL_ALERT_STATES.get(alert.status, alert.status.upper())
    target_state = _CANONICAL_ALERT_STATES.get(payload.new_status, payload.new_status.upper())
    if target_state not in _ALLOWED_ALERT_TRANSITIONS:
        raise HTTPException(status_code=422, detail=f"Unknown alert state '{payload.new_status}'")
    if target_state != cur_state and target_state not in _ALLOWED_ALERT_TRANSITIONS.get(cur_state, set()):
        raise HTTPException(status_code=422, detail=f"Invalid alert transition: {cur_state} -> {target_state}")
    if target_state in ("SUPPRESSED", "FALSE_POSITIVE") and not (payload.reason and payload.reason.strip()):
        raise HTTPException(status_code=422, detail=f"Reason is required when transitioning alert to {target_state}")

    now = datetime.utcnow()
    prev_state = alert.status
    alert.status = target_state
    if target_state == "ACKNOWLEDGED" and not alert.acknowledged_at:
        alert.acknowledged_at = now
    if target_state == "RESOLVED":
        alert.resolved_at = now
    elif target_state == "OPEN":
        alert.resolved_at = None

    db.add(AlertTransitionHistory(
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        detection_result_id=alert.id,
        changed_by_user_id=user.id,
        changed_by_email=user.email,
        previous_state=prev_state,
        new_state=target_state,
        reason=payload.reason,
        notes=payload.notes,
        timestamp=now,
    ))
    record_audit_log(
        db,
        action="ALERT_TRANSITIONED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionResult",
        target_id=alert.id,
        details=f"Alert transitioned {prev_state} -> {target_state}",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/alerts/{alert_id}/escalate", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def escalate_alert_to_incident(
    alert_id: str,
    payload: AlertEscalateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    alert = db.query(DetectionResult).filter(
        DetectionResult.id == alert_id,
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    prev_state = alert.status
    incident = create_or_link_incident(db, alert)
    alert.status = "INVESTIGATING"
    db.add(AlertTransitionHistory(
        organization_id=org.id,
        is_demo=org.demo_mode_enabled,
        detection_result_id=alert.id,
        related_incident_id=incident.id if incident else None,
        changed_by_user_id=user.id,
        changed_by_email=user.email,
        previous_state=prev_state,
        new_state="INVESTIGATING",
        reason="ESCALATED_TO_INCIDENT",
        notes=payload.notes,
    ))
    record_audit_log(
        db,
        action="ALERT_ESCALATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionResult",
        target_id=alert.id,
        details=f"Alert escalated to Incident {incident.id if incident else 'N/A'}",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "alert_id": alert.id, "incident_id": incident.id if incident else None}


@router.get("/alerts/{alert_id}/history", response_model=List[AlertTransitionHistoryOut])
def get_alert_history(
    alert_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    alert = db.query(DetectionResult).filter(
        DetectionResult.id == alert_id,
        DetectionResult.organization_id == org.id,
        DetectionResult.is_demo == org.demo_mode_enabled,
    ).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return (
        db.query(AlertTransitionHistory)
        .filter(
            AlertTransitionHistory.detection_result_id == alert.id,
            AlertTransitionHistory.organization_id == org.id,
            AlertTransitionHistory.is_demo == org.demo_mode_enabled,
        )
        .order_by(AlertTransitionHistory.timestamp.asc())
        .all()
    )

@router.post("/rules/import-sigma", response_model=DetectionRuleOut, dependencies=[Depends(require_role(["Owner", "Admin"]))])
def import_sigma_rule(
    payload: SigmaImportRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Safely parse, validate, and import a Sigma YAML detection rule for the active organization."""
    try:
        parsed = parse_and_validate_sigma_yaml(payload.yaml_content)
    except SigmaValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

    now = datetime.utcnow()
    existing = db.query(DetectionRule).filter(
        DetectionRule.organization_id == org.id,
        DetectionRule.rule_code == parsed["rule_code"],
    ).first()

    if existing:
        existing.name = parsed["name"]
        existing.description = parsed["description"]
        existing.severity = parsed["severity"]
        existing.category = parsed["category"]
        existing.mitre_tactic = parsed["mitre_tactic"]
        existing.mitre_technique_id = parsed["mitre_technique_id"]
        existing.mitre_technique_name = parsed["mitre_technique_name"]
        existing.parameters_json = parsed["parameters_json"]
        existing.rule_source = "sigma"
        existing.sigma_yaml = payload.yaml_content
        existing.is_enabled = payload.is_enabled
        existing.rule_version = (existing.rule_version or 1) + 1
        existing.updated_at = now
        rule_obj = existing
    else:
        rule_obj = DetectionRule(
            organization_id=org.id,
            rule_code=parsed["rule_code"],
            name=parsed["name"],
            description=parsed["description"],
            severity=parsed["severity"],
            category=parsed["category"],
            is_enabled=payload.is_enabled,
            is_correlation_rule=False,
            time_window_seconds=300,
            threshold=1,
            parameters_json=parsed["parameters_json"],
            mitre_tactic=parsed["mitre_tactic"],
            mitre_technique_id=parsed["mitre_technique_id"],
            mitre_technique_name=parsed["mitre_technique_name"],
            rule_version=1,
            rule_source="sigma",
            sigma_yaml=payload.yaml_content,
            is_demo=False,
            created_at=now,
            updated_at=now,
        )
        db.add(rule_obj)
        db.flush()

    record_audit_log(
        db,
        action="SIGMA_RULE_IMPORTED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="DetectionRule",
        target_id=rule_obj.id,
        details=f"Imported Sigma rule '{rule_obj.rule_code}' v{rule_obj.rule_version}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(rule_obj)
    return rule_obj


@router.post("/correlate", dependencies=[Depends(require_role(["Organization Owner", "Organization Administrator", "Security Analyst"]))])
def trigger_correlation(
    window_seconds: int = Query(default=900, description="Time window in seconds to correlate"),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    """
    Executes the multi-stage event correlation engine across recent security telemetry.
    """
    groups = run_event_correlation(db=db, org_id=org.id, time_window_seconds=window_seconds, is_demo=org.demo_mode_enabled)
    return {
        "status": "success",
        "correlated_groups_created": len(groups),
        "message": f"Successfully evaluated attack chain correlation across {window_seconds}s window."
    }

@router.get("/correlations", response_model=List[CorrelatedEventGroupOut])
def list_correlated_groups(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    """
    Lists correlated attack progression groups with underlying evidence and rationale.
    """
    records = db.query(CorrelatedEventGroup).filter(
        CorrelatedEventGroup.organization_id == org.id,
        CorrelatedEventGroup.is_demo == org.demo_mode_enabled,
    ).order_by(CorrelatedEventGroup.created_at.desc()).all()

    return [
        CorrelatedEventGroupOut(
            id=r.id,
            organization_id=r.organization_id,
            rule_code=r.rule_code,
            title=r.title,
            description=r.description,
            severity=r.severity,
            confidence=r.confidence,
            time_window_start=r.time_window_start,
            time_window_end=r.time_window_end,
            event_ids=json.loads(r.event_ids_json or "[]"),
            asset_ids=json.loads(r.asset_ids_json or "[]"),
            ip_addresses=json.loads(r.ip_addresses_json or "[]"),
            explanation=r.explanation,
            status=r.status,
            created_at=r.created_at
        )
        for r in records
    ]
