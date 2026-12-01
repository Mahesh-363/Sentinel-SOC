import json
import re
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.core.audit import record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.log_sanitization import redact_structured, redact_text
from backend.app.core.ai.analyst import run_security_analysis
from backend.app.models.auth import Organization, User
from backend.app.models.detections import DetectionResult
from backend.app.models.incidents import Incident
from backend.app.models.assets import Asset
from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.models.vulnerabilities import VulnerabilityFinding
from backend.app.models.ai import AIInvestigation, AIUsageRecord
from backend.app.schemas.ai import AIAnalystInvestigateRequest, AIAnalystInvestigateResponse

_INJECTION_RE = re.compile(r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|system\s*prompt\s*:|<\s*/?system\s*>|execute\s+shell|run\s+command)")


def _sanitize_untrusted_ai_context(data: dict, query: str | None):
    clean_data, _ = redact_structured(data)
    text_blob = json.dumps(clean_data, default=str)
    text_blob = _INJECTION_RE.sub("[UNTRUSTED_TEXT_REDACTED]", text_blob)
    sanitized_data = json.loads(text_blob)
    clean_q = None
    if query:
        clean_q, _ = redact_text(query)
        clean_q = _INJECTION_RE.sub("[UNTRUSTED_TEXT_REDACTED]", clean_q)
    return sanitized_data, clean_q

router = APIRouter(prefix="/ai-analyst", tags=["AI Security Analyst"])

@router.post("/investigate", response_model=AIAnalystInvestigateResponse, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
async def investigate_with_ai(
    payload: AIAnalystInvestigateRequest,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    target_data = {}
    evidence_sources = []
    is_simulated = False

    # Collect authorized telemetry context based on target type (strictly org & demo isolated)
    if payload.target_type == "alert":
        alert = db.query(DetectionResult).filter(
            DetectionResult.id == payload.target_id,
            DetectionResult.organization_id == org.id,
            DetectionResult.is_demo == org.demo_mode_enabled,
        ).first()
        if not alert:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found in organization")
        target_data = {
            "title": alert.title,
            "rule": alert.rule_name,
            "severity": alert.severity,
            "evidence": alert.evidence_json,
            "related_ip": alert.related_ip,
            "confidence": alert.confidence,
            "timestamp": serialize_utc_datetime(alert.timestamp)
        }
        evidence_sources.append(f"Alert ID: {alert.id}")
        is_simulated = alert.is_simulated

    elif payload.target_type == "incident":
        inc = db.query(Incident).filter(
            Incident.id == payload.target_id,
            Incident.organization_id == org.id,
            Incident.is_demo == org.demo_mode_enabled,
        ).first()
        if not inc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found in organization")
        target_data = {
            "title": inc.title,
            "description": inc.description,
            "severity": inc.severity,
            "status": inc.status,
            "related_assets": inc.related_asset_ids_json,
            "related_ips": inc.related_ip_addresses_json,
            "created_at": serialize_utc_datetime(inc.created_at)
        }
        evidence_sources.append(f"Incident ID: {inc.id}")

    elif payload.target_type == "vulnerability":
        vf = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.id == payload.target_id,
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.is_demo == org.demo_mode_enabled,
        ).first()
        if not vf:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability finding not found")
        target_data = {
            "cve_id": vf.cve_id or vf.vuln_key,
            "title": vf.title,
            "severity": vf.severity,
            "cvss_score": vf.cvss_score,
            "is_kev": vf.is_kev,
            "affected_product": vf.affected_product,
            "installed_version": vf.installed_version,
            "fixed_version": vf.fixed_version,
            "match_classification": vf.match_classification,
        }
        evidence_sources.append(f"Vulnerability ID: {vf.id}")

    elif payload.target_type == "event":
        ev = db.query(SecurityEvent).filter(
            SecurityEvent.id == payload.target_id,
            SecurityEvent.organization_id == org.id,
            SecurityEvent.is_demo == org.demo_mode_enabled,
        ).first()
        if not ev:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found")
        target_data = {
            "event_type": ev.event_type,
            "event_category": ev.event_category,
            "severity": ev.severity,
            "title": ev.title,
            "description": ev.description,
            "source_ip": ev.source_ip,
            "destination_port": ev.destination_port,
        }
        evidence_sources.append(f"Event ID: {ev.id}")

    elif payload.target_type == "threat_intel":
        ti = db.query(ThreatIndicator).filter(
            ThreatIndicator.id == payload.target_id,
            ThreatIndicator.is_demo == org.demo_mode_enabled,
            or_(ThreatIndicator.organization_id == org.id, ThreatIndicator.organization_id.is_(None)),
        ).first()
        if not ti:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat indicator not found")
        target_data = {
            "indicator_type": ti.indicator_type,
            "indicator_value": ti.indicator_value,
            "reputation_tier": ti.reputation_tier,
            "confidence": ti.confidence,
            "severity": ti.severity,
            "source": ti.source,
            "score_explanation": ti.score_explanation,
        }
        evidence_sources.append(f"ThreatIndicator ID: {ti.id}")

    elif payload.target_type == "ip":
        target_data = {"ip_address": payload.target_id}
        events = db.query(SecurityEvent).filter(
            SecurityEvent.organization_id == org.id,
            SecurityEvent.is_demo == org.demo_mode_enabled,
            (SecurityEvent.source_ip == payload.target_id) | (SecurityEvent.destination_ip == payload.target_id)
        ).limit(10).all()
        target_data["recent_org_events_count"] = len(events)
        target_data["event_types"] = [e.event_type for e in events]
        evidence_sources.append(f"IP: {payload.target_id}")

    elif payload.target_type == "asset":
        asset = db.query(Asset).filter(
            Asset.id == payload.target_id,
            Asset.organization_id == org.id,
            Asset.is_demo == org.demo_mode_enabled,
        ).first()
        if not asset:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        target_data = {
            "hostname": asset.hostname,
            "os_family": asset.os_family,
            "health_status": asset.health_status,
            "risk_level": asset.risk_level,
            "last_seen": serialize_utc_datetime(asset.last_seen)
        }
        evidence_sources.append(f"Asset ID: {asset.id}")
    else:
        target_data = {"query": payload.query or "General SOC investigation query"}

    safe_target_data, safe_query = _sanitize_untrusted_ai_context(target_data, payload.query)

    # Run security analysis through advisory AI provider
    result = await run_security_analysis(
        target_type=payload.target_type,
        target_data=safe_target_data,
        user_query=safe_query,
    )

    # Persist investigation record
    investigation = AIInvestigation(
        organization_id=org.id,
        user_id=user.id,
        target_type=payload.target_type,
        target_id=payload.target_id,
        prompt=payload.query or f"Investigate {payload.target_type} {payload.target_id}",
        response=result["content"],
        evidence_sources_json=json.dumps(evidence_sources),
        tokens_used=result.get("tokens_used", 0),
        is_simulated=is_simulated,
        created_at=datetime.utcnow()
    )
    db.add(investigation)

    # Track usage record
    usage = AIUsageRecord(
        organization_id=org.id,
        user_id=user.id,
        provider=result.get("provider", "gemini"),
        model=result.get("model", "gemini-1.5-flash"),
        prompt_tokens=result.get("tokens_used", 0) // 2,
        completion_tokens=result.get("tokens_used", 0) // 2,
        total_tokens=result.get("tokens_used", 0),
        timestamp=datetime.utcnow()
    )
    db.add(usage)
    record_audit_log(
        db,
        action="AI_COPILOT_INVESTIGATION",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type=payload.target_type,
        target_id=payload.target_id,
        details=f"AI Copilot investigated {payload.target_type}:{payload.target_id} (provider={result.get('provider')}, status={result.get('status')}).",
    )
    db.commit()
    db.refresh(investigation)

    return AIAnalystInvestigateResponse(
        investigation_id=investigation.id,
        target_type=payload.target_type,
        target_id=payload.target_id,
        analysis=result["content"],
        provider=result.get("provider", "gemini"),
        model=result.get("model", "gemini-1.5-flash"),
        status=result.get("status", "success"),
        is_simulated=is_simulated,
        evidence_sources=evidence_sources,
        mitre_techniques=result.get("mitre_techniques", []),
        structured_breakdown=result.get("structured_breakdown"),
        created_at=investigation.created_at
    )
