"""Host security posture ingestion, per-sensor permissions, and finding normalization (M01/M02)."""
import json
from datetime import datetime
from typing import Any, Dict, List

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.app.models.assets import Asset, Sensor
from backend.app.models.findings import Finding, HostPostureSnapshot
from backend.app.schemas.posture import HostPostureReportIn

DEFAULT_SECURITY_EVENT_IDS: List[int] = [
    4624, 4625, 4648, 4672, 4720, 4726, 4732, 4740, 1102, 7045, 1116, 1117, 5001,
]

DEFAULT_SENSOR_PERMISSIONS: Dict[str, Any] = {
    "collect_posture": True,
    "collect_ports": True,
    "collect_software": True,
    "collect_security_logs": True,
    "allow_network_discovery": True,
    "allow_remote_commands": True,
    "event_log_ids": list(DEFAULT_SECURITY_EVENT_IDS),
}

DEFAULT_SCAN_SCOPE: Dict[str, Any] = {
    "allowed_cidrs": [],
    "require_admin_prompts": False,
    "max_events_per_poll": 25,
}


def _safe_load_dict(raw: str | None) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def resolve_sensor_permissions(sensor: Sensor) -> Dict[str, Any]:
    """Merge persisted per-sensor permissions with safe least-privilege defaults."""
    merged = dict(DEFAULT_SENSOR_PERMISSIONS)
    merged["event_log_ids"] = list(DEFAULT_SECURITY_EVENT_IDS)
    stored = _safe_load_dict(sensor.permissions_json)
    for k, v in stored.items():
        if k in DEFAULT_SENSOR_PERMISSIONS:
            merged[k] = v
    return merged


def resolve_sensor_scan_scope(sensor: Sensor) -> Dict[str, Any]:
    """Merge persisted per-sensor scan scope with safe defaults."""
    merged = dict(DEFAULT_SCAN_SCOPE)
    stored = _safe_load_dict(sensor.scan_scope_json)
    for k, v in stored.items():
        if k in DEFAULT_SCAN_SCOPE:
            merged[k] = v
    return merged


def ingest_host_posture(db: Session, sensor: Sensor, payload: HostPostureReportIn) -> Dict[str, Any]:
    """Persist host security posture snapshot and upsert/resolve normalized Findings."""
    permissions = resolve_sensor_permissions(sensor)
    if not permissions.get("collect_posture", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Host posture collection is disabled for this sensor by organization policy",
        )

    now = datetime.utcnow()
    collected_at = payload.collected_at.replace(tzinfo=None) if payload.collected_at else now

    ports_data = payload.listening_ports if permissions.get("collect_ports", True) else []
    software_data = payload.installed_software if permissions.get("collect_software", True) else []

    snapshot = HostPostureSnapshot(
        organization_id=sensor.organization_id,
        sensor_id=sensor.id,
        asset_id=sensor.asset_id,
        os_platform=payload.os_platform,
        os_version=payload.os_version,
        is_elevated=bool(payload.is_elevated),
        defender_status_json=json.dumps(payload.defender or {}),
        firewall_profiles_json=json.dumps(payload.firewall or {}),
        bitlocker_status_json=json.dumps(payload.bitlocker or {}),
        windows_update_json=json.dumps(payload.windows_update or {}),
        local_admins_json=json.dumps(payload.local_admins or {}),
        rdp_status_json=json.dumps(payload.rdp or {}),
        smb1_status_json=json.dumps(payload.smb1 or {}),
        listening_ports_json=json.dumps(ports_data),
        installed_software_json=json.dumps(software_data),
        capabilities_json=json.dumps(payload.capabilities or {}),
        is_demo=bool(sensor.is_demo),
        collected_at=collected_at,
    )
    db.add(snapshot)
    db.flush()

    seen_fingerprints = set()
    upserted_count = 0
    for item in payload.findings:
        fp = item.id.strip()
        seen_fingerprints.add(fp)
        detected_at = item.timestamp.replace(tzinfo=None) if item.timestamp else collected_at
        existing = (
            db.query(Finding)
            .filter(
                Finding.organization_id == sensor.organization_id,
                Finding.sensor_id == sensor.id,
                Finding.category == "host_posture",
                Finding.finding_fingerprint == fp,
            )
            .first()
        )
        if existing:
            existing.asset_id = sensor.asset_id
            existing.source_check = item.source_check
            existing.title = item.title
            existing.severity = item.severity
            existing.status = item.status
            existing.evidence = item.evidence
            existing.recommendation = item.recommendation
            existing.detected_at = detected_at
            existing.resolved_at = now if item.status == "resolved" else None
            existing.updated_at = now
        else:
            db.add(
                Finding(
                    organization_id=sensor.organization_id,
                    sensor_id=sensor.id,
                    asset_id=sensor.asset_id,
                    category="host_posture",
                    source_check=item.source_check,
                    finding_fingerprint=fp,
                    title=item.title,
                    severity=item.severity,
                    status=item.status,
                    evidence=item.evidence,
                    recommendation=item.recommendation,
                    is_demo=bool(sensor.is_demo),
                    first_seen_at=detected_at,
                    detected_at=detected_at,
                )
            )
        upserted_count += 1

    # Resolve previous posture findings for this sensor if absent from current scan report
    active_prior = (
        db.query(Finding)
        .filter(
            Finding.organization_id == sensor.organization_id,
            Finding.sensor_id == sensor.id,
            Finding.category == "host_posture",
            Finding.status.in_(["open", "requires_admin", "pass"]),
        )
        .all()
    )
    resolved_count = 0
    for prior in active_prior:
        if prior.finding_fingerprint not in seen_fingerprints:
            prior.status = "resolved"
            prior.resolved_at = now
            prior.updated_at = now
            resolved_count += 1

    sensor.version = payload.sensor_version or sensor.version
    if payload.capabilities:
        sensor.capabilities = json.dumps(payload.capabilities)
    sensor.updated_at = now

    if sensor.asset_id:
        asset = db.query(Asset).filter(Asset.id == sensor.asset_id).first()
        if asset:
            if payload.os_version:
                asset.os_version = payload.os_version
            if payload.private_ips:
                asset.private_ips = json.dumps(payload.private_ips)
            if payload.mac_addresses:
                asset.mac_addresses = json.dumps(payload.mac_addresses)
            asset.last_seen = now

    db.commit()
    return {
        "status": "recorded",
        "snapshot_id": snapshot.id,
        "findings_upserted": upserted_count,
        "findings_resolved": resolved_count,
    }
