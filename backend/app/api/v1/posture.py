"""Sensor governance (permissions, update, delete) and host posture / findings API routes."""
import json
import uuid
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.dependencies import (
    get_current_org,
    get_current_user,
    get_sensor_by_key,
    require_role,
)
from backend.app.core.posture_service import (
    ingest_host_posture,
    resolve_sensor_permissions,
    resolve_sensor_scan_scope,
)
from backend.app.database import get_db
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, User
from backend.app.models.findings import Finding, HostPostureSnapshot
from backend.app.models.response import SensorCommand
from backend.app.schemas.assets import (
    SensorConfigUpdateRequest,
    SensorOut,
    SensorUpdateQueueRequest,
)
from backend.app.schemas.posture import (
    FindingOut,
    HostPostureReportIn,
    HostPostureSnapshotOut,
    SensorPostureDetailOut,
)

router = APIRouter(tags=["Sensors & Host Posture"])


@router.get("/sensors/release-info")
def get_sensor_release_info(org: Organization = Depends(get_current_org)):
    return {
        "latest_version": settings.SENSOR_LATEST_VERSION,
        "supported_platforms": ["Windows", "Linux", "macOS"],
        "user_level_recommended": True,
        "user_controlled_monitoring": True,
        "auto_start_enabled": False,
        "commands": {
            "windows_user_install": "python install.py --install-user --enroll <PAIRING_CODE> --server <SERVER_URL>",
            "windows_start": "python install.py --start",
            "windows_stop": "python install.py --stop",
            "windows_status": "python install.py --status",
            "windows_controller": "python install.py --controller",
            "windows_run_once": "python install.py --run --once",
            "windows_update": "python install.py --update",
            "windows_uninstall": "python install.py --uninstall",
        },
    }


@router.post("/sensors/posture")
def submit_sensor_posture(
    payload: HostPostureReportIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db),
):
    return ingest_host_posture(db, sensor, payload)


@router.patch("/sensors/{sensor_id}/config", response_model=SensorOut, dependencies=[Depends(require_role(["Owner", "Admin"]))])
def update_sensor_config(
    sensor_id: str,
    payload: SensorConfigUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    sensor = db.query(Sensor).filter(Sensor.id == sensor_id, Sensor.organization_id == org.id).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")

    if payload.permissions is not None:
        current_perms = resolve_sensor_permissions(sensor)
        current_perms.update(payload.permissions)
        sensor.permissions_json = json.dumps(current_perms)
    if payload.scan_scope is not None:
        current_scope = resolve_sensor_scan_scope(sensor)
        current_scope.update(payload.scan_scope)
        sensor.scan_scope_json = json.dumps(current_scope)

    sensor.updated_at = datetime.utcnow()
    record_audit_log(
        db,
        action="SENSOR_CONFIG_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Updated permissions/scan scope for sensor '{sensor.name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(sensor)
    return sensor


@router.post("/sensors/{sensor_id}/update", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def queue_sensor_update(
    sensor_id: str,
    request: Request,
    payload: Optional[SensorUpdateQueueRequest] = None,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    sensor = db.query(Sensor).filter(Sensor.id == sensor_id, Sensor.organization_id == org.id).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")
    if sensor.status == "Revoked":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot queue update for a revoked sensor")

    target_version = (payload.target_version if payload and payload.target_version else settings.SENSOR_LATEST_VERSION).strip()
    now = datetime.utcnow()
    sensor.desired_version = target_version
    sensor.updated_at = now

    cmd_id = str(uuid.uuid4())
    db.add(
        SensorCommand(
            id=cmd_id,
            sensor_id=sensor.id,
            organization_id=org.id,
            action="UPDATE_SENSOR",
            parameters_json=json.dumps({"target_version": target_version}),
            status="QUEUED",
            queued_at=now,
            expires_at=now + timedelta(hours=24),
        )
    )
    record_audit_log(
        db,
        action="SENSOR_UPDATE_QUEUED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Queued sensor update to version {target_version} for '{sensor.name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "queued", "command_id": cmd_id, "target_version": target_version}


@router.post("/sensors/{sensor_id}/scan-posture", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def queue_posture_scan(
    sensor_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    sensor = db.query(Sensor).filter(Sensor.id == sensor_id, Sensor.organization_id == org.id).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")
    if sensor.status == "Revoked":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Sensor is revoked")

    now = datetime.utcnow()
    cmd_id = str(uuid.uuid4())
    db.add(
        SensorCommand(
            id=cmd_id,
            sensor_id=sensor.id,
            organization_id=org.id,
            action="RUN_POSTURE_CHECK",
            parameters_json=json.dumps({"read_only": True}),
            status="QUEUED",
            queued_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    record_audit_log(
        db,
        action="SENSOR_SCAN_QUEUED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Queued read-only posture scan on sensor '{sensor.name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "queued", "command_id": cmd_id}


@router.delete("/sensors/{sensor_id}", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def delete_sensor(
    sensor_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    sensor = db.query(Sensor).filter(Sensor.id == sensor_id, Sensor.organization_id == org.id).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")

    sensor_name = sensor.name
    db.delete(sensor)
    record_audit_log(
        db,
        action="SENSOR_DELETED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor_id,
        details=f"Deleted sensor record '{sensor_name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "deleted", "sensor_id": sensor_id}


@router.get("/posture/sensors/{sensor_id}", response_model=SensorPostureDetailOut)
def get_sensor_posture(
    sensor_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    sensor = (
        db.query(Sensor)
        .filter(Sensor.id == sensor_id, Sensor.organization_id == org.id, Sensor.is_demo == org.demo_mode_enabled)
        .first()
    )
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")

    snapshot = (
        db.query(HostPostureSnapshot)
        .filter(
            HostPostureSnapshot.sensor_id == sensor.id,
            HostPostureSnapshot.organization_id == org.id,
            HostPostureSnapshot.is_demo == org.demo_mode_enabled,
        )
        .order_by(HostPostureSnapshot.collected_at.desc())
        .first()
    )
    findings = (
        db.query(Finding)
        .filter(
            Finding.sensor_id == sensor.id,
            Finding.organization_id == org.id,
            Finding.is_demo == org.demo_mode_enabled,
        )
        .order_by(Finding.detected_at.desc())
        .all()
    )
    return SensorPostureDetailOut(sensor_id=sensor.id, asset_id=sensor.asset_id, snapshot=snapshot, findings=findings)


@router.get("/posture/assets/{asset_id}", response_model=SensorPostureDetailOut)
def get_asset_posture(
    asset_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    asset = (
        db.query(Asset)
        .filter(Asset.id == asset_id, Asset.organization_id == org.id, Asset.is_demo == org.demo_mode_enabled)
        .first()
    )
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")

    snapshot = (
        db.query(HostPostureSnapshot)
        .filter(
            HostPostureSnapshot.asset_id == asset.id,
            HostPostureSnapshot.organization_id == org.id,
            HostPostureSnapshot.is_demo == org.demo_mode_enabled,
        )
        .order_by(HostPostureSnapshot.collected_at.desc())
        .first()
    )
    findings = (
        db.query(Finding)
        .filter(
            Finding.asset_id == asset.id,
            Finding.organization_id == org.id,
            Finding.is_demo == org.demo_mode_enabled,
        )
        .order_by(Finding.detected_at.desc())
        .all()
    )
    return SensorPostureDetailOut(
        sensor_id=snapshot.sensor_id if snapshot else "",
        asset_id=asset.id,
        snapshot=snapshot,
        findings=findings,
    )


@router.get("/posture/findings", response_model=List[FindingOut])
def list_findings(
    sensor_id: Optional[str] = None,
    asset_id: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    source_check: Optional[str] = None,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    q = db.query(Finding).filter(
        Finding.organization_id == org.id,
        Finding.is_demo == org.demo_mode_enabled,
    )
    if sensor_id:
        q = q.filter(Finding.sensor_id == sensor_id)
    if asset_id:
        q = q.filter(Finding.asset_id == asset_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if status_filter:
        q = q.filter(Finding.status == status_filter)
    if source_check:
        q = q.filter(Finding.source_check == source_check)
    return q.order_by(Finding.detected_at.desc()).limit(250).all()
