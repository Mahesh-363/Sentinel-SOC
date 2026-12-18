import json
from datetime import datetime, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.config import settings
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.security import generate_enrollment_token, generate_sensor_api_key, hash_token
from backend.app.core.dependencies import get_current_org, get_current_user, require_role, get_sensor_by_key
from backend.app.core.rls_context import is_rls_enforced, set_rls_context
from backend.app.core.detection_engine import run_detection_pipeline_for_event
from backend.app.core.ip_utils import classify_ip
from backend.app.core.sensor_control import issue_sensor_control_grant, reconcile_sensor_monitoring_status
from backend.app.core.posture_service import (
    DEFAULT_SCAN_SCOPE,
    DEFAULT_SENSOR_PERMISSIONS,
    resolve_sensor_permissions,
    resolve_sensor_scan_scope,
)
from backend.app.models.auth import Organization, User
from backend.app.models.assets import Asset, Sensor, SensorHeartbeat
from backend.app.models.events import SecurityEvent
from backend.app.models.network import NetworkDevice, IPObservation
from backend.app.schemas.assets import (
    SensorControlGrantRequest,
    SensorGenerateTokenRequest,
    SensorEnrollRequest,
    SensorEnrollResponse,
    SensorHeartbeatIn,
    SensorMonitoringStateIn,
    SensorOut
)
from backend.app.schemas.telemetry import TelemetryBatchIn, CommandAcknowledgeIn, NetworkScanResultIn
from backend.app.core.network_inventory_service import (
    ingest_network_scan_findings,
    record_internet_context,
    upsert_discovered_devices,
)
from backend.app.core.network_security import (
    clamp_rate_limit,
    validate_authorized_private_cidr,
    validate_target_in_consented_scope,
)
from backend.app.models.network import NetworkScanRun, ScanConsent

router = APIRouter(prefix="/sensors", tags=["Sensors"])

def compute_sensor_status(sensor: Sensor, now: Optional[datetime] = None) -> str:
    """
    Computes real-time sensor status based on enrollment, revocation,
    and heartbeat freshness across Online, Stale, and Offline states.
    """
    if sensor.status == "Revoked":
        return "Revoked"
    if not sensor.is_token_used:
        if sensor.token_expires_at and (now or datetime.utcnow()) > sensor.token_expires_at:
            return "Error"
        return "Pending enrollment"
    if not sensor.last_heartbeat:
        return "Offline"

    current_time = now or datetime.utcnow()
    elapsed = (current_time - sensor.last_heartbeat).total_seconds()
    if elapsed > settings.SENSOR_OFFLINE_AFTER_SECONDS:
        return "Offline"
    if elapsed > settings.SENSOR_HEARTBEAT_TIMEOUT_SECONDS:
        return "Stale"
    return "Online"

# --- ADMIN / ANALYST ENDPOINTS ---

@router.get("", response_model=List[SensorOut])
def list_sensors(
    response: Response,
    status: Optional[str] = None,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    sensors = (
        db.query(Sensor)
        .filter(
            Sensor.organization_id == org.id,
            Sensor.is_demo == org.demo_mode_enabled,
        )
        .order_by(Sensor.created_at.desc())
        .all()
    )
    now = datetime.utcnow()
    updated = False
    for s in sensors:
        computed = compute_sensor_status(s, now)
        if s.status != computed:
            s.status = computed
            updated = True
        if reconcile_sensor_monitoring_status(s, compute_sensor_status, now):
            updated = True
    if updated:
        db.commit()

    if status:
        sensors = [s for s in sensors if s.status == status]
    return sensors

@router.post("/generate-token", response_model=SensorOut, dependencies=[Depends(require_role(["Owner", "Admin"]))])
def generate_token(
    payload: SensorGenerateTokenRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    clean_name = payload.name.strip()
    if payload.asset_id:
        asset = db.query(Asset).filter(
            Asset.id == payload.asset_id,
            Asset.organization_id == org.id,
        ).first()
        if not asset:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    token = generate_enrollment_token()
    if payload.ttl_minutes is not None:
        clamped_mins = max(5, min(10080, payload.ttl_minutes))
        expires_at = datetime.utcnow() + timedelta(minutes=clamped_mins)
    else:
        expires_at = datetime.utcnow() + timedelta(hours=settings.SENSOR_TOKEN_EXPIRY_HOURS)

    perms = dict(DEFAULT_SENSOR_PERMISSIONS)
    if payload.permissions:
        perms.update(payload.permissions)
    scope = dict(DEFAULT_SCAN_SCOPE)
    if payload.scan_scope:
        scope.update(payload.scan_scope)

    # Prevent duplicate pending sensors: if an un-enrolled sensor with the same name exists, refresh it
    existing_pending = db.query(Sensor).filter(
        Sensor.organization_id == org.id,
        Sensor.name == clean_name,
        Sensor.is_token_used == False
    ).first()

    if existing_pending:
        existing_pending.enrollment_token = token
        existing_pending.token_expires_at = expires_at
        existing_pending.os_type = payload.os_type
        existing_pending.desired_version = settings.SENSOR_LATEST_VERSION
        existing_pending.permissions_json = json.dumps(perms)
        existing_pending.scan_scope_json = json.dumps(scope)
        existing_pending.status = "Pending enrollment"
        existing_pending.error_message = None
        existing_pending.updated_at = datetime.utcnow()
        record_audit_log(
            db,
            action="SENSOR_TOKEN_GENERATED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="Sensor",
            target_id=existing_pending.id,
            details=f"Refreshed enrollment token for sensor '{clean_name}'.",
            ip_address=get_client_ip(request),
        )
        db.commit()
        db.refresh(existing_pending)
        return existing_pending

    sensor = Sensor(
        organization_id=org.id,
        asset_id=payload.asset_id,
        name=clean_name,
        os_type=payload.os_type,
        version=settings.SENSOR_LATEST_VERSION,
        desired_version=settings.SENSOR_LATEST_VERSION,
        status="Pending enrollment",
        enrollment_token=token,
        token_expires_at=expires_at,
        is_token_used=False,
        permissions_json=json.dumps(perms),
        scan_scope_json=json.dumps(scope),
        capabilities=json.dumps({
            "system_metrics": "Available",
            "active_connections": "Available",
            "security_logs": "Pending",
            "host_posture": "Pending",
            "device_discovery": "Available",
        })
    )
    db.add(sensor)
    db.flush()
    record_audit_log(
        db,
        action="SENSOR_TOKEN_GENERATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Generated enrollment token for new sensor '{clean_name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(sensor)
    return sensor

@router.post("/{sensor_id}/revoke", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def revoke_sensor(
    sensor_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db)
):
    sensor = db.query(Sensor).filter(
        Sensor.id == sensor_id,
        Sensor.organization_id == org.id
    ).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")
        
    now = datetime.utcnow()
    sensor.status = "Revoked"
    sensor.monitoring_status = "Stopped"
    sensor.monitoring_status_detail = "Sensor credentials revoked"
    sensor.monitoring_status_updated_at = now
    sensor.revoked_at = now
    sensor.revoked_by_user_id = user.id
    sensor.updated_at = now

    from backend.app.models.response import SensorCommand
    db.query(SensorCommand).filter(
        SensorCommand.sensor_id == sensor.id,
        SensorCommand.status.in_(["QUEUED", "DISPATCHED"]),
    ).update({SensorCommand.status: "REVOKED"}, synchronize_session=False)
    record_audit_log(
        db,
        action="SENSOR_REVOKED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Revoked sensor '{sensor.name}'.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "success", "message": f"Sensor '{sensor.name}' credentials permanently revoked"}

# --- SENSOR CLIENT ENDPOINTS (Unauthenticated or Token / Key Authenticated) ---

@router.post("/enroll", response_model=SensorEnrollResponse)
def enroll_sensor(
    payload: SensorEnrollRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Sensor enrollment handshake (concurrency-safe, atomically single-use):
    1. Validates single-use enrollment token, sensor status, org status, and expiration.
    2. Locks the sensor row and atomically claims the token (`is_token_used=False -> True`).
    3. Provisions unique sensor API key and hashes it.
    4. Automatically creates or associates the host Asset record inside the same transaction.
    """
    clean_enroll_tok = (payload.enrollment_token or "").strip()
    if not clean_enroll_tok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already used sensor enrollment token",
        )

    requested_org_id = (request.headers.get("X-Organization-Id") or "").strip() or None

    if is_rls_enforced(db):
        from sqlalchemy import text as sa_text
        s_row = db.execute(
            sa_text("SELECT sensor_id, organization_id, is_token_used, status FROM public.sensor_lookup_by_enrollment_token(:tok)"),
            {"tok": clean_enroll_tok},
        ).fetchone()
        if not s_row or bool(s_row[2]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or already used sensor enrollment token",
            )
        if s_row[3] == "Revoked":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Sensor has been revoked and cannot be enrolled",
            )
        if requested_org_id and requested_org_id != s_row[1]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Enrollment token does not belong to the requested organization",
            )
        set_rls_context(db, org_id=s_row[1], apply_now=True)

    sensor = (
        db.query(Sensor)
        .filter(Sensor.enrollment_token == clean_enroll_tok)
        .with_for_update()
        .first()
    )

    if not sensor or sensor.is_token_used:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already used sensor enrollment token",
        )

    if sensor.status == "Revoked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sensor has been revoked and cannot be enrolled",
        )

    if requested_org_id and requested_org_id != sensor.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enrollment token does not belong to the requested organization",
        )

    org = db.query(Organization).filter(
        Organization.id == sensor.organization_id,
        Organization.is_active == True,
    ).first()
    if not org:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization is inactive or unavailable",
        )

    now = datetime.utcnow()
    if sensor.token_expires_at and sensor.token_expires_at < now:
        sensor.status = "Error"
        sensor.error_message = "Enrollment token expired"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sensor enrollment token has expired. Please generate a new token.",
        )

    # Generate persistent API key and atomically claim the single-use enrollment token
    raw_api_key = generate_sensor_api_key()
    key_hash = hash_token(raw_api_key)
    claimed_rows = (
        db.query(Sensor)
        .filter(
            Sensor.id == sensor.id,
            Sensor.organization_id == sensor.organization_id,
            Sensor.enrollment_token == clean_enroll_tok,
            Sensor.is_token_used == False,
            Sensor.status != "Revoked",
        )
        .update(
            {
                Sensor.api_key_hash: key_hash,
                Sensor.is_token_used: True,
                Sensor.enrollment_token: None,
                Sensor.version: payload.sensor_version or sensor.version or "2.0.0",
                Sensor.desired_version: sensor.desired_version or settings.SENSOR_LATEST_VERSION,
                Sensor.status: "Online",
                Sensor.capabilities: json.dumps(payload.capabilities or {
                    "system_metrics": "Available",
                    "connections": "Available",
                    "security_logs": "Pending",
                    "host_posture": "Available",
                    "device_discovery": "Available",
                }),
                Sensor.last_heartbeat: now,
                Sensor.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    if claimed_rows != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already used sensor enrollment token",
        )

    db.refresh(sensor)

    # Automatically create or link Asset inside the same transaction
    client_ip = request.client.host if request.client else None
    if not sensor.asset_id:
        asset = Asset(
            organization_id=sensor.organization_id,
            hostname=payload.hostname,
            os_family=payload.os_type,
            os_version=payload.os_version,
            asset_type="Endpoint",
            public_ip=client_ip,
            health_status="online",
            risk_level="Low",
            last_seen=now,
        )
        db.add(asset)
        db.flush()
        sensor.asset_id = asset.id

    db.commit()
    db.refresh(sensor)

    return SensorEnrollResponse(
        sensor_id=sensor.id,
        asset_id=sensor.asset_id,
        api_key=raw_api_key,
        status="Online",
        message="Sensor successfully enrolled and authenticated.",
        permissions=resolve_sensor_permissions(sensor),
        scan_scope=resolve_sensor_scan_scope(sensor),
    )

@router.post("/heartbeat")
def sensor_heartbeat(
    payload: SensorHeartbeatIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db)
):
    """
    Periodic sensor heartbeat. Updates health metrics and online state.
    """
    now = datetime.utcnow()
    sensor.last_heartbeat = now
    sensor.status = "Online"
    if payload.sensor_version:
        sensor.version = payload.sensor_version

    if payload.capabilities:
        sensor.capabilities = json.dumps(payload.capabilities)

    # Update linked asset
    if sensor.asset_id:
        asset = db.query(Asset).filter(
            Asset.id == sensor.asset_id,
            Asset.organization_id == sensor.organization_id,
        ).first()
        if asset:
            asset.last_seen = now
            asset.health_status = "online"
            if payload.os_version:
                asset.os_version = payload.os_version

    # Check for active QUEUED commands assigned specifically to THIS sensor
    from backend.app.models.response import SensorCommand, ResponseExecution
    from backend.app.models.auth import AuditLog

    active_cmds = db.query(SensorCommand).filter(
        SensorCommand.sensor_id == sensor.id,
        SensorCommand.organization_id == sensor.organization_id,
        SensorCommand.status == "QUEUED"
    ).all()

    commands_to_dispatch = []
    for c in active_cmds:
        if c.expires_at and now > c.expires_at:
            c.status = "EXPIRED"
            audit = AuditLog(
                organization_id=sensor.organization_id,
                user_id=None,
                user_email="system",
                action="COMMAND_EXPIRED",
                target_type="SensorCommand",
                target_id=c.id,
                details=f"Command '{c.action}' (ID: {c.id}) expired before retrieval (TTL: {serialize_utc_datetime(c.expires_at)})."
            )
            db.add(audit)
        else:
            c.status = "DISPATCHED"
            c.dispatched_at = now
            commands_to_dispatch.append({
                "id": c.id,
                "action": c.action,
                "params": json.loads(c.parameters_json or "{}"),
                "queued_at": serialize_utc_datetime(c.queued_at),
                "expires_at": serialize_utc_datetime(c.expires_at)
            })
            audit = AuditLog(
                organization_id=sensor.organization_id,
                user_id=None,
                user_email=f"sensor-{sensor.id[:8]}",
                action="COMMAND_DISPATCHED",
                target_type="SensorCommand",
                target_id=c.id,
                details=f"Command '{c.action}' (ID: {c.id}) dispatched to sensor '{sensor.name}' on heartbeat."
            )
            db.add(audit)

    # Unified single command queue via SensorCommand table (legacy Sensor.pending_commands removed)
    # Save heartbeat telemetry sample
    hb = SensorHeartbeat(
        sensor_id=sensor.id,
        timestamp=now,
        cpu_percent=payload.cpu_percent,
        memory_percent=payload.memory_percent,
        disk_percent=payload.disk_percent,
        active_connections_count=payload.active_connections_count,
        status="Online",
        metadata_json=json.dumps(payload.metadata or {})
    )
    db.add(hb)
    db.commit()
    target_version = sensor.desired_version or settings.SENSOR_LATEST_VERSION
    return {
        "status": "acknowledged",
        "timestamp": serialize_utc_datetime(now),
        "dispatched_commands": commands_to_dispatch,
        "latest_sensor_version": target_version,
        "update_available": bool(sensor.version and sensor.version != target_version),
        "permissions": resolve_sensor_permissions(sensor),
        "scan_scope": resolve_sensor_scan_scope(sensor),
    }

@router.post("/commands/acknowledge")
def acknowledge_sensor_command(
    payload: CommandAcknowledgeIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db)
):
    """
    Sensor command execution acknowledgement with strict security controls:
    1. Authenticated via X-Sensor-Key.
    2. Validates command existence in sensor_commands.
    3. Enforces sensor ownership: Sensor A CANNOT acknowledge Sensor B's command.
    4. Enforces tenant boundaries: Sensor cannot acknowledge command from another tenant.
    5. Replay & duplicate protection: Duplicate acks are handled safely and idempotently.
    6. Expired / revoked command protection: Expired or revoked commands cannot execute.
    7. Audits every lifecycle transition.
    """
    now = datetime.utcnow()
    from backend.app.models.response import SensorCommand, ResponseExecution
    from backend.app.models.auth import AuditLog

    cmd = db.query(SensorCommand).filter(SensorCommand.id == payload.command_id).first()
    
    if cmd:
        # Check command ownership & tenant boundaries
        if cmd.sensor_id != sensor.id or cmd.organization_id != sensor.organization_id:
            audit = AuditLog(
                organization_id=sensor.organization_id,
                user_id=None,
                user_email=f"sensor-{sensor.id[:8]}",
                action="COMMAND_AUTHZ_VIOLATION",
                target_type="SensorCommand",
                target_id=payload.command_id,
                details=f"Cross-sensor authorization violation: Sensor '{sensor.id}' attempted to acknowledge command '{cmd.id}' assigned to sensor '{cmd.sensor_id}'."
            )
            db.add(audit)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: Sensor cannot acknowledge a command assigned to another sensor or tenant."
            )

        # Duplicate / Replay Protection: Safely idempotent
        if cmd.status == "ACKNOWLEDGED":
            return {
                "status": "already_acknowledged",
                "command_id": cmd.id,
                "action": cmd.action,
                "ack_status": cmd.result_status,
                "message": "Duplicate acknowledgement safely handled idempotently; original status preserved."
            }

        # Expired or Revoked command protection
        if cmd.status in ["EXPIRED", "REVOKED"] or (cmd.expires_at and now > cmd.expires_at):
            cmd.status = "EXPIRED" if cmd.status != "REVOKED" else "REVOKED"
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot acknowledge command in '{cmd.status}' state (command expired or revoked)."
            )

        # Transition status to ACKNOWLEDGED
        cmd.status = "ACKNOWLEDGED"
        cmd.acknowledged_at = now
        cmd.result_status = payload.status
        cmd.result_details = payload.details

        # Update linked ResponseExecution if linked
        if cmd.execution_id:
            exec_rec = db.query(ResponseExecution).filter(ResponseExecution.id == cmd.execution_id).first()
            if exec_rec:
                exec_rec.execution_log = (
                    f"Sensor Ack: Command '{cmd.action}' (ID: {cmd.id}) - "
                    f"Status: {payload.status}. Details: {payload.details or 'Execution verified'}."
                )
                if payload.status in ["SUCCESS", "VALIDATED_DRY_RUN"]:
                    exec_rec.status = "Completed"
                elif payload.status == "FAILED":
                    exec_rec.status = "Failed"
                exec_rec.completed_at = now

        # Sync failed/aborted RUN_NETWORK_SCAN acknowledgements back to NetworkScanRun
        if cmd.action == "RUN_NETWORK_SCAN" and payload.status == "FAILED":
            from backend.app.models.network import NetworkScanRun

            scan_run = (
                db.query(NetworkScanRun)
                .filter(
                    NetworkScanRun.command_id == cmd.id,
                    NetworkScanRun.organization_id == sensor.organization_id,
                    NetworkScanRun.status.in_(["QUEUED", "RUNNING"]),
                )
                .first()
            )
            if scan_run:
                scan_run.status = "FAILED"
                scan_run.error_message = (payload.details or "Sensor refused or failed scan command")[:500]
                scan_run.completed_at = now

    else:
        # Fallback for ad-hoc / legacy executions matching sensor's asset
        matched_execution = None
        if sensor.asset_id:
            matched_execution = db.query(ResponseExecution).filter(
                ResponseExecution.organization_id == sensor.organization_id,
                ResponseExecution.target_asset_id == sensor.asset_id
            ).order_by(ResponseExecution.created_at.desc()).first()

        if matched_execution:
            matched_execution.execution_log = (
                f"Sensor Ack: Command '{payload.action}' (ID: {payload.command_id}) - "
                f"Status: {payload.status}. Details: {payload.details or 'Execution verified'}."
            )
            if payload.status in ["SUCCESS", "VALIDATED_DRY_RUN"]:
                matched_execution.status = "Completed"
            elif payload.status == "FAILED":
                matched_execution.status = "Failed"
            matched_execution.completed_at = now

    # Record AuditLog for Command Acknowledged
    audit = AuditLog(
        organization_id=sensor.organization_id,
        user_id=None,
        user_email=f"sensor-{sensor.id[:8]}",
        action="COMMAND_ACKNOWLEDGED",
        target_type="SensorCommand",
        target_id=payload.command_id,
        details=f"Sensor '{sensor.name}' acknowledged action '{payload.action}' with status '{payload.status}'. Details: {payload.details or 'N/A'}."
    )
    db.add(audit)
    db.commit()

    return {
        "status": "recorded",
        "command_id": payload.command_id,
        "action": payload.action,
        "ack_status": payload.status,
        "timestamp": serialize_utc_datetime(now)
    }

@router.post("/telemetry")
def ingest_sensor_telemetry(
    payload: TelemetryBatchIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db)
):
    """
    Ingests batch security telemetry from local Windows/Linux sensor:
    1. Records SecurityEvents.
    2. Dispatches events through deterministic detection engine.
    3. Records discovered LAN devices.
    4. Records active IP connection observations.
    """
    ingested_events_count = 0
    now = datetime.utcnow()

    # 1. Process Security Events (sanitize, normalize, deduplicate, transactional outbox)
    from backend.app.core.log_sanitization import sanitize_event_fields
    from backend.app.core.event_normalizer import normalize_event_metadata
    from backend.app.core.worker import enqueue_outbox_job, publish_outbox_hint, process_outbox_job

    deduplicated_events_count = 0
    queued_job_ids: List[str] = []
    # Bound batch size to protect against event floods
    for ev in payload.events[:200]:
        ev_ts = ev.timestamp or now
        clean_title, clean_desc, clean_raw, clean_meta, redacted_hits = sanitize_event_fields(
            ev.title,
            ev.description,
            ev.raw_payload or {},
            ev.metadata or {},
        )
        (
            norm_type,
            category,
            eff_source_type,
            eff_channel,
            eff_record_id,
            eff_ext_id,
            eff_hostname,
            dedup_hash,
        ) = normalize_event_metadata(
            organization_id=sensor.organization_id,
            is_demo=False,
            event_type=ev.event_type,
            title=clean_title,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            asset_id=sensor.asset_id,
            raw_payload=clean_raw,
            timestamp=ev_ts,
            source_type=ev.source_type,
            source_channel=ev.source_channel,
            source_record_id=ev.source_record_id,
            external_event_id=ev.external_event_id,
            source_hostname=ev.source_hostname,
        )

        existing_ev = (
            db.query(SecurityEvent.id)
            .filter(
                SecurityEvent.organization_id == sensor.organization_id,
                SecurityEvent.is_demo == False,
                SecurityEvent.dedup_hash == dedup_hash,
            )
            .first()
        )
        if existing_ev:
            deduplicated_events_count += 1
            continue

        event_obj = SecurityEvent(
            organization_id=sensor.organization_id,
            asset_id=sensor.asset_id,
            sensor_id=sensor.id,
            event_type=ev.event_type,
            severity=ev.severity,
            title=clean_title[:255],
            description=clean_desc,
            source_ip=ev.source_ip,
            destination_ip=ev.destination_ip,
            source_port=ev.source_port,
            destination_port=ev.destination_port,
            protocol=ev.protocol,
            raw_payload=json.dumps(clean_raw, default=str),
            external_event_id=eff_ext_id,
            source_channel=eff_channel,
            source_type=eff_source_type,
            source_record_id=eff_record_id,
            dedup_hash=dedup_hash,
            normalized_event_type=norm_type,
            event_category=category,
            source_hostname=eff_hostname,
            metadata_json=json.dumps(clean_meta, default=str) if clean_meta else None,
            processing_status="queued",
            redacted_fields_json=json.dumps(redacted_hits) if redacted_hits else None,
            is_simulated=bool(ev.is_simulated),
            is_demo=False,
            timestamp=ev_ts,
            created_at=now,
        )
        db.add(event_obj)
        db.flush()
        ingested_events_count += 1

        job = enqueue_outbox_job(
            db,
            organization_id=sensor.organization_id,
            is_demo=False,
            job_type="process_security_event",
            payload={"event_id": event_obj.id},
            dedup_key=f"ev:{dedup_hash}",
        )
        queued_job_ids.append(job.id)

    # 2. Process Discovered LAN Devices (MAC-first dedupe, history, single unknown-device alerting)
    new_devs, updated_devs = upsert_discovered_devices(
        db=db,
        sensor=sensor,
        devices_in=payload.discovered_devices,
        default_gateway_ip=payload.gateway_ip,
        default_subnet_cidr=payload.subnet_cidr,
        interface_name=payload.interface_name,
        wifi_ssid=payload.wifi_ssid,
        hotspot_active=bool(payload.hotspot_active),
        now=now,
    )
    if payload.internet_context:
        record_internet_context(db, sensor, payload.internet_context, now=now)

    # 3. Process Active Connection Observations
    for conn in payload.active_connections_sample:
        dst_ip = conn.get("destination_ip")
        if dst_ip:
            obs = IPObservation(
                organization_id=sensor.organization_id,
                asset_id=sensor.asset_id,
                ip_address=dst_ip,
                source_port=conn.get("source_port"),
                destination_ip=dst_ip,
                destination_port=conn.get("destination_port"),
                protocol=conn.get("protocol", "TCP"),
                direction=conn.get("direction", "Outbound"),
                observation_source="Endpoint Sensor",
                timestamp=now,
                metadata_json=json.dumps(conn)
            )
            db.add(obs)

    # Telemetry ingestion updates activity timestamps; it does NOT fake a heartbeat
    sensor.last_telemetry_at = now
    sensor.updated_at = now
    if sensor.asset_id:
        asset = db.query(Asset).filter(
            Asset.id == sensor.asset_id,
            Asset.organization_id == sensor.organization_id,
        ).first()
        if asset:
            asset.last_seen = now
    db.commit()

    # Publish Redis hints and process idempotently inline if worker is not external
    for jid in queued_job_ids:
        publish_outbox_hint(jid)
        process_outbox_job(db, jid, worker_id="api-inline")

    return {
        "status": "success",
        "events_ingested": ingested_events_count,
        "events_deduplicated": deduplicated_events_count,
        "devices_updated": len(payload.discovered_devices),
        "new_devices": new_devs,
        "connections_recorded": len(payload.active_connections_sample)
    }


@router.post("/network-scan-result")
def submit_network_scan_result(
    payload: NetworkScanResultIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db),
):
    """Ingests results from a consented M03/M04 sensor scan, re-verifying consent & private CIDR scope."""
    now = datetime.utcnow()
    clean_cidr = validate_authorized_private_cidr(payload.target_cidr)

    # Verify active tenant ScanConsent exists covering target_cidr before persisting scan output
    active_consents = db.query(ScanConsent).filter(
        ScanConsent.organization_id == sensor.organization_id,
        ScanConsent.is_demo == bool(sensor.is_demo),
        ScanConsent.is_active == True,
    ).all()
    if payload.consent_id:
        matching_consent = next(
            (c for c in active_consents if c.id == payload.consent_id and validate_target_in_consented_scope(clean_cidr, [c.cidr])),
            None,
        )
    else:
        matching_consent = next(
            (c for c in active_consents if validate_target_in_consented_scope(clean_cidr, [c.cidr])),
            None,
        )

    if not matching_consent:
        record_audit_log(
            db,
            action="SCAN_RESULT_REJECTED_NO_CONSENT",
            organization_id=sensor.organization_id,
            user_id=None,
            user_email=f"sensor-{sensor.id[:8]}",
            target_type="Sensor",
            target_id=sensor.id,
            details=f"Rejected scan result for '{clean_cidr}': no active matching ScanConsent found.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Scan result rejected: no active consent covers this target CIDR.",
        )

    scan_run: Optional[NetworkScanRun] = None
    if payload.scan_run_id:
        scan_run = db.query(NetworkScanRun).filter(
            NetworkScanRun.id == payload.scan_run_id,
            NetworkScanRun.organization_id == sensor.organization_id,
            NetworkScanRun.sensor_id == sensor.id,
        ).first()
    if not scan_run:
        scan_run = NetworkScanRun(
            organization_id=sensor.organization_id,
            sensor_id=sensor.id,
            consent_id=matching_consent.id,
            command_id=payload.command_id,
            target_cidr=clean_cidr,
            scan_mode=payload.scan_mode[:80],
            status=payload.status[:32],
            rate_limit_applied=clamp_rate_limit(payload.rate_limit_applied),
            started_at=payload.started_at or now,
            completed_at=payload.completed_at or now,
            is_demo=bool(sensor.is_demo),
            created_at=now,
        )
        db.add(scan_run)
        db.flush()
    else:
        scan_run.status = payload.status[:32]
        scan_run.error_message = (payload.error_message or "")[:500] or None
        scan_run.started_at = payload.started_at or scan_run.started_at or now
        scan_run.completed_at = payload.completed_at or now

    new_devs, updated_devs = upsert_discovered_devices(
        db=db,
        sensor=sensor,
        devices_in=payload.devices,
        default_gateway_ip=payload.gateway_ip,
        default_gateway_mac=payload.gateway_mac,
        default_subnet_cidr=clean_cidr,
        interface_name=payload.interface_name,
        wifi_ssid=payload.wifi_ssid,
        hotspot_active=bool(payload.hotspot_active),
        scan_run_id=scan_run.id,
        now=now,
    )
    findings_cnt = ingest_network_scan_findings(db, sensor, scan_run, payload.findings, now=now)
    if payload.internet_context:
        record_internet_context(db, sensor, payload.internet_context, now=now)

    scan_run.hosts_alive_count = len(payload.devices)
    scan_run.new_devices_count = new_devs
    scan_run.findings_count = findings_cnt

    if payload.command_id:
        from backend.app.models.response import SensorCommand
        cmd = db.query(SensorCommand).filter(
            SensorCommand.id == payload.command_id,
            SensorCommand.sensor_id == sensor.id,
            SensorCommand.organization_id == sensor.organization_id,
        ).first()
        if cmd and cmd.status in ("QUEUED", "DISPATCHED"):
            cmd.status = "ACKNOWLEDGED"
            cmd.acknowledged_at = now
            cmd.result_status = "SUCCESS" if payload.status == "COMPLETED" else "FAILED"
            cmd.result_details = f"Hosts alive: {len(payload.devices)}, new: {new_devs}, findings: {findings_cnt}"

    sensor.last_telemetry_at = now
    sensor.updated_at = now
    record_audit_log(
        db,
        action="NETWORK_SCAN_COMPLETED",
        organization_id=sensor.organization_id,
        user_id=None,
        user_email=f"sensor-{sensor.id[:8]}",
        target_type="NetworkScanRun",
        target_id=scan_run.id,
        details=f"Sensor '{sensor.name}' completed consented scan of {clean_cidr} ({len(payload.devices)} alive, {new_devs} new, {findings_cnt} findings).",
    )
    db.commit()
    return {
        "status": "recorded",
        "scan_run_id": scan_run.id,
        "hosts_alive": len(payload.devices),
        "new_devices": new_devs,
        "updated_devices": updated_devs,
        "findings_recorded": findings_cnt,
    }


@router.post("/monitoring-state")
def report_sensor_monitoring_state(
    payload: SensorMonitoringStateIn,
    sensor: Sensor = Depends(get_sensor_by_key),
    db: Session = Depends(get_db),
):
    """Updates sensor-reported monitoring lifecycle state (Running / Stopped / Error) cleanly."""
    now = datetime.utcnow()
    sensor.monitoring_status = payload.status
    sensor.monitoring_status_detail = (payload.detail or "")[:500] or None
    sensor.monitoring_status_updated_at = now
    if payload.sensor_version:
        sensor.version = payload.sensor_version
    sensor.updated_at = now

    record_audit_log(
        db,
        action=f"SENSOR_MONITORING_{payload.status.upper()}",
        organization_id=sensor.organization_id,
        user_id=None,
        user_email=f"sensor-{sensor.id[:8]}",
        target_type="Sensor",
        target_id=sensor.id,
        details=f"Sensor '{sensor.name}' monitoring transitioned to '{payload.status}'. {sensor.monitoring_status_detail or ''}".strip(),
    )
    db.commit()
    return {
        "status": "recorded",
        "sensor_id": sensor.id,
        "monitoring_status": sensor.monitoring_status,
        "updated_at": serialize_utc_datetime(now),
    }


@router.post("/{sensor_id}/control-grant")
def create_sensor_control_grant(
    sensor_id: str,
    payload: SensorControlGrantRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Issues a short-lived signed grant for browser-to-localhost controller communication (zero server RCE)."""
    allowed = ["Owner", "Admin", "Analyst", "Viewer"] if payload.action == "status" else ["Owner", "Admin", "Analyst"]
    require_role(allowed)(user=user, org=org, db=db)

    sensor = db.query(Sensor).filter(
        Sensor.id == sensor_id,
        Sensor.organization_id == org.id,
        Sensor.is_demo == org.demo_mode_enabled,
    ).first()
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")

    grant_bundle = issue_sensor_control_grant(sensor=sensor, org=org, user=user, action=payload.action)
    if payload.action in ("start", "stop"):
        record_audit_log(
            db,
            action=f"SENSOR_CONTROL_{payload.action.upper()}_GRANTED",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="Sensor",
            target_id=sensor.id,
            details=f"Issued local monitoring '{payload.action}' grant for sensor '{sensor.name}'.",
            ip_address=get_client_ip(request),
        )
        db.commit()
    return grant_bundle
