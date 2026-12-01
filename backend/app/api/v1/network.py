"""Network Intelligence, Authorized Scan Consent, Discovery Inventory & Real Topology API (M03 + M04)."""
import json
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.core.audit import get_client_ip, record_audit_log
from backend.app.core.datetime_utils import serialize_utc_datetime
from backend.app.core.dependencies import get_current_org, get_current_user, require_role
from backend.app.core.ip_utils import is_ip_in_network
from backend.app.core.network_inventory_service import TRUST_STATES
from backend.app.core.network_security import (
    clamp_rate_limit,
    compute_device_online,
    validate_authorized_private_cidr,
    validate_target_in_consented_scope,
)
from backend.app.core.posture_service import resolve_sensor_permissions, resolve_sensor_scan_scope
from backend.app.database import get_db
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, User
from backend.app.models.detections import DetectionResult, DetectionRule
from backend.app.models.network import (
    DeviceConnectionHistory,
    Network,
    NetworkDevice,
    NetworkIntegration,
    NetworkScanRun,
    ScanConsent,
    SensorInternetContext,
)
from backend.app.models.response import SensorCommand
from backend.app.schemas.network import (
    DeviceConnectionHistoryOut,
    NetworkCoverageStatsOut,
    NetworkCreate,
    NetworkDeviceOut,
    NetworkDeviceUpdateRequest,
    NetworkIntegrationCreate,
    NetworkIntegrationOut,
    NetworkOut,
    NetworkScanRunOut,
    NetworkScanTriggerRequest,
    NetworkTopologyGraphOut,
    NetworkTopologyLinkOut,
    NetworkTopologyNode,
    ScanConsentCreate,
    ScanConsentOut,
    SensorInternetContextOut,
)

router = APIRouter(prefix="/network", tags=["Network Intelligence"])


def _extract_asset_ips(asset: Asset) -> List[str]:
    ips: List[str] = []
    if asset.private_ips:
        try:
            loaded = json.loads(asset.private_ips)
            if isinstance(loaded, list):
                ips.extend(str(x).strip() for x in loaded if x)
        except Exception:
            ips.extend(p.strip() for p in asset.private_ips.split(",") if p.strip())
    if asset.public_ip:
        ips.append(asset.public_ip.strip())
    return ips


@router.get("/subnets", response_model=List[NetworkOut])
def list_networks(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    return (
        db.query(Network)
        .filter(Network.organization_id == org.id, Network.is_demo == org.demo_mode_enabled)
        .order_by(Network.created_at.desc())
        .all()
    )


@router.post("/subnets", response_model=NetworkOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def create_network(
    payload: NetworkCreate,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    clean_cidr = validate_authorized_private_cidr(payload.cidr)
    existing = (
        db.query(Network)
        .filter(
            Network.organization_id == org.id,
            Network.is_demo == org.demo_mode_enabled,
            Network.cidr == clean_cidr,
        )
        .first()
    )
    if existing:
        existing.name = payload.name.strip() or existing.name
        existing.network_type = payload.network_type
        existing.is_authorized = payload.is_authorized
        db.commit()
        db.refresh(existing)
        return existing

    net = Network(
        organization_id=org.id,
        name=payload.name.strip(),
        cidr=clean_cidr,
        network_type=payload.network_type,
        observation_source="Manual definition",
        is_authorized=payload.is_authorized,
        is_demo=bool(org.demo_mode_enabled),
    )
    db.add(net)
    db.flush()
    record_audit_log(
        db,
        action="NETWORK_SUBNET_DEFINED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="Network",
        target_id=net.id,
        details=f"Registered authorized subnet '{net.name}' ({clean_cidr}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(net)
    return net


@router.get("/scan-consents", response_model=List[ScanConsentOut])
def list_scan_consents(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    return (
        db.query(ScanConsent)
        .filter(ScanConsent.organization_id == org.id, ScanConsent.is_demo == org.demo_mode_enabled)
        .order_by(ScanConsent.created_at.desc())
        .all()
    )


@router.post("/scan-consents", response_model=ScanConsentOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def create_scan_consent(
    payload: ScanConsentCreate,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    if not payload.confirmed_ownership:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation that you own or are authorized to scan this network is required.",
        )

    clean_cidr = validate_authorized_private_cidr(payload.cidr)
    rate_limit = clamp_rate_limit(payload.rate_limit_hosts_per_sec)

    target_sensor: Optional[Sensor] = None
    if payload.sensor_id:
        target_sensor = (
            db.query(Sensor)
            .filter(
                Sensor.id == payload.sensor_id,
                Sensor.organization_id == org.id,
                Sensor.is_demo == org.demo_mode_enabled,
            )
            .first()
        )
        if not target_sensor:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target sensor not found")
        if target_sensor.status == "Revoked":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot grant scan consent to a revoked sensor")

    net = (
        db.query(Network)
        .filter(
            Network.organization_id == org.id,
            Network.is_demo == org.demo_mode_enabled,
            Network.cidr == clean_cidr,
        )
        .first()
    )
    if not net:
        net = Network(
            organization_id=org.id,
            name=f"Authorized LAN ({clean_cidr})",
            cidr=clean_cidr,
            network_type="Home Office" if clean_cidr.startswith("192.168.") else "Corporate LAN",
            observation_source="Authorized Scan Consent",
            is_authorized=True,
            is_demo=bool(org.demo_mode_enabled),
        )
        db.add(net)
        db.flush()

    consent = ScanConsent(
        organization_id=org.id,
        sensor_id=target_sensor.id if target_sensor else None,
        network_id=net.id,
        cidr=clean_cidr,
        consent_text_version="v1",
        purpose=(payload.purpose or "Authorized local network scan").strip()[:500],
        consented_by_user_id=user.id,
        consented_by_email=user.email,
        rate_limit_hosts_per_sec=rate_limit,
        is_active=True,
        is_demo=bool(org.demo_mode_enabled),
    )
    db.add(consent)
    db.flush()

    if target_sensor:
        scope = resolve_sensor_scan_scope(target_sensor)
        cidrs = list(scope.get("allowed_cidrs") or [])
        if clean_cidr not in cidrs:
            cidrs.append(clean_cidr)
        scope["allowed_cidrs"] = cidrs
        target_sensor.scan_scope_json = json.dumps(scope)
        target_sensor.updated_at = datetime.utcnow()

    record_audit_log(
        db,
        action="SCAN_CONSENT_RECORDED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="ScanConsent",
        target_id=consent.id,
        details=f"Recorded explicit scan authorization for CIDR {clean_cidr} (rate={rate_limit} hosts/s, sensor={payload.sensor_id or 'any'}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(consent)
    return consent


@router.post("/scan-consents/{consent_id}/revoke", dependencies=[Depends(require_role(["Owner", "Admin"]))])
def revoke_scan_consent(
    consent_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    consent = (
        db.query(ScanConsent)
        .filter(
            ScanConsent.id == consent_id,
            ScanConsent.organization_id == org.id,
            ScanConsent.is_demo == org.demo_mode_enabled,
        )
        .first()
    )
    if not consent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan consent record not found")

    now = datetime.utcnow()
    consent.is_active = False
    consent.revoked_at = now

    if consent.sensor_id:
        sensor = db.query(Sensor).filter(Sensor.id == consent.sensor_id, Sensor.organization_id == org.id).first()
        if sensor:
            remaining_active = {
                row.cidr
                for row in db.query(ScanConsent)
                .filter(
                    ScanConsent.organization_id == org.id,
                    ScanConsent.is_demo == org.demo_mode_enabled,
                    ScanConsent.is_active == True,
                    ScanConsent.sensor_id == sensor.id,
                )
                .all()
            }
            scope = resolve_sensor_scan_scope(sensor)
            scope["allowed_cidrs"] = [
                c for c in (scope.get("allowed_cidrs") or []) if c != consent.cidr or c in remaining_active
            ]
            sensor.scan_scope_json = json.dumps(scope)

    # Cancel any still-queued scan runs & commands tied directly to this revoked consent
    queued_runs = (
        db.query(NetworkScanRun)
        .filter(
            NetworkScanRun.consent_id == consent.id,
            NetworkScanRun.organization_id == org.id,
            NetworkScanRun.status == "QUEUED",
        )
        .all()
    )
    for run in queued_runs:
        run.status = "REVOKED"
        run.error_message = "Scan consent revoked before execution."
        run.completed_at = now
        if run.command_id:
            qcmd = (
                db.query(SensorCommand)
                .filter(SensorCommand.id == run.command_id, SensorCommand.status == "QUEUED")
                .first()
            )
            if qcmd:
                qcmd.status = "REVOKED"

    record_audit_log(
        db,
        action="SCAN_CONSENT_REVOKED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="ScanConsent",
        target_id=consent.id,
        details=f"Revoked scan authorization for CIDR {consent.cidr}.",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "revoked", "consent_id": consent.id}


@router.get("/scans", response_model=List[NetworkScanRunOut])
def list_network_scans(org: Organization = Depends(get_current_org), db: Session = Depends(get_db)):
    return (
        db.query(NetworkScanRun)
        .filter(NetworkScanRun.organization_id == org.id, NetworkScanRun.is_demo == org.demo_mode_enabled)
        .order_by(NetworkScanRun.created_at.desc())
        .limit(50)
        .all()
    )


@router.post("/scans", response_model=NetworkScanRunOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def trigger_authorized_network_scan(
    payload: NetworkScanTriggerRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    if org.demo_mode_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Disable Demo Mode before dispatching a live network scan on real local infrastructure.",
        )

    clean_cidr = validate_authorized_private_cidr(payload.target_cidr)
    sensor = (
        db.query(Sensor)
        .filter(
            Sensor.id == payload.sensor_id,
            Sensor.organization_id == org.id,
            Sensor.is_demo == False,
        )
        .first()
    )
    if not sensor:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")
    if sensor.status == "Revoked" or not sensor.is_token_used:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Sensor must be active and enrolled before scanning")

    perms = resolve_sensor_permissions(sensor)
    if not perms.get("allow_network_discovery", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Network discovery is disabled for this sensor by organization policy.",
        )

    active_consents = (
        db.query(ScanConsent)
        .filter(
            ScanConsent.organization_id == org.id,
            ScanConsent.is_demo == False,
            ScanConsent.is_active == True,
        )
        .all()
    )
    if payload.consent_id:
        matching_consent = next(
            (c for c in active_consents if c.id == payload.consent_id and (c.sensor_id in (None, sensor.id))),
            None,
        )
    else:
        matching_consent = next(
            (
                c
                for c in active_consents
                if (c.sensor_id in (None, sensor.id)) and validate_target_in_consented_scope(clean_cidr, [c.cidr])
            ),
            None,
        )

    if not matching_consent:
        record_audit_log(
            db,
            action="SCAN_REJECTED_NO_CONSENT",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="Sensor",
            target_id=sensor.id,
            details=f"Refused network scan of '{clean_cidr}': no active ScanConsent found.",
            ip_address=get_client_ip(request),
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Refused scan: explicit owner authorization consent is required for this subnet before scanning.",
        )

    if not validate_target_in_consented_scope(clean_cidr, [matching_consent.cidr]):
        record_audit_log(
            db,
            action="SCAN_REJECTED_OUT_OF_SCOPE",
            organization_id=org.id,
            user_id=user.id,
            user_email=user.email,
            target_type="ScanConsent",
            target_id=matching_consent.id,
            details=f"Refused target '{clean_cidr}' outside consented CIDR '{matching_consent.cidr}'.",
            ip_address=get_client_ip(request),
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Refused scan target '{clean_cidr}': outside consented CIDR allow-list '{matching_consent.cidr}'.",
        )

    # Enforce per-sensor active/rate cooldown (reject concurrent duplicate scan on same sensor/CIDR)
    now = datetime.utcnow()
    in_flight = (
        db.query(NetworkScanRun)
        .filter(
            NetworkScanRun.organization_id == org.id,
            NetworkScanRun.sensor_id == sensor.id,
            NetworkScanRun.target_cidr == clean_cidr,
            NetworkScanRun.status.in_(["QUEUED", "RUNNING"]),
            NetworkScanRun.created_at >= now - timedelta(minutes=10),
        )
        .first()
    )
    if in_flight:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A consented scan for this subnet is already queued or running on this sensor.",
        )

    applied_rate = clamp_rate_limit(
        min(payload.rate_limit_hosts_per_sec, matching_consent.rate_limit_hosts_per_sec)
        if payload.rate_limit_hosts_per_sec is not None
        else matching_consent.rate_limit_hosts_per_sec
    )
    # Ensure sensor's scan_scope also carries the consented CIDR for sensor-side enforcement
    scope = resolve_sensor_scan_scope(sensor)
    allowed_cidrs = list(scope.get("allowed_cidrs") or [])
    if matching_consent.cidr not in allowed_cidrs:
        allowed_cidrs.append(matching_consent.cidr)
        scope["allowed_cidrs"] = allowed_cidrs
        sensor.scan_scope_json = json.dumps(scope)

    cmd_id = str(uuid.uuid4())
    scan_run = NetworkScanRun(
        organization_id=org.id,
        sensor_id=sensor.id,
        consent_id=matching_consent.id,
        command_id=cmd_id,
        requested_by_user_id=user.id,
        target_cidr=clean_cidr,
        scan_mode="ARP+PING+MDNS+SSDP+PORTS" if payload.scan_ports else "ARP+PING+MDNS+SSDP",
        status="QUEUED",
        rate_limit_applied=applied_rate,
        is_demo=False,
        created_at=now,
    )
    db.add(scan_run)
    db.flush()

    db.add(
        SensorCommand(
            id=cmd_id,
            sensor_id=sensor.id,
            organization_id=org.id,
            action="RUN_NETWORK_SCAN",
            parameters_json=json.dumps(
                {
                    "scan_run_id": scan_run.id,
                    "consent_id": matching_consent.id,
                    "target_cidr": clean_cidr,
                    "allowed_cidrs": allowed_cidrs,
                    "rate_limit_hosts_per_sec": applied_rate,
                    "scan_ports": bool(payload.scan_ports),
                }
            ),
            status="QUEUED",
            queued_at=now,
            expires_at=now + timedelta(minutes=30),
        )
    )
    record_audit_log(
        db,
        action="NETWORK_SCAN_QUEUED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="NetworkScanRun",
        target_id=scan_run.id,
        details=f"Queued authorized scan for CIDR {clean_cidr} on sensor '{sensor.name}' (consent={matching_consent.id}, rate={applied_rate}/s).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(scan_run)
    return scan_run


@router.get("/devices", response_model=List[NetworkDeviceOut])
def list_devices(
    is_authorized: Optional[bool] = None,
    is_trusted: Optional[bool] = None,
    device_type: Optional[str] = None,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkDevice).filter(
        NetworkDevice.organization_id == org.id,
        NetworkDevice.is_demo == org.demo_mode_enabled,
    )
    if is_authorized is not None:
        query = query.filter(NetworkDevice.is_authorized == is_authorized)
    if is_trusted is not None:
        query = query.filter(NetworkDevice.is_trusted == is_trusted)
    if device_type:
        query = query.filter(NetworkDevice.device_type == device_type)
    devices = query.order_by(NetworkDevice.last_seen.desc()).all()
    now = datetime.utcnow()
    for d in devices:
        d.is_online = compute_device_online(d.last_seen, now)
    return devices


@router.patch("/devices/{device_id}", response_model=NetworkDeviceOut, dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def update_network_device(
    device_id: str,
    payload: NetworkDeviceUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    dev = (
        db.query(NetworkDevice)
        .filter(
            NetworkDevice.id == device_id,
            NetworkDevice.organization_id == org.id,
            NetworkDevice.is_demo == org.demo_mode_enabled,
        )
        .first()
    )
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network device not found")

    now = datetime.utcnow()
    if payload.trust_status is not None and payload.trust_status in TRUST_STATES:
        dev.trust_status = payload.trust_status
        dev.is_trusted = payload.trust_status == "Trusted"
        dev.is_authorized = payload.trust_status != "Untrusted"
    if payload.is_trusted is not None:
        dev.is_trusted = payload.is_trusted
        dev.trust_status = "Trusted" if payload.is_trusted else ("Untrusted" if dev.is_authorized is False else "Unknown")
        if payload.is_trusted:
            dev.is_authorized = True
    if payload.is_authorized is not None:
        dev.is_authorized = payload.is_authorized
        if not payload.is_authorized:
            dev.is_trusted = False
            dev.trust_status = "Untrusted"
    if payload.notes is not None:
        dev.notes = payload.notes.strip()[:2000] or None
    if payload.device_type is not None and payload.device_type.strip():
        dev.device_type = payload.device_type.strip()[:50]

    # When device is explicitly trusted, resolve open unknown-device alerts for this device cleanly
    if dev.is_trusted:
        lan_rules = (
            db.query(DetectionRule.id)
            .filter(DetectionRule.organization_id == org.id, DetectionRule.rule_code == "NEW_UNAUTHORIZED_LAN_DEVICE")
            .all()
        )
        rule_ids = [r[0] for r in lan_rules]
        if rule_ids:
            open_alerts = (
                db.query(DetectionResult)
                .filter(
                    DetectionResult.organization_id == org.id,
                    DetectionResult.is_demo == org.demo_mode_enabled,
                    DetectionResult.rule_id.in_(rule_ids),
                    DetectionResult.status.in_(["Open", "In Review"]),
                )
                .all()
            )
            for alert in open_alerts:
                if dev.id in (alert.evidence_json or "") or (dev.mac_address and dev.mac_address in (alert.evidence_json or "")):
                    alert.status = "Resolved"

    db.add(
        DeviceConnectionHistory(
            organization_id=org.id,
            device_id=dev.id,
            ip_address=dev.ip_address,
            mac_address=dev.mac_address,
            event_type="TRUST_CHANGED",
            details_json=json.dumps({"trust_status": dev.trust_status, "is_trusted": dev.is_trusted, "by": user.email}),
            observed_at=now,
            is_demo=bool(org.demo_mode_enabled),
        )
    )
    record_audit_log(
        db,
        action="DEVICE_TRUST_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="NetworkDevice",
        target_id=dev.id,
        details=f"Updated device {dev.ip_address} ({dev.mac_address or 'no-MAC'}) -> trust_status={dev.trust_status}, authorized={dev.is_authorized}.",
        ip_address=get_client_ip(request),
    )
    dev.is_online = compute_device_online(dev.last_seen, now)
    db.commit()
    db.refresh(dev)
    return dev


@router.patch("/devices/{device_id}/authorize", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def toggle_device_authorization(
    device_id: str,
    authorize: bool = True,
    request: Request = None,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    dev = (
        db.query(NetworkDevice)
        .filter(
            NetworkDevice.id == device_id,
            NetworkDevice.organization_id == org.id,
            NetworkDevice.is_demo == org.demo_mode_enabled,
        )
        .first()
    )
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network device not found")

    dev.is_authorized = authorize
    dev.is_trusted = authorize
    dev.trust_status = "Trusted" if authorize else "Untrusted"
    record_audit_log(
        db,
        action="DEVICE_TRUST_UPDATED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="NetworkDevice",
        target_id=dev.id,
        details=f"Toggled device {dev.ip_address} authorization -> {dev.trust_status}.",
        ip_address=get_client_ip(request) if request else None,
    )
    db.commit()
    return {"status": "success", "device_id": dev.id, "is_authorized": dev.is_authorized, "is_trusted": dev.is_trusted}


@router.get("/devices/{device_id}/history", response_model=List[DeviceConnectionHistoryOut])
def get_device_connection_history(
    device_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    dev = (
        db.query(NetworkDevice)
        .filter(
            NetworkDevice.id == device_id,
            NetworkDevice.organization_id == org.id,
            NetworkDevice.is_demo == org.demo_mode_enabled,
        )
        .first()
    )
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network device not found")
    return (
        db.query(DeviceConnectionHistory)
        .filter(
            DeviceConnectionHistory.device_id == dev.id,
            DeviceConnectionHistory.organization_id == org.id,
        )
        .order_by(DeviceConnectionHistory.observed_at.desc())
        .limit(100)
        .all()
    )


@router.get("/internet-status", response_model=List[SensorInternetContextOut])
def get_network_internet_status(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Return latest per-sensor public IP, ISP/ASN, approximate geo disclaimer, and Wi-Fi/hotspot info."""
    rows = (
        db.query(SensorInternetContext)
        .filter(
            SensorInternetContext.organization_id == org.id,
            SensorInternetContext.is_demo == org.demo_mode_enabled,
        )
        .order_by(SensorInternetContext.observed_at.desc())
        .limit(50)
        .all()
    )
    latest_by_sensor: Dict[str, SensorInternetContext] = {}
    for row in rows:
        if row.sensor_id not in latest_by_sensor:
            latest_by_sensor[row.sensor_id] = row
    return list(latest_by_sensor.values())


@router.get("/coverage", response_model=NetworkCoverageStatsOut)
def get_network_coverage_stats(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Computes visibility boundaries, subnet coverage, and endpoint sensor coverage accurately."""
    subnets = db.query(Network).filter(
        Network.organization_id == org.id,
        Network.is_demo == org.demo_mode_enabled,
    ).all()
    total_subnets = len(subnets)

    sensors = db.query(Sensor).filter(
        Sensor.organization_id == org.id,
        Sensor.is_demo == org.demo_mode_enabled,
        Sensor.status != "Revoked",
    ).all()
    monitored_assets_count = len([s for s in sensors if s.asset_id is not None])

    # Collect private IPs belonging to active enrolled sensor assets
    sensor_asset_ids = {s.asset_id for s in sensors if s.asset_id}
    sensor_assets = db.query(Asset).filter(Asset.id.in_(sensor_asset_ids)).all() if sensor_asset_ids else []
    sensor_ips = [ip for a in sensor_assets for ip in _extract_asset_ips(a)]
    devices = db.query(NetworkDevice).filter(
        NetworkDevice.organization_id == org.id,
        NetworkDevice.is_demo == org.demo_mode_enabled,
    ).all()

    monitored_subnets_count = 0
    for net in subnets:
        has_sensor_in_cidr = any(is_ip_in_network(ip, net.cidr) for ip in sensor_ips)
        has_discovered_from_active = any(
            d.last_sensor_id and is_ip_in_network(d.ip_address, net.cidr) for d in devices
        )
        if has_sensor_in_cidr or has_discovered_from_active or (org.demo_mode_enabled and monitored_assets_count > 0):
            monitored_subnets_count += 1

    total_devices = len(devices)
    authorized_count = sum(1 for d in devices if d.is_authorized)
    unauthorized_count = total_devices - authorized_count
    unmonitored_devices_count = max(0, total_devices - monitored_assets_count)

    subnet_cov = (monitored_subnets_count / total_subnets * 100.0) if total_subnets > 0 else 0.0
    device_cov = (monitored_assets_count / total_devices * 100.0) if total_devices > 0 else 0.0

    return NetworkCoverageStatsOut(
        total_subnets=total_subnets,
        monitored_subnets=monitored_subnets_count,
        subnet_coverage_percent=round(subnet_cov, 1),
        total_devices=total_devices,
        monitored_devices_count=monitored_assets_count,
        unmonitored_devices_count=unmonitored_devices_count,
        device_sensor_coverage_percent=round(min(100.0, device_cov), 1),
        authorized_devices_count=authorized_count,
        unauthorized_devices_count=unauthorized_count,
    )


@router.get("/topology", response_model=NetworkTopologyGraphOut)
def get_network_topology(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    """Constructs topology strictly from observed gateways, CIDR matches, assets, and discovered devices."""
    now = datetime.utcnow()
    nodes: List[NetworkTopologyNode] = []
    links: List[NetworkTopologyLinkOut] = []

    subnets = db.query(Network).filter(
        Network.organization_id == org.id,
        Network.is_demo == org.demo_mode_enabled,
    ).all()
    assets = db.query(Asset).filter(
        Asset.organization_id == org.id,
        Asset.is_demo == org.demo_mode_enabled,
    ).all()
    devices = db.query(NetworkDevice).filter(
        NetworkDevice.organization_id == org.id,
        NetworkDevice.is_demo == org.demo_mode_enabled,
    ).limit(100).all()
    configured_gateways = db.query(NetworkIntegration).filter(
        NetworkIntegration.organization_id == org.id,
        NetworkIntegration.is_demo == org.demo_mode_enabled,
    ).all()

    gateway_nodes_by_ip: Dict[str, str] = {}
    default_gateway_id: Optional[str] = None

    if configured_gateways:
        first_gw = configured_gateways[0]
        default_gateway_id = f"gw_{first_gw.id[:8]}"
        gw_ip = first_gw.endpoint_url or "Configured Gateway"
        gateway_nodes_by_ip[gw_ip] = default_gateway_id
        nodes.append(
            NetworkTopologyNode(
                id=default_gateway_id,
                label=first_gw.name,
                node_type="GATEWAY",
                ip_address=gw_ip,
                is_monitored=True,
                is_authorized=True,
                status=first_gw.status,
            )
        )
    else:
        # Derive real gateway nodes strictly from observed gateway_ip values
        observed_gws: Dict[str, Optional[str]] = {}
        for s in subnets:
            if s.gateway_ip and s.gateway_ip not in observed_gws:
                observed_gws[s.gateway_ip] = s.gateway_mac
        for d in devices:
            if d.gateway_ip and d.gateway_ip not in observed_gws:
                observed_gws[d.gateway_ip] = None
        for idx, (gw_ip, gw_mac) in enumerate(observed_gws.items()):
            gid = f"gw_obs_{idx}"
            gateway_nodes_by_ip[gw_ip] = gid
            if default_gateway_id is None:
                default_gateway_id = gid
            nodes.append(
                NetworkTopologyNode(
                    id=gid,
                    label=f"Observed Gateway ({gw_ip})",
                    node_type="GATEWAY",
                    ip_address=gw_ip,
                    mac_address=gw_mac,
                    is_monitored=False,
                    is_authorized=True,
                    status="Online",
                )
            )
        if not observed_gws and org.demo_mode_enabled:
            default_gateway_id = f"gw_demo_{org.id[:8]}"
            nodes.append(
                NetworkTopologyNode(
                    id=default_gateway_id,
                    label="Demo Security Gateway / Edge",
                    node_type="GATEWAY",
                    ip_address="192.168.1.1",
                    is_monitored=True,
                    is_authorized=True,
                    status="Online",
                )
            )

    subnet_nodes: Dict[str, str] = {}
    for s in subnets:
        subnet_node_id = f"subnet_{s.id[:8]}"
        subnet_nodes[s.id] = subnet_node_id
        nodes.append(
            NetworkTopologyNode(
                id=subnet_node_id,
                label=f"{s.name} ({s.cidr})",
                node_type="SUBNET",
                ip_address=s.cidr,
                is_monitored=True,
                is_authorized=s.is_authorized,
                status="Active",
            )
        )
        gw_target = (s.gateway_ip and gateway_nodes_by_ip.get(s.gateway_ip)) or default_gateway_id
        if gw_target:
            links.append(
                NetworkTopologyLinkOut(
                    id=f"link_{gw_target}_{subnet_node_id}",
                    source=gw_target,
                    target=subnet_node_id,
                    link_type="OBSERVED" if s.gateway_ip else "INFERRED",
                    label="Default Route Gateway" if s.gateway_ip else "Routed Subnet",
                )
            )

    def _match_subnet_node(ip_addr: Optional[str], hint_subnet_id: Optional[str] = None, hint_cidr: Optional[str] = None) -> Optional[str]:
        if hint_subnet_id and hint_subnet_id in subnet_nodes:
            return subnet_nodes[hint_subnet_id]
        if hint_cidr:
            for s in subnets:
                if s.cidr == hint_cidr:
                    return subnet_nodes[s.id]
        if ip_addr and ip_addr != "N/A":
            for s in subnets:
                if is_ip_in_network(ip_addr, s.cidr):
                    return subnet_nodes[s.id]
        return None

    for a in assets:
        node_id = f"asset_{a.id[:8]}"
        has_sensor = bool(a.sensors)
        extracted_ips = _extract_asset_ips(a)
        primary_ip = extracted_ips[0] if extracted_ips else "N/A"
        nodes.append(
            NetworkTopologyNode(
                id=node_id,
                label=f"{a.hostname} [{a.os_family or 'Host'}]",
                node_type="ASSET",
                ip_address=primary_ip,
                mac_address=a.mac_addresses,
                is_monitored=has_sensor,
                is_authorized=True,
                status=a.health_status,
            )
        )
        matched_sub = None
        for ip_cand in extracted_ips:
            matched_sub = _match_subnet_node(ip_cand)
            if matched_sub:
                break
        target_parent = matched_sub or default_gateway_id
        if target_parent:
            links.append(
                NetworkTopologyLinkOut(
                    id=f"link_{node_id}_{target_parent}",
                    source=target_parent,
                    target=node_id,
                    link_type="OBSERVED" if (has_sensor and matched_sub) else "INFERRED",
                    label="Sensor Interface" if has_sensor else "Asset Association",
                )
            )

    for d in devices:
        dev_id = f"dev_{d.id[:8]}"
        online_now = compute_device_online(d.last_seen, now)
        nodes.append(
            NetworkTopologyNode(
                id=dev_id,
                label=f"{d.hostname or d.ip_address} ({d.vendor or d.device_type})",
                node_type="DEVICE",
                ip_address=d.ip_address,
                mac_address=d.mac_address,
                is_monitored=False,
                is_authorized=d.is_authorized,
                status="Online" if online_now else "Offline",
            )
        )
        matched_sub = _match_subnet_node(d.ip_address, hint_subnet_id=d.network_id, hint_cidr=d.subnet_cidr)
        gw_parent = (d.gateway_ip and gateway_nodes_by_ip.get(d.gateway_ip)) or default_gateway_id
        target_parent = matched_sub or gw_parent
        if target_parent:
            links.append(
                NetworkTopologyLinkOut(
                    id=f"link_{target_parent}_{dev_id}",
                    source=target_parent,
                    target=dev_id,
                    link_type="OBSERVED" if d.discovery_method != "INFERRED" else "INFERRED",
                    label=d.discovery_method or "ARP Discovery",
                )
            )

    observed_count = sum(1 for l in links if l.link_type == "OBSERVED")
    inferred_count = len(links) - observed_count

    return NetworkTopologyGraphOut(
        nodes=nodes,
        links=links,
        total_nodes=len(nodes),
        total_links=len(links),
        observed_links=observed_count,
        inferred_links=inferred_count,
    )


@router.get("/integrations", response_model=List[NetworkIntegrationOut])
def list_network_integrations(
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    return (
        db.query(NetworkIntegration)
        .filter(
            NetworkIntegration.organization_id == org.id,
            NetworkIntegration.is_demo == org.demo_mode_enabled,
        )
        .all()
    )


@router.post("/integrations", response_model=NetworkIntegrationOut, dependencies=[Depends(require_role(["Owner", "Admin"]))])
def create_network_integration(
    payload: NetworkIntegrationCreate,
    request: Request,
    user: User = Depends(get_current_user),
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    endpoint = payload.endpoint_url.strip() if payload.endpoint_url else None
    if not endpoint and payload.target_host:
        host_clean = payload.target_host.strip()
        port_val = int(payload.port or 443)
        scheme = "http" if port_val == 80 else "https"
        endpoint = f"{scheme}://{host_clean}:{port_val}"

    cfg = dict(payload.config or {})
    if payload.target_host:
        cfg["target_host"] = payload.target_host.strip()
    if payload.port is not None:
        cfg["port"] = int(payload.port)

    integration = NetworkIntegration(
        organization_id=org.id,
        name=payload.name.strip(),
        integration_type=payload.integration_type,
        endpoint_url=endpoint,
        status="CONFIGURED",
        config_json=json.dumps(cfg),
        is_demo=bool(org.demo_mode_enabled),
        last_sync_at=datetime.utcnow(),
    )
    db.add(integration)
    db.flush()
    record_audit_log(
        db,
        action="INTEGRATION_ADDED",
        organization_id=org.id,
        user_id=user.id,
        user_email=user.email,
        target_type="NetworkIntegration",
        target_id=integration.id,
        details=f"Registered network integration '{integration.name}' ({integration.integration_type}).",
        ip_address=get_client_ip(request),
    )
    db.commit()
    db.refresh(integration)
    return integration


@router.post("/integrations/{integration_id}/sync", dependencies=[Depends(require_role(["Owner", "Admin", "Analyst"]))])
def sync_network_integration(
    integration_id: str,
    org: Organization = Depends(get_current_org),
    db: Session = Depends(get_db),
):
    integ = db.query(NetworkIntegration).filter(
        NetworkIntegration.id == integration_id,
        NetworkIntegration.organization_id == org.id,
        NetworkIntegration.is_demo == org.demo_mode_enabled,
    ).first()
    if not integ:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Integration not found")

    integ.last_sync_at = datetime.utcnow()
    integ.status = "CONNECTED" if org.demo_mode_enabled else "CONFIGURED"
    db.commit()

    synced_count = 4 if org.demo_mode_enabled else 0
    return {
        "status": "success",
        "integration_id": integ.id,
        "name": integ.name,
        "is_demo": org.demo_mode_enabled,
        "sync_time": serialize_utc_datetime(integ.last_sync_at),
        "devices_synced": synced_count,
        "message": (
            f"Demo synchronization loaded {synced_count} sample devices from {integ.name}."
            if org.demo_mode_enabled
            else f"Gateway adapter '{integ.name}' configuration checked. Use the Windows sensor consented scan to ingest live ARP/DHCP neighbors (0 devices fabricated)."
        ),
    }
