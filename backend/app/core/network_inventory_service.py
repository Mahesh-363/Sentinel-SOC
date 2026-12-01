"""Phase 3 M03/M04 backend inventory deduplication, connection history, single-alerting, and scan findings service."""
import ipaddress
import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.app.core.ip_utils import classify_ip, is_ip_in_network
from backend.app.core.network_security import (
    compute_device_online,
    is_mac_locally_administered,
    normalize_mac,
)
from backend.app.models.assets import Sensor
from backend.app.models.detections import DetectionResult, DetectionRule
from backend.app.models.findings import Finding
from backend.app.models.network import (
    DeviceConnectionHistory,
    Network,
    NetworkDevice,
    NetworkScanRun,
    SensorInternetContext,
)

TRUST_STATES = {"Unknown", "Trusted", "Untrusted", "Ignored"}
GEO_DISCLAIMER_TEXT = (
    "Approximate regional allocation from public IP/ASN registry data only. "
    "Does not identify a precise street address or individual."
)


def _derive_private_subnet(ip_str: str) -> Optional[str]:
    cls = classify_ip(ip_str)
    if not cls.get("is_valid") or not cls.get("is_private"):
        return None
    try:
        net = ipaddress.IPv4Network(f"{cls['ip']}/24", strict=False)
        return str(net)
    except ValueError:
        return None


def _ensure_matching_network(
    db: Session,
    sensor: Sensor,
    subnet_cidr: Optional[str],
    gateway_ip: Optional[str],
    gateway_mac: Optional[str],
    interface_name: Optional[str],
    wifi_ssid: Optional[str],
    hotspot_active: bool,
    now: datetime,
) -> Optional[Network]:
    if not subnet_cidr:
        return None
    existing = (
        db.query(Network)
        .filter(
            Network.organization_id == sensor.organization_id,
            Network.is_demo == bool(sensor.is_demo),
            Network.cidr == subnet_cidr,
        )
        .first()
    )
    if existing:
        if gateway_ip and not existing.gateway_ip:
            existing.gateway_ip = gateway_ip
        if gateway_mac and not existing.gateway_mac:
            existing.gateway_mac = normalize_mac(gateway_mac) or gateway_mac
        if interface_name:
            existing.interface_name = interface_name[:100]
        if wifi_ssid:
            existing.wifi_ssid = wifi_ssid[:128]
        if hotspot_active:
            existing.is_hotspot = True
        return existing

    # Validate private CIDR strictly before registering discovered local segment
    try:
        net_obj = ipaddress.IPv4Network(subnet_cidr, strict=False)
        if not net_obj.is_private or net_obj.is_loopback or net_obj.is_link_local:
            return None
    except ValueError:
        return None

    created = Network(
        organization_id=sensor.organization_id,
        name=wifi_ssid or f"LAN {subnet_cidr}",
        cidr=str(net_obj),
        network_type="Home Office" if str(net_obj).startswith("192.168.") else "Corporate LAN",
        observation_source=f"Sensor discovery ({sensor.name})",
        gateway_ip=gateway_ip,
        gateway_mac=normalize_mac(gateway_mac),
        interface_name=interface_name[:100] if interface_name else None,
        wifi_ssid=wifi_ssid[:128] if wifi_ssid else None,
        is_hotspot=bool(hotspot_active),
        is_authorized=True,
        is_demo=bool(sensor.is_demo),
        created_at=now,
    )
    db.add(created)
    db.flush()
    return created


def emit_new_device_alert_once(
    db: Session,
    sensor: Sensor,
    device: NetworkDevice,
    now: datetime,
) -> bool:
    """Create at most one DetectionResult for an unknown/untrusted LAN device."""
    from backend.app.core.detection_engine import seed_default_detection_rules

    if device.is_trusted or device.trust_status in ("Trusted", "Ignored"):
        return False

    has_rules = db.query(DetectionRule.id).filter(DetectionRule.organization_id == sensor.organization_id).first()
    if not has_rules:
        seed_default_detection_rules(db, sensor.organization_id)

    rule = (
        db.query(DetectionRule)
        .filter(
            DetectionRule.organization_id == sensor.organization_id,
            DetectionRule.rule_code == "NEW_UNAUTHORIZED_LAN_DEVICE",
            DetectionRule.is_enabled == True,
        )
        .first()
    )
    if not rule:
        return False

    # Suppress duplicate alert if an open/in-review alert already tracks this device ID or MAC/IP
    existing_alerts = (
        db.query(DetectionResult)
        .filter(
            DetectionResult.organization_id == sensor.organization_id,
            DetectionResult.is_demo == bool(sensor.is_demo),
            DetectionResult.rule_id == rule.id,
            DetectionResult.status.in_(["Open", "In Review"]),
        )
        .all()
    )
    for alert in existing_alerts:
        ev = alert.evidence_json or ""
        if device.id in ev:
            return False
        if device.mac_address and not device.mac_is_randomized and device.mac_address in ev:
            return False
        if not device.mac_address and alert.related_ip == device.ip_address:
            return False

    title_label = device.hostname or device.ip_address
    vendor_info = f" ({device.vendor})" if device.vendor else ""
    det = DetectionResult(
        organization_id=sensor.organization_id,
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        title=f"Unknown Device Detected on LAN: {title_label}{vendor_info}",
        description=(
            f"Discovered unrecognized endpoint IP={device.ip_address}, MAC={device.mac_address or 'Unknown'} "
            f"via {device.discovery_method}. Review identity and mark Trusted or Untrusted."
        ),
        evidence_json=json.dumps(
            {
                "device_id": device.id,
                "ip_address": device.ip_address,
                "mac_address": device.mac_address,
                "mac_is_randomized": device.mac_is_randomized,
                "vendor": device.vendor,
                "device_type_guess": device.device_type,
                "confidence": device.device_confidence,
                "subnet_cidr": device.subnet_cidr,
            }
        ),
        confidence=max(40, min(95, int(device.device_confidence or 50))),
        related_asset_id=sensor.asset_id,
        related_ip=device.ip_address,
        is_simulated=False,
        is_demo=bool(sensor.is_demo),
        status="Open",
        dedup_key=f"m04:unknown_device:{sensor.organization_id}:{device.mac_address or device.ip_address}",
        hit_count=1,
        first_seen=now,
        last_seen=now,
        timestamp=now,
        created_at=now,
    )
    db.add(det)
    db.flush()
    return True


def upsert_discovered_devices(
    db: Session,
    sensor: Sensor,
    devices_in: List[Any],
    default_gateway_ip: Optional[str] = None,
    default_gateway_mac: Optional[str] = None,
    default_subnet_cidr: Optional[str] = None,
    interface_name: Optional[str] = None,
    wifi_ssid: Optional[str] = None,
    hotspot_active: bool = False,
    scan_run_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Tuple[int, int]:
    """Deduplicate, classify honestly, track connection history, and emit single unknown-device alerts."""
    ts = now or datetime.utcnow()
    new_devices_count = 0
    updated_count = 0
    is_demo = bool(sensor.is_demo)

    for raw in devices_in:
        data = raw.model_dump() if hasattr(raw, "model_dump") else dict(raw)
        cls = classify_ip(str(data.get("ip_address") or ""))
        if not cls.get("is_valid") or cls.get("classification") in ("Loopback", "Reserved"):
            continue
        ip_str = cls["ip"]
        norm_mac = normalize_mac(data.get("mac_address"))
        mac_randomized = bool(data.get("mac_is_randomized")) or is_mac_locally_administered(norm_mac)
        sub_cidr = data.get("subnet_cidr") or default_subnet_cidr or _derive_private_subnet(ip_str)
        gw_ip = data.get("gateway_ip") or default_gateway_ip
        hostname = (data.get("hostname") or "").strip() or None
        dhcp_host = (data.get("dhcp_hostname") or "").strip() or None
        dns_name = (data.get("dns_name") or "").strip() or None
        vendor = (data.get("vendor") or "").strip() or None
        if vendor == "Observed via ARP" or mac_randomized:
            vendor = None

        method = str(data.get("discovery_method") or "ARP")[:50]
        dev_type = str(data.get("device_type") or "Unknown")[:50]
        conf = max(5, min(100, int(data.get("device_confidence") or 30)))
        basis = data.get("classification_basis")
        open_ports = data.get("open_ports")

        net_row = _ensure_matching_network(
            db,
            sensor=sensor,
            subnet_cidr=sub_cidr,
            gateway_ip=gw_ip,
            gateway_mac=default_gateway_mac,
            interface_name=interface_name,
            wifi_ssid=wifi_ssid,
            hotspot_active=hotspot_active,
            now=ts,
        )

        existing: Optional[NetworkDevice] = None
        if norm_mac and not mac_randomized:
            existing = (
                db.query(NetworkDevice)
                .filter(
                    NetworkDevice.organization_id == sensor.organization_id,
                    NetworkDevice.is_demo == is_demo,
                    NetworkDevice.mac_address == norm_mac,
                )
                .first()
            )
        if not existing and mac_randomized and hostname and sub_cidr:
            existing = (
                db.query(NetworkDevice)
                .filter(
                    NetworkDevice.organization_id == sensor.organization_id,
                    NetworkDevice.is_demo == is_demo,
                    NetworkDevice.subnet_cidr == sub_cidr,
                    NetworkDevice.hostname == hostname,
                    NetworkDevice.mac_is_randomized == True,
                )
                .first()
            )
        if not existing:
            existing = (
                db.query(NetworkDevice)
                .filter(
                    NetworkDevice.organization_id == sensor.organization_id,
                    NetworkDevice.is_demo == is_demo,
                    NetworkDevice.ip_address == ip_str,
                )
                .first()
            )

        if existing:
            was_online = compute_device_online(existing.last_seen, ts)
            ip_changed = existing.ip_address != ip_str
            old_ip = existing.ip_address
            old_ports = existing.open_ports_json

            existing.ip_address = ip_str
            if norm_mac:
                existing.mac_address = norm_mac
            existing.mac_is_randomized = mac_randomized
            if hostname:
                existing.hostname = hostname
            if dhcp_host:
                existing.dhcp_hostname = dhcp_host
            if dns_name:
                existing.dns_name = dns_name
            if mac_randomized:
                existing.vendor = None
            elif vendor and (not existing.vendor or existing.vendor == "Observed via ARP"):
                existing.vendor = vendor
            if gw_ip:
                existing.gateway_ip = gw_ip
            if sub_cidr:
                existing.subnet_cidr = sub_cidr
            if net_row:
                existing.network_id = net_row.id
            if conf >= (existing.device_confidence or 0) and dev_type != "Unknown":
                existing.device_type = dev_type
                existing.device_confidence = conf
            if basis is not None:
                existing.classification_basis = json.dumps(basis)
            if open_ports is not None:
                existing.open_ports_json = json.dumps(open_ports)
            if method and method != "ARP":
                existing.discovery_method = method
            if gw_ip and ip_str == gw_ip and existing.trust_status == "Unknown":
                existing.is_authorized = True
                existing.is_trusted = True
                existing.trust_status = "Trusted"
            existing.last_sensor_id = sensor.id
            existing.is_online = True
            existing.last_seen = ts

            history_event: Optional[str] = None
            details: Dict[str, Any] = {"method": method}
            if ip_changed:
                history_event = "IP_CHANGED"
                details["previous_ip"] = old_ip
                details["new_ip"] = ip_str
            elif open_ports is not None and json.dumps(open_ports) != (old_ports or ""):
                history_event = "PORTS_CHANGED"
                details["open_ports_count"] = len(open_ports)
            elif scan_run_id or not was_online:
                history_event = "SEEN_ONLINE"

            if history_event:
                db.add(
                    DeviceConnectionHistory(
                        organization_id=sensor.organization_id,
                        device_id=existing.id,
                        scan_run_id=scan_run_id,
                        ip_address=ip_str,
                        mac_address=norm_mac or existing.mac_address,
                        event_type=history_event,
                        details_json=json.dumps(details),
                        observed_at=ts,
                        is_demo=is_demo,
                    )
                )
            updated_count += 1
        else:
            is_gw = bool(gw_ip and ip_str == gw_ip)
            new_dev = NetworkDevice(
                organization_id=sensor.organization_id,
                network_id=net_row.id if net_row else None,
                last_sensor_id=sensor.id,
                ip_address=ip_str,
                mac_address=norm_mac,
                hostname=hostname,
                dhcp_hostname=dhcp_host,
                dns_name=dns_name,
                gateway_ip=gw_ip,
                subnet_cidr=sub_cidr,
                vendor=vendor,
                device_type="Router" if is_gw and dev_type == "Unknown" else dev_type,
                device_confidence=max(conf, 80) if is_gw else conf,
                classification_basis=json.dumps(basis or [f"Discovered via {method}"]),
                mac_is_randomized=mac_randomized,
                open_ports_json=json.dumps(open_ports) if open_ports is not None else None,
                discovery_method=method,
                is_authorized=is_gw,
                is_trusted=is_gw,
                trust_status="Trusted" if is_gw else "Unknown",
                is_online=True,
                is_demo=is_demo,
                first_seen=ts,
                last_seen=ts,
            )
            db.add(new_dev)
            db.flush()
            db.add(
                DeviceConnectionHistory(
                    organization_id=sensor.organization_id,
                    device_id=new_dev.id,
                    scan_run_id=scan_run_id,
                    ip_address=ip_str,
                    mac_address=norm_mac,
                    event_type="FIRST_SEEN",
                    details_json=json.dumps({"method": method, "confidence": new_dev.device_confidence}),
                    observed_at=ts,
                    is_demo=is_demo,
                )
            )
            if not is_gw:
                emit_new_device_alert_once(db, sensor, new_dev, ts)
            new_devices_count += 1

    return new_devices_count, updated_count


def record_internet_context(
    db: Session,
    sensor: Sensor,
    ctx: Optional[Dict[str, Any]],
    now: Optional[datetime] = None,
) -> Optional[SensorInternetContext]:
    if not ctx or not isinstance(ctx, dict):
        return None
    ts = now or datetime.utcnow()
    public_ip = ctx.get("public_ip")
    if public_ip:
        cls = classify_ip(str(public_ip))
        if not cls.get("is_valid") or not cls.get("is_public"):
            public_ip = None

    row = SensorInternetContext(
        organization_id=sensor.organization_id,
        sensor_id=sensor.id,
        public_ip=public_ip,
        asn=(str(ctx.get("asn"))[:64] if ctx.get("asn") else None),
        isp_org=(str(ctx.get("isp_org"))[:255] if ctx.get("isp_org") else None),
        approx_country=(str(ctx.get("approx_country"))[:100] if ctx.get("approx_country") else None),
        approx_region=(str(ctx.get("approx_region"))[:100] if ctx.get("approx_region") else None),
        approx_city=(str(ctx.get("approx_city"))[:100] if ctx.get("approx_city") else None),
        geo_disclaimer=str(ctx.get("geo_disclaimer") or GEO_DISCLAIMER_TEXT),
        lookup_source=(str(ctx.get("lookup_source"))[:120] if ctx.get("lookup_source") else None),
        wifi_ssid=(str(ctx.get("wifi_ssid"))[:128] if ctx.get("wifi_ssid") else None),
        wifi_bssid_masked=(str(ctx.get("wifi_bssid_masked"))[:64] if ctx.get("wifi_bssid_masked") else None),
        wifi_security=(str(ctx.get("wifi_security"))[:64] if ctx.get("wifi_security") else None),
        wifi_signal_percent=int(ctx["wifi_signal_percent"]) if isinstance(ctx.get("wifi_signal_percent"), int) else None,
        adapter_name=(str(ctx.get("adapter_name"))[:120] if ctx.get("adapter_name") else None),
        gateway_ip=(str(ctx.get("gateway_ip"))[:45] if ctx.get("gateway_ip") else None),
        subnet_cidr=(str(ctx.get("subnet_cidr"))[:50] if ctx.get("subnet_cidr") else None),
        hotspot_active=bool(ctx.get("hotspot_active", False)),
        limits_note=(str(ctx.get("limits_note"))[:500] if ctx.get("limits_note") else None),
        observed_at=ts,
        is_demo=bool(sensor.is_demo),
    )
    db.add(row)
    db.flush()
    return row


def ingest_network_scan_findings(
    db: Session,
    sensor: Sensor,
    scan_run: Optional[NetworkScanRun],
    raw_findings: List[Dict[str, Any]],
    now: Optional[datetime] = None,
) -> int:
    ts = now or datetime.utcnow()
    count = 0
    for item in raw_findings or []:
        fp = str(item.get("id") or "").strip()[:128]
        title = str(item.get("title") or "").strip()[:255]
        if not fp or not title:
            continue
        existing = (
            db.query(Finding)
            .filter(
                Finding.organization_id == sensor.organization_id,
                Finding.sensor_id == sensor.id,
                Finding.category == "network_scan",
                Finding.finding_fingerprint == fp,
            )
            .first()
        )
        if existing:
            existing.title = title
            existing.severity = str(item.get("severity") or "Informational")
            existing.status = str(item.get("status") or "open")
            existing.evidence = str(item.get("evidence") or "")
            existing.recommendation = str(item.get("recommendation") or "")
            existing.detected_at = ts
            existing.resolved_at = ts if existing.status == "resolved" else None
            existing.updated_at = ts
        else:
            db.add(
                Finding(
                    organization_id=sensor.organization_id,
                    sensor_id=sensor.id,
                    asset_id=sensor.asset_id,
                    category="network_scan",
                    source_check=str(item.get("source_check") or "network_scanner")[:100],
                    finding_fingerprint=fp,
                    title=title,
                    severity=str(item.get("severity") or "Informational")[:32],
                    status=str(item.get("status") or "open")[:32],
                    evidence=str(item.get("evidence") or ""),
                    recommendation=str(item.get("recommendation") or ""),
                    is_demo=bool(sensor.is_demo),
                    first_seen_at=ts,
                    detected_at=ts,
                )
            )
        count += 1
    if scan_run:
        scan_run.findings_count = count
    return count
