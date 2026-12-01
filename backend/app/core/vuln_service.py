"""Phase 4 (M05): Vulnerability assessment scan orchestration, software inventory sync & delta history."""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any, Callable, Optional
from sqlalchemy.orm import Session

from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, User
from backend.app.models.findings import Finding, HostPostureSnapshot
from backend.app.models.network import NetworkDevice, NetworkScanRun
from backend.app.models.vulnerabilities import (
    InstalledSoftwareItem,
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityRecord,
    VulnerabilityScanRun,
    VulnerabilitySourceMetadata,
)
from backend.app.core.vuln_cache_service import get_source_status_summary, sync_vulnerability_sources
from backend.app.core.vuln_matcher import (
    NormalizedSoftware,
    deduplicate_normalized_software,
    evaluate_outdated_status,
    evaluate_software_against_record,
    normalize_software_entry,
    parse_record_json_lists,
    parse_version_safe,
)
from backend.app.core.vuln_prioritizer import compute_priority, determine_exposure_level
from backend.app.core.vuln_remediation import (
    build_config_remediation_steps,
    build_software_remediation_steps,
)

logger = logging.getLogger("sentinel.vuln_service")

VALID_REMEDIATION_STATUSES = {
    "Open",
    "In Progress",
    "Mitigated",
    "Fixed",
    "Accepted Risk",
    "False Positive",
}


def _safe_json_loads(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _build_verified_latest_version_map(db: Session) -> dict[tuple[str, str], tuple[str, str, datetime]]:
    """Derive conservative verified fixed/latest versions strictly from cached VulnerabilityRecord rows."""
    latest_map: dict[tuple[str, str], tuple[str, str, datetime]] = {}
    records = db.query(VulnerabilityRecord).all()
    for rec in records:
        ranges, fixed = parse_record_json_lists(rec.affected_ranges_json, rec.fixed_versions_json)
        if not fixed:
            continue
        parsed_fixed = [(fv, parse_version_safe(fv)) for fv in fixed if parse_version_safe(fv) is not None]
        if not parsed_fixed:
            continue
        max_fv_str, max_fv = max(parsed_fixed, key=lambda pair: pair[1])
        for r in ranges:
            cv = (r.get("cpe_vendor") or "").strip().lower()
            cp = (r.get("cpe_product") or r.get("package") or "").strip().lower()
            if not cv or not cp:
                continue
            key = (cv, cp)
            existing = latest_map.get(key)
            if existing is None:
                latest_map[key] = (max_fv_str, rec.source_primary, rec.fetched_at)
            else:
                ex_v = parse_version_safe(existing[0])
                if ex_v is None or max_fv > ex_v:
                    latest_map[key] = (max_fv_str, rec.source_primary, rec.fetched_at)
    return latest_map


def sync_asset_installed_software(
    db: Session,
    *,
    org: Organization,
    asset: Asset,
    is_demo: bool,
) -> tuple[list[InstalledSoftwareItem], list[dict[str, Any]]]:
    """Extract and normalize real installed software + listening ports from latest M02 HostPostureSnapshot."""
    snap = (
        db.query(HostPostureSnapshot)
        .filter(
            HostPostureSnapshot.organization_id == org.id,
            HostPostureSnapshot.asset_id == asset.id,
            HostPostureSnapshot.is_demo == is_demo,
        )
        .order_by(HostPostureSnapshot.collected_at.desc())
        .first()
    )
    if not snap:
        return [], []

    raw_software = _safe_json_loads(snap.installed_software_json, [])
    listening_ports = _safe_json_loads(snap.listening_ports_json, [])
    if not isinstance(raw_software, list):
        raw_software = []
    if not isinstance(listening_ports, list):
        listening_ports = []

    normalized_list: list[NormalizedSoftware] = []
    for entry in raw_software:
        if isinstance(entry, dict):
            norm = normalize_software_entry(entry)
            if norm is not None:
                normalized_list.append(norm)
    deduped = deduplicate_normalized_software(normalized_list)

    verified_latest_map = _build_verified_latest_version_map(db)

    # Replace snapshot-derived items for this asset + demo flag cleanly
    db.query(InstalledSoftwareItem).filter(
        InstalledSoftwareItem.organization_id == org.id,
        InstalledSoftwareItem.asset_id == asset.id,
        InstalledSoftwareItem.is_demo == is_demo,
    ).delete(synchronize_session=False)

    created_items: list[InstalledSoftwareItem] = []
    for sw in deduped:
        latest_ver: Optional[str] = None
        latest_src: Optional[str] = None
        latest_dt: Optional[datetime] = None
        if sw.cpe_vendor and sw.cpe_product:
            hit = verified_latest_map.get((sw.cpe_vendor.lower(), sw.cpe_product.lower()))
            if hit:
                latest_ver, latest_src, latest_dt = hit
        out_status, out_reason = evaluate_outdated_status(sw, latest_ver, latest_src)
        item = InstalledSoftwareItem(
            organization_id=org.id,
            asset_id=asset.id,
            sensor_id=snap.sensor_id,
            snapshot_id=snap.id,
            raw_name=sw.raw_name[:255],
            raw_publisher=(sw.raw_publisher[:255] if sw.raw_publisher else None),
            raw_version=(sw.raw_version[:128] if sw.raw_version else None),
            normalized_vendor=(sw.normalized_vendor[:128] if sw.normalized_vendor else None),
            normalized_product=sw.normalized_product[:128],
            normalized_version=(sw.normalized_version[:128] if sw.normalized_version else None),
            product_key=sw.product_key[:160],
            cpe_vendor=sw.cpe_vendor,
            cpe_product=sw.cpe_product,
            ecosystem=sw.ecosystem,
            is_browser_webapp_shim=sw.is_browser_webapp_shim,
            install_date=sw.install_date,
            outdated_status=out_status,
            outdated_reason=out_reason,
            latest_known_version=latest_ver,
            latest_source=latest_src,
            latest_source_date=latest_dt,
            is_demo=is_demo,
            collected_at=snap.collected_at or datetime.utcnow(),
        )
        db.add(item)
        created_items.append(item)

    db.flush()
    return created_items, listening_ports


def _extract_lan_port_observations_for_asset(
    db: Session, org: Organization, asset: Asset, is_demo: bool
) -> list[dict[str, Any]]:
    """Gather observed open LAN ports + provenance from M04 NetworkDevice matching asset IP/MAC/hostname."""
    devices = (
        db.query(NetworkDevice)
        .filter(
            NetworkDevice.organization_id == org.id,
            NetworkDevice.is_demo == is_demo,
        )
        .all()
    )
    asset_ips = set()
    raw_ips = _safe_json_loads(asset.private_ips, None)
    if isinstance(raw_ips, list):
        asset_ips.update(str(ip).strip() for ip in raw_ips if ip)
    elif isinstance(asset.private_ips, str):
        asset_ips.update(p.strip() for p in asset.private_ips.split(",") if p.strip())
    if asset.public_ip:
        asset_ips.add(asset.public_ip.strip())

    asset_macs = set()
    raw_macs = _safe_json_loads(asset.mac_addresses, None)
    if isinstance(raw_macs, list):
        asset_macs.update(str(m).strip().lower() for m in raw_macs if m)
    elif isinstance(asset.mac_addresses, str):
        asset_macs.update(m.strip().lower() for m in asset.mac_addresses.split(",") if m.strip())

    sensor_ids_on_asset = {
        s.id
        for s in db.query(Sensor)
        .filter(
            Sensor.organization_id == org.id,
            Sensor.asset_id == asset.id,
            Sensor.is_demo == is_demo,
        )
        .all()
    }
    asset_sensor_ran_lan_scan = False
    if sensor_ids_on_asset:
        asset_sensor_ran_lan_scan = (
            db.query(NetworkScanRun)
            .filter(
                NetworkScanRun.organization_id == org.id,
                NetworkScanRun.sensor_id.in_(sensor_ids_on_asset),
                NetworkScanRun.status == "COMPLETED",
                NetworkScanRun.is_demo == is_demo,
            )
            .first()
            is not None
        )

    observations: list[dict[str, Any]] = []
    for dev in devices:
        ip_match = bool(dev.ip_address and dev.ip_address in asset_ips)
        mac_match = bool(dev.mac_address and dev.mac_address.lower() in asset_macs)
        host_match = bool(asset.hostname and dev.hostname and dev.hostname.lower() == asset.hostname.lower())
        if not (ip_match or mac_match or host_match):
            continue
        raw_ports = _safe_json_loads(dev.open_ports_json, [])
        dev_ports: list[int] = []
        if isinstance(raw_ports, list):
            for p in raw_ports:
                if isinstance(p, dict) and p.get("port") is not None:
                    try:
                        dev_ports.append(int(p["port"]))
                    except (TypeError, ValueError):
                        pass
                elif isinstance(p, int):
                    dev_ports.append(p)
        if not dev_ports:
            continue
        self_scan_suspected = bool(
            ip_match and (dev.mac_address is None or asset_sensor_ran_lan_scan)
        )
        observations.append({
            "device_id": dev.id,
            "ip_address": dev.ip_address,
            "mac_address": dev.mac_address,
            "hostname": dev.hostname,
            "last_seen": dev.last_seen.isoformat() if dev.last_seen else None,
            "ports": sorted(set(dev_ports)),
            "self_scan_suspected": self_scan_suspected,
        })
    return observations


def _extract_lan_open_ports_for_asset(db: Session, org: Organization, asset: Asset, is_demo: bool) -> list[int]:
    """Gather observed open LAN ports from M04 NetworkDevice matching asset IP/MAC/hostname."""
    ports: set[int] = set()
    for obs in _extract_lan_port_observations_for_asset(db, org, asset, is_demo):
        ports.update(obs["ports"])
    return sorted(ports)


def _sync_linked_platform_finding(
    db: Session,
    *,
    org: Organization,
    asset: Asset,
    vuln_finding: VulnerabilityFinding,
    is_demo: bool,
) -> None:
    """Keep shared M02/M04 Finding table synchronized for CONFIRMED/PROBABLE findings so Asset risk score stays accurate."""
    if vuln_finding.match_classification not in {"CONFIRMED", "PROBABLE"} and vuln_finding.finding_type != "SERVICE_EXPOSURE_CONFIG":
        return

    fp = f"m05:{asset.id}:{vuln_finding.vuln_key}:{vuln_finding.component_key}"
    existing = (
        db.query(Finding)
        .filter(
            Finding.organization_id == org.id,
            Finding.asset_id == asset.id,
            Finding.finding_fingerprint == fp,
            Finding.is_demo == is_demo,
        )
        .first()
    )

    should_be_open = (
        (not vuln_finding.is_fixed)
        and (vuln_finding.remediation_status in {"Open", "In Progress"})
        and (vuln_finding.match_classification in {"CONFIRMED", "PROBABLE"})
    )
    target_status = "open" if should_be_open else "resolved"

    if existing is None:
        if not should_be_open:
            return
        new_f = Finding(
            organization_id=org.id,
            asset_id=asset.id,
            category="vulnerability",
            source_check="M05_VULN_ENGINE",
            finding_fingerprint=fp[:255],
            title=vuln_finding.title[:255],
            severity=vuln_finding.severity,
            status=target_status,
            evidence=vuln_finding.description[:2000],
            recommendation=f"Priority {vuln_finding.priority_rank} ({vuln_finding.data_source}). See Vulnerabilities page for advisory steps.",
            is_demo=is_demo,
            first_seen_at=vuln_finding.first_seen_at,
            detected_at=vuln_finding.last_seen_at,
        )
        db.add(new_f)
        db.flush()
        vuln_finding.linked_finding_id = new_f.id
    else:
        existing.severity = vuln_finding.severity
        existing.title = vuln_finding.title[:255]
        existing.status = target_status
        existing.detected_at = vuln_finding.last_seen_at
        existing.resolved_at = None if should_be_open else datetime.utcnow()
        vuln_finding.linked_finding_id = existing.id


def _upsert_vuln_finding_candidate(
    db: Session,
    *,
    org: Organization,
    asset: Asset,
    scan_run: VulnerabilityScanRun,
    candidate: dict[str, Any],
    is_demo: bool,
) -> tuple[VulnerabilityFinding, str]:
    """Upsert a single finding without duplicating across rescans, returning (finding, transition_event)."""
    now = datetime.utcnow()
    existing = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.organization_id == org.id,
            VulnerabilityFinding.asset_id == asset.id,
            VulnerabilityFinding.vuln_key == candidate["vuln_key"],
            VulnerabilityFinding.component_key == candidate["component_key"],
            VulnerabilityFinding.is_demo == is_demo,
        )
        .first()
    )

    if existing is None:
        vf = VulnerabilityFinding(
            organization_id=org.id,
            asset_id=asset.id,
            scan_run_id=scan_run.id,
            vuln_key=candidate["vuln_key"],
            component_key=candidate["component_key"],
            cve_id=candidate.get("cve_id"),
            finding_type=candidate["finding_type"],
            title=candidate["title"][:255],
            description=candidate["description"],
            cvss_score=candidate.get("cvss_score"),
            severity=candidate["severity"],
            is_kev=bool(candidate.get("is_kev", False)),
            affected_product=candidate["affected_product"][:160],
            affected_vendor=candidate.get("affected_vendor"),
            installed_version=candidate.get("installed_version"),
            affected_version_range=candidate.get("affected_version_range"),
            fixed_version=candidate.get("fixed_version"),
            match_confidence=candidate["match_confidence"],
            match_classification=candidate["match_classification"],
            exposure_level=candidate["exposure_level"],
            priority_score=candidate["priority_score"],
            priority_rank=candidate["priority_rank"],
            data_source=candidate["data_source"][:100],
            source_retrieved_at=candidate.get("source_retrieved_at"),
            evidence_json=json.dumps(candidate.get("evidence") or {}),
            remediation_steps_json=json.dumps(candidate.get("remediation_steps") or []),
            advisory_urls_json=json.dumps(candidate.get("advisory_urls") or []),
            remediation_status=candidate.get("remediation_status") or "Open",
            remediation_notes=candidate.get("remediation_notes"),
            is_fixed=False,
            persisting_scans_count=1,
            first_seen_at=now,
            last_seen_at=now,
            is_demo=is_demo,
        )
        db.add(vf)
        db.flush()
        db.add(
            VulnerabilityFindingHistory(
                organization_id=org.id,
                vuln_finding_id=vf.id,
                scan_run_id=scan_run.id,
                event_type="NEW",
                details_json=json.dumps({"priority_rank": vf.priority_rank, "severity": vf.severity}),
                recorded_at=now,
                is_demo=is_demo,
            )
        )
        _sync_linked_platform_finding(db, org=org, asset=asset, vuln_finding=vf, is_demo=is_demo)
        _trigger_vuln_detection_bridge(db, org=org, asset=asset, vuln_finding=vf, event="NEW", is_demo=is_demo)
        return vf, "NEW"

    was_fixed = bool(existing.is_fixed)
    existing.scan_run_id = scan_run.id
    existing.title = candidate["title"][:255]
    existing.description = candidate["description"]
    existing.cvss_score = candidate.get("cvss_score")
    existing.severity = candidate["severity"]
    existing.is_kev = bool(candidate.get("is_kev", False))
    existing.installed_version = candidate.get("installed_version")
    existing.affected_version_range = candidate.get("affected_version_range")
    existing.fixed_version = candidate.get("fixed_version")
    existing.match_confidence = candidate["match_confidence"]
    existing.match_classification = candidate["match_classification"]
    existing.exposure_level = candidate["exposure_level"]
    existing.priority_score = candidate["priority_score"]
    existing.priority_rank = candidate["priority_rank"]
    existing.data_source = candidate["data_source"][:100]
    existing.source_retrieved_at = candidate.get("source_retrieved_at")
    existing.evidence_json = json.dumps(candidate.get("evidence") or {})
    existing.remediation_steps_json = json.dumps(candidate.get("remediation_steps") or [])
    existing.advisory_urls_json = json.dumps(candidate.get("advisory_urls") or [])
    existing.last_seen_at = now

    if was_fixed:
        existing.is_fixed = False
        existing.fixed_at = None
        if existing.remediation_status == "Fixed":
            existing.remediation_status = "Open"
        existing.persisting_scans_count = (existing.persisting_scans_count or 0) + 1
        event = "REOPENED"
    elif candidate.get("remediation_status") == "False Positive" and existing.remediation_status in {"Open", "In Progress"}:
        existing.remediation_status = "False Positive"
        if candidate.get("remediation_notes"):
            existing.remediation_notes = candidate["remediation_notes"]
        existing.persisting_scans_count = (existing.persisting_scans_count or 0) + 1
        event = "RECLASSIFIED"
    else:
        existing.persisting_scans_count = (existing.persisting_scans_count or 0) + 1
        event = "PERSISTING"

    db.add(
        VulnerabilityFindingHistory(
            organization_id=org.id,
            vuln_finding_id=existing.id,
            scan_run_id=scan_run.id,
            event_type=event,
            details_json=json.dumps({"priority_rank": existing.priority_rank, "persisting_scans_count": existing.persisting_scans_count}),
            recorded_at=now,
            is_demo=is_demo,
        )
    )
    _sync_linked_platform_finding(db, org=org, asset=asset, vuln_finding=existing, is_demo=is_demo)
    _trigger_vuln_detection_bridge(db, org=org, asset=asset, vuln_finding=existing, event=event, is_demo=is_demo)
    return existing, event


def _trigger_vuln_detection_bridge(
    db: Session,
    *,
    org: Organization,
    asset: Asset,
    vuln_finding: VulnerabilityFinding,
    event: str,
    is_demo: bool,
) -> None:
    """
    SEC-04: Bridge newly confirmed or reopened Critical/KEV VulnerabilityFindings into M07/M09/M10
    without promoting candidates/false positives or duplicating alerts on persisting scans.
    """
    if event not in ("NEW", "REOPENED"):
        return
    if vuln_finding.match_classification != "CONFIRMED":
        return
    if vuln_finding.remediation_status in ("False Positive", "Fixed", "Accepted Risk"):
        return
    if vuln_finding.severity != "Critical" and not vuln_finding.is_kev:
        return

    from backend.app.core.detection_engine import create_or_link_incident, emit_vulnerability_detection_bridge

    det = emit_vulnerability_detection_bridge(
        db,
        organization_id=org.id,
        is_demo=is_demo,
        asset_id=asset.id,
        cve_id=vuln_finding.cve_id or vuln_finding.vuln_key,
        severity="Critical" if vuln_finding.is_kev or vuln_finding.severity == "Critical" else vuln_finding.severity,
        title=f"{'KEV ' if vuln_finding.is_kev else ''}Critical Vulnerability: {vuln_finding.cve_id or vuln_finding.vuln_key} on {asset.hostname}",
        description=vuln_finding.description,
        is_kev=bool(vuln_finding.is_kev),
    )
    if det and det.severity in ("High", "Critical"):
        create_or_link_incident(db, det)


def _evaluate_smb_lan_exposure(
    *,
    snap: Optional[HostPostureSnapshot],
    listening_ports: list[dict[str, Any]],
    smb_observations: list[dict[str, Any]],
    now: datetime,
) -> dict[str, Any]:
    """
    Correlate M04 TCP 445 observations with M02 host posture (listening sockets & firewall profiles)
    so self-scan loopback probes or firewall-blocked services are never misclassified as CONFIRMED LAN_EXPOSED.
    """
    self_scan_suspected = any(bool(obs.get("self_scan_suspected")) for obs in smb_observations)

    if snap is None:
        if self_scan_suspected:
            return {
                "match_classification": "INSUFFICIENT_EVIDENCE",
                "match_confidence": 30,
                "exposure_level": "LOCAL_ONLY",
                "severity": "Low",
                "remediation_status": "Open",
                "remediation_notes": None,
                "reason": "M04 observed TCP 445 on the sensor host's own IP without M02 host posture; cannot confirm external LAN reachability.",
                "m02_snapshot_id": None,
                "m02_collected_at": None,
                "m02_stale": True,
                "m02_smb_445_listeners": [],
                "m02_firewall_status": None,
                "m02_firewall_inbound_blocked": None,
            }
        return {
            "match_classification": "CONFIRMED",
            "match_confidence": 90,
            "exposure_level": "LAN_EXPOSED",
            "severity": "Medium",
            "remediation_status": "Open",
            "remediation_notes": None,
            "reason": "M04 peer network scan confirmed TCP 445 reachable on another LAN device (no contradicting M02 posture).",
            "m02_snapshot_id": None,
            "m02_collected_at": None,
            "m02_stale": False,
            "m02_smb_445_listeners": [],
            "m02_firewall_status": None,
            "m02_firewall_inbound_blocked": None,
        }

    snap_age_hours = (
        (now - snap.collected_at).total_seconds() / 3600.0
        if snap.collected_at
        else 999.0
    )
    is_stale = snap_age_hours > 24.0

    non_loopback_445: list[str] = []
    loopback_445: list[str] = []
    for sock in listening_ports:
        try:
            port_num = int(sock.get("port") or sock.get("local_port") or 0)
        except (TypeError, ValueError):
            continue
        if port_num != 445:
            continue
        addr = str(sock.get("ip") or sock.get("address") or sock.get("local_address") or "").strip()
        if addr in {"127.0.0.1", "::1", "localhost"}:
            loopback_445.append(addr)
        else:
            non_loopback_445.append(addr or "unknown")

    fw_data = _safe_json_loads(snap.firewall_profiles_json, {})
    fw_status = fw_data.get("status") if isinstance(fw_data, dict) else None
    profiles = fw_data.get("profiles") if isinstance(fw_data, dict) else None
    has_fw_evidence = isinstance(fw_data, dict) and (bool(profiles) or bool(fw_status))
    has_port_evidence = snap.listening_ports_json is not None

    if is_stale or (not has_fw_evidence and not has_port_evidence):
        return {
            "match_classification": "INSUFFICIENT_EVIDENCE",
            "match_confidence": 40,
            "exposure_level": "LOCAL_ONLY" if self_scan_suspected else "HOST_EXTERNAL",
            "severity": "Low",
            "remediation_status": "Open",
            "remediation_notes": None,
            "reason": "M02 host posture evidence is missing or stale (>24h); cannot confirm whether TCP 445 is remotely exposed.",
            "m02_snapshot_id": snap.id,
            "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "m02_stale": True,
            "m02_smb_445_listeners": non_loopback_445 + loopback_445,
            "m02_firewall_status": fw_status,
            "m02_firewall_inbound_blocked": None,
        }

    fw_all_enabled = (fw_status == "All Enabled") or (
        isinstance(profiles, list) and len(profiles) > 0 and all(p.get("enabled") is True for p in profiles)
    )
    fw_inbound_allow = isinstance(profiles, list) and any(
        str(p.get("default_inbound") or "").strip().lower() == "allow" for p in profiles
    )
    fw_inbound_blocked = bool(fw_all_enabled and not fw_inbound_allow)

    if non_loopback_445 and not fw_inbound_blocked:
        return {
            "match_classification": "CONFIRMED",
            "match_confidence": 90,
            "exposure_level": "LAN_EXPOSED",
            "severity": "Medium",
            "remediation_status": "Open",
            "remediation_notes": None,
            "reason": "M02 posture confirms non-loopback TCP 445 listener with inbound firewall allowance or disabled firewall, corroborated by M04.",
            "m02_snapshot_id": snap.id,
            "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "m02_stale": False,
            "m02_smb_445_listeners": non_loopback_445,
            "m02_firewall_status": fw_status,
            "m02_firewall_inbound_blocked": False,
        }

    if non_loopback_445 and fw_inbound_blocked:
        if self_scan_suspected:
            return {
                "match_classification": "POSSIBLE_FALSE_POSITIVE",
                "match_confidence": 25,
                "exposure_level": "LOCAL_ONLY",
                "severity": "Low",
                "remediation_status": "False Positive",
                "remediation_notes": "Reclassified: M04 TCP 445 probe was a same-host self-connect bypassing Windows Firewall inbound Block.",
                "reason": "M04 probe was a same-host self-connect; M02 confirms all firewall profiles are enabled with inbound default-block.",
                "m02_snapshot_id": snap.id,
                "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
                "m02_stale": False,
                "m02_smb_445_listeners": non_loopback_445,
                "m02_firewall_status": fw_status,
                "m02_firewall_inbound_blocked": True,
            }
        return {
            "match_classification": "PROBABLE",
            "match_confidence": 70,
            "exposure_level": "LAN_EXPOSED",
            "severity": "Medium",
            "remediation_status": "Open",
            "remediation_notes": None,
            "reason": "Peer M04 scan reached TCP 445 despite default-block firewall (likely an explicit SMB inbound allow rule).",
            "m02_snapshot_id": snap.id,
            "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "m02_stale": False,
            "m02_smb_445_listeners": non_loopback_445,
            "m02_firewall_status": fw_status,
            "m02_firewall_inbound_blocked": True,
        }

    # No non-loopback 445 listener in M02 (no_listen_445 or loopback_only_445)
    if self_scan_suspected or fw_inbound_blocked:
        return {
            "match_classification": "POSSIBLE_FALSE_POSITIVE",
            "match_confidence": 20,
            "exposure_level": "LOCAL_ONLY",
            "severity": "Low",
            "remediation_status": "False Positive",
            "remediation_notes": "Reclassified: M02 posture shows no non-loopback TCP 445 listener and firewall enabled; M04 observation was local/self-connect.",
            "reason": "M02 posture shows no non-loopback TCP 445 listener and firewall enabled; M04 TCP 445 observation is local/self-connect only.",
            "m02_snapshot_id": snap.id,
            "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
            "m02_stale": False,
            "m02_smb_445_listeners": loopback_445,
            "m02_firewall_status": fw_status,
            "m02_firewall_inbound_blocked": fw_inbound_blocked,
        }

    return {
        "match_classification": "INSUFFICIENT_EVIDENCE",
        "match_confidence": 35,
        "exposure_level": "HOST_EXTERNAL",
        "severity": "Low",
        "remediation_status": "Open",
        "remediation_notes": None,
        "reason": "Contradictory evidence: M04 observed TCP 445 open, but M02 host posture shows no non-loopback TCP 445 listener.",
        "m02_snapshot_id": snap.id,
        "m02_collected_at": snap.collected_at.isoformat() if snap.collected_at else None,
        "m02_stale": False,
        "m02_smb_445_listeners": loopback_445,
        "m02_firewall_status": fw_status,
        "m02_firewall_inbound_blocked": fw_inbound_blocked,
    }


def _collect_config_and_exposure_candidates(
    db: Session,
    *,
    org: Organization,
    asset: Asset,
    listening_ports: list[dict[str, Any]],
    lan_open_ports: list[int],
    is_demo: bool,
) -> list[dict[str, Any]]:
    """Generate M02/M04 insecure configuration and exposure findings (never promoting ports alone to Critical)."""
    candidates: list[dict[str, Any]] = []
    snap = (
        db.query(HostPostureSnapshot)
        .filter(
            HostPostureSnapshot.organization_id == org.id,
            HostPostureSnapshot.asset_id == asset.id,
            HostPostureSnapshot.is_demo == is_demo,
        )
        .order_by(HostPostureSnapshot.collected_at.desc())
        .first()
    )
    now = datetime.utcnow()

    if snap:
        smb_data = _safe_json_loads(snap.smb1_status_json, {})
        smb_enabled = False
        if isinstance(smb_data, dict):
            smb_enabled = bool(smb_data.get("enabled") or str(smb_data.get("status", "")).lower() in {"enabled", "on", "true", "vulnerable"})
        elif isinstance(smb_data, str):
            smb_enabled = smb_data.lower() in {"enabled", "on", "true", "vulnerable"}

        if smb_enabled:
            remed = build_config_remediation_steps("CONFIG-SMBV1-ENABLED")
            prio = compute_priority(
                is_kev=False, cvss_score=7.5, severity="High",
                exposure_level="LAN_EXPOSED" if 445 in lan_open_ports else "HOST_EXTERNAL",
                match_classification="CONFIRMED", has_remediation=True,
            )
            candidates.append({
                "vuln_key": "CONFIG-SMBV1-ENABLED",
                "component_key": "config:smb",
                "cve_id": None,
                "finding_type": "SERVICE_EXPOSURE_CONFIG",
                "title": "Legacy SMBv1 protocol enabled on host",
                "description": "M02 host posture snapshot observed SMBv1 enabled, increasing lateral movement and ransomware exposure.",
                "cvss_score": None,
                "severity": "High",
                "is_kev": False,
                "affected_product": "Windows SMBv1",
                "affected_vendor": "Microsoft",
                "installed_version": None,
                "affected_version_range": "SMBv1 Enabled",
                "fixed_version": "Disabled",
                "match_confidence": 95,
                "match_classification": "CONFIRMED",
                "exposure_level": prio.exposure_level,
                "priority_score": prio.priority_score,
                "priority_rank": prio.priority_rank,
                "data_source": "M02 Host Posture",
                "source_retrieved_at": snap.collected_at,
                "evidence": {"smb1_status": smb_data, "snapshot_id": snap.id},
                "remediation_steps": remed,
                "advisory_urls": [s["advisory_url"] for s in remed if s.get("advisory_url")],
            })

        fw_data = _safe_json_loads(snap.firewall_profiles_json, {})
        fw_disabled = False
        if isinstance(fw_data, dict):
            vals = [str(v).lower() for v in fw_data.values()]
            fw_disabled = any(v in {"disabled", "off", "false", "inactive"} for v in vals)
        elif isinstance(fw_data, list):
            fw_disabled = any(
                isinstance(p, dict) and (p.get("enabled") is False or str(p.get("status", "")).lower() in {"disabled", "off"})
                for p in fw_data
            )
        if fw_disabled:
            remed = build_config_remediation_steps("CONFIG-FIREWALL-DISABLED")
            prio = compute_priority(
                is_kev=False, cvss_score=6.8, severity="Medium",
                exposure_level="HOST_EXTERNAL", match_classification="CONFIRMED", has_remediation=True,
            )
            candidates.append({
                "vuln_key": "CONFIG-FIREWALL-DISABLED",
                "component_key": "config:firewall",
                "cve_id": None,
                "finding_type": "SERVICE_EXPOSURE_CONFIG",
                "title": "Host firewall disabled",
                "description": f"M02 host posture snapshot observed disabled firewall profile: {fw_data}.",
                "cvss_score": None,
                "severity": "Medium",
                "is_kev": False,
                "affected_product": "Windows Defender Firewall",
                "affected_vendor": "Microsoft",
                "installed_version": None,
                "affected_version_range": "Disabled",
                "fixed_version": "Enabled",
                "match_confidence": 95,
                "match_classification": "CONFIRMED",
                "exposure_level": "HOST_EXTERNAL",
                "priority_score": prio.priority_score,
                "priority_rank": prio.priority_rank,
                "data_source": "M02 Host Posture",
                "source_retrieved_at": snap.collected_at,
                "evidence": {"firewall_profiles": fw_data, "snapshot_id": snap.id},
                "remediation_steps": remed,
                "advisory_urls": [s["advisory_url"] for s in remed if s.get("advisory_url")],
            })

        rdp_data = _safe_json_loads(snap.rdp_status_json, {})
        rdp_no_nla = False
        if isinstance(rdp_data, dict):
            rdp_val = str(rdp_data.get("status") or "").lower()
            nla = rdp_data.get("nla_enabled")
            rdp_no_nla = (rdp_data.get("enabled") is True and nla is False) or ("no nla" in rdp_val or "without nla" in rdp_val or rdp_val == "enabled_no_nla")
        if rdp_no_nla:
            remed = build_config_remediation_steps("CONFIG-RDP-NO-NLA")
            prio = compute_priority(
                is_kev=False, cvss_score=7.2, severity="High",
                exposure_level="LAN_EXPOSED" if 3389 in lan_open_ports else "HOST_EXTERNAL",
                match_classification="CONFIRMED", has_remediation=True,
            )
            candidates.append({
                "vuln_key": "CONFIG-RDP-NO-NLA",
                "component_key": "config:rdp",
                "cve_id": None,
                "finding_type": "SERVICE_EXPOSURE_CONFIG",
                "title": "Remote Desktop enabled without Network Level Authentication (NLA)",
                "description": f"M02 host posture snapshot observed RDP without NLA: {rdp_data}.",
                "cvss_score": None,
                "severity": "High",
                "is_kev": False,
                "affected_product": "Remote Desktop Services",
                "affected_vendor": "Microsoft",
                "installed_version": None,
                "affected_version_range": "NLA Disabled",
                "fixed_version": "NLA Enabled",
                "match_confidence": 90,
                "match_classification": "CONFIRMED",
                "exposure_level": prio.exposure_level,
                "priority_score": prio.priority_score,
                "priority_rank": prio.priority_rank,
                "data_source": "M02 Host Posture",
                "source_retrieved_at": snap.collected_at,
                "evidence": {"rdp_status": rdp_data, "snapshot_id": snap.id},
                "remediation_steps": remed,
                "advisory_urls": [s["advisory_url"] for s in remed if s.get("advisory_url")],
            })

    # M04 LAN-exposed insecure ports (never promoted to Critical solely due to open port)
    if 445 in lan_open_ports:
        lan_obs = _extract_lan_port_observations_for_asset(db, org, asset, is_demo=is_demo)
        smb_obs = [obs for obs in lan_obs if 445 in obs["ports"]]
        smb_eval = _evaluate_smb_lan_exposure(
            snap=snap,
            listening_ports=listening_ports,
            smb_observations=smb_obs,
            now=now,
        )
        remed = build_config_remediation_steps("CONFIG-SMB-LAN-EXPOSED")
        prio = compute_priority(
            is_kev=False,
            cvss_score=None,
            severity=smb_eval["severity"],
            exposure_level=smb_eval["exposure_level"],
            match_classification=smb_eval["match_classification"],
            has_remediation=True,
        )
        candidates.append({
            "vuln_key": "CONFIG-SMB-LAN-EXPOSED",
            "component_key": "config:smb_445",
            "cve_id": None,
            "finding_type": "SERVICE_EXPOSURE_CONFIG",
            "title": "SMB service (TCP 445) exposed on local network",
            "description": smb_eval["reason"],
            "cvss_score": None,
            "severity": smb_eval["severity"],
            "is_kev": False,
            "affected_product": "SMB Service (TCP 445)",
            "affected_vendor": "Network Service",
            "installed_version": None,
            "affected_version_range": "Port 445 Open",
            "fixed_version": None,
            "match_confidence": smb_eval["match_confidence"],
            "match_classification": smb_eval["match_classification"],
            "exposure_level": smb_eval["exposure_level"],
            "priority_score": prio.priority_score,
            "priority_rank": prio.priority_rank,
            "data_source": "M04 Network Scanner + M02 Host Posture" if snap else "M04 Network Scanner",
            "source_retrieved_at": snap.collected_at if snap else now,
            "remediation_status": smb_eval["remediation_status"],
            "remediation_notes": smb_eval["remediation_notes"],
            "evidence": {
                "lan_open_port": 445,
                "host_listening_ports": len(listening_ports),
                "m04_devices": smb_obs,
                "m02_snapshot_id": smb_eval["m02_snapshot_id"],
                "m02_collected_at": smb_eval["m02_collected_at"],
                "m02_stale": smb_eval["m02_stale"],
                "m02_smb_445_listeners": smb_eval["m02_smb_445_listeners"],
                "m02_firewall_status": smb_eval["m02_firewall_status"],
                "m02_firewall_inbound_blocked": smb_eval["m02_firewall_inbound_blocked"],
                "classification_reason": smb_eval["reason"],
            },
            "remediation_steps": remed,
            "advisory_urls": [],
        })

    if 23 in lan_open_ports:
        remed = build_config_remediation_steps("CONFIG-TELNET-EXPOSED")
        prio = compute_priority(
            is_kev=False, cvss_score=None, severity="High",
            exposure_level="LAN_EXPOSED", match_classification="CONFIRMED", has_remediation=True,
        )
        candidates.append({
            "vuln_key": "CONFIG-TELNET-EXPOSED",
            "component_key": "config:telnet_23",
            "cve_id": None,
            "finding_type": "SERVICE_EXPOSURE_CONFIG",
            "title": "Unencrypted Telnet service (TCP 23) exposed on local network",
            "description": "M04 network discovery observed cleartext Telnet port 23 open on the LAN.",
            "cvss_score": None,
            "severity": "High",
            "is_kev": False,
            "affected_product": "Telnet (TCP 23)",
            "affected_vendor": "Network Service",
            "installed_version": None,
            "affected_version_range": "Port 23 Open",
            "fixed_version": None,
            "match_confidence": 90,
            "match_classification": "CONFIRMED",
            "exposure_level": "LAN_EXPOSED",
            "priority_score": prio.priority_score,
            "priority_rank": prio.priority_rank,
            "data_source": "M04 Network Scanner",
            "source_retrieved_at": now,
            "evidence": {"lan_open_port": 23},
            "remediation_steps": remed,
            "advisory_urls": [],
        })

    return candidates


def run_vulnerability_scan(
    db: Session,
    *,
    org: Organization,
    asset_id: Optional[str] = None,
    user: Optional[User] = None,
    scan_mode: str = "ONLINE_AND_CACHE",
    refresh_sources: bool = True,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> VulnerabilityScanRun:
    """Execute a Phase 4 M05 vulnerability assessment across one asset or all active org assets."""
    if scan_mode not in {"ONLINE_AND_CACHE", "OFFLINE_CACHE_ONLY"}:
        raise ValueError(f"Unsupported scan_mode: {scan_mode}")

    is_demo = bool(org.demo_mode_enabled)
    now = datetime.utcnow()

    asset_query = db.query(Asset).filter(
        Asset.organization_id == org.id,
        Asset.is_demo == is_demo,
    )
    if asset_id:
        asset_query = asset_query.filter(Asset.id == asset_id)
    assets = asset_query.all()
    if asset_id and not assets:
        raise ValueError("Target asset not found in active organization scope.")

    scan_run = VulnerabilityScanRun(
        organization_id=org.id,
        asset_id=asset_id,
        requested_by_user_id=user.id if user else None,
        status="RUNNING",
        scan_mode=scan_mode,
        started_at=now,
        is_demo=is_demo,
    )
    db.add(scan_run)
    db.flush()

    try:
        # 1. Sync installed software from real M02 snapshots first
        asset_software_map: dict[str, tuple[Asset, list[InstalledSoftwareItem], list[dict[str, Any]], list[int]]] = {}
        nvd_targets: list[tuple[str, str]] = []
        osv_packages: list[dict[str, str]] = []
        seen_nvd: set[tuple[str, str]] = set()
        seen_osv: set[tuple[str, str, str]] = set()

        total_sw = 0
        total_svc = 0
        mapped_count = 0
        browser_shims_count = 0
        unmapped_items: list[dict[str, Any]] = []
        unsupported_missing_version: list[dict[str, Any]] = []
        skipped_products: list[dict[str, Any]] = []

        for asset in assets:
            if cancel_check and cancel_check():
                scan_run.status = "CANCELLED"
                scan_run.completed_at = datetime.utcnow()
                db.commit()
                return scan_run

            items, listening_ports = sync_asset_installed_software(db, org=org, asset=asset, is_demo=is_demo)
            lan_ports = _extract_lan_open_ports_for_asset(db, org, asset, is_demo=is_demo)
            asset_software_map[asset.id] = (asset, items, listening_ports, lan_ports)
            total_sw += len(items)
            total_svc += len(listening_ports) + len(lan_ports)

            for item in items:
                if item.is_browser_webapp_shim:
                    browser_shims_count += 1
                    skipped_products.append({
                        "product": item.normalized_product,
                        "version": item.normalized_version,
                        "reason": "browser_pwa_shim_excluded",
                    })
                    continue
                has_cpe = bool(item.cpe_vendor and item.cpe_product)
                has_eco = bool(item.ecosystem)
                if has_cpe or has_eco:
                    mapped_count += 1
                    if not item.normalized_version:
                        unsupported_missing_version.append({
                            "product": item.normalized_product,
                            "reason": "missing_installed_version",
                        })
                        skipped_products.append({
                            "product": item.normalized_product,
                            "version": None,
                            "reason": "missing_installed_version",
                        })
                else:
                    unmapped_items.append({
                        "product": item.normalized_product,
                        "version": item.normalized_version,
                        "reason": "no_authoritative_cpe_or_ecosystem",
                    })
                    skipped_products.append({
                        "product": item.normalized_product,
                        "version": item.normalized_version,
                        "reason": "no_authoritative_cpe_or_ecosystem",
                    })

                if has_cpe and (item.cpe_vendor, item.cpe_product) not in seen_nvd:
                    seen_nvd.add((item.cpe_vendor, item.cpe_product))
                    nvd_targets.append((item.cpe_vendor, item.cpe_product))
                if has_eco and item.normalized_version:
                    osv_key = (item.ecosystem, item.cpe_product or item.normalized_product, item.normalized_version)
                    if osv_key not in seen_osv:
                        seen_osv.add(osv_key)
                        osv_packages.append({
                            "ecosystem": item.ecosystem,
                            "name": item.cpe_product or item.normalized_product,
                            "version": item.normalized_version,
                        })

        # 2. Optional online refresh (ONLY anonymized product/version queries, NEVER hostnames/IPs)
        sources_checked: list[str] = ["LOCAL_CACHE"]
        sync_res: dict[str, Any] = {}
        if scan_mode == "ONLINE_AND_CACHE" and refresh_sources:
            sync_res = sync_vulnerability_sources(
                db,
                org_id=org.id,
                sync_kev=True,
                nvd_targets=nvd_targets,
                osv_packages=osv_packages,
                force_refresh=False,
            )
            sources_checked = list(sync_res.get("synced", {}).keys()) or ["CISA_KEV", "OSV", "NVD"]

        # 3. Assess cache staleness
        src_summary = get_source_status_summary(db)
        used_stale = bool(src_summary.get("any_stale", False))
        max_age = src_summary.get("cache_age_seconds") or 0

        # 4. Match cached VulnerabilityRecord rows against normalized software
        cached_records = db.query(VulnerabilityRecord).all()

        new_count = 0
        persisting_count = 0
        reopened_count = 0
        fixed_count = 0
        total_active = 0

        for asset_id_key, (asset, items, listening_ports, lan_ports) in asset_software_map.items():
            if cancel_check and cancel_check():
                scan_run.status = "CANCELLED"
                scan_run.completed_at = datetime.utcnow()
                db.commit()
                return scan_run

            seen_keys_for_asset: set[tuple[str, str]] = set()

            for item in items:
                sw_obj = NormalizedSoftware(
                    raw_name=item.raw_name,
                    raw_publisher=item.raw_publisher,
                    raw_version=item.raw_version,
                    normalized_vendor=item.normalized_vendor,
                    normalized_product=item.normalized_product,
                    normalized_version=item.normalized_version,
                    product_key=item.product_key,
                    cpe_vendor=item.cpe_vendor,
                    cpe_product=item.cpe_product,
                    ecosystem=item.ecosystem,
                    is_browser_webapp_shim=item.is_browser_webapp_shim,
                    install_date=item.install_date,
                )
                parsed_iv = parse_version_safe(item.normalized_version)
                if parsed_iv is not None and len(parsed_iv.release) >= 2:
                    comp_key = f"{item.product_key}:{parsed_iv.release[0]}.{parsed_iv.release[1]}"
                else:
                    comp_key = item.product_key
                exposure = determine_exposure_level(item.product_key, listening_ports, lan_ports)

                for rec in cached_records:
                    ranges, fixed = parse_record_json_lists(rec.affected_ranges_json, rec.fixed_versions_json)
                    match = evaluate_software_against_record(
                        sw_obj,
                        ranges,
                        fixed,
                        vuln_title=rec.title,
                        vuln_description=rec.description,
                        asset_os_family=asset.os_family,
                    )
                    if not match.matched:
                        continue

                    is_non_actionable = match.classification in {"POSSIBLE_FALSE_POSITIVE", "INSUFFICIENT_EVIDENCE"}
                    advisory_urls = _safe_json_loads(rec.advisory_urls_json, [])
                    if not isinstance(advisory_urls, list):
                        advisory_urls = []
                    fork_notice = (
                        "Poradowski.com Windows port of Redis 5.0.14 (unmaintained upstream fork; "
                        "upstream 6.x/8.x fixes require migrating to Linux/WSL2/Docker Redis)."
                        if (item.product_key == "redis:redis" and item.normalized_vendor and "poradowski" in item.normalized_vendor.lower())
                        else None
                    )
                    remed_steps = (
                        []
                        if is_non_actionable
                        else build_software_remediation_steps(
                            product_name=item.normalized_product,
                            installed_version=item.normalized_version,
                            fixed_version=match.fixed_version,
                            is_kev=bool(rec.is_kev),
                            kev_required_action=rec.kev_required_action,
                            kev_due_date=rec.kev_due_date,
                            advisory_urls=[str(u) for u in advisory_urls],
                            data_source=rec.source_primary,
                            fork_notice=fork_notice,
                        )
                    )
                    prio = compute_priority(
                        is_kev=bool(rec.is_kev),
                        cvss_score=rec.cvss_score,
                        severity=rec.severity,
                        exposure_level=exposure,
                        match_classification=match.classification,
                        has_remediation=bool(match.fixed_version or rec.kev_required_action),
                    )
                    ev_dict = {
                        "raw_name": item.raw_name,
                        "raw_version": item.raw_version,
                        "normalized_product": item.normalized_product,
                        "normalized_version": item.normalized_version,
                        "match_reason": match.reason,
                        "priority_rationale": prio.rationale,
                    }
                    if fork_notice:
                        ev_dict["fork_notice"] = fork_notice
                    candidate = {
                        "vuln_key": rec.vuln_id,
                        "component_key": comp_key,
                        "cve_id": rec.cve_id,
                        "finding_type": "SOFTWARE_CVE",
                        "title": f"{rec.vuln_id}: {item.normalized_product} {item.normalized_version or ''}".strip(),
                        "description": f"{rec.title}. {match.reason}",
                        "cvss_score": rec.cvss_score,
                        "severity": rec.severity,
                        "is_kev": bool(rec.is_kev),
                        "affected_product": item.normalized_product,
                        "affected_vendor": item.normalized_vendor,
                        "installed_version": item.normalized_version,
                        "affected_version_range": match.affected_version_range,
                        "fixed_version": match.fixed_version,
                        "match_confidence": match.confidence,
                        "match_classification": match.classification,
                        "exposure_level": exposure,
                        "priority_score": prio.priority_score,
                        "priority_rank": prio.priority_rank,
                        "data_source": rec.source_primary,
                        "source_retrieved_at": rec.fetched_at,
                        "remediation_status": "False Positive" if is_non_actionable else "Open",
                        "remediation_notes": match.reason if is_non_actionable else None,
                        "evidence": ev_dict,
                        "remediation_steps": remed_steps,
                        "advisory_urls": advisory_urls,
                    }
                    _, evt = _upsert_vuln_finding_candidate(
                        db, org=org, asset=asset, scan_run=scan_run, candidate=candidate, is_demo=is_demo
                    )
                    seen_keys_for_asset.add((rec.vuln_id, comp_key))
                    if not is_non_actionable:
                        total_active += 1
                        if evt == "NEW":
                            new_count += 1
                        elif evt == "REOPENED":
                            reopened_count += 1
                        else:
                            persisting_count += 1

            # 5. M02/M04 insecure config / exposure candidates
            cfg_candidates = _collect_config_and_exposure_candidates(
                db, org=org, asset=asset, listening_ports=listening_ports, lan_open_ports=lan_ports, is_demo=is_demo
            )
            for cand in cfg_candidates:
                _, evt = _upsert_vuln_finding_candidate(
                    db, org=org, asset=asset, scan_run=scan_run, candidate=cand, is_demo=is_demo
                )
                seen_keys_for_asset.add((cand["vuln_key"], cand["component_key"]))
                total_active += 1
                if evt == "NEW":
                    new_count += 1
                elif evt == "REOPENED":
                    reopened_count += 1
                else:
                    persisting_count += 1

            # 6. Mark previously open findings for this asset as FIXED if no longer observed
            prev_open = (
                db.query(VulnerabilityFinding)
                .filter(
                    VulnerabilityFinding.organization_id == org.id,
                    VulnerabilityFinding.asset_id == asset.id,
                    VulnerabilityFinding.is_demo == is_demo,
                    VulnerabilityFinding.is_fixed == False,
                )
                .all()
            )
            for pf in prev_open:
                if (pf.vuln_key, pf.component_key) not in seen_keys_for_asset:
                    pf.is_fixed = True
                    pf.fixed_at = datetime.utcnow()
                    if pf.remediation_status in {"Open", "In Progress"}:
                        pf.remediation_status = "Fixed"
                    fixed_count += 1
                    db.add(
                        VulnerabilityFindingHistory(
                            organization_id=org.id,
                            vuln_finding_id=pf.id,
                            scan_run_id=scan_run.id,
                            event_type="FIXED",
                            details_json=json.dumps({"resolved_in_scan_id": scan_run.id}),
                            recorded_at=datetime.utcnow(),
                            is_demo=is_demo,
                        )
                    )
                    _sync_linked_platform_finding(db, org=org, asset=asset, vuln_finding=pf, is_demo=is_demo)

        nvd_cov = sync_res.get("nvd_coverage") if isinstance(sync_res, dict) else None
        osv_cov = sync_res.get("osv_coverage") if isinstance(sync_res, dict) else None
        feed_errors = list(sync_res.get("errors") or []) if isinstance(sync_res, dict) else []

        limitation_reasons: list[str] = []
        if unmapped_items:
            limitation_reasons.append(f"{len(unmapped_items)} installed software items lack authoritative CPE/ecosystem mappings")
        if unsupported_missing_version:
            limitation_reasons.append(f"{len(unsupported_missing_version)} mapped items are missing installed version strings")
        if feed_errors:
            limitation_reasons.append(f"{len(feed_errors)} feed query error(s) occurred during synchronization")
        if isinstance(nvd_cov, dict):
            if nvd_cov.get("targets_failed", 0) > 0:
                limitation_reasons.append(f"{nvd_cov['targets_failed']} NVD CPE target(s) failed")
            if not nvd_cov.get("pagination_complete_all", True):
                limitation_reasons.append("One or more NVD CPE queries hit bounded pagination limits")

        coverage_report = {
            "total_installed_software": total_sw,
            "mapped_items_count": mapped_count,
            "unmapped_items_count": len(unmapped_items),
            "browser_shims_excluded": browser_shims_count,
            "unsupported_missing_version_count": len(unsupported_missing_version),
            "nvd_targets_queried": [f"{v}:{p}" for v, p in nvd_targets],
            "osv_packages_queried": osv_packages,
            "unmapped_items": unmapped_items[:50],
            "skipped_products": skipped_products[:60],
            "nvd_sync": nvd_cov or {"mode": "OFFLINE_CACHE_ONLY", "targets_queried": 0},
            "osv_sync": osv_cov or {"mode": "OFFLINE_CACHE_ONLY", "packages_queried": 0},
            "feed_errors": feed_errors,
            "cache_age_seconds": max_age,
            "used_stale_cache": used_stale,
            "limitation_reasons": limitation_reasons,
        }

        scan_run.status = "COMPLETED_WITH_LIMITATIONS" if limitation_reasons else "COMPLETED"
        scan_run.cache_age_seconds = max_age
        scan_run.used_stale_cache = used_stale
        scan_run.sources_checked_json = json.dumps(sources_checked)
        scan_run.coverage_json = json.dumps(coverage_report)
        scan_run.software_checked_count = total_sw
        scan_run.services_checked_count = total_svc
        scan_run.total_findings = total_active
        scan_run.new_findings_count = new_count + reopened_count
        scan_run.fixed_findings_count = fixed_count
        scan_run.persisting_findings_count = persisting_count
        scan_run.completed_at = datetime.utcnow()
        db.commit()
        db.refresh(scan_run)
        return scan_run
    except Exception as exc:
        scan_run.status = "FAILED"
        scan_run.error_message = str(exc)[:1000]
        scan_run.completed_at = datetime.utcnow()
        db.commit()
        raise
