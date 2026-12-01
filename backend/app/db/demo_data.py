"""Explicit Demo Mode data loader and isolation cleanup for Sentinel SOC."""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from typing import Dict, Any, Optional

from sqlalchemy.orm import Session

from backend.app.core.audit import record_audit_log
from backend.app.core.detection_engine import seed_default_detection_rules
from backend.app.core.security import hash_token
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization, User
from backend.app.models.aws import AWSFinding
from backend.app.models.detections import DetectionResult
from backend.app.models.events import IPInvestigation, SecurityEvent, ThreatIndicator
from backend.app.models.findings import Finding, HostPostureSnapshot
from backend.app.models.incidents import Incident, IncidentComment
from backend.app.models.network import (
    DeviceConnectionHistory,
    IPObservation,
    Network,
    NetworkDevice,
    NetworkIntegration,
    NetworkScanRun,
    NetworkTopologyLink,
    ScanConsent,
    SensorInternetContext,
)
from backend.app.models.vulnerabilities import (
    InstalledSoftwareItem,
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
    VulnerabilityScanRun,
)

DEMO_IP_CATALOG: Dict[str, Dict[str, Any]] = {
    "8.8.8.8": {"country": "United States", "country_code": "US", "city": "Mountain View", "asn": "AS15169", "as_org": "Google LLC", "reputation_score": 0, "threat_level": "Benign", "is_demo": True},
    "1.1.1.1": {"country": "Australia", "country_code": "AU", "city": "Sydney", "asn": "AS13335", "as_org": "Cloudflare, Inc.", "reputation_score": 0, "threat_level": "Benign", "is_demo": True},
    "185.220.101.5": {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "asn": "AS205100", "as_org": "Tor Exit Node", "reputation_score": 92, "threat_level": "Malicious", "is_demo": True},
    "45.33.32.156": {"country": "United States", "country_code": "US", "city": "Dallas", "asn": "AS63949", "as_org": "Linode LLC", "reputation_score": 75, "threat_level": "Suspicious", "is_demo": True},
}


def lookup_demo_ip(ip_str: str) -> Optional[Dict[str, Any]]:
    """Return synthetic demo IP intelligence ONLY when Demo Mode is explicitly active."""
    if ip_str in DEMO_IP_CATALOG:
        return dict(DEMO_IP_CATALOG[ip_str])
    return {
        "country": "Demo Network",
        "country_code": "DM",
        "city": "Simulated Lab",
        "asn": "AS-DEMO",
        "as_org": "Sentinel SOC Demo Autonomous System",
        "reputation_score": 10,
        "threat_level": "Benign",
        "is_demo": True,
    }


def _seed_demo_entities_for_org(db: Session, org: Organization, user: Optional[User]) -> None:
    """Populate synthetic sample telemetry for an organization in explicit Demo Mode."""
    if db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == True).first():
        return

    now = datetime.utcnow()
    seed_default_detection_rules(db, org.id)

    db_asset = Asset(
        organization_id=org.id,
        hostname="demo-prod-db01",
        os_family="Linux",
        os_version="Ubuntu 22.04 LTS",
        asset_type="Server",
        private_ips=json.dumps(["192.168.1.10"]),
        mac_addresses=json.dumps(["00:50:56:A1:B2:C3"]),
        public_ip="203.0.113.15",
        health_status="online",
        risk_level="Medium",
        risk_score=48,
        is_demo=True,
        last_seen=now,
    )
    wk_asset = Asset(
        organization_id=org.id,
        hostname="demo-sec-laptop04",
        os_family="Windows",
        os_version="Windows 11 Pro",
        asset_type="Workstation",
        private_ips=json.dumps(["192.168.1.45"]),
        mac_addresses=json.dumps(["A4:83:E7:11:22:33"]),
        health_status="online",
        risk_level="Low",
        risk_score=18,
        is_demo=True,
        last_seen=now,
    )
    db.add_all([db_asset, wk_asset])
    db.flush()

    demo_sensor = Sensor(
        organization_id=org.id,
        asset_id=db_asset.id,
        name="demo-linux-sensor-01",
        os_type="Linux",
        version="1.0.0-demo",
        status="Online",
        api_key_hash=hash_token(f"sak_demo_{secrets.token_hex(16)}"),
        is_demo=True,
        last_heartbeat=now,
    )
    db.add(demo_sensor)

    demo_net = Network(
        organization_id=org.id,
        name="Demo Corporate Production LAN",
        cidr="192.168.1.0/24",
        network_type="Corporate LAN",
        observation_source="Demo Mode Simulator",
        gateway_ip="192.168.1.1",
        is_authorized=True,
        is_demo=True,
    )
    db.add(demo_net)
    db.flush()

    gw_dev = NetworkDevice(
        organization_id=org.id, network_id=demo_net.id, ip_address="192.168.1.1",
        mac_address="00:11:22:33:44:55", hostname="demo-gw-cisco-core01", vendor="Cisco Systems",
        device_type="Router", gateway_ip="192.168.1.1", subnet_cidr="192.168.1.0/24",
        device_confidence=95, classification_basis=json.dumps(["Demo fixture gateway", "Cisco Systems OUI"]),
        discovery_method="Demo Fixture", is_authorized=True, is_trusted=True, trust_status="Trusted",
        is_online=True, is_demo=True, first_seen=now - timedelta(days=30), last_seen=now,
    )
    srv_dev = NetworkDevice(
        organization_id=org.id, network_id=demo_net.id, ip_address="192.168.1.10",
        mac_address="00:50:56:A1:B2:C3", hostname="demo-prod-db01", vendor="VMware",
        device_type="Server", gateway_ip="192.168.1.1", subnet_cidr="192.168.1.0/24",
        device_confidence=90, classification_basis=json.dumps(["VMware OUI", "Ports 22,5432"]),
        open_ports_json=json.dumps([{"port": 22, "proto": "TCP", "service": "SSH"}, {"port": 5432, "proto": "TCP", "service": "PostgreSQL"}]),
        discovery_method="Demo Fixture", is_authorized=True, is_trusted=True, trust_status="Trusted",
        is_online=True, is_demo=True, first_seen=now - timedelta(days=20), last_seen=now,
    )
    rogue_dev = NetworkDevice(
        organization_id=org.id, network_id=demo_net.id, ip_address="192.168.1.188",
        mac_address="00:1A:2B:3C:4D:EE", hostname="demo-unauthorized-rpi", vendor="Raspberry Pi Foundation",
        device_type="IoT", gateway_ip="192.168.1.1", subnet_cidr="192.168.1.0/24",
        device_confidence=75, classification_basis=json.dumps(["Raspberry Pi OUI", "Port 22 open"]),
        open_ports_json=json.dumps([{"port": 22, "proto": "TCP", "service": "SSH"}]),
        discovery_method="Demo Fixture", is_authorized=False, is_trusted=False, trust_status="Unknown",
        is_online=True, is_demo=True, first_seen=now - timedelta(hours=2), last_seen=now,
    )
    db.add_all([gw_dev, srv_dev, rogue_dev])
    db.flush()

    demo_consent = ScanConsent(
        organization_id=org.id, sensor_id=demo_sensor.id, network_id=demo_net.id,
        cidr="192.168.1.0/24", consent_text_version="v1",
        purpose="[DEMO] Authorized lab subnet discovery consent",
        consented_by_user_id=user.id if user else None,
        consented_by_email=user.email if user else "demo@sentinelsoc.local",
        rate_limit_hosts_per_sec=15, is_active=True, is_demo=True,
    )
    db.add(demo_consent)
    db.flush()

    demo_scan = NetworkScanRun(
        organization_id=org.id, sensor_id=demo_sensor.id, consent_id=demo_consent.id,
        requested_by_user_id=user.id if user else None,
        target_cidr="192.168.1.0/24", scan_mode="DEMO_FIXTURE", status="COMPLETED",
        hosts_alive_count=3, new_devices_count=1, findings_count=1, rate_limit_applied=15,
        started_at=now - timedelta(minutes=10), completed_at=now - timedelta(minutes=9), is_demo=True,
    )
    db.add(demo_scan)
    db.flush()

    db.add(DeviceConnectionHistory(
        organization_id=org.id, device_id=rogue_dev.id, scan_run_id=demo_scan.id,
        ip_address="192.168.1.188", mac_address="00:1A:2B:3C:4D:EE",
        event_type="FIRST_SEEN", details_json=json.dumps({"note": "Demo unknown device"}),
        observed_at=now - timedelta(hours=2), is_demo=True,
    ))
    db.add(SensorInternetContext(
        organization_id=org.id, sensor_id=demo_sensor.id,
        public_ip="203.0.113.15", asn="AS-DEMO", isp_org="Sentinel SOC Demo Autonomous System",
        approx_country="Demo Network", approx_region="Simulated Lab", approx_city="Simulated Lab",
        geo_disclaimer="[DEMO] Synthetic public IP context (approximate BGP/ISP simulation only).",
        lookup_source="Demo Mode Simulator", wifi_ssid="DemoCorp-WiFi", wifi_security="WPA3-Personal",
        wifi_signal_percent=88, adapter_name="eth0 (Demo)", gateway_ip="192.168.1.1",
        subnet_cidr="192.168.1.0/24", hotspot_active=False, is_demo=True,
    ))

    db.add_all([
        ThreatIndicator(organization_id=org.id, indicator_type="IPv4", indicator_value="185.220.101.5", threat_type="Scanner / Tor Exit Node", severity="High", source="Demo Mode Threat Lab", description="Sample demo indicator for Tor Exit Node SSH probing.", confidence=90, is_demo=True),
        ThreatIndicator(organization_id=org.id, indicator_type="IPv4", indicator_value="45.33.32.156", threat_type="Unauthorized Reconnaissance", severity="Medium", source="Demo Mode Threat Lab", description="Sample demo indicator for automated scanning.", confidence=75, is_demo=True),
    ])

    db.add_all([
        SecurityEvent(organization_id=org.id, asset_id=db_asset.id, sensor_id=demo_sensor.id, event_type="auth_failure", severity="High", title="[DEMO] Failed SSH Login Attempt (root)", description="Demo event: SSH password authentication failure from 185.220.101.5.", source_ip="185.220.101.5", destination_ip="192.168.1.10", source_port=52341, destination_port=22, protocol="TCP", is_simulated=True, is_demo=True, timestamp=now - timedelta(minutes=12)),
        SecurityEvent(organization_id=org.id, asset_id=db_asset.id, sensor_id=demo_sensor.id, event_type="port_scan", severity="Medium", title="[DEMO] External Port Scan Detected", description="Demo event: Sequential TCP port probe targeting 192.168.1.10.", source_ip="45.33.32.156", destination_ip="192.168.1.10", source_port=41100, destination_port=22, protocol="TCP", is_simulated=True, is_demo=True, timestamp=now - timedelta(minutes=5)),
    ])

    db.add(
        DetectionResult(
            organization_id=org.id,
            rule_name="High Rate Failed SSH Logins (Demo)",
            severity="High",
            title="[DEMO] Potential SSH Brute-Force Attack Against demo-prod-db01",
            description="Synthetic demo detection generated in Demo Mode.",
            evidence_json=json.dumps({"source_ip": "185.220.101.5", "target": "demo-prod-db01", "demo": True}),
            confidence=92,
            related_asset_id=db_asset.id,
            related_ip="185.220.101.5",
            is_simulated=True,
            is_demo=True,
            status="Open",
            timestamp=now - timedelta(minutes=11),
        )
    )

    demo_incident = Incident(
        organization_id=org.id,
        title="[DEMO] SSH Brute Force & Suspicious IP Activity on demo-prod-db01",
        description="Sample incident automatically loaded when Demo Mode was enabled.",
        severity="High",
        status="Open",
        assigned_to_user_id=user.id if user else None,
        related_asset_ids_json=json.dumps([db_asset.id]),
        related_ip_addresses_json=json.dumps(["185.220.101.5"]),
        is_simulated=True,
        is_demo=True,
    )
    db.add(demo_incident)
    db.flush()

    if user:
        db.add(IncidentComment(incident_id=demo_incident.id, user_id=user.id, user_name=user.full_name, comment="Demo Mode note: This synthetic incident illustrates triage workflow.", is_ai_generated=False))

    # Synthetic Phase 4 Demo Mode vulnerability assessment data (isolated via is_demo=True)
    demo_sw = InstalledSoftwareItem(
        organization_id=org.id,
        asset_id=wk_asset.id,
        sensor_id=demo_sensor.id,
        raw_name="[DEMO] Sample Archive Utility 23.01 (x64)",
        raw_publisher="Demo Publisher",
        raw_version="23.01",
        normalized_vendor="demo_vendor",
        normalized_product="sample_archive_utility",
        normalized_version="23.01",
        product_key="demo_vendor:sample_archive_utility",
        outdated_status="OUTDATED",
        outdated_reason="[DEMO] Synthetic sample advisory cites fixed release 24.09.",
        latest_known_version="24.09",
        latest_source="Demo Mode Simulator",
        is_demo=True,
        collected_at=now,
    )
    db.add(demo_sw)
    demo_vscan = VulnerabilityScanRun(
        organization_id=org.id,
        asset_id=wk_asset.id,
        requested_by_user_id=user.id if user else None,
        status="COMPLETED",
        scan_mode="DEMO_FIXTURE",
        cache_age_seconds=0,
        used_stale_cache=False,
        sources_checked_json=json.dumps(["Demo Mode Simulator"]),
        software_checked_count=1,
        services_checked_count=2,
        total_findings=1,
        new_findings_count=1,
        fixed_findings_count=0,
        persisting_findings_count=0,
        started_at=now - timedelta(minutes=8),
        completed_at=now - timedelta(minutes=7),
        is_demo=True,
    )
    db.add(demo_vscan)
    db.flush()
    demo_vf = VulnerabilityFinding(
        organization_id=org.id,
        asset_id=wk_asset.id,
        scan_run_id=demo_vscan.id,
        vuln_key="CVE-2099-0001-DEMO",
        component_key="demo_vendor:sample_archive_utility",
        cve_id="CVE-2099-0001-DEMO",
        finding_type="SOFTWARE_CVE",
        title="[DEMO] Sample Archive Utility Path Traversal Vulnerability",
        description="Synthetic Demo Mode vulnerability entry illustrating KEV prioritization and advisory attribution.",
        cvss_score=8.8,
        severity="High",
        is_kev=True,
        affected_product="Sample Archive Utility",
        affected_vendor="Demo Publisher",
        installed_version="23.01",
        affected_version_range="< 24.09",
        fixed_version="24.09",
        match_confidence=95,
        match_classification="CONFIRMED",
        exposure_level="NOT_NETWORK_FACING",
        priority_score=188.0,
        priority_rank="P1",
        data_source="Demo Mode Simulator",
        source_retrieved_at=now,
        evidence_json=json.dumps({"note": "Synthetic Demo Mode sample"}),
        remediation_steps_json=json.dumps(["[DEMO] Upgrade Sample Archive Utility to version 24.09 or newer."]),
        advisory_urls_json=json.dumps(["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]),
        remediation_status="Open",
        is_fixed=False,
        persisting_scans_count=1,
        first_seen_at=now - timedelta(minutes=7),
        last_seen_at=now - timedelta(minutes=7),
        is_demo=True,
    )
    db.add(demo_vf)
    db.flush()
    db.add(VulnerabilityFindingHistory(
        organization_id=org.id,
        vuln_finding_id=demo_vf.id,
        scan_run_id=demo_vscan.id,
        event_type="NEW",
        details_json=json.dumps({"note": "Demo Mode seed"}),
        recorded_at=now - timedelta(minutes=7),
        is_demo=True,
    ))


def delete_demo_entities_for_org(db: Session, org_id: str) -> None:
    """Remove all Demo Mode rows for an organization without touching real data."""
    # Clear any stale dirty ORM instances in session before bulk deletes to avoid StaleDataError
    db.expire_all()
    demo_inc_ids = [r[0] for r in db.query(Incident.id).filter(Incident.organization_id == org_id, Incident.is_demo == True).all()]
    if demo_inc_ids:
        db.query(IncidentComment).filter(IncidentComment.incident_id.in_(demo_inc_ids)).delete(synchronize_session=False)

    for model in (
        DetectionResult,
        SecurityEvent,
        ThreatIndicator,
        IPObservation,
        IPInvestigation,
        DeviceConnectionHistory,
        NetworkScanRun,
        ScanConsent,
        SensorInternetContext,
        NetworkTopologyLink,
        NetworkDevice,
        Network,
        NetworkIntegration,
        VulnerabilityFindingHistory,
        VulnerabilityFinding,
        VulnerabilityScanRun,
        InstalledSoftwareItem,
        AWSFinding,
        Finding,
        HostPostureSnapshot,
        Sensor,
        Asset,
        Incident,
    ):
        db.query(model).filter(model.organization_id == org_id, model.is_demo == True).delete(synchronize_session=False)


def enable_demo_mode(db: Session, org: Organization, user: Optional[User] = None, ip_address: Optional[str] = None) -> None:
    org.demo_mode_enabled = True
    _seed_demo_entities_for_org(db, org, user)
    record_audit_log(db, action="DEMO_MODE_ENABLED", organization_id=org.id, user_id=user.id if user else None, user_email=user.email if user else None, target_type="Organization", target_id=org.id, details=f"Demo Mode explicitly enabled for '{org.name}'.", ip_address=ip_address)
    db.commit()


def disable_demo_mode(db: Session, org: Organization, user: Optional[User] = None, ip_address: Optional[str] = None) -> None:
    org_id = org.id
    org_name = org.name
    delete_demo_entities_for_org(db, org_id)
    fresh_org = db.query(Organization).filter(Organization.id == org_id).first()
    if fresh_org:
        fresh_org.demo_mode_enabled = False
    record_audit_log(db, action="DEMO_MODE_DISABLED", organization_id=org_id, user_id=user.id if user else None, user_email=user.email if user else None, target_type="Organization", target_id=org_id, details=f"Demo Mode disabled and demo records purged for '{org_name}'. Real data unaffected.", ip_address=ip_address)
    db.commit()
