"""Isolated Public Demo organization and synthetic RFC-5737/RFC-1918 dataset."""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from typing import Any, Dict

from sqlalchemy.orm import Session

from backend.app.core.detection_engine import seed_default_detection_rules
from backend.app.core.security import hash_token
from backend.app.models.assets import Asset, Sensor
from backend.app.models.auth import Organization
from backend.app.models.aws import AWSAccount, AWSFinding, AWSResource
from backend.app.models.detections import DetectionResult
from backend.app.models.events import SecurityEvent, ThreatIndicator
from backend.app.models.incidents import Incident
from backend.app.models.network import Network, NetworkDevice
from backend.app.models.vulnerabilities import VulnerabilityFinding

PUBLIC_DEMO_ORG_SLUG = "sentinel-public-demo"
PUBLIC_DEMO_ORG_NAME = "Sentinel Public Demo Lab"


def ensure_public_demo_org(db: Session) -> Organization:
    """Return the dedicated public demo organization, creating it if absent."""
    org = db.query(Organization).filter(Organization.slug == PUBLIC_DEMO_ORG_SLUG).first()
    if not org:
        org = Organization(
            name=PUBLIC_DEMO_ORG_NAME,
            slug=PUBLIC_DEMO_ORG_SLUG,
            demo_mode_enabled=True,
            account_type="demo",
        )
        db.add(org)
        db.flush()
    elif not org.demo_mode_enabled:
        org.demo_mode_enabled = True
        db.flush()
    return org


def seed_public_demo_dataset(db: Session, *, reset: bool = False) -> Organization:
    """Idempotently seed synthetic, non-routable sample data for the public demo org."""
    org = ensure_public_demo_org(db)
    if reset:
        for model in (
            VulnerabilityFinding,
            DetectionResult,
            Incident,
            SecurityEvent,
            ThreatIndicator,
            AWSFinding,
            AWSResource,
            AWSAccount,
            NetworkDevice,
            Network,
            Sensor,
            Asset,
        ):
            db.query(model).filter(model.organization_id == org.id).delete(synchronize_session=False)
        db.flush()

    if db.query(Asset).filter(Asset.organization_id == org.id, Asset.is_demo == True).first():
        return org

    now = datetime.utcnow()
    seed_default_detection_rules(db, org.id)

    # Synthetic Assets (strictly RFC 1918 + RFC 5737 example IPs)
    web_asset = Asset(
        organization_id=org.id,
        hostname="demo-edge-web01",
        os_family="Linux",
        os_version="Ubuntu 24.04 LTS",
        asset_type="Server",
        private_ips=json.dumps(["192.168.10.20"]),
        mac_addresses=json.dumps(["02:00:5E:10:00:20"]),
        public_ip="203.0.113.10",
        health_status="online",
        risk_level="High",
        risk_score=74,
        is_demo=True,
        last_seen=now,
    )
    db_asset = Asset(
        organization_id=org.id,
        hostname="demo-core-db01",
        os_family="Linux",
        os_version="Debian 12",
        asset_type="Server",
        private_ips=json.dumps(["192.168.10.30"]),
        mac_addresses=json.dumps(["02:00:5E:10:00:30"]),
        health_status="online",
        risk_level="Medium",
        risk_score=46,
        is_demo=True,
        last_seen=now - timedelta(minutes=2),
    )
    wk_asset = Asset(
        organization_id=org.id,
        hostname="demo-analyst-win11",
        os_family="Windows",
        os_version="Windows 11 Pro 23H2",
        asset_type="Workstation",
        private_ips=json.dumps(["192.168.10.55"]),
        mac_addresses=json.dumps(["02:00:5E:10:00:55"]),
        health_status="online",
        risk_level="Low",
        risk_score=18,
        is_demo=True,
        last_seen=now - timedelta(minutes=1),
    )
    db.add_all([web_asset, db_asset, wk_asset])
    db.flush()

    sensor = Sensor(
        organization_id=org.id,
        asset_id=wk_asset.id,
        name="demo-win11-sensor-01",
        os_type="Windows",
        version="3.0.0-demo",
        status="Online",
        monitoring_status="Running",
        api_key_hash=hash_token(f"public_demo_non_functional_{secrets.token_hex(16)}"),
        is_demo=True,
        last_heartbeat=now,
    )
    db.add(sensor)

    net = Network(
        organization_id=org.id,
        name="[DEMO] Corporate Lab VLAN",
        cidr="192.168.10.0/24",
        network_type="Corporate LAN",
        observation_source="Public Demo Fixture",
        gateway_ip="192.168.10.1",
        is_authorized=True,
        is_demo=True,
    )
    db.add(net)
    db.flush()

    db.add_all([
        NetworkDevice(
            organization_id=org.id, network_id=net.id, ip_address="192.168.10.1",
            mac_address="02:00:5E:10:00:01", hostname="demo-gw-01", vendor="Example Network Systems",
            device_type="Router", gateway_ip="192.168.10.1", subnet_cidr="192.168.10.0/24",
            device_confidence=95, classification_basis=json.dumps(["[DEMO] Gateway fixture"]),
            discovery_method="Demo Fixture", is_authorized=True, is_trusted=True, trust_status="Trusted",
            is_online=True, is_demo=True, first_seen=now - timedelta(days=14), last_seen=now,
        ),
        NetworkDevice(
            organization_id=org.id, network_id=net.id, ip_address="192.168.10.20",
            mac_address="02:00:5E:10:00:20", hostname="demo-edge-web01", vendor="Example Cloud VM",
            device_type="Server", gateway_ip="192.168.10.1", subnet_cidr="192.168.10.0/24",
            device_confidence=92, open_ports_json=json.dumps([{"port": 443, "proto": "TCP", "service": "HTTPS"}, {"port": 22, "proto": "TCP", "service": "SSH"}]),
            discovery_method="Demo Fixture", is_authorized=True, is_trusted=True, trust_status="Trusted",
            is_online=True, is_demo=True, first_seen=now - timedelta(days=14), last_seen=now,
        ),
        NetworkDevice(
            organization_id=org.id, network_id=net.id, ip_address="192.168.10.199",
            mac_address="02:00:5E:10:00:C7", hostname="demo-unknown-iot", vendor="Unverified Lab Device",
            device_type="IoT", gateway_ip="192.168.10.1", subnet_cidr="192.168.10.0/24",
            device_confidence=78, open_ports_json=json.dumps([{"port": 23, "proto": "TCP", "service": "Telnet"}]),
            discovery_method="Demo Fixture", is_authorized=False, is_trusted=False, trust_status="Unknown",
            is_online=True, is_demo=True, first_seen=now - timedelta(hours=3), last_seen=now,
        ),
    ])

    # Threat Indicators (RFC 5737 TEST-NET-2 & TEST-NET-3)
    db.add_all([
        ThreatIndicator(
            organization_id=org.id, indicator_type="IPv4", indicator_value="198.51.100.42",
            threat_type="Credential Stuffing / Brute Force", severity="High",
            reputation_tier="CONFIRMED_THREAT", source="[DEMO] Sample Threat Feed",
            description="Synthetic RFC 5737 example indicator simulating SSH brute-force origin.",
            confidence=90, is_demo=True,
        ),
        ThreatIndicator(
            organization_id=org.id, indicator_type="IPv4", indicator_value="203.0.113.99",
            threat_type="Automated Vulnerability Scanner", severity="Medium",
            reputation_tier="SUSPICIOUS", source="[DEMO] Sample Threat Feed",
            description="Synthetic RFC 5737 example indicator simulating perimeter port scanning.",
            confidence=72, is_demo=True,
        ),
    ])

    # Security Events
    db.add_all([
        SecurityEvent(
            organization_id=org.id, asset_id=web_asset.id, sensor_id=sensor.id,
            event_type="auth_failure", severity="High",
            title="[DEMO] Repeated SSH Failed Logins (root)",
            description="Simulated 24 failed SSH authentication attempts from 198.51.100.42 targeting 192.168.10.20.",
            source_ip="198.51.100.42", destination_ip="192.168.10.20",
            source_port=54120, destination_port=22, protocol="TCP",
            is_simulated=True, is_demo=True, timestamp=now - timedelta(minutes=14),
        ),
        SecurityEvent(
            organization_id=org.id, asset_id=web_asset.id, sensor_id=sensor.id,
            event_type="port_scan", severity="Medium",
            title="[DEMO] Perimeter Port Probe Detected",
            description="Simulated sequential TCP SYN probes from 203.0.113.99 across ports 22, 80, 443, 5432.",
            source_ip="203.0.113.99", destination_ip="192.168.10.20",
            source_port=41880, destination_port=443, protocol="TCP",
            is_simulated=True, is_demo=True, timestamp=now - timedelta(minutes=8),
        ),
        SecurityEvent(
            organization_id=org.id, asset_id=wk_asset.id, sensor_id=sensor.id,
            event_type="host_posture_check", severity="Informational",
            title="[DEMO] Endpoint Posture Verified (Defender Active)",
            description="Simulated Windows 11 host posture snapshot: Defender enabled, Firewall active.",
            source_ip="192.168.10.55",
            is_simulated=True, is_demo=True, timestamp=now - timedelta(minutes=3),
        ),
    ])

    # Vulnerability Findings
    db.add_all([
        VulnerabilityFinding(
            organization_id=org.id, asset_id=web_asset.id,
            vuln_key="DEMO-CVE-2024-6387", component_key="openssh:8.9",
            cve_id="CVE-2024-6387", finding_type="CVE",
            title="[DEMO] OpenSSH Server Signal Handler Race Condition (Sample)",
            description="Sample vulnerability finding illustrating CVSS + exposure prioritization in Demo Mode.",
            cvss_score=8.1, severity="High", is_kev=False,
            affected_product="openssh-server", installed_version="8.9p1", fixed_version="9.8p1",
            match_confidence=92, match_classification="CONFIRMED",
            priority_score=86.0, priority_rank="P1",
            data_source="[DEMO] Sample NVD Fixture",
            remediation_steps_json=json.dumps([{"step": 1, "action": "Upgrade openssh-server to 9.8p1 or apply vendor backport.", "source": "Demo Advisory"}]),
            remediation_status="Open", is_demo=True, last_seen_at=now,
        ),
        VulnerabilityFinding(
            organization_id=org.id, asset_id=db_asset.id,
            vuln_key="DEMO-CVE-2025-49844", component_key="redis:5.0",
            cve_id="CVE-2025-49844", finding_type="CVE",
            title="[DEMO] Redis Lua Engine Use-After-Free (Sample)",
            description="Sample critical vulnerability finding for demonstration purposes.",
            cvss_score=9.9, severity="Critical", is_kev=True,
            affected_product="redis-server", installed_version="5.0.14", fixed_version="7.4.2",
            match_confidence=95, match_classification="CONFIRMED",
            priority_score=95.0, priority_rank="P1",
            data_source="[DEMO] Sample KEV Fixture",
            remediation_steps_json=json.dumps([{"step": 1, "action": "Upgrade Redis to patched 7.4.x+ release and restrict bind address.", "source": "Demo Advisory"}]),
            remediation_status="Open", is_demo=True, last_seen_at=now,
        ),
    ])

    # Detection Alerts
    db.add_all([
        DetectionResult(
            organization_id=org.id, rule_name="AUTH_FAILED_BURST",
            severity="High", title="[DEMO] SSH Brute-Force Burst Against demo-edge-web01",
            description="24 failed SSH logons from 198.51.100.42 within 5 minutes.",
            evidence_json=json.dumps({"source_ip": "198.51.100.42", "attempts": 24, "demo": True}),
            confidence=92, related_asset_id=web_asset.id, related_ip="198.51.100.42",
            is_simulated=True, is_demo=True, status="OPEN", timestamp=now - timedelta(minutes=12),
        ),
        DetectionResult(
            organization_id=org.id, rule_name="UNAUTHORIZED_LAN_DEVICE",
            severity="Medium", title="[DEMO] Unauthorized IoT Device with Telnet (192.168.10.199)",
            description="Unrecognized MAC 02:00:5E:10:00:C7 advertising open port 23/TCP.",
            evidence_json=json.dumps({"ip": "192.168.10.199", "port": 23, "demo": True}),
            confidence=84, related_ip="192.168.10.199",
            is_simulated=True, is_demo=True, status="ACKNOWLEDGED", timestamp=now - timedelta(minutes=6),
        ),
    ])

    # Incidents
    db.add(
        Incident(
            organization_id=org.id,
            title="[DEMO] Coordinated SSH Brute Force on demo-edge-web01",
            description="Sample incident demonstrating evidence-backed triage and containment approval gates (disabled in public demo).",
            severity="High", status="Investigating",
            related_asset_ids_json=json.dumps([web_asset.id]),
            related_ip_addresses_json=json.dumps(["198.51.100.42"]),
            is_simulated=True, is_demo=True,
            created_at=now - timedelta(minutes=10), updated_at=now,
        )
    )

    # Simulated AWS Posture
    demo_aws = AWSAccount(
        organization_id=org.id,
        account_id="000000000000",
        account_name="[DEMO] Sample AWS Read-Only Account",
        role_arn="arn:aws:iam::000000000000:role/SentinelDemoReadOnlyRole",
        region="us-east-1",
        connection_status="SIMULATED",
        last_scan_status="SIMULATED",
        is_simulated=True,
        is_demo=True,
    )
    db.add(demo_aws)
    db.flush()

    db.add_all([
        AWSResource(
            organization_id=org.id, aws_account_id=demo_aws.id,
            resource_type="S3_BUCKET", resource_id="arn:aws:s3:::demo-sample-logs-bucket",
            resource_name="demo-sample-logs-bucket", arn="arn:aws:s3:::demo-sample-logs-bucket",
            region="us-east-1", compliance_status="Non-Compliant",
            is_simulated=True, is_demo=True, last_scanned_at=now,
        ),
        AWSFinding(
            organization_id=org.id, aws_account_id=demo_aws.id,
            service="S3", finding_type="S3Bucket/PublicAccessBlockDisabled",
            severity="Medium", resource_id="arn:aws:s3:::demo-sample-logs-bucket",
            description="[DEMO] Sample S3 bucket missing full Block Public Access configuration.",
            remediation_guidance="Enable all four S3 Block Public Access settings.",
            is_simulated=True, is_demo=True, created_at=now,
        ),
    ])

    db.commit()
    return org


def get_public_demo_ai_briefing() -> Dict[str, Any]:
    """Static demonstration AI briefing (zero external LLM calls, strictly read-only)."""
    return {
        "provider": "demo-static-briefing",
        "model": "evidence-grounded-demo",
        "is_demo": True,
        "status": "simulated",
        "target": "Incident: [DEMO] Coordinated SSH Brute Force on demo-edge-web01",
        "verified_facts": [
            "24 failed SSH authentication attempts observed from 198.51.100.42 (RFC 5737 example IP) targeting 192.168.10.20 (demo-edge-web01).",
            "198.51.100.42 matches [DEMO] Sample Threat Feed with confidence 90/100 (CONFIRMED_THREAT).",
            "demo-edge-web01 also has sample vulnerability CVE-2024-6387 (CVSS 8.1, High).",
        ],
        "possible_explanations": [
            "Automated credential-stuffing or SSH dictionary spray against exposed port 22.",
        ],
        "recommendations": [
            "Restrict SSH port 22 on demo-edge-web01 to bastion/VPN CIDRs and enforce key-only authentication.",
            "Review auth logs for any successful logins from 198.51.100.42.",
            "Note: Automated containment playbooks are disabled in the Public Demo; authenticated admins can execute them with approval gates.",
        ],
        "unknown_information": [
            "Full packet payload capture (Sentinel SOC inspects metadata and host logs only).",
        ],
    }
