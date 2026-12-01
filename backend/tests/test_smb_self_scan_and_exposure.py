"""Regression tests for M04 self-scan port exclusion and M05 evidence-based SMB exposure correlation."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

SENSOR_PKG_ROOT = str(Path(__file__).resolve().parents[2] / "sensor")
if SENSOR_PKG_ROOT not in sys.path:
    sys.path.insert(0, SENSOR_PKG_ROOT)

from sentinel_sensor.collectors import scanner as scanner_mod  # noqa: E402
from sentinel_sensor.collectors.scanner import (  # noqa: E402
    SafeNetworkScanner,
    collect_local_host_ipv4_addresses,
)

from backend.app.core.vuln_service import run_vulnerability_scan  # noqa: E402
from backend.app.models.assets import Asset, Sensor  # noqa: E402
from backend.app.models.auth import Organization  # noqa: E402
from backend.app.models.findings import Finding, HostPostureSnapshot  # noqa: E402
from backend.app.models.network import NetworkDevice, NetworkScanRun  # noqa: E402
from backend.app.models.vulnerabilities import (  # noqa: E402
    VulnerabilityFinding,
    VulnerabilityFindingHistory,
)


def _create_org_asset_sensor(db_session, *, name_suffix: str, is_demo: bool = False):
    org = Organization(name=f"SMB-Org-{name_suffix}", slug=f"smb-org-{name_suffix}", demo_mode_enabled=is_demo)
    db_session.add(org)
    db_session.flush()

    asset = Asset(
        organization_id=org.id,
        hostname=f"host-{name_suffix}",
        os_family="Windows",
        os_version="Windows 11 Pro",
        private_ips=json.dumps(["192.168.0.102"]),
        mac_addresses=json.dumps(["00-45-E2-2C-59-65"]),
        is_demo=is_demo,
    )
    db_session.add(asset)
    db_session.flush()

    sensor = Sensor(
        organization_id=org.id,
        asset_id=asset.id,
        name=f"sensor-{name_suffix}",
        os_type="Windows",
        status="Online",
        is_demo=is_demo,
    )
    db_session.add(sensor)
    db_session.flush()
    return org, asset, sensor


def test_m04_self_scan_excludes_all_local_ips_but_probes_gateway_and_peers(monkeypatch):
    """M04 must skip port probing on all local host interfaces while still probing gateway and LAN peers."""
    probed_ips: list[str] = []

    monkeypatch.setattr(
        scanner_mod,
        "collect_local_network_context",
        lambda: {
            "interface_name": "Wi-Fi",
            "local_ip": "192.168.0.102",
            "gateway_ip": "192.168.0.1",
            "subnet_cidr": "192.168.0.0/24",
        },
    )
    monkeypatch.setattr(
        scanner_mod,
        "collect_network_interfaces",
        lambda: {
            "interfaces": [
                {"name": "Wi-Fi", "ipv4": ["192.168.0.102"], "mac": "00:45:E2:2C:59:65"},
                {"name": "Ethernet", "ipv4": ["192.168.0.103"], "mac": "00:45:E2:2C:59:66"},
                {"name": "vEthernet (WSL)", "ipv4": ["172.17.49.176"], "mac": "00:15:5D:6C:4F:98"},
            ],
            "private_ips": ["192.168.0.102", "192.168.0.103", "172.17.49.176"],
            "mac_addresses": ["00:45:E2:2C:59:65", "00:45:E2:2C:59:66", "00:15:5D:6C:4F:98"],
        },
    )

    local_ips = collect_local_host_ipv4_addresses({"local_ip": "192.168.0.102"})
    assert {"127.0.0.1", "192.168.0.102", "192.168.0.103", "172.17.49.176"}.issubset(local_ips)

    monkeypatch.setattr(
        scanner_mod,
        "_ping_host",
        lambda ip_str: ip_str in {"192.168.0.1", "192.168.0.102", "192.168.0.103", "192.168.0.150"},
    )
    monkeypatch.setattr(
        scanner_mod.subprocess,
        "check_output",
        lambda *args, **kwargs: (
            "Interface: 192.168.0.102 --- 0x10\n"
            "  192.168.0.1     40-ae-30-2c-7e-4c   dynamic\n"
            "  192.168.0.150   d8-3a-dd-11-22-33   dynamic\n"
        ),
    )
    monkeypatch.setattr(scanner_mod, "_discover_mdns_neighbors", lambda: {})
    monkeypatch.setattr(scanner_mod, "_discover_ssdp_neighbors", lambda: {})
    monkeypatch.setattr(
        scanner_mod.socket,
        "gethostbyaddr",
        lambda ip_str: ("router.local", [], [ip_str]) if ip_str == "192.168.0.1" else (_ for _ in ()).throw(OSError("no ptr")),
    )

    def fake_probe(ip_str, ports, stop_event=None):
        probed_ips.append(ip_str)
        if ip_str == "192.168.0.150":
            return [{"port": 445, "service": "SMB"}]
        if ip_str == "192.168.0.1":
            return [{"port": 80, "service": "HTTP"}]
        return []

    monkeypatch.setattr(scanner_mod, "_probe_safe_ports", fake_probe)

    res = SafeNetworkScanner().run_consented_scan(
        target_cidr="192.168.0.0/24",
        allowed_cidrs=["192.168.0.0/24"],
        consent_id="consent-1",
        rate_limit_hosts_per_sec=25,
        scan_ports=True,
    )

    assert "192.168.0.102" not in probed_ips
    assert "192.168.0.103" not in probed_ips
    assert "192.168.0.1" in probed_ips
    assert "192.168.0.150" in probed_ips

    dev_map = {d["ip_address"]: d for d in res["devices"]}
    assert dev_map["192.168.0.102"]["open_ports"] == []
    assert dev_map["192.168.0.103"]["open_ports"] == []
    assert dev_map["192.168.0.150"]["open_ports"] == [{"port": 445, "service": "SMB"}]
    assert any(f["target"] == "192.168.0.150:445" for f in res["findings"])
    assert not any(f["target"].startswith("192.168.0.102:") for f in res["findings"])


def test_m05_windows_smb_running_without_remote_exposure_is_possible_false_positive(db_session):
    """M04 self-scan 445 + M02 all firewall profiles enabled & 0 non-loopback 445 listeners -> POSSIBLE_FALSE_POSITIVE."""
    org, asset, sensor = _create_org_asset_sensor(db_session, name_suffix="win-local")
    now = datetime.utcnow()

    db_session.add(
        NetworkScanRun(
            organization_id=org.id,
            sensor_id=sensor.id,
            consent_id="c1",
            target_cidr="192.168.0.0/24",
            scan_mode="ARP+PING+MDNS+SSDP+PORTS",
            status="COMPLETED",
            completed_at=now,
        )
    )
    db_session.add(
        NetworkDevice(
            organization_id=org.id,
            ip_address="192.168.0.102",
            mac_address=None,
            hostname="host.docker.internal",
            open_ports_json=json.dumps([{"port": 445, "service": "SMB"}]),
            last_seen=now,
        )
    )
    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({
                "status": "All Enabled",
                "profiles": [
                    {"name": "Domain", "enabled": True, "default_inbound": "NotConfigured"},
                    {"name": "Private", "enabled": True, "default_inbound": "Block"},
                    {"name": "Public", "enabled": True, "default_inbound": "Block"},
                ],
            }),
            listening_ports_json=json.dumps([
                {"ip": "127.0.0.1", "port": 8000, "protocol": "TCP", "process_name": "python.exe"},
            ]),
            collected_at=now,
        )
    )
    db_session.flush()

    run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)

    vf = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, vuln_key="CONFIG-SMB-LAN-EXPOSED").first()
    assert vf is not None
    assert vf.match_classification == "POSSIBLE_FALSE_POSITIVE"
    assert vf.exposure_level == "LOCAL_ONLY"
    assert vf.match_confidence <= 30
    assert vf.remediation_status == "False Positive"

    linked = db_session.query(Finding).filter_by(asset_id=asset.id, source_check="M05_VULN_ENGINE").first()
    assert linked is None  # False positive does not open a platform Finding


def test_m05_smb_listening_with_firewall_allow_is_confirmed_lan_exposed(db_session):
    """M02 non-loopback 445 listener + firewall inbound Allow + M04 open 445 -> CONFIRMED LAN_EXPOSED."""
    org, asset, sensor = _create_org_asset_sensor(db_session, name_suffix="fw-allow")
    now = datetime.utcnow()

    db_session.add(
        NetworkDevice(
            organization_id=org.id,
            ip_address="192.168.0.102",
            mac_address="00:45:E2:2C:59:65",
            open_ports_json=json.dumps([{"port": 445, "service": "SMB"}]),
            last_seen=now,
        )
    )
    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({
                "status": "Disabled",
                "profiles": [{"name": "Private", "enabled": False, "default_inbound": "Allow"}],
            }),
            listening_ports_json=json.dumps([
                {"ip": "0.0.0.0", "port": 445, "protocol": "TCP", "process_name": "System"},
            ]),
            collected_at=now,
        )
    )
    db_session.flush()

    run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)

    vf = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, vuln_key="CONFIG-SMB-LAN-EXPOSED").first()
    assert vf is not None
    assert vf.match_classification == "CONFIRMED"
    assert vf.exposure_level == "LAN_EXPOSED"
    assert vf.match_confidence == 90
    assert vf.remediation_status == "Open"


def test_m05_smb_listening_but_blocked_by_firewall_on_self_scan(db_session):
    """M02 0.0.0.0:445 listener + firewall inbound Block + self-scan -> POSSIBLE_FALSE_POSITIVE LOCAL_ONLY."""
    org, asset, sensor = _create_org_asset_sensor(db_session, name_suffix="fw-block-self")
    now = datetime.utcnow()

    db_session.add(
        NetworkScanRun(
            organization_id=org.id,
            sensor_id=sensor.id,
            consent_id="c2",
            target_cidr="192.168.0.0/24",
            scan_mode="ARP+PING+MDNS+SSDP+PORTS",
            status="COMPLETED",
            completed_at=now,
        )
    )
    db_session.add(
        NetworkDevice(
            organization_id=org.id,
            ip_address="192.168.0.102",
            mac_address=None,
            open_ports_json=json.dumps([{"port": 445, "service": "SMB"}]),
            last_seen=now,
        )
    )
    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({
                "status": "All Enabled",
                "profiles": [{"name": "Private", "enabled": True, "default_inbound": "Block"}],
            }),
            listening_ports_json=json.dumps([
                {"ip": "0.0.0.0", "port": 445, "protocol": "TCP", "process_name": "System"},
            ]),
            collected_at=now,
        )
    )
    db_session.flush()

    run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)

    vf = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, vuln_key="CONFIG-SMB-LAN-EXPOSED").first()
    assert vf is not None
    assert vf.match_classification == "POSSIBLE_FALSE_POSITIVE"
    assert vf.exposure_level == "LOCAL_ONLY"
    assert vf.remediation_status == "False Positive"


def test_m05_missing_or_stale_m02_posture_and_contradictory_observations(db_session):
    """Stale M02 posture and contradictory peer M04 vs M02 observations must classify as INSUFFICIENT_EVIDENCE."""
    org, asset, sensor = _create_org_asset_sensor(db_session, name_suffix="stale")
    now = datetime.utcnow()

    # Peer device (different MAC, no self-scan) with stale M02 snapshot (>24h)
    db_session.add(
        NetworkDevice(
            organization_id=org.id,
            ip_address="192.168.0.102",
            mac_address="00:45:E2:2C:59:65",
            open_ports_json=json.dumps([{"port": 445, "service": "SMB"}]),
            last_seen=now,
        )
    )
    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({"status": "All Enabled", "profiles": []}),
            listening_ports_json=json.dumps([]),
            collected_at=now - timedelta(hours=30),
        )
    )
    db_session.flush()

    run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    vf = db_session.query(VulnerabilityFinding).filter_by(asset_id=asset.id, vuln_key="CONFIG-SMB-LAN-EXPOSED").first()
    assert vf.match_classification == "INSUFFICIENT_EVIDENCE"
    assert vf.match_confidence <= 45

    # Now add fresh M02 snapshot with firewall disabled AND no 445 listener (contradictory with peer M04 open 445)
    db_session.add(
        HostPostureSnapshot(
            organization_id=org.id,
            sensor_id=sensor.id,
            asset_id=asset.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({
                "status": "Disabled",
                "profiles": [{"name": "Private", "enabled": False, "default_inbound": "Allow"}],
            }),
            listening_ports_json=json.dumps([]),
            collected_at=now,
        )
    )
    db_session.flush()

    run_vulnerability_scan(db_session, org=org, asset_id=asset.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    db_session.refresh(vf)
    assert vf.match_classification == "INSUFFICIENT_EVIDENCE"
    assert vf.match_confidence <= 45


def test_m05_tenant_isolation_demo_mode_and_historical_reclassification(db_session):
    """Ensure org/demo isolation and verify historical CONFIRMED finding is reclassified without deleting history."""
    org_a, asset_a, sensor_a = _create_org_asset_sensor(db_session, name_suffix="tenant-a", is_demo=False)
    org_b, asset_b, _ = _create_org_asset_sensor(db_session, name_suffix="tenant-b", is_demo=False)
    org_demo, asset_demo, _ = _create_org_asset_sensor(db_session, name_suffix="demo", is_demo=True)
    now = datetime.utcnow()

    # Org A had a historical CONFIRMED finding + open linked platform Finding
    db_session.add(
        NetworkScanRun(
            organization_id=org_a.id,
            sensor_id=sensor_a.id,
            consent_id="c-a",
            target_cidr="192.168.0.0/24",
            scan_mode="ARP+PING+MDNS+SSDP+PORTS",
            status="COMPLETED",
            completed_at=now,
            is_demo=False,
        )
    )
    db_session.add(
        NetworkDevice(
            organization_id=org_a.id,
            ip_address="192.168.0.102",
            mac_address=None,
            open_ports_json=json.dumps([{"port": 445, "service": "SMB"}]),
            last_seen=now,
            is_demo=False,
        )
    )
    db_session.add(
        HostPostureSnapshot(
            organization_id=org_a.id,
            sensor_id=sensor_a.id,
            asset_id=asset_a.id,
            os_platform="Windows",
            firewall_profiles_json=json.dumps({
                "status": "All Enabled",
                "profiles": [{"name": "Private", "enabled": True, "default_inbound": "Block"}],
            }),
            listening_ports_json=json.dumps([]),
            collected_at=now,
            is_demo=False,
        )
    )
    old_scan = VulnerabilityScanRunFactory = None  # created below via model
    from backend.app.models.vulnerabilities import VulnerabilityScanRun
    old_run = VulnerabilityScanRun(
        organization_id=org_a.id,
        asset_id=asset_a.id,
        status="COMPLETED",
        scan_mode="OFFLINE_CACHE_ONLY",
        started_at=now - timedelta(hours=1),
        completed_at=now - timedelta(hours=1),
        is_demo=False,
    )
    db_session.add(old_run)
    db_session.flush()

    old_vf = VulnerabilityFinding(
        organization_id=org_a.id,
        asset_id=asset_a.id,
        scan_run_id=old_run.id,
        vuln_key="CONFIG-SMB-LAN-EXPOSED",
        component_key="config:smb_445",
        finding_type="SERVICE_EXPOSURE_CONFIG",
        title="SMB service (TCP 445) exposed on local network",
        description="Old finding",
        severity="Medium",
        affected_product="SMB Service (TCP 445)",
        match_confidence=90,
        match_classification="CONFIRMED",
        exposure_level="LAN_EXPOSED",
        priority_score=152.0,
        priority_rank="P3",
        data_source="M04 Network Scanner",
        remediation_status="Open",
        is_fixed=False,
        first_seen_at=now - timedelta(hours=1),
        last_seen_at=now - timedelta(hours=1),
        is_demo=False,
    )
    db_session.add(old_vf)
    db_session.flush()
    db_session.add(
        VulnerabilityFindingHistory(
            organization_id=org_a.id,
            vuln_finding_id=old_vf.id,
            scan_run_id=old_run.id,
            event_type="NEW",
            details_json="{}",
            recorded_at=now - timedelta(hours=1),
            is_demo=False,
        )
    )
    linked_f = Finding(
        organization_id=org_a.id,
        asset_id=asset_a.id,
        category="vulnerability",
        source_check="M05_VULN_ENGINE",
        finding_fingerprint=f"m05:{asset_a.id}:CONFIG-SMB-LAN-EXPOSED:config:smb_445",
        title="SMB service (TCP 445) exposed on local network",
        severity="Medium",
        status="open",
        evidence="Old M04 self-scan evidence",
        recommendation="Old recommendation",
        is_demo=False,
    )
    db_session.add(linked_f)
    db_session.flush()

    # Re-scan Org A -> reclassified to False Positive, history preserved, linked Finding resolved
    run_vulnerability_scan(db_session, org=org_a, asset_id=asset_a.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    db_session.refresh(old_vf)
    db_session.refresh(linked_f)
    assert old_vf.match_classification == "POSSIBLE_FALSE_POSITIVE"
    assert old_vf.remediation_status == "False Positive"
    assert linked_f.status == "resolved"
    hist_events = [
        h.event_type
        for h in db_session.query(VulnerabilityFindingHistory)
        .filter_by(vuln_finding_id=old_vf.id)
        .order_by(VulnerabilityFindingHistory.recorded_at.asc())
        .all()
    ]
    assert hist_events == ["NEW", "RECLASSIFIED"]

    # Org B and Demo org must NOT see Org A's 192.168.0.102 NetworkDevice
    run_vulnerability_scan(db_session, org=org_b, asset_id=asset_b.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    run_vulnerability_scan(db_session, org=org_demo, asset_id=asset_demo.id, scan_mode="OFFLINE_CACHE_ONLY", refresh_sources=False)
    assert db_session.query(VulnerabilityFinding).filter_by(organization_id=org_b.id).count() == 0
    assert db_session.query(VulnerabilityFinding).filter_by(organization_id=org_demo.id).count() == 0
