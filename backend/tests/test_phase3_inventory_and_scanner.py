"""Comprehensive Phase 3 (M03 + M04) backend inventory, consent, safety scope, RBAC, and isolation tests."""
import json
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from backend.app.models.auth import AuditLog, Organization, OrganizationMembership, User
from backend.app.models.detections import DetectionResult, DetectionRule
from backend.app.models.findings import Finding
from backend.app.models.network import (
    DeviceConnectionHistory,
    Network,
    NetworkDevice,
    NetworkScanRun,
    ScanConsent,
    SensorInternetContext,
)
from backend.app.core.security import hash_password


def _register_and_enroll(client: TestClient, email: str, org_name: str, sensor_name: str = "win11-laptop-01"):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword!123",
            "full_name": "Sec Owner",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 200
    token = reg.json()["access_token"]
    org_id = reg.json()["organizations"][0]["id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-Id": org_id}

    # Disable demo mode so real-mode guards & real telemetry ingest run end-to-end
    dm = client.post("/api/v1/demo-mode", headers=headers, json={"enabled": False})
    assert dm.status_code == 200

    sensor_res = client.post(
        "/api/v1/sensors/generate-token",
        headers=headers,
        json={"name": sensor_name, "os_type": "Windows", "profile": "Home Office"},
    )
    assert sensor_res.status_code == 200
    enroll_tok = sensor_res.json()["enrollment_token"]

    enroll = client.post(
        "/api/v1/sensors/enroll",
        json={
            "enrollment_token": enroll_tok,
            "hostname": sensor_name,
            "os_type": "Windows",
            "os_version": "Windows 11 Home 23H2",
            "sensor_version": "3.0.0",
        },
    )
    assert enroll.status_code == 200
    api_key = enroll.json()["api_key"]
    sensor_id = enroll.json()["sensor_id"]
    sensor_headers = {"X-Sensor-Key": api_key}
    return headers, org_id, sensor_id, sensor_headers


def _create_viewer_headers(client: TestClient, db_session, org_id: str, viewer_email: str):
    u = User(
        email=viewer_email,
        hashed_password=hash_password("ViewerPassword!123"),
        full_name="Read Only Viewer",
        is_active=True,
    )
    db_session.add(u)
    db_session.flush()
    db_session.add(OrganizationMembership(user_id=u.id, organization_id=org_id, role="Viewer"))
    db_session.commit()

    login = client.post(
        "/api/v1/auth/login",
        json={"email": viewer_email, "password": "ViewerPassword!123"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}", "X-Organization-Id": org_id}


def test_phase3_consent_scope_safety_and_audit_enforcement(client: TestClient, db_session):
    headers, org_id, sensor_id, sensor_headers = _register_and_enroll(
        client, "p3scope@defense.org", "Phase3 Scope Defense"
    )

    # 1. Public, loopback, link-local, CGNAT, oversized, and malformed targets must be refused (400)
    bad_cidrs = [
        "8.8.8.0/24",
        "1.1.1.1/32",
        "127.0.0.0/24",
        "169.254.1.0/24",
        "100.64.0.0/24",
        "192.168.0.0/16",  # > 1024 hosts
        "192.168.1.1; whoami",
        "not-a-cidr",
        "2001:db8::/64",
    ]
    for bad in bad_cidrs:
        r_sub = client.post(
            "/api/v1/network/subnets",
            headers=headers,
            json={"name": "Bad Net", "cidr": bad, "network_type": "Home Office"},
        )
        assert r_sub.status_code == 400, f"Expected 400 for subnet {bad}, got {r_sub.status_code}"

        r_con = client.post(
            "/api/v1/network/scan-consents",
            headers=headers,
            json={"cidr": bad, "sensor_id": sensor_id, "confirmed_ownership": True},
        )
        assert r_con.status_code == 400, f"Expected 400 for consent {bad}, got {r_con.status_code}"

        r_scan = client.post(
            "/api/v1/network/scans",
            headers=headers,
            json={"target_cidr": bad, "sensor_id": sensor_id},
        )
        assert r_scan.status_code == 400, f"Expected 400 for scan {bad}, got {r_scan.status_code}"

    # 2. Missing explicit ownership checkbox must fail 400
    no_chk = client.post(
        "/api/v1/network/scan-consents",
        headers=headers,
        json={"cidr": "192.168.50.0/24", "sensor_id": sensor_id, "confirmed_ownership": False},
    )
    assert no_chk.status_code == 400

    # 3. Scanning a valid RFC1918 subnet without an active consent must be refused (403 + Audit)
    no_consent = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={"target_cidr": "192.168.50.0/24", "sensor_id": sensor_id},
    )
    assert no_consent.status_code == 403

    # Also verify sensor direct scan result without consent is rejected (403)
    unconsented_upload = client.post(
        "/api/v1/sensors/network-scan-result",
        headers=sensor_headers,
        json={"target_cidr": "192.168.50.0/24", "devices": []},
    )
    assert unconsented_upload.status_code == 403

    # 4. Record explicit consent with rate limit > max (clamped to <= 25 hosts/s)
    consent_res = client.post(
        "/api/v1/network/scan-consents",
        headers=headers,
        json={
            "cidr": "192.168.50.0/24",
            "sensor_id": sensor_id,
            "purpose": "Authorized home lab device audit",
            "confirmed_ownership": True,
            "rate_limit_hosts_per_sec": 999,
        },
    )
    assert consent_res.status_code == 200
    consent = consent_res.json()
    assert consent["cidr"] == "192.168.50.0/24"
    assert consent["rate_limit_hosts_per_sec"] == 25
    assert consent["is_active"] is True

    # 5. Out-of-scope scan referencing that consent_id must be rejected (403)
    out_of_scope = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={
            "target_cidr": "192.168.99.0/24",
            "sensor_id": sensor_id,
            "consent_id": consent["id"],
        },
    )
    assert out_of_scope.status_code == 403

    # 6. Strict sub-CIDR within consented range is allowed and queues command + run
    sub_scan = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={
            "target_cidr": "192.168.50.0/25",
            "sensor_id": sensor_id,
            "consent_id": consent["id"],
            "rate_limit_hosts_per_sec": 12,
            "scan_ports": True,
        },
    )
    assert sub_scan.status_code == 200
    run_data = sub_scan.json()
    assert run_data["status"] == "QUEUED"
    assert run_data["target_cidr"] == "192.168.50.0/25"
    assert run_data["rate_limit_applied"] == 12
    assert run_data["command_id"] is not None

    # 7. Concurrent duplicate in-flight scan on same sensor/CIDR rejected (409)
    dup_scan = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={
            "target_cidr": "192.168.50.0/25",
            "sensor_id": sensor_id,
            "consent_id": consent["id"],
        },
    )
    assert dup_scan.status_code == 409

    # 8. Heartbeat delivers RUN_NETWORK_SCAN command to sensor with scope params
    hb = client.post(
        "/api/v1/sensors/heartbeat",
        headers=sensor_headers,
        json={"sensor_version": "3.0.0", "status": "Active"},
    )
    assert hb.status_code == 200
    dispatched = hb.json()["dispatched_commands"]
    assert any(c["action"] == "RUN_NETWORK_SCAN" and c["id"] == run_data["command_id"] for c in dispatched)

    # 9. Revoking consent immediately disables scope and blocks new scans
    rev = client.post(f"/api/v1/network/scan-consents/{consent['id']}/revoke", headers=headers)
    assert rev.status_code == 200
    blocked_after_revoke = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={"target_cidr": "192.168.50.0/24", "sensor_id": sensor_id},
    )
    assert blocked_after_revoke.status_code == 403

    actions = [a.action for a in db_session.query(AuditLog).filter(AuditLog.organization_id == org_id).all()]
    assert "SCAN_REJECTED_NO_CONSENT" in actions
    assert "SCAN_RESULT_REJECTED_NO_CONSENT" in actions
    assert "SCAN_CONSENT_RECORDED" in actions
    assert "SCAN_REJECTED_OUT_OF_SCOPE" in actions
    assert "NETWORK_SCAN_QUEUED" in actions
    assert "SCAN_CONSENT_REVOKED" in actions


def test_phase3_inventory_mac_dedupe_random_mac_alerts_trust_and_findings(client: TestClient, db_session):
    headers, org_id, sensor_id, sensor_headers = _register_and_enroll(
        client, "p3inv@defense.org", "Phase3 Inventory Org"
    )

    # Create consent + queued scan for 192.168.50.0/24
    c_res = client.post(
        "/api/v1/network/scan-consents",
        headers=headers,
        json={"cidr": "192.168.50.0/24", "sensor_id": sensor_id, "confirmed_ownership": True},
    )
    consent_id = c_res.json()["id"]
    scan_res = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={"target_cidr": "192.168.50.0/24", "sensor_id": sensor_id, "consent_id": consent_id},
    )
    run_id = scan_res.json()["id"]
    cmd_id = scan_res.json()["command_id"]

    # First passive telemetry: gateway + unknown device + randomized MAC phone + internet context
    tel1 = client.post(
        "/api/v1/sensors/telemetry",
        headers=sensor_headers,
        json={
            "sensor_version": "3.0.0",
            "gateway_ip": "192.168.50.1",
            "subnet_cidr": "192.168.50.0/24",
            "interface_name": "Wi-Fi",
            "wifi_ssid": "HomeSecNet",
            "internet_context": {
                "public_ip": "151.101.1.69",
                "asn": "AS64512",
                "isp_org": "Example Fiber ISP",
                "approx_country": "IN",
                "lookup_source": "ipify + Team Cymru DNS",
                "wifi_ssid": "HomeSecNet",
                "wifi_bssid_masked": "aa:bb:cc:**:**:01",
                "wifi_security": "WPA2-Personal",
                "wifi_signal_percent": 88,
                "adapter_name": "Wi-Fi",
                "gateway_ip": "192.168.50.1",
                "subnet_cidr": "192.168.50.0/24",
                "hotspot_active": False,
                "limits_note": "OS blocks precise GPS/BSSID geolocation without location permission.",
            },
            "discovered_devices": [
                {
                    "ip_address": "192.168.50.1",
                    "mac_address": "00:11:22:33:44:55",
                    "vendor": "ASUS",
                    "device_type": "Router",
                    "device_confidence": 92,
                    "classification_basis": ["Default gateway", "IEEE OUI"],
                    "discovery_method": "ARP",
                },
                {
                    "ip_address": "192.168.50.45",
                    "mac_address": "d8-3a-dd-11-22-33",
                    "hostname": "livingroom-pi",
                    "vendor": "Raspberry Pi Trading Ltd",
                    "device_type": "IoT",
                    "device_confidence": 75,
                    "classification_basis": ["IEEE OUI", "mDNS _ssh._tcp"],
                    "discovery_method": "ARP+MDNS",
                },
                {
                    "ip_address": "192.168.50.60",
                    "mac_address": "02:aa:bb:cc:dd:ee",  # Locally administered bit set (randomized)
                    "hostname": "pixel-phone",
                    "vendor": "Fake Vendor That Should Be Cleared",
                    "device_type": "Mobile",
                    "device_confidence": 65,
                    "discovery_method": "ARP",
                },
            ],
        },
    )
    assert tel1.status_code == 200
    assert tel1.json()["devices_updated"] == 3
    assert tel1.json()["new_devices"] == 3

    devs = client.get("/api/v1/network/devices", headers=headers).json()
    assert len(devs) == 3
    pi_dev = next(d for d in devs if d["mac_address"] == "D8:3A:DD:11:22:33")
    rand_dev = next(d for d in devs if d["hostname"] == "pixel-phone")
    gw_dev = next(d for d in devs if d["ip_address"] == "192.168.50.1")

    assert gw_dev["is_trusted"] is True and gw_dev["trust_status"] == "Trusted"
    assert pi_dev["is_trusted"] is False and pi_dev["trust_status"] == "Unknown"
    assert rand_dev["mac_is_randomized"] is True
    assert rand_dev["vendor"] is None  # No OUI vendor fabricated for randomized MAC

    # Verify NEW_UNAUTHORIZED_LAN_DEVICE alert was emitted once per unknown non-gateway device (2 alerts)
    rules = db_session.query(DetectionRule).filter(
        DetectionRule.organization_id == org_id,
        DetectionRule.rule_code == "NEW_UNAUTHORIZED_LAN_DEVICE",
    ).all()
    assert len(rules) == 1
    alerts_before = db_session.query(DetectionResult).filter(
        DetectionResult.organization_id == org_id,
        DetectionResult.rule_id == rules[0].id,
    ).all()
    assert len(alerts_before) == 2

    # Second upload via active scan: DHCP changed livingroom-pi IP from .45 to .88 + same MAC + open Telnet finding
    scan_upload = client.post(
        "/api/v1/sensors/network-scan-result",
        headers=sensor_headers,
        json={
            "scan_run_id": run_id,
            "command_id": cmd_id,
            "consent_id": consent_id,
            "target_cidr": "192.168.50.0/24",
            "status": "COMPLETED",
            "rate_limit_applied": 15,
            "gateway_ip": "192.168.50.1",
            "gateway_mac": "00:11:22:33:44:55",
            "devices": [
                {
                    "ip_address": "192.168.50.88",  # Changed DHCP IP!
                    "mac_address": "D8:3A:DD:11:22:33",
                    "hostname": "livingroom-pi",
                    "vendor": "Raspberry Pi Trading Ltd",
                    "device_type": "IoT",
                    "device_confidence": 85,
                    "discovery_method": "PING+ARP+PORTS",
                    "open_ports": [{"port": 23, "service": "Telnet"}, {"port": 22, "service": "SSH"}],
                },
                {
                    "ip_address": "192.168.50.61",  # New IP + rotated randomized MAC but matching hostname+subnet
                    "mac_address": "06:99:88:77:66:55",
                    "hostname": "pixel-phone",
                    "device_type": "Mobile",
                    "discovery_method": "ARP",
                },
            ],
            "findings": [
                {
                    "id": "lan-telnet-192-168-50-88",
                    "title": "Unencrypted Telnet service exposed on local device",
                    "severity": "High",
                    "target": "192.168.50.88:23",
                    "description": "Port 23 (Telnet) responded on livingroom-pi during authorized LAN scan.",
                    "remediation": "Disable Telnet and use SSH with key authentication.",
                }
            ],
        },
    )
    assert scan_upload.status_code == 200
    up_body = scan_upload.json()
    assert up_body["new_devices"] == 0
    assert up_body["updated_devices"] == 2
    assert up_body["findings_recorded"] == 1

    # Confirm deduplication: still 3 total devices, livingroom-pi IP updated, history recorded IP_CHANGED
    devs_after = client.get("/api/v1/network/devices", headers=headers).json()
    assert len(devs_after) == 3
    pi_after = next(d for d in devs_after if d["id"] == pi_dev["id"])
    assert pi_after["ip_address"] == "192.168.50.88"
    assert pi_after["is_online"] is True

    hist = client.get(f"/api/v1/network/devices/{pi_dev['id']}/history", headers=headers).json()
    event_types = [h["event_type"] for h in hist]
    assert "FIRST_SEEN" in event_types
    assert "IP_CHANGED" in event_types

    # Confirm ZERO duplicate NEW_UNAUTHORIZED_LAN_DEVICE alerts were created
    alerts_mid = db_session.query(DetectionResult).filter(
        DetectionResult.organization_id == org_id,
        DetectionResult.rule_id == rules[0].id,
    ).all()
    assert len(alerts_mid) == 2

    # Mark livingroom-pi Trusted + add notes -> should resolve its open alert & log TRUST_CHANGED
    patch_res = client.patch(
        f"/api/v1/network/devices/{pi_dev['id']}",
        headers=headers,
        json={"trust_status": "Trusted", "notes": "Homelab Pi - Telnet disabled pending reboot"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["is_trusted"] is True
    assert patch_res.json()["trust_status"] == "Trusted"
    assert patch_res.json()["notes"] == "Homelab Pi - Telnet disabled pending reboot"

    resolved_cnt = db_session.query(DetectionResult).filter(
        DetectionResult.organization_id == org_id,
        DetectionResult.rule_id == rules[0].id,
        DetectionResult.status == "Resolved",
    ).count()
    assert resolved_cnt == 1

    # Check Internet Status & Disclaimer
    inet = client.get("/api/v1/network/internet-status", headers=headers).json()
    assert len(inet) == 1
    assert inet[0]["public_ip"] == "151.101.1.69"
    assert inet[0]["asn"] == "AS64512"
    assert "Approximate" in inet[0]["geo_disclaimer"]
    assert inet[0]["wifi_ssid"] == "HomeSecNet"

    # Check Findings list includes the M04 Telnet finding
    findings = client.get("/api/v1/posture/findings", headers=headers).json()
    assert any(f["category"] == "network_scan" and "Telnet" in f["title"] for f in findings)

    # Check real topology links use OBSERVED gateway and proper subnet matching
    topo = client.get("/api/v1/network/topology", headers=headers).json()
    assert any(n["node_type"] == "GATEWAY" and n["ip_address"] == "192.168.50.1" for n in topo["nodes"])
    assert topo["observed_links"] >= 3


def test_phase3_rbac_tenant_isolation_and_privacy_purge(client: TestClient, db_session):
    headers_a, org_a, sensor_a, _ = _register_and_enroll(client, "org_a_owner@defense.org", "Org A")
    headers_b, org_b, sensor_b, _ = _register_and_enroll(client, "org_b_owner@defense.org", "Org B")
    viewer_headers_a = _create_viewer_headers(client, db_session, org_a, "viewer_a@defense.org")

    # Org A grants consent and registers gateway integration
    con_a = client.post(
        "/api/v1/network/scan-consents",
        headers=headers_a,
        json={"cidr": "192.168.10.0/24", "sensor_id": sensor_a, "confirmed_ownership": True},
    )
    assert con_a.status_code == 200
    consent_a_id = con_a.json()["id"]

    gw_a = client.post(
        "/api/v1/network/integrations",
        headers=headers_a,
        json={"name": "Branch Router", "integration_type": "Generic Router", "target_host": "192.168.10.1", "port": 443},
    )
    assert gw_a.status_code == 200
    sync_a = client.post(f"/api/v1/network/integrations/{gw_a.json()['id']}/sync", headers=headers_a)
    assert sync_a.status_code == 200
    assert sync_a.json()["devices_synced"] == 0  # Real mode never fabricates devices

    # Viewer role in Org A is blocked (403) on mutating network endpoints
    assert client.post(
        "/api/v1/network/scan-consents",
        headers=viewer_headers_a,
        json={"cidr": "192.168.20.0/24", "confirmed_ownership": True},
    ).status_code == 403
    assert client.post(
        "/api/v1/network/scans",
        headers=viewer_headers_a,
        json={"target_cidr": "192.168.10.0/24", "sensor_id": sensor_a},
    ).status_code == 403
    assert client.post(
        "/api/v1/network/subnets",
        headers=viewer_headers_a,
        json={"name": "VNet", "cidr": "192.168.20.0/24"},
    ).status_code == 403

    # Tenant isolation: Org B cannot read or mutate Org A's consent, gateway, or subnets
    assert len(client.get("/api/v1/network/scan-consents", headers=headers_b).json()) == 0
    assert client.post(f"/api/v1/network/scan-consents/{consent_a_id}/revoke", headers=headers_b).status_code == 404
    assert client.post(f"/api/v1/network/integrations/{gw_a.json()['id']}/sync", headers=headers_b).status_code == 404

    # Privacy purge on Org A removes its Phase 3 inventory tables while leaving Org B untouched
    con_b = client.post(
        "/api/v1/network/scan-consents",
        headers=headers_b,
        json={"cidr": "10.20.0.0/24", "sensor_id": sensor_b, "confirmed_ownership": True},
    )
    assert con_b.status_code == 200

    # Demo Mode seeds Phase 3 demo data cleanly, blocks live active scan queueing, and cleans up on disable
    dm_on = client.post("/api/v1/demo-mode", headers=headers_a, json={"enabled": True})
    assert dm_on.status_code == 200
    assert len(client.get("/api/v1/network/scan-consents", headers=headers_a).json()) >= 1
    assert len(client.get("/api/v1/network/internet-status", headers=headers_a).json()) >= 1
    assert (
        client.post(
            "/api/v1/network/scans",
            headers=headers_a,
            json={"target_cidr": "192.168.10.0/24", "sensor_id": sensor_a},
        ).status_code
        == 400
    )
    dm_off = client.post("/api/v1/demo-mode", headers=headers_a, json={"enabled": False})
    assert dm_off.status_code == 200

    purge_res = client.delete(
        "/api/v1/privacy/organization-data",
        headers=headers_a,
    )
    assert purge_res.status_code == 200

    assert db_session.query(ScanConsent).filter(ScanConsent.organization_id == org_a).count() == 0
    assert db_session.query(Network).filter(Network.organization_id == org_a).count() == 0
    assert db_session.query(NetworkDevice).filter(NetworkDevice.organization_id == org_a).count() == 0
    assert db_session.query(NetworkScanRun).filter(NetworkScanRun.organization_id == org_a).count() == 0
    assert db_session.query(DeviceConnectionHistory).filter(DeviceConnectionHistory.organization_id == org_a).count() == 0
    assert db_session.query(SensorInternetContext).filter(SensorInternetContext.organization_id == org_a).count() == 0
    assert db_session.query(ScanConsent).filter(ScanConsent.organization_id == org_b).count() == 1


def test_phase3_multi_consent_revoke_and_failed_scan_sync(client: TestClient, db_session):
    """Audit regression: revoking older consent preserves shared active CIDR & FAILED ack syncs NetworkScanRun."""
    headers, org_id, sensor_id, sensor_headers = _register_and_enroll(
        client, "p3audit@defense.org", "Phase3 Audit Closure Org"
    )
    from backend.app.models.assets import Sensor

    # Seed two active consents covering the same subnet CIDR (192.168.50.0/24)
    c1 = client.post(
        "/api/v1/network/scan-consents",
        headers=headers,
        json={"cidr": "192.168.50.0/24", "sensor_id": sensor_id, "confirmed_ownership": True},
    ).json()
    c2 = client.post(
        "/api/v1/network/scan-consents",
        headers=headers,
        json={"cidr": "192.168.50.0/24", "sensor_id": sensor_id, "confirmed_ownership": True},
    ).json()
    run2 = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={"target_cidr": "192.168.50.0/24", "sensor_id": sensor_id, "consent_id": c2["id"]},
    ).json()

    # Revoking older consent c1 must preserve 192.168.50.0/24 because c2 is still active
    assert client.post(f"/api/v1/network/scan-consents/{c1['id']}/revoke", headers=headers).status_code == 200
    sensor_obj = db_session.query(Sensor).filter(Sensor.id == sensor_id).first()
    assert "192.168.50.0/24" in json.loads(sensor_obj.scan_scope_json or "{}").get("allowed_cidrs", [])

    # Sensor acknowledges RUN_NETWORK_SCAN as FAILED -> NetworkScanRun must transition QUEUED -> FAILED
    hb = client.post("/api/v1/sensors/heartbeat", headers=sensor_headers, json={"sensor_version": "3.0.0"})
    assert hb.status_code == 200
    ack = client.post(
        "/api/v1/sensors/commands/acknowledge",
        headers=sensor_headers,
        json={
            "command_id": run2["command_id"],
            "action": "RUN_NETWORK_SCAN",
            "status": "FAILED",
            "details": "Simulated sensor refusal check",
        },
    )
    assert ack.status_code == 200
    scans = client.get("/api/v1/network/scans", headers=headers).json()
    matched = next(s for s in scans if s["id"] == run2["id"])
    assert matched["status"] == "FAILED"
    assert "Simulated sensor refusal" in (matched["error_message"] or "")

    # Revoking c2 cancels any freshly queued run tied directly to c2
    run3 = client.post(
        "/api/v1/network/scans",
        headers=headers,
        json={"target_cidr": "192.168.50.0/24", "sensor_id": sensor_id, "consent_id": c2["id"]},
    ).json()
    assert client.post(f"/api/v1/network/scan-consents/{c2['id']}/revoke", headers=headers).status_code == 200
    scans_after = client.get("/api/v1/network/scans", headers=headers).json()
    matched3 = next(s for s in scans_after if s["id"] == run3["id"])
    assert matched3["status"] == "REVOKED"
