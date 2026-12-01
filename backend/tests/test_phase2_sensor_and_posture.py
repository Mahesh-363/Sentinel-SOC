"""Phase 2 (M01 & M02) acceptance tests: Windows 11 fixtures, posture, findings, governance, lifecycle."""
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

SENSOR_DIR = Path(__file__).resolve().parents[2] / "sensor"
if str(SENSOR_DIR) not in sys.path:
    sys.path.insert(0, str(SENSOR_DIR))

from sentinel_sensor.collectors.windows.event_logs import collect_windows_security_events, parse_wevtutil_xml
from sentinel_sensor.collectors.windows.parsers import (
    parse_bitlocker_output,
    parse_defender_output,
    parse_firewall_output,
    parse_installed_software_output,
    parse_listening_ports,
    parse_local_admins_output,
    parse_rdp_output,
    parse_smb1_output,
    parse_windows_update_output,
)
from sentinel_sensor.lifecycle import install_user_level, uninstall_user_level, update_user_level
from sentinel_sensor.storage import LocalBufferStorage


def _load_fixture(name: str) -> dict:
    return json.loads((SENSOR_DIR / "tests" / "fixtures" / name).read_text(encoding="utf-8"))


def _call_raw(fn, rec: dict):
    return fn(rec["rc"], rec["out"], rec["err"])


def _register(client: TestClient, email: str, org_name: str, password: str = "StrongPass#2026!"):
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Sensor Lead", "organization_name": org_name},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    return org_id, {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}


def test_windows11_posture_parsers_against_real_anonymized_fixtures():
    """Unit tests verifying every Windows 11 check parses anonymized real outputs & privilege boundaries."""
    fx = _load_fixture("win11_posture_real_anonymized.json")

    def_res, def_cap, def_f = _call_raw(parse_defender_output, fx["defender"])
    assert def_cap == "Available" and def_res["realtime_protection_enabled"] is True
    assert def_f[0]["status"] == "pass" and "SignatureLastUpdated" not in def_f[0]["evidence"]

    disabled_def, _, disabled_f = parse_defender_output(0, '{"AMServiceEnabled":true,"AntivirusEnabled":false,"RealTimeProtectionEnabled":false,"AntivirusSignatureAge":10}', "")
    assert disabled_def["status"] == "Disabled"
    assert any(f["severity"] == "Critical" and f["status"] == "open" for f in disabled_f)
    assert any(f["severity"] == "Medium" and f["status"] == "open" for f in disabled_f)

    fw_res, fw_cap, fw_f = _call_raw(parse_firewall_output, fx["firewall"])
    assert fw_cap == "Available" and fw_res["status"] == "All Enabled" and len(fw_res["profiles"]) == 3
    assert fw_f[0]["status"] == "pass"

    bl_res, bl_cap, bl_f = _call_raw(parse_bitlocker_output, fx["bitlocker_access_denied"])
    assert bl_cap == "requires administrator" and bl_res["status"] == "requires administrator"
    assert bl_f[0]["status"] == "requires_admin"

    bl_enc, _, bl_enc_f = _call_raw(parse_bitlocker_output, fx["bitlocker_elevated_sample"])
    assert bl_enc["status"] == "Encrypted" and bl_enc_f[0]["status"] == "pass"

    wu_res, wu_cap, wu_f = _call_raw(parse_windows_update_output, fx["windows_update"])
    assert wu_cap == "Available" and wu_res["latest_hotfix_id"] == "KB5132056" and wu_f[0]["status"] == "pass"

    adm_res, adm_cap, adm_f = _call_raw(parse_local_admins_output, fx["local_admins"])
    assert adm_cap == "Available" and len(adm_res["members"]) == 2 and adm_f[0]["status"] == "pass"

    rdp_res, rdp_cap, rdp_f = parse_rdp_output(
        fx["rdp"]["rc"], fx["rdp"]["out"], fx["rdp"]["err"],
        fx["rdp_nla"]["rc"], fx["rdp_nla"]["out"], fx["rdp_nla"]["err"],
    )
    assert rdp_cap == "Available" and rdp_res["rdp_enabled"] is False and rdp_f[0]["status"] == "pass"

    rdp_vuln, _, rdp_vuln_f = parse_rdp_output(0, '{"fDenyTSConnections":0}', "", 0, '{"UserAuthentication":0}', "")
    assert rdp_vuln["rdp_enabled"] is True and rdp_vuln_f[0]["severity"] == "High"

    smb_res, smb_cap, smb_f = _call_raw(parse_smb1_output, fx["smb1"])
    assert smb_cap == "Available" and smb_res["smb1_enabled"] is False and smb_f[0]["status"] == "pass"
    _, _, smb_open = parse_smb1_output(0, '{"EnableSMB1Protocol":true}', "")
    assert smb_open[0]["severity"] == "Critical" and smb_open[0]["status"] == "open"

    ports, ports_cap, port_findings = parse_listening_ports(fx["listening_ports"])
    assert ports_cap == "Partial (some PIDs require administrator)" and len(ports) == 4
    assert any("445" in f["title"] for f in port_findings)
    assert any("3389" in f["title"] and "requires administrator" in f["evidence"] for f in port_findings)
    assert all("6379" not in f["title"] for f in port_findings)  # 127.0.0.1 loopback ignored safely

    sw, sw_cap, sw_f = _call_raw(parse_installed_software_output, fx["installed_software"])
    assert sw_cap == "Available" and len(sw) == 4 and sw_f[0]["status"] == "pass"


def test_windows11_event_log_parser_and_cursor(tmp_path: Path, monkeypatch):
    """Verify XML event parsing, access-denied Security fallback, and high-water cursor dedupe."""
    fx = _load_fixture("win11_events_real_anonymized.json")
    sec_evs = parse_wevtutil_xml(fx["security_4625_xml"])
    assert sec_evs[0]["event_type"] == "auth_failure" and sec_evs[0]["source_ip"] == "192.168.1.99"

    def_evs = parse_wevtutil_xml(fx["defender_xml"])
    assert def_evs[0]["event_type"] == "malware_detection" and def_evs[0]["raw_payload"]["record_id"] == 758

    sys_evs = parse_wevtutil_xml(fx["system_xml"])
    assert any(e["event_type"] == "service_installed" for e in sys_evs)

    class _FakeProc:
        def __init__(self, rc, out, err):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def fake_run(cmd, **_kwargs):
        channel = cmd[2]
        if channel == "Security":
            return _FakeProc(fx["security_access_denied"]["rc"], "", fx["security_access_denied"]["err"])
        if "Defender" in channel:
            return _FakeProc(0, fx["defender_xml"], "")
        return _FakeProc(0, fx["system_xml"], "")

    monkeypatch.setattr("sentinel_sensor.collectors.windows.event_logs.subprocess.run", fake_run)
    store = LocalBufferStorage(db_path=str(tmp_path / "buf.db"))
    collected, caps = collect_windows_security_events(cursor_store=store, max_events=25)
    assert caps["security_logs"] == "requires administrator"
    assert len(collected) == 3
    assert store.get_cursor("win_evtx:System") == "43118"


def test_posture_routes_auth_rbac_findings_isolation_and_config(client: TestClient):
    """Verify M01/M02 routes require auth/roles, store real findings cleanly, and enforce org isolation."""
    # All new routes require authentication
    assert client.get("/api/v1/sensors/release-info").status_code == 401
    assert client.get("/api/v1/posture/findings").status_code == 401
    assert client.get("/api/v1/posture/sensors/fake-id").status_code == 401
    assert client.patch("/api/v1/sensors/fake-id/config", json={}).status_code == 401
    assert client.post("/api/v1/sensors/fake-id/update", json={}).status_code == 401
    assert client.post("/api/v1/sensors/fake-id/scan-posture").status_code == 401
    assert client.delete("/api/v1/sensors/fake-id").status_code == 401
    assert client.post("/api/v1/sensors/posture", json={}).status_code == 401

    org_a, headers_a = _register(client, "p2_owner_a@defense.org", "Phase2 Alpha")
    org_b, headers_b = _register(client, "p2_owner_b@defense.org", "Phase2 Beta")

    # Viewer cannot mutate sensor config/update/scan/delete
    inv = client.post("/api/v1/organizations/invites", headers=headers_a, json={"email": "p2_viewer@defense.org", "role": "Viewer"}).json()["invite_token"]
    _, viewer_headers = _register(client, "p2_viewer@defense.org", "Viewer Own")
    client.post("/api/v1/organizations/invites/accept", headers=viewer_headers, json={"token": inv})
    viewer_org_a_headers = {"Authorization": viewer_headers["Authorization"], "X-Organization-Id": org_a}

    tok = client.post("/api/v1/sensors/generate-token", headers=headers_a, json={"name": "win11-laptop-01", "os_type": "Windows"}).json()
    sid = tok["id"]
    enroll = client.post("/api/v1/sensors/enroll", json={"enrollment_token": tok["enrollment_token"], "hostname": "WORKSTATION-01", "os_type": "Windows", "sensor_version": "2.0.0"}).json()
    skey_headers = {"X-Sensor-Key": enroll["api_key"]}

    assert client.patch(f"/api/v1/sensors/{sid}/config", headers=viewer_org_a_headers, json={"permissions": {"collect_ports": False}}).status_code == 403
    assert client.post(f"/api/v1/sensors/{sid}/update", headers=viewer_org_a_headers, json={}).status_code == 403
    assert client.post(f"/api/v1/sensors/{sid}/scan-posture", headers=viewer_org_a_headers).status_code == 403
    assert client.delete(f"/api/v1/sensors/{sid}", headers=viewer_org_a_headers).status_code == 403

    # Upload real posture snapshot + finding, verify cross-org block & lifecycle resolution
    assert client.post("/api/v1/sensors/posture", headers={**skey_headers, "X-Organization-Id": org_b}, json={"findings": []}).status_code == 403

    report = {
        "sensor_version": "2.0.0",
        "os_platform": "Windows",
        "os_version": "Windows 11",
        "is_elevated": False,
        "defender": {"status": "Enabled", "realtime_protection_enabled": True, "signature_age_days": 0},
        "firewall": {"status": "Disabled: Public", "profiles": [{"name": "Public", "enabled": False}]},
        "bitlocker": {"status": "requires administrator", "volumes": []},
        "capabilities": {"defender": "Available", "bitlocker": "requires administrator"},
        "findings": [
            {
                "id": "win-firewall-disabled",
                "source_check": "windows_firewall",
                "title": "Windows Firewall Disabled on Public",
                "severity": "High",
                "status": "open",
                "evidence": "Public=False",
                "recommendation": "Enable Public firewall profile.",
            },
            {
                "id": "win-bitlocker-requires-admin",
                "source_check": "bitlocker",
                "title": "BitLocker Status Requires Administrator",
                "severity": "Informational",
                "status": "requires_admin",
                "evidence": "Access denied under standard user.",
                "recommendation": "Verify BitLocker in Windows Settings.",
            },
        ],
    }
    post_res = client.post("/api/v1/sensors/posture", headers=skey_headers, json=report)
    assert post_res.status_code == 200 and post_res.json()["findings_upserted"] == 2

    # Org A reads posture & findings; Org B cannot
    assert client.get(f"/api/v1/posture/sensors/{sid}", headers=headers_a).json()["snapshot"]["is_elevated"] is False
    assert client.get(f"/api/v1/posture/sensors/{sid}", headers=headers_b).status_code == 404
    assert len(client.get("/api/v1/posture/findings", headers=headers_b).json()) == 0

    # Re-submitting without the disabled firewall finding resolves it automatically
    report["firewall"] = {"status": "All Enabled", "profiles": [{"name": "Public", "enabled": True}]}
    report["findings"] = [report["findings"][1]]
    post2 = client.post("/api/v1/sensors/posture", headers=skey_headers, json=report)
    assert post2.status_code == 200 and post2.json()["findings_resolved"] == 1

    # Queue update + scan-posture via unified SensorCommand table and verify single queue delivery on heartbeat
    assert client.post(f"/api/v1/sensors/{sid}/update", headers=headers_a, json={"target_version": "2.0.1"}).status_code == 200
    assert client.post(f"/api/v1/sensors/{sid}/scan-posture", headers=headers_a).status_code == 200
    hb = client.post("/api/v1/sensors/heartbeat", headers=skey_headers, json={"sensor_version": "2.0.0"}).json()
    actions = {c["action"] for c in hb["dispatched_commands"]}
    assert {"UPDATE_SENSOR", "RUN_POSTURE_CHECK"}.issubset(actions)
    assert hb["update_available"] is True

    # Delete sensor cleans up
    assert client.delete(f"/api/v1/sensors/{sid}", headers=headers_a).status_code == 200


def test_user_level_install_update_and_uninstall(tmp_path: Path, monkeypatch):
    """User-level install, update, and clean uninstall run in temp home without admin privileges."""
    install_target = tmp_path / "UserSensorHome"
    monkeypatch.setattr("sentinel_sensor.lifecycle.platform.system", lambda: "Linux")  # avoid touching user's Task Scheduler during pytest

    from sentinel_sensor.collectors.base import SENSOR_VERSION

    installed = install_user_level(SENSOR_DIR, "http://127.0.0.1:8000", install_dir=install_target)
    assert (install_target / "install.py").exists() and (install_target / "config.yaml").exists()
    assert installed["version"] == SENSOR_VERSION

    updated = update_user_level(SENSOR_DIR, install_dir=install_target)
    assert updated["updated_version"] == SENSOR_VERSION

    uninstalled = uninstall_user_level(install_dir=install_target)
    assert uninstalled["removed_install_dir"] is True
    assert not install_target.exists()

    import subprocess
    help_proc = subprocess.run(
        [sys.executable, str(SENSOR_DIR / "install.py"), "--help"],
        capture_output=True, text=True, timeout=10,
    )
    assert help_proc.returncode == 0 and "--install-user" in help_proc.stdout and "--uninstall" in help_proc.stdout
