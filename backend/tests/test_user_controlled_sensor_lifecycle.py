"""Comprehensive tests for user-controlled Windows sensor lifecycle, local controller security, and backend grants."""
import asyncio
import hashlib
import json
import sys
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import yaml
from fastapi.testclient import TestClient

SENSOR_DIR = Path(__file__).resolve().parents[2] / "sensor"
if str(SENSOR_DIR) not in sys.path:
    sys.path.insert(0, str(SENSOR_DIR))

from backend.app.models.assets import Sensor  # noqa: E402
from backend.app.models.auth import AuditLog  # noqa: E402
from backend.app.models.response import SensorCommand  # noqa: E402
from sentinel_sensor.config import SensorConfig  # noqa: E402
from sentinel_sensor.controller import build_controller_server, compute_grant_signature  # noqa: E402
from sentinel_sensor.lifecycle import (  # noqa: E402
    get_install_status,
    get_monitoring_state,
    install_user_level,
    start_user_monitoring,
    stop_user_monitoring,
)
from sentinel_sensor.service import SentinelSensorService, setup_logger  # noqa: E402
from sentinel_sensor.storage import LocalBufferStorage  # noqa: E402


def _register_org(client: TestClient, email: str, org_name: str, password: str = "StrongPass#2026!"):
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Sensor Operator", "organization_name": org_name},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    org_id = data["organizations"][0]["id"]
    return org_id, {"Authorization": f"Bearer {data['access_token']}", "X-Organization-Id": org_id}


def _install_temp_sensor(tmp_path: Path, server_url: str, sensor_id: str, api_key: str) -> Path:
    install_dir = tmp_path / "TempSentinelSensor"
    orig_sys = __import__("platform").system
    import sentinel_sensor.lifecycle as lc
    lc.platform.system = lambda: "Linux"
    try:
        install_user_level(SENSOR_DIR, server_url, install_dir=install_dir)
    finally:
        lc.platform.system = orig_sys

    cfg = SensorConfig(str(install_dir / "config.yaml"))
    cfg.set_credentials(sensor_id, api_key)
    cfg.data["collection"]["heartbeat_interval_seconds"] = 10
    cfg.data["collection"]["posture_interval_seconds"] = 300
    cfg.data["collection"]["telemetry_interval_seconds"] = 60
    cfg.save()
    return install_dir


def test_real_process_start_duplicate_block_graceful_stop_buffer_preserve_and_restart(tmp_path: Path, monkeypatch):
    """Real subprocess lifecycle: Start -> Running -> Duplicate blocked -> Stop -> Buffer intact -> Start again."""
    received = []

    class _SinkHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            received.append((self.path, raw))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            body = json.dumps({"status": "ok", "dispatched_commands": []}).encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    sink = HTTPServer(("127.0.0.1", 0), _SinkHandler)
    sink_thread = threading.Thread(target=sink.serve_forever, daemon=True)
    sink_thread.start()

    try:
        server_url = f"http://127.0.0.1:{sink.server_port}"
        install_dir = _install_temp_sensor(tmp_path, server_url, "11111111-2222-3333-4444-555555555555", "sak_test_key_1234567890")

        # Pre-seed an offline telemetry buffer event and verify stop preserves it intact
        buf = LocalBufferStorage(db_path=str(install_dir / "sentinel_sensor_buffer.db"))
        assert buf.buffer_event("security_event", {"title": "Buffered before start", "timestamp": "2026-11-28T09:00:00Z"})
        assert buf.pending_count() == 1

        # Avoid GUI pythonw mismatch in test runner by using current test interpreter
        monkeypatch.setattr("sentinel_sensor.lifecycle._resolve_runner_executable", lambda **_kw: sys.executable)

        st0 = get_monitoring_state(install_dir)
        assert st0["monitoring_status"] == "Stopped"

        res1 = start_user_monitoring(install_dir, wait_seconds=2.0)
        assert res1["started"] is True
        assert res1["monitoring_status"] == "Running"
        pid1 = res1["pid"]
        assert isinstance(pid1, int) and pid1 > 0

        # Duplicate start must be blocked while Running
        dup = start_user_monitoring(install_dir, wait_seconds=0.5)
        assert dup["started"] is False and dup["already_running"] is True and dup["pid"] == pid1

        # Wait briefly for Running state & at least one heartbeat to reach local listener
        deadline = time.time() + 12.0
        while time.time() < deadline and not any(p == "/api/v1/sensors/heartbeat" for p, _ in received):
            time.sleep(0.25)
        assert any(p == "/api/v1/sensors/monitoring-state" for p, _ in received)

        # Graceful stop transitions cleanly to Stopped and keeps config + buffer intact
        stopped = stop_user_monitoring(install_dir, timeout_seconds=8.0)
        assert stopped["stopped"] is True and stopped["was_running"] is True
        assert get_monitoring_state(install_dir)["monitoring_status"] == "Stopped"
        assert buf.pending_count() >= 1
        assert (install_dir / "config.yaml").exists()

        # Explicit restart works without re-enrollment
        res2 = start_user_monitoring(install_dir, wait_seconds=2.0)
        assert res2["started"] is True and res2["monitoring_status"] == "Running" and res2["pid"] != pid1
        stop_user_monitoring(install_dir, timeout_seconds=8.0)
    finally:
        sink.shutdown()
        sink.server_close()


def test_headless_pythonw_logger_handles_none_stdout(tmp_path: Path, monkeypatch):
    """setup_logger does not fail when sys.stdout is None (pythonw.exe behavior)."""
    cfg_file = tmp_path / "config.yaml"
    log_file = tmp_path / "logs" / "sensor.log"
    cfg_file.write_text(yaml.safe_dump({"logging": {"file_path": str(log_file)}}), encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", None)

    logger = setup_logger(SensorConfig(str(cfg_file)))
    logger.info("pythonw headless log message")
    for h in logger.handlers:
        h.flush()
    assert log_file.exists() and "pythonw headless log message" in log_file.read_text(encoding="utf-8")


def test_local_controller_security_origin_hmac_replay_and_remote_isolation(tmp_path: Path, monkeypatch):
    """Local controller enforces Origin, HMAC signature, nonce replay rejection, fixed actions, and remote mismatch."""
    sensor_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    api_key = "sak_controller_secret_key_abcdef"
    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    install_dir = _install_temp_sensor(tmp_path, "http://127.0.0.1:8000", sensor_id, api_key)

    calls = []
    monkeypatch.setattr("sentinel_sensor.controller.start_user_monitoring", lambda *_a, **_kw: calls.append("start") or {"started": True, "monitoring_status": "Running", "detail": "Started", "pid": 4242})
    monkeypatch.setattr("sentinel_sensor.controller.stop_user_monitoring", lambda *_a, **_kw: calls.append("stop") or {"stopped": True, "monitoring_status": "Stopped", "detail": "Stopped"})

    server = build_controller_server(host="127.0.0.1", port=0, install_dir=install_dir)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base = f"http://127.0.0.1:{port}"
        with httpx.Client(timeout=5.0) as hc:
            # Disallowed / missing Origin rejected with 403
            r_evil = hc.options(f"{base}/start", headers={"Origin": "https://evil.example.com", "Access-Control-Request-Method": "POST"})
            assert r_evil.status_code == 403
            assert hc.post(f"{base}/start", headers={"Origin": "https://evil.example.com"}).status_code == 403
            assert hc.get(f"{base}/status").status_code == 403

            # Health exposes zero secrets or sensor IDs
            r_health = hc.get(f"{base}/health", headers={"Origin": "http://localhost:3000"})
            assert r_health.status_code == 200 and sensor_id not in r_health.text and api_key not in r_health.text

            # Helper to build signed grants
            def _make_grant(sid=sensor_id, action="status", exp_offset=60, nonce="nonce_1234567890ab"):
                exp = int(time.time()) + exp_offset
                sig = compute_grant_signature(key_hash, sid, "org-1", "user-1", action, exp, nonce)
                return json.dumps({"sensor_id": sid, "organization_id": "org-1", "user_id": "user-1", "action": action, "exp": exp, "nonce": nonce, "signature": sig})

            # Valid preflight + start -> 200 + CORS headers
            r_opt = hc.options(f"{base}/start", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-sentinel-grant"})
            assert r_opt.status_code == 200 and r_opt.headers.get("access-control-allow-origin") == "http://localhost:3000"

            start_grant = _make_grant(action="start", nonce="nonce_start_000001")
            r_start = hc.post(f"{base}/start", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": start_grant})
            assert r_start.status_code == 200 and r_start.json()["monitoring_status"] == "Running"

            # Replaying same nonce is rejected (409)
            r_replay = hc.post(f"{base}/start", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": start_grant})
            assert r_replay.status_code == 409

            # Expired grant rejected (401)
            r_exp = hc.get(f"{base}/status", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": _make_grant(action="status", exp_offset=-10, nonce="nonce_exp_00000002")})
            assert r_exp.status_code == 401

            # Action mismatch rejected (403)
            r_mismatch = hc.post(f"{base}/stop", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": _make_grant(action="status", nonce="nonce_act_00000003")})
            assert r_mismatch.status_code == 403

            # Remote sensor mismatch returns 404 without exposing local sensor_id
            r_remote = hc.get(f"{base}/status", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": _make_grant(sid="remote-sensor-999", action="status", nonce="nonce_rem_00000004")})
            assert r_remote.status_code == 404 and sensor_id not in r_remote.text

            # Valid stop works
            r_stop = hc.post(f"{base}/stop", headers={"Origin": "http://localhost:3000", "X-Sentinel-Grant": _make_grant(action="stop", nonce="nonce_stop_0000005")})
            assert r_stop.status_code == 200 and r_stop.json()["monitoring_status"] == "Stopped"
            assert calls == ["start", "stop"]
    finally:
        server.shutdown()
        server.server_close()


def test_backend_control_grants_rbac_isolation_last_telemetry_and_honest_status(client: TestClient, db_session):
    """Verify control-grant RBAC/org isolation, revoked blocks, telemetry timestamp, and never faking Running."""
    org_a, owner_headers_a = _register_org(client, "lc_owner_a@defense.org", "Lifecycle Alpha")
    org_b, owner_headers_b = _register_org(client, "lc_owner_b@defense.org", "Lifecycle Beta")

    inv = client.post("/api/v1/organizations/invites", headers=owner_headers_a, json={"email": "lc_viewer@defense.org", "role": "Viewer"}).json()["invite_token"]
    _, viewer_headers_self = _register_org(client, "lc_viewer@defense.org", "Viewer Self Org")
    client.post("/api/v1/organizations/invites/accept", headers=viewer_headers_self, json={"token": inv})
    viewer_a_headers = {"Authorization": viewer_headers_self["Authorization"], "X-Organization-Id": org_a}

    tok = client.post("/api/v1/sensors/generate-token", headers=owner_headers_a, json={"name": "Win11-Controlled", "os_type": "Windows"}).json()
    sid = tok["id"]

    # Unauthenticated rejected; pending enrollment control-grant rejected
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", json={"action": "start"}).status_code == 401
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=owner_headers_a, json={"action": "start"}).status_code == 400

    # Enroll sensor -> MUST NOT be marked Running merely by enrollment or heartbeat
    enroll = client.post("/api/v1/sensors/enroll", json={"enrollment_token": tok["enrollment_token"], "hostname": "WIN11-HOST", "os_type": "Windows", "sensor_version": "2.0.0"}).json()
    skey_headers = {"X-Sensor-Key": enroll["api_key"]}
    client.post("/api/v1/sensors/heartbeat", headers=skey_headers, json={"sensor_version": "2.0.0"})

    sensors_list = client.get("/api/v1/sensors", headers=owner_headers_a).json()
    s_rec = next(s for s in sensors_list if s["id"] == sid)
    assert s_rec["status"] == "Online"
    assert s_rec["monitoring_status"] == "Stopped"  # Not Running merely because enrolled/heartbeat!
    assert s_rec["last_telemetry_at"] is None

    # Viewer blocked on start/stop (403) but allowed on status (200)
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=viewer_a_headers, json={"action": "start"}).status_code == 403
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=viewer_a_headers, json={"action": "stop"}).status_code == 403
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=viewer_a_headers, json={"action": "status"}).status_code == 200

    # Cross-org rejected (404)
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=owner_headers_b, json={"action": "start"}).status_code == 404

    # Owner gets signed start/stop grant without exposing api_key or api_key_hash
    grant_res = client.post(f"/api/v1/sensors/{sid}/control-grant", headers=owner_headers_a, json={"action": "start"})
    assert grant_res.status_code == 200
    gdata = grant_res.json()
    assert enroll["api_key"] not in grant_res.text
    assert gdata["grant"]["action"] == "start" and gdata["grant"]["signature"]

    # Sensor-authenticated monitoring-state transition & telemetry timestamp
    assert client.post("/api/v1/sensors/monitoring-state", json={"status": "Running"}).status_code == 401
    assert client.post("/api/v1/sensors/monitoring-state", headers=skey_headers, json={"status": "Running", "detail": "Started by user"}).status_code == 200
    assert client.post("/api/v1/sensors/telemetry", headers=skey_headers, json={"events": [], "discovered_devices": [], "active_connections_sample": []}).status_code == 200

    s_rec2 = next(s for s in client.get("/api/v1/sensors", headers=owner_headers_a).json() if s["id"] == sid)
    assert s_rec2["monitoring_status"] == "Running"
    assert s_rec2["last_telemetry_at"] is not None

    # If sensor goes offline while monitoring_status was Running, list_sensors reconciles it to Error
    db_sensor = db_session.query(Sensor).filter(Sensor.id == sid).first()
    db_sensor.last_heartbeat = datetime.utcnow() - timedelta(minutes=15)
    db_session.commit()
    s_rec3 = next(s for s in client.get("/api/v1/sensors", headers=owner_headers_a).json() if s["id"] == sid)
    assert s_rec3["status"] == "Offline" and s_rec3["monitoring_status"] == "Error"

    # Revoking sensor disables control grants and resets monitoring_status to Stopped
    assert client.post(f"/api/v1/sensors/{sid}/revoke", headers=owner_headers_a).status_code == 200
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=owner_headers_a, json={"action": "start"}).status_code == 400
    s_rec4 = next(s for s in client.get("/api/v1/sensors", headers=owner_headers_a).json() if s["id"] == sid)
    assert s_rec4["monitoring_status"] == "Stopped"

    assert db_session.query(AuditLog).filter(AuditLog.target_id == sid, AuditLog.action == "SENSOR_CONTROL_START_GRANTED").first() is not None
    assert db_session.query(AuditLog).filter(AuditLog.target_id == sid, AuditLog.action == "SENSOR_MONITORING_RUNNING").first() is not None


def test_revoked_sensor_heartbeat_triggers_immediate_stop(tmp_path: Path, monkeypatch):
    """HTTP 403 revocation on heartbeat sets _stop_event immediately rather than sleeping 300s."""
    install_dir = _install_temp_sensor(tmp_path, "http://127.0.0.1:8000", "sensor-rev-403", "sak_revoked")
    svc = SentinelSensorService(config_path=str(install_dir / "config.yaml"))
    svc.running = True
    svc._stop_event = asyncio.Event()

    async def fake_hb(*_args, **_kwargs):
        return {"status_code": 403, "success": False}

    monkeypatch.setattr(svc.client, "send_heartbeat", fake_hb)

    async def _run():
        ok = await svc._send_heartbeat_once()
        assert ok is False
        assert svc.running is False
        assert svc._stop_event.is_set() is True
        assert "revoked" in svc._stop_reason.lower()
        await svc.client.close()

    asyncio.run(_run())


def test_playbook_revocation_hygiene_and_demo_mode_control_grant_isolation(client: TestClient, db_session):
    """Playbook revocation mirrors endpoint hygiene; Demo Mode sensors cannot mint local control grants."""
    org_id, headers = _register_org(client, "pb_rev_owner@defense.org", "Playbook Rev Org")

    # Enroll active sensor
    tok = client.post("/api/v1/sensors/generate-token", headers=headers, json={"name": "Win-PB-Host", "os_type": "Windows"}).json()
    sid = tok["id"]
    enroll = client.post("/api/v1/sensors/enroll", json={"enrollment_token": tok["enrollment_token"], "hostname": "PB-HOST", "os_type": "Windows"}).json()
    asset_id = enroll["asset_id"]
    assert client.post("/api/v1/sensors/monitoring-state", headers={"X-Sensor-Key": enroll["api_key"]}, json={"status": "Running"}).status_code == 200

    # Queue a posture scan command before playbook revocation
    assert client.post(f"/api/v1/sensors/{sid}/scan-posture", headers=headers).status_code == 200
    assert db_session.query(SensorCommand).filter(SensorCommand.sensor_id == sid, SensorCommand.status == "QUEUED").count() == 1

    # Approve revoke_sensor_credential playbook
    playbooks = client.get("/api/v1/response/playbooks", headers=headers).json()
    revoke_pb = next(p for p in playbooks if p["action_type"] == "revoke_sensor_credential")
    probe_pb = next(p for p in playbooks if p["action_type"] == "safe_diagnostic_probe")

    trig = client.post("/api/v1/response/trigger", headers=headers, json={"playbook_id": revoke_pb["id"], "target_asset_id": asset_id}).json()
    dec = client.post(f"/api/v1/response/executions/{trig['id']}/decision", headers=headers, json={"decision": "Approved"})
    assert dec.status_code == 200

    db_sensor = db_session.query(Sensor).filter(Sensor.id == sid).first()
    db_session.refresh(db_sensor)
    assert db_sensor.status == "Revoked"
    assert db_sensor.monitoring_status == "Stopped"
    assert db_sensor.revoked_at is not None
    assert db_sensor.api_key_hash is None
    assert db_session.query(SensorCommand).filter(SensorCommand.sensor_id == sid, SensorCommand.status == "QUEUED").count() == 0
    assert db_session.query(SensorCommand).filter(SensorCommand.sensor_id == sid, SensorCommand.status == "REVOKED").count() == 1

    # Subsequent safe_diagnostic_probe must NOT queue onto revoked sensor
    trig_probe = client.post("/api/v1/response/trigger", headers=headers, json={"playbook_id": probe_pb["id"], "target_asset_id": asset_id}).json()
    assert client.post(f"/api/v1/response/executions/{trig_probe['id']}/decision", headers=headers, json={"decision": "Approved"}).status_code == 200
    assert db_session.query(SensorCommand).filter(SensorCommand.sensor_id == sid, SensorCommand.status == "QUEUED").count() == 0

    # Demo Mode sensor isolation & control-grant rejection
    assert client.post("/api/v1/demo-mode", headers=headers, json={"enabled": True}).status_code == 200
    demo_sensors = client.get("/api/v1/sensors", headers=headers).json()
    assert len(demo_sensors) >= 1
    demo_sid = demo_sensors[0]["id"]
    # Real sensor control-grant cannot be accessed while Demo Mode is active (404), and demo sensor itself cannot mint grant (400)
    assert client.post(f"/api/v1/sensors/{sid}/control-grant", headers=headers, json={"action": "start"}).status_code == 404
    assert client.post(f"/api/v1/sensors/{demo_sid}/control-grant", headers=headers, json={"action": "start"}).status_code == 400
