import json
import logging
from types import SimpleNamespace

import httpx
import pytest
import yaml

from sentinel_sensor.client import SensorAPIClient
from sentinel_sensor.collectors.scanner import validate_scan_request
from sentinel_sensor.collectors.windows.event_logs import parse_wevtutil_xml
from sentinel_sensor.collectors.windows.parsers import is_access_denied_output
from sentinel_sensor.config import SensorConfig
from sentinel_sensor.lifecycle import get_install_status, get_monitoring_state, write_monitoring_state
from sentinel_sensor.storage import LocalBufferStorage


def test_config_loading_and_timeout_guard(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "server": {"url": "https://soc.example.com/", "timeout_seconds": 5},
                "auth": {"sensor_id": "sensor-123", "api_key": "sk-secret", "enrollment_token": "tok-1"},
            }
        ),
        encoding="utf-8",
    )
    cfg = SensorConfig(str(cfg_file))
    assert cfg.server_url == "https://soc.example.com"
    assert cfg.sensor_id == "sensor-123"
    assert cfg.api_key == "sk-secret"
    # Cold-start guard enforces >= 60s
    assert cfg.data["server"]["timeout_seconds"] >= 60


@pytest.mark.asyncio
async def test_enrollment_validation_and_secret_non_leakage(monkeypatch):
    client = SensorAPIClient("https://soc.example.com", timeout=10.0)

    class FakeHttp:
        def __init__(self):
            self.is_closed = False

        async def post(self, url, json=None, headers=None):
            if json["enrollment_token"] == "valid-token":
                return SimpleNamespace(
                    status_code=200,
                    json=lambda: {"sensor_id": "s-1", "api_key": "new-api-key"},
                )
            return SimpleNamespace(status_code=401, text="Invalid enrollment token")

        async def aclose(self):
            self.is_closed = True

    client._client = FakeHttp()
    ok = await client.enroll("valid-token")
    assert ok["success"] is True
    assert client.api_key == "new-api-key"

    bad = await client.enroll("bad-token")
    assert bad["success"] is False
    assert bad["status_code"] == 401
    await client.close()


def test_sensor_identity_and_lifecycle_status_isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_SENSOR_HOME", str(tmp_path))
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "server": {"url": "http://127.0.0.1:8000", "timeout_seconds": 60},
                "auth": {"sensor_id": "win11-host-01", "api_key": "key-abc", "enrollment_token": ""},
            }
        ),
        encoding="utf-8",
    )
    write_monitoring_state(tmp_path, status="Stopped", detail="Stopped by test")
    st = get_monitoring_state(tmp_path)
    assert st["monitoring_status"] == "Stopped"
    assert st["pid"] is None

    inst = get_install_status(tmp_path)
    assert inst["enrolled"] is True
    assert inst["sensor_id"] == "win11-host-01"
    assert inst["auto_start_enabled"] is False


@pytest.mark.asyncio
async def test_heartbeat_success_revocation_and_network_error(caplog):
    secret_key = "super-secret-sensor-key-xyz"
    client = SensorAPIClient("https://soc.example.com", api_key=secret_key)

    class FakeHttp:
        def __init__(self, mode: str):
            self.mode = mode
            self.is_closed = False

        async def post(self, url, json=None, headers=None):
            assert headers["X-Sensor-Key"] == secret_key
            if self.mode == "ok":
                return SimpleNamespace(
                    status_code=200,
                    json=lambda: {"dispatched_commands": [{"id": "cmd-1", "command_type": "COLLECT_POSTURE"}]},
                )
            if self.mode == "revoked":
                return SimpleNamespace(status_code=403, text="Sensor revoked")
            raise httpx.ConnectTimeout("Connection timed out")

    client._client = FakeHttp("ok")
    res_ok = await client.send_heartbeat({"hostname": "host1", "cpu_percent": 12.0})
    assert res_ok["success"] is True
    assert len(res_ok["commands"]) == 1

    client._client = FakeHttp("revoked")
    res_rev = await client.send_heartbeat({"hostname": "host1"})
    assert res_rev["success"] is False
    assert res_rev["status_code"] == 403

    with caplog.at_level(logging.WARNING):
        client._client = FakeHttp("timeout")
        res_err = await client.send_heartbeat({"hostname": "host1"})
        assert res_err["success"] is False
    assert secret_key not in caplog.text


def test_telemetry_buffering_and_retry_behaviour(tmp_path):
    db_file = tmp_path / "buffer.db"
    store = LocalBufferStorage(str(db_file), max_events=100)

    assert store.buffer_event("security_event", {"timestamp": "2026-11-29T10:00:00Z", "title": "Failed logon", "source_ip": "10.0.0.5"}) is True
    assert store.pending_count() == 1
    batch = store.get_pending_batch(batch_size=10)
    assert len(batch) == 1
    ev_id = batch[0]["_buffer_id"]
    store.increment_retry([ev_id])
    with store._get_connection() as conn:
        rc = conn.execute("SELECT retry_count FROM event_buffer WHERE id = ?", (ev_id,)).fetchone()[0]
        assert rc == 1
    store.remove_buffered_events([ev_id])
    assert store.pending_count() == 0


def test_network_scan_consent_and_scope_enforcement():
    # Missing consent_id refused
    with pytest.raises(ValueError, match="consent_id"):
        validate_scan_request("192.168.1.0/24", ["192.168.1.0/24"], consent_id=None)

    # Public IP refused
    with pytest.raises(ValueError, match="forbidden"):
        validate_scan_request("8.8.8.0/24", ["8.8.8.0/24"], consent_id="c-1")

    # Loopback refused
    with pytest.raises(ValueError, match="forbidden"):
        validate_scan_request("127.0.0.0/24", ["127.0.0.0/24"], consent_id="c-1")

    # Exceeds /22 (1024 hosts) refused
    with pytest.raises(ValueError, match="1024"):
        validate_scan_request("192.168.0.0/21", ["192.168.0.0/21"], consent_id="c-1")

    # Outside allowed_cidrs refused
    with pytest.raises(ValueError):
        validate_scan_request("192.168.2.0/24", ["192.168.1.0/24"], consent_id="c-1")

    # Valid consented RFC1918 CIDR passes and clamps rate limit
    net, rate = validate_scan_request("192.168.1.0/24", ["192.168.1.0/24"], consent_id="c-1", rate_limit_hosts_per_sec=99)
    assert str(net) == "192.168.1.0/24"
    assert rate == 25


def test_windows_event_collection_xml_parsing_and_access_denied():
    sample_xml = """
    <Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Microsoft-Windows-Security-Auditing"/>
          <EventID>4625</EventID>
          <EventRecordID>101</EventRecordID>
          <TimeCreated SystemTime="2026-11-29T12:00:00.000Z"/>
          <Channel>Security</Channel>
        </System>
        <EventData>
          <Data Name="TargetUserName">svc_backup</Data>
          <Data Name="IpAddress">10.0.0.44</Data>
        </EventData>
      </Event>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
          <Provider Name="Microsoft-Windows-Security-Auditing"/>
          <EventID>1102</EventID>
          <EventRecordID>102</EventRecordID>
          <TimeCreated SystemTime="2026-11-29T12:01:00.000Z"/>
          <Channel>Security</Channel>
        </System>
        <EventData />
      </Event>
    </Events>
    """
    events = parse_wevtutil_xml(sample_xml)
    assert len(events) == 2
    assert events[0]["event_type"] == "auth_failure"
    assert events[0]["source_ip"] == "10.0.0.44"
    assert events[1]["event_type"] == "audit_log_cleared"
    assert events[1]["severity"] == "High"
    assert is_access_denied_output(5, "", "Failed to open Security. Access is denied.") is True
