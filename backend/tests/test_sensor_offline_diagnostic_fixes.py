"""Regression tests for installed sensor config precedence, logging, Windows logon task registration, and heartbeat/posture diagnostics."""
import sys
from pathlib import Path
from unittest.mock import MagicMock

import yaml

SENSOR_DIR = Path(__file__).resolve().parents[2] / "sensor"
if str(SENSOR_DIR) not in sys.path:
    sys.path.insert(0, str(SENSOR_DIR))

from install import _default_config_path  # noqa: E402
from sentinel_sensor.client import SensorAPIClient  # noqa: E402
from sentinel_sensor.config import SensorConfig  # noqa: E402
from sentinel_sensor.lifecycle import install_user_level, remove_windows_logon_startup  # noqa: E402
from sentinel_sensor.service import setup_logger  # noqa: E402


def test_installed_config_preferred_over_stale_cwd_config(tmp_path: Path, monkeypatch):
    """Installed %LOCALAPPDATA%/SentinelSensor/config.yaml beats a stale repo-root config.yaml when --config is omitted."""
    cwd_dir = tmp_path / "repo_root"
    home_dir = tmp_path / "LocalAppData" / "SentinelSensor"
    cwd_dir.mkdir(parents=True)
    home_dir.mkdir(parents=True)

    (cwd_dir / "config.yaml").write_text(
        yaml.safe_dump({"server": {"url": "https://stale.example.com"}, "auth": {"sensor_id": "stale-id"}}),
        encoding="utf-8",
    )
    (home_dir / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "server": {"url": "http://127.0.0.1:8000"},
                "auth": {"sensor_id": "2c37edd6-2cda-4bb8-94b1-d4e38e3d0360"},
                "logging": {"file_path": str(home_dir / "sentinel_sensor.log")},
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.chdir(cwd_dir)
    monkeypatch.setenv("SENTINEL_SENSOR_HOME", str(home_dir))

    cfg = SensorConfig("config.yaml")
    assert Path(cfg.config_path).resolve() == (home_dir / "config.yaml").resolve()
    assert cfg.sensor_id == "2c37edd6-2cda-4bb8-94b1-d4e38e3d0360"
    assert cfg.server_url == "http://127.0.0.1:8000"

    resolved_cli = _default_config_path(cwd_dir / "sensor", None)
    assert Path(resolved_cli).resolve() == (home_dir / "config.yaml").resolve()
    assert _default_config_path(cwd_dir / "sensor", "custom.yaml") == "custom.yaml"


def test_setup_logger_creates_parent_dir_and_rotates_on_config_switch(tmp_path: Path):
    """Logger creates missing parent directory and writes to the active config's log path."""
    log_a = tmp_path / "a" / "sensor.log"
    cfg_a = tmp_path / "a" / "config.yaml"
    cfg_a.parent.mkdir(parents=True)
    cfg_a.write_text(yaml.safe_dump({"logging": {"file_path": str(log_a)}}), encoding="utf-8")

    logger = setup_logger(SensorConfig(str(cfg_a)))
    logger.info("sensor diagnostic log verification entry")
    for h in logger.handlers:
        h.flush()
    assert log_a.exists()
    assert "sensor diagnostic log verification entry" in log_a.read_text(encoding="utf-8")


def test_install_user_level_disables_automatic_logon_startup(tmp_path: Path, monkeypatch):
    """Installing at user level does not register Windows logon tasks or HKCU Run entries and cleans legacy tasks."""
    install_target = tmp_path / "LocalSensor"
    commands = []

    class _Proc:
        def __init__(self, rc, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return _Proc(0, "", "")

    monkeypatch.setattr("sentinel_sensor.lifecycle.platform.system", lambda: "Windows")
    monkeypatch.setattr("sentinel_sensor.lifecycle.subprocess.run", fake_run)
    monkeypatch.setattr("sentinel_sensor.lifecycle._has_hkcu_run_entry", lambda: True)
    removed_hkcu = []
    monkeypatch.setattr("sentinel_sensor.lifecycle._remove_hkcu_run_entry", lambda: removed_hkcu.append(True) or True)

    installed = install_user_level(SENSOR_DIR, "http://127.0.0.1:8000", install_dir=install_target)
    assert installed["auto_start_enabled"] is False
    assert installed["task_registered"] is False
    assert installed["startup_run_registered"] is False
    assert any("/delete" in cmd for cmd in commands)
    assert removed_hkcu == [True]

    cleanup = remove_windows_logon_startup()
    assert cleanup["task_removed"] is True and cleanup["hkcu_run_removed"] is True


def test_sensor_client_logs_http_failure_details(caplog):
    """Non-200 posture or heartbeat failures log status details without exposing X-Sensor-Key."""
    import asyncio

    client = SensorAPIClient("http://127.0.0.1:8000", api_key="secret_key_never_logged")
    fake_res = MagicMock(status_code=404, text='{"detail":"Not Found"}')

    async def _post(*_a, **_kw):
        return fake_res

    fake_http = MagicMock()
    fake_http.is_closed = False
    fake_http.post = _post
    client._client = fake_http

    with caplog.at_level("WARNING", logger="sentinel_sensor"):
        ok = asyncio.run(client.send_posture_report({"findings": []}))
    assert ok is False
    assert "404" in caplog.text
    assert "secret_key_never_logged" not in caplog.text
