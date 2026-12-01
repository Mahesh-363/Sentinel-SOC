"""Sentinel SOC User-Level Sensor Installer, Lifecycle CLI, and Runner (zero elevation)."""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentinel_sensor.client import SensorAPIClient
from sentinel_sensor.config import SensorConfig
from sentinel_sensor.controller import run_controller_forever
from sentinel_sensor.lifecycle import (
    DEFAULT_CONTROLLER_PORT,
    get_install_status,
    get_user_install_dir,
    install_user_level,
    remove_windows_logon_startup,
    start_user_monitoring,
    stop_user_monitoring,
    uninstall_user_level,
    update_user_level,
)
from sentinel_sensor.service import SentinelSensorService


def _default_config_path(work_dir: Path, explicit_config: str | None) -> str:
    if explicit_config:
        return explicit_config
    local_adjacent = work_dir / "config.yaml"
    installed_cfg = get_user_install_dir() / "config.yaml"
    if work_dir.resolve() == get_user_install_dir().resolve() and local_adjacent.exists():
        return str(local_adjacent)
    if installed_cfg.exists():
        return str(installed_cfg)
    return "config.yaml"


async def enroll_cli(token: str, server_url: str, config_path: str = "config.yaml") -> bool:
    config = SensorConfig(config_path)
    config.data["server"]["url"] = server_url.rstrip("/")
    timeout = float(config.data["server"].get("timeout_seconds", 60))
    client = SensorAPIClient(server_url=server_url, timeout=timeout)
    print(f"Connecting to Sentinel SOC at {server_url} with single-use pairing code...")
    try:
        res = await client.enroll(token)
    finally:
        await client.close()
    if res.get("success"):
        data = res["data"]
        config.set_credentials(data["sensor_id"], data["api_key"])
        print("[SUCCESS] Sensor successfully paired and enrolled.")
        print(f"  Sensor ID: {data['sensor_id']}")
        print(f"  Asset ID:  {data['asset_id']}")
        print(f"  Config:    {config.config_path}")
        return True
    print(f"[ERROR] Enrollment failed: {res.get('error') or res}")
    return False


def main():
    parser = argparse.ArgumentParser(description="Sentinel SOC Sensor CLI (User-Controlled, Zero Auto-Start)")
    parser.add_argument("--enroll", type=str, help="One-time pairing code generated in web UI")
    parser.add_argument("--server", type=str, default="http://localhost:8000", help="Sentinel SOC API Server URL")
    parser.add_argument("--install-user", action="store_true", help="Install at user level (%%LOCALAPPDATA%%\\SentinelSensor) with NO logon auto-start")
    parser.add_argument("--update", action="store_true", help="Update installed user-level sensor package without losing credentials")
    parser.add_argument("--uninstall", action="store_true", help="Cleanly stop sensor, remove legacy tasks, config, and buffer")
    parser.add_argument("--start", action="store_true", help="Start background user-controlled monitoring for the installed sensor")
    parser.add_argument("--stop", action="store_true", help="Gracefully stop running monitoring while preserving config and telemetry buffer")
    parser.add_argument("--controller", action="store_true", help="Run idle localhost-only sensor controller (enables UI Start/Stop without continuous monitoring)")
    parser.add_argument("--controller-port", type=int, default=DEFAULT_CONTROLLER_PORT, help="Localhost port for --controller (default 7432)")
    parser.add_argument("--remove-autostart", action="store_true", help="Remove legacy automatic Windows logon scheduled task / HKCU Run entry")
    parser.add_argument("--status", action="store_true", help="Print sensor installation, enrollment, and live monitoring status")
    parser.add_argument("--run", action="store_true", help="Run sensor monitoring loops in current process")
    parser.add_argument("--once", action="store_true", help="Used with --run: execute one heartbeat + posture + telemetry cycle and exit")
    parser.add_argument("--config", type=str, default=None, help="Optional explicit config path")

    args = parser.parse_args()
    work_dir = Path(os.path.dirname(os.path.abspath(__file__)))
    resolved_config = _default_config_path(work_dir, args.config)

    if args.install_user:
        info = install_user_level(work_dir, args.server)
        print(json.dumps(info, indent=2))
        if args.enroll:
            ok = asyncio.run(enroll_cli(args.enroll, args.server, config_path=info["config_path"]))
            if not ok:
                sys.exit(1)
    elif args.enroll:
        ok = asyncio.run(enroll_cli(args.enroll, args.server, config_path=resolved_config))
        if not ok:
            sys.exit(1)
    elif args.update:
        print(json.dumps(update_user_level(work_dir), indent=2))
    elif args.uninstall:
        print(json.dumps(uninstall_user_level(local_sensor_dir=work_dir), indent=2))
    elif args.remove_autostart:
        print(json.dumps(remove_windows_logon_startup(), indent=2))
    elif args.start:
        res = start_user_monitoring()
        print(json.dumps(res, indent=2))
        if res.get("monitoring_status") == "Error":
            sys.exit(1)
    elif args.stop:
        print(json.dumps(stop_user_monitoring(), indent=2))
    elif args.controller:
        run_controller_forever(host="127.0.0.1", port=args.controller_port)
    elif args.status:
        print(json.dumps(get_install_status(), indent=2))
    elif args.run:
        service = SentinelSensorService(config_path=resolved_config)
        try:
            if args.once:
                ok = asyncio.run(service.run_once())
                sys.exit(0 if ok else 1)
            ok = asyncio.run(service.start())
            sys.exit(0 if ok else 1)
        except KeyboardInterrupt:
            service.stop()
            print("\nSensor stopped by operator.")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
