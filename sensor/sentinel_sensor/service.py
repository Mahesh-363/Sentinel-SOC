"""Sentinel SOC Sensor Service: user-controlled monitoring loops, posture checks, and safe shutdown."""
import asyncio
import ctypes
import logging
import os
import platform
import signal
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional

from sentinel_sensor.client import SensorAPIClient
from sentinel_sensor.collectors.connections import collect_active_connections
from sentinel_sensor.collectors.discovery import discover_local_devices
from sentinel_sensor.collectors.network import (
    collect_local_network_context,
    collect_public_internet_context,
)
from sentinel_sensor.collectors.posture import collect_host_posture
from sentinel_sensor.collectors.scanner import SafeNetworkScanner, validate_scan_request
from sentinel_sensor.collectors.security_logs import collect_security_events_with_status
from sentinel_sensor.collectors.system import collect_system_metrics
from sentinel_sensor.config import SensorConfig
from sentinel_sensor.lifecycle import (
    SingleInstanceMutex,
    _stop_signal_file,
    _write_pid_record,
    clear_pid_record,
    write_monitoring_state,
)
from sentinel_sensor.storage import LocalBufferStorage


def setup_logger(config: SensorConfig) -> logging.Logger:
    logger = logging.getLogger("sentinel_sensor")
    logger.disabled = False
    logger.setLevel(getattr(logging, config.data["logging"]["level"], logging.INFO))
    log_path = config.data["logging"]["file_path"]
    if not os.path.isabs(log_path):
        log_path = os.path.join(os.path.dirname(os.path.abspath(config.config_path)), log_path)
    abs_log_path = os.path.abspath(log_path)
    log_dir = os.path.dirname(abs_log_path)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    for h in logger.handlers:
        if isinstance(h, RotatingFileHandler) and os.path.abspath(getattr(h, "baseFilename", "")) == abs_log_path:
            return logger
    for h in list(logger.handlers):
        logger.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass
    handler = RotatingFileHandler(
        abs_log_path,
        maxBytes=config.data["logging"]["max_bytes"],
        backupCount=config.data["logging"]["backup_count"],
    )
    formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    # Guard headless pythonw.exe where sys.stdout is None.
    if sys.stdout is not None:
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(formatter)
        logger.addHandler(console)
    return logger


class SentinelSensorService:
    def __init__(self, config_path: str = "config.yaml"):
        self.config = SensorConfig(config_path)
        self.logger = setup_logger(self.config)
        self._install_dir = Path(os.path.dirname(os.path.abspath(self.config.config_path)))
        db_path = self.config.data["buffer"]["db_path"]
        if not os.path.isabs(db_path):
            db_path = os.path.join(str(self._install_dir), db_path)
        self.storage = LocalBufferStorage(
            db_path=db_path,
            max_events=self.config.data["buffer"]["max_buffered_events"],
        )
        self.client = SensorAPIClient(
            server_url=self.config.server_url,
            api_key=self.config.api_key,
            timeout=float(self.config.data["server"].get("timeout_seconds", 60)),
            verify_ssl=bool(self.config.data["server"].get("verify_ssl", True)),
        )
        self.permissions: Dict[str, Any] = {}
        self.scan_scope: Dict[str, Any] = {}
        self.capabilities: Dict[str, str] = {"system_metrics": "Available", "connections": "Available"}
        self._cached_software: Optional[List[Dict[str, Any]]] = None
        self._internet_cycle: int = 0
        self.running = False
        self._stop_event: Optional[asyncio.Event] = None
        self._thread_stop_event = threading.Event()
        self._stop_reason = "Monitoring stopped cleanly."
        self._mutex: Optional[SingleInstanceMutex] = None
        self._win_ctrl_handler = None

    async def _ensure_enrolled(self) -> bool:
        if self.config.api_key:
            return True
        token = self.config.enrollment_token
        if not token:
            self.logger.error("Sensor has no API key and no enrollment token. Enroll first.")
            return False
        enroll_res = await self.client.enroll(token, capabilities=self.capabilities)
        if not enroll_res.get("success"):
            self.logger.error(f"Enrollment failed: {enroll_res.get('error')}")
            return False
        data = enroll_res["data"]
        self.config.set_credentials(data["sensor_id"], data["api_key"])
        self.client.api_key = data["api_key"]
        self.permissions = data.get("permissions") or {}
        self.scan_scope = data.get("scan_scope") or {}
        self.logger.info(f"Sensor enrolled successfully (ID: {data['sensor_id']}).")
        return True

    def _register_shutdown_handlers(self, loop: asyncio.AbstractEventLoop) -> None:
        def _trigger_stop(reason: str) -> None:
            self._stop_reason = reason
            self.running = False
            self._thread_stop_event.set()
            if self._stop_event is not None:
                try:
                    loop.call_soon_threadsafe(self._stop_event.set)
                except RuntimeError:
                    pass

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, lambda _s, _f: _trigger_stop("Monitoring stopped by termination signal."))
            except Exception:
                pass
        if hasattr(signal, "SIGBREAK"):
            try:
                signal.signal(signal.SIGBREAK, lambda _s, _f: _trigger_stop("Monitoring stopped cleanly."))
            except Exception:
                pass

        if platform.system() == "Windows":
            try:
                handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

                def _on_ctrl(ctrl_type: int) -> bool:
                    # Handle Ctrl+C (0), Ctrl+Break (1), Close (2), Logoff (5), Shutdown (6).
                    if ctrl_type in (0, 1, 2, 5, 6):
                        msg = "Stopped cleanly during Windows logoff/shutdown." if ctrl_type in (2, 5, 6) else "Stopped by user."
                        _trigger_stop(msg)
                        return True
                    return False

                self._win_ctrl_handler = handler_type(_on_ctrl)
                ctypes.windll.kernel32.SetConsoleCtrlHandler(self._win_ctrl_handler, True)
            except Exception:
                pass

    async def _sleep_or_stop(self, seconds: float) -> None:
        if self._stop_event is None:
            await asyncio.sleep(seconds)
            return
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    async def _run_interruptible(self, func, *args) -> Optional[Any]:
        """Run blocking host collectors in a daemon thread so explicit Stop aborts waits immediately."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()

        def _worker() -> None:
            try:
                res = func(*args)
                try:
                    loop.call_soon_threadsafe(lambda: None if fut.done() else fut.set_result(res))
                except RuntimeError:
                    pass
            except BaseException as exc:
                try:
                    loop.call_soon_threadsafe(lambda e=exc: None if fut.done() else fut.set_exception(e))
                except RuntimeError:
                    pass

        threading.Thread(target=_worker, daemon=True).start()
        if self._stop_event is None:
            return await fut
        stop_wait = asyncio.create_task(self._stop_event.wait())
        fut_task = asyncio.ensure_future(fut)
        done, pending = await asyncio.wait({fut_task, stop_wait}, return_when=asyncio.FIRST_COMPLETED)
        if stop_wait in pending:
            stop_wait.cancel()
        if self._stop_event.is_set() and fut_task not in done:
            return None
        return fut_task.result()

    async def _watch_stop_signal(self) -> None:
        sig_path = _stop_signal_file(self._install_dir)
        while self.running:
            if sig_path.exists():
                self._stop_reason = "Monitoring stopped explicitly by user."
                self.logger.info("Explicit stop signal received; shutting down sensor cleanly.")
                try:
                    sig_path.unlink()
                except OSError:
                    pass
                self.stop()
                return
            await self._sleep_or_stop(0.5)

    async def start(self) -> bool:
        self._stop_event = asyncio.Event()
        self._thread_stop_event.clear()
        self.logger.info(
            "Starting Sentinel SOC Local Endpoint Sensor (sensor_id=%s, server=%s, config=%s)...",
            self.config.sensor_id or "unenrolled",
            self.config.server_url,
            os.path.abspath(self.config.config_path),
        )
        if not await self._ensure_enrolled():
            write_monitoring_state(self._install_dir, "Error", "Sensor is not enrolled.", pid=None, exit_code=1)
            await self.client.close()
            return False

        self._mutex = SingleInstanceMutex(self.config.sensor_id, target_dir=self._install_dir)
        if not self._mutex.acquire():
            self.logger.warning("Duplicate sensor start blocked: another instance is already running.")
            await self.client.close()
            return False

        self.running = True
        self._stop_reason = "Monitoring stopped cleanly by user."
        loop = asyncio.get_running_loop()
        self._register_shutdown_handlers(loop)
        _write_pid_record(self._install_dir, os.getpid(), self.config.sensor_id)
        write_monitoring_state(self._install_dir, "Running", "Monitoring active (user-started).", pid=os.getpid())
        await self.client.report_monitoring_state("Running", "Monitoring active (user-started).")

        exit_status = "Stopped"
        exit_code = 0
        try:
            await asyncio.gather(
                self._watch_stop_signal(),
                self._heartbeat_loop(),
                self._posture_loop(),
                self._telemetry_loop(),
                self._buffer_flush_loop(),
            )
            return True
        except asyncio.CancelledError:
            self._stop_reason = "Monitoring stopped cleanly."
            self.logger.info("Sensor service shutdown requested.")
            return True
        except Exception as exc:
            exit_status = "Error"
            exit_code = 1
            self._stop_reason = f"Sensor failed: {str(exc)[:180]}"
            self.logger.error("Sensor service terminated with error: %s", exc)
            return False
        finally:
            self.running = False
            self._thread_stop_event.set()
            if self._stop_event is not None:
                self._stop_event.set()
            try:
                await self.client.report_monitoring_state(exit_status, self._stop_reason)
            except Exception:
                pass
            clear_pid_record(self._install_dir, expected_pid=os.getpid())
            write_monitoring_state(self._install_dir, exit_status, self._stop_reason, pid=None, exit_code=exit_code)
            await self.client.close()
            if self._mutex is not None:
                self._mutex.release()
                self._mutex = None

    async def run_once(self) -> bool:
        """Execute a single heartbeat, posture check, and telemetry collection pass then exit."""
        self.logger.info(
            "Running single-pass sensor cycle (sensor_id=%s, server=%s, config=%s)...",
            self.config.sensor_id or "unenrolled",
            self.config.server_url,
            os.path.abspath(self.config.config_path),
        )
        if not await self._ensure_enrolled():
            await self.client.close()
            return False
        try:
            hb_ok = await self._send_heartbeat_once()
            if not hb_ok:
                return False
            await self._collect_and_send_posture(force_refresh_software=True)
            await self._collect_and_send_telemetry()
            return True
        finally:
            await self.client.close()

    async def _send_heartbeat_once(self) -> bool:
        metrics = await self._run_interruptible(collect_system_metrics)
        if metrics is None:
            return False
        conns = await self._run_interruptible(collect_active_connections, 10)
        if conns is None:
            return False
        metrics["active_connections_count"] = len(conns)
        hb_res = await self.client.send_heartbeat(metrics, capabilities=self.capabilities)
        if hb_res.get("status_code") == 403:
            self.logger.error("Sensor credentials were revoked by server; stopping service immediately.")
            self._stop_reason = "Sensor credentials revoked by server."
            self.stop()
            return False
        if not hb_res.get("success"):
            self.logger.warning("Heartbeat failed (status=%s).", hb_res.get("status_code", 0))
            return False
        self.logger.info("Heartbeat acknowledged by %s (status=Online).", self.config.server_url)
        if isinstance(hb_res.get("permissions"), dict):
            self.permissions = hb_res["permissions"]
        if isinstance(hb_res.get("scan_scope"), dict):
            self.scan_scope = hb_res["scan_scope"]
        for cmd in hb_res.get("commands", []):
            await self._handle_dispatched_command(cmd)
        return True

    async def _heartbeat_loop(self):
        interval = max(10, int(self.config.data["collection"]["heartbeat_interval_seconds"]))
        while self.running:
            try:
                await self._send_heartbeat_once()
            except Exception as exc:
                self.logger.error(f"Error in heartbeat loop: {exc}")
            await self._sleep_or_stop(interval)

    async def _collect_and_send_posture(self, force_refresh_software: bool = False) -> None:
        if not self.config.data["collection"].get("enable_posture_checks", True):
            return
        if self.permissions and not self.permissions.get("collect_posture", True):
            self.capabilities["host_posture"] = "Disabled by policy"
            return
        cached = None if force_refresh_software else self._cached_software
        report = await self._run_interruptible(collect_host_posture, self.permissions, cached)
        if report is None or not self.running:
            return
        if report.get("installed_software"):
            self._cached_software = report["installed_software"]
        self.capabilities.update(report.get("capabilities") or {})
        ok = await self.client.send_posture_report(report)
        self.logger.info(
            "Host posture %s (%d findings).",
            "uploaded" if ok else "upload skipped/failed",
            len(report.get("findings") or []),
        )

    async def _posture_loop(self):
        interval = max(60, int(self.config.data["collection"].get("posture_interval_seconds", 300)))
        cycle = 0
        while self.running:
            try:
                await self._collect_and_send_posture(force_refresh_software=(cycle % 6 == 0))
                cycle += 1
            except Exception as exc:
                self.logger.error(f"Error in posture loop: {exc}")
            await self._sleep_or_stop(interval)

    async def _collect_and_send_telemetry(self) -> None:
        events: List[Dict[str, Any]] = []
        if self.config.data["collection"].get("enable_security_logs", True) and self.permissions.get("collect_security_logs", True):
            allowed_ids = self.permissions.get("event_log_ids")
            max_ev = int(self.scan_scope.get("max_events_per_poll", 25))
            res = await self._run_interruptible(
                collect_security_events_with_status, allowed_ids, self.storage, max_ev
            )
            if res is None or not self.running:
                return
            events, log_caps = res
            self.capabilities.update(log_caps)
            for ev in events:
                self.storage.buffer_event("security_event", ev)
        else:
            self.capabilities["security_logs"] = "Disabled by policy"

        conns = []
        if self.config.data["collection"].get("enable_connection_monitoring", True):
            res_conns = await self._run_interruptible(
                collect_active_connections, int(self.config.data["collection"]["max_connections_sample"])
            )
            if res_conns is None or not self.running:
                return
            conns = res_conns

        net_ctx = await self._run_interruptible(collect_local_network_context) or {}
        if not self.running:
            return
        gateway_ip = net_ctx.get("gateway_ip")
        subnet_cidr = net_ctx.get("subnet_cidr")
        inet_ctx: Optional[Dict[str, Any]] = None
        if self._internet_cycle % 10 == 0:
            try:
                inet_ctx = await collect_public_internet_context()
            except Exception as exc:
                self.logger.debug("Public internet context lookup skipped: %s", exc)
        self._internet_cycle += 1

        devices = []
        if self.config.data["collection"].get("enable_device_discovery", True) and self.permissions.get("allow_network_discovery", True):
            res_dev = await self._run_interruptible(discover_local_devices, gateway_ip, subnet_cidr)
            if res_dev is None or not self.running:
                return
            devices = res_dev

        success = await self.client.send_telemetry_batch(
            events=events,
            discovered_devices=devices,
            connections=conns,
            gateway_ip=gateway_ip,
            subnet_cidr=subnet_cidr,
            interface_name=net_ctx.get("interface_name"),
            wifi_ssid=net_ctx.get("wifi_ssid"),
            hotspot_active=bool(net_ctx.get("hotspot_active", False)),
            internet_context=inet_ctx,
        )
        if success:
            self.logger.info(f"Telemetry dispatched: {len(events)} events, {len(devices)} devices, {len(conns)} conns.")
        else:
            self.logger.warning("Telemetry delivery failed; offline buffer retained.")

    async def _telemetry_loop(self):
        interval = max(15, int(self.config.data["collection"]["telemetry_interval_seconds"]))
        while self.running:
            try:
                await self._collect_and_send_telemetry()
            except Exception as exc:
                self.logger.error(f"Error in telemetry loop: {exc}")
            await self._sleep_or_stop(interval)

    async def _handle_dispatched_command(self, cmd: dict):
        cmd_id, action, params = cmd.get("id"), cmd.get("action"), cmd.get("params", {})
        if not cmd_id or not action:
            return
        if action in ("DIAGNOSTIC_PROBE", "RUN_POSTURE_CHECK"):
            if action == "RUN_POSTURE_CHECK":
                await self._collect_and_send_posture(force_refresh_software=True)
            await self.client.acknowledge_command(cmd_id, action, "SUCCESS", "Read-only sensor check executed cleanly.")
        elif action == "RUN_NETWORK_SCAN":
            if not self.permissions.get("allow_network_discovery", True):
                await self.client.acknowledge_command(cmd_id, action, "FAILED", "Network discovery disabled by sensor policy.")
                return
            allowed_cidrs = list(self.scan_scope.get("allowed_cidrs") or [])
            target_cidr = str(params.get("target_cidr") or "")
            consent_id = params.get("consent_id")
            rate_limit = int(params.get("rate_limit_hosts_per_sec") or 15)
            scan_ports = bool(params.get("scan_ports", True))
            scan_run_id = params.get("scan_run_id")
            try:
                validate_scan_request(target_cidr, allowed_cidrs, consent_id, rate_limit)
            except ValueError as exc:
                await self.client.acknowledge_command(cmd_id, action, "FAILED", str(exc))
                return

            scan_res = await self._run_interruptible(
                SafeNetworkScanner().run_consented_scan,
                target_cidr,
                allowed_cidrs,
                consent_id,
                rate_limit,
                scan_ports,
                scan_run_id,
                cmd_id,
                self._thread_stop_event,
            )
            if not scan_res:
                await self.client.acknowledge_command(cmd_id, action, "FAILED", "Network scan aborted before completion.")
                return

            try:
                scan_res["internet_context"] = await collect_public_internet_context()
            except Exception:
                pass
            self.storage.record_local_scan(
                target_cidr=scan_res["target_cidr"],
                hosts_alive=len(scan_res.get("devices") or []),
                findings_count=len(scan_res.get("findings") or []),
                status=scan_res.get("status", "COMPLETED"),
                scan_run_id=scan_run_id,
            )
            upload_res = await self.client.send_network_scan_result(scan_res)
            if upload_res.get("success"):
                await self.client.acknowledge_command(
                    cmd_id,
                    action,
                    "SUCCESS",
                    f"Consented LAN scan of {scan_res['target_cidr']} found {len(scan_res.get('devices') or [])} devices and {len(scan_res.get('findings') or [])} findings.",
                )
            elif upload_res.get("permanent_reject"):
                await self.client.acknowledge_command(
                    cmd_id,
                    action,
                    "FAILED",
                    f"Server rejected scan result: {upload_res.get('error', 'consent/scope rejected')[:180]}",
                )
            else:
                self.storage.buffer_event("network_scan_result", scan_res)
                self.logger.warning("Network scan upload failed transiently; buffered offline for retry.")
        elif action == "UPDATE_SENSOR":
            target = params.get("target_version", "latest")
            await self.client.acknowledge_command(
                cmd_id, action, "SUCCESS",
                f"Update notice recorded for target version {target}. Run `python install.py --update` to apply package upgrade cleanly.",
            )
        elif action == "ISOLATE_HOST":
            await self.client.acknowledge_command(
                cmd_id, action, "VALIDATED_DRY_RUN",
                "Network isolation parameters validated. Safe dry-run active (zero host firewall mutation).",
            )
        else:
            await self.client.acknowledge_command(cmd_id, action, "FAILED", f"Unsupported action: {action}")

    async def _buffer_flush_loop(self):
        # Allow immediate startup cycle/tests to settle cleanly before draining backlog
        await self._sleep_or_stop(5)
        while self.running:
            try:
                if self.storage.pending_count() > 0:
                    batch = self.storage.get_pending_batch(batch_size=50, event_type="security_event")
                    if batch:
                        buf_ids = [item.pop("_buffer_id") for item in batch]
                        if await self.client.send_telemetry_batch(events=batch, discovered_devices=[], connections=[]):
                            self.storage.remove_buffered_events(buf_ids)
                        else:
                            self.storage.increment_retry(buf_ids)

                    scan_batch = self.storage.get_pending_batch(batch_size=5, event_type="network_scan_result")
                    for scan_item in scan_batch:
                        bid = scan_item.pop("_buffer_id")
                        res = await self.client.send_network_scan_result(scan_item)
                        if res.get("success") or res.get("permanent_reject"):
                            self.storage.remove_buffered_events([bid])
                        else:
                            self.storage.increment_retry([bid])
            except Exception as exc:
                self.logger.error(f"Error in buffer flush loop: {exc}")
            await self._sleep_or_stop(60)

    def stop(self):
        self.running = False
        self._thread_stop_event.set()
        if self._stop_event is not None:
            try:
                self._stop_event.set()
            except Exception:
                pass
