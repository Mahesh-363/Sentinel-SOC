"""User-level sensor lifecycle, single-instance locking, and explicit start/stop management (no logon auto-start)."""
import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from sentinel_sensor.collectors.base import SENSOR_VERSION
from sentinel_sensor.config import SensorConfig
from sentinel_sensor.storage import LocalBufferStorage

WINDOWS_TASK_NAME = "SentinelSOCSensor"
_HKCU_RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULT_CONTROLLER_PORT = int(os.environ.get("SENTINEL_CONTROLLER_PORT", "7432"))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_user_install_dir() -> Path:
    override = os.environ.get("SENTINEL_SENSOR_HOME")
    if override:
        return Path(override)
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "SentinelSensor"
    return Path.home() / ".local" / "share" / "sentinel-sensor"


def _pid_file(target_dir: Path) -> Path:
    return target_dir / "sensor.pid"


def _state_file(target_dir: Path) -> Path:
    return target_dir / "sensor_state.json"


def _stop_signal_file(target_dir: Path) -> Path:
    return target_dir / "stop.signal"


def _controller_pid_file(target_dir: Path) -> Path:
    return target_dir / "controller.pid"


def write_monitoring_state(
    target_dir: Path,
    status: str,
    detail: str,
    pid: Optional[int] = None,
    exit_code: Optional[int] = None,
) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "status": status,
        "detail": detail,
        "pid": pid,
        "exit_code": exit_code,
        "updated_at": _utc_now_iso(),
    }
    _state_file(target_dir).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def read_monitoring_state(target_dir: Path) -> Dict[str, Any]:
    sf = _state_file(target_dir)
    if sf.exists():
        try:
            data = json.loads(sf.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("status") in ("Running", "Stopped", "Error"):
                return data
        except Exception:
            pass
    return {"status": "Stopped", "detail": "Monitoring not started", "pid": None, "exit_code": None, "updated_at": None}


def _write_pid_record(target_dir: Path, pid: int, sensor_id: str) -> None:
    create_time = None
    try:
        create_time = psutil.Process(pid).create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    payload = {
        "pid": pid,
        "create_time": create_time,
        "sensor_id": sensor_id,
        "started_at": _utc_now_iso(),
    }
    _pid_file(target_dir).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def clear_pid_record(target_dir: Path, expected_pid: Optional[int] = None) -> None:
    pf = _pid_file(target_dir)
    if not pf.exists():
        return
    if expected_pid is not None:
        try:
            rec = json.loads(pf.read_text(encoding="utf-8"))
            if rec.get("pid") and int(rec["pid"]) != int(expected_pid):
                return
        except Exception:
            pass
    try:
        pf.unlink()
    except OSError:
        pass


class SingleInstanceMutex:
    """Windows Named Mutex (or POSIX PID lock) preventing duplicate active sensor monitoring processes."""

    def __init__(self, sensor_id: str, target_dir: Optional[Path] = None):
        clean_id = "".join(ch for ch in (sensor_id or "default") if ch.isalnum() or ch in "-_")
        self.mutex_name = f"Local\\SentinelSOCSensor_{clean_id}"
        self.target_dir = target_dir or get_user_install_dir()
        self._handle = None
        self.acquired = False

    def acquire(self) -> bool:
        if platform.system() == "Windows":
            kernel32 = ctypes.windll.kernel32
            kernel32.SetLastError(0)
            handle = kernel32.CreateMutexW(None, False, self.mutex_name)
            if not handle:
                return False
            already_exists = kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
            if already_exists:
                kernel32.CloseHandle(handle)
                return False
            self._handle = handle
            self.acquired = True
            return True

        live = _find_live_sensor_pids(self.target_dir)
        if any(pid != os.getpid() for pid in live):
            return False
        self.acquired = True
        return True

    def release(self) -> None:
        if self._handle and platform.system() == "Windows":
            try:
                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
        self.acquired = False


def _has_hkcu_run_entry() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _HKCU_RUN_PATH, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, WINDOWS_TASK_NAME)
            return True
    except OSError:
        return False


def _remove_hkcu_run_entry() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _HKCU_RUN_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, WINDOWS_TASK_NAME)
        return True
    except OSError:
        return False


def remove_windows_logon_startup() -> Dict[str, Any]:
    """Remove any automatic logon scheduled task or HKCU Run entry without touching config or enrollment."""
    task_present_before = False
    task_removed = False
    hkcu_present_before = _has_hkcu_run_entry()
    hkcu_removed = False
    if platform.system() == "Windows":
        q = subprocess.run(["schtasks", "/query", "/tn", WINDOWS_TASK_NAME], capture_output=True, text=True, timeout=10)
        task_present_before = q.returncode == 0
        if task_present_before:
            subprocess.run(["schtasks", "/end", "/tn", WINDOWS_TASK_NAME], capture_output=True, text=True, timeout=10)
            d = subprocess.run(["schtasks", "/delete", "/tn", WINDOWS_TASK_NAME, "/f"], capture_output=True, text=True, timeout=10)
            task_removed = d.returncode == 0
        if hkcu_present_before:
            hkcu_removed = _remove_hkcu_run_entry()
    return {
        "task_present_before": task_present_before,
        "task_removed": task_removed,
        "hkcu_run_present_before": hkcu_present_before,
        "hkcu_run_removed": hkcu_removed,
    }


def _matches_sensor_cmdline(cmdline: List[str], target_dir: Path, flag: str = "--run") -> bool:
    joined = " ".join(cmdline or []).lower()
    if "install.py" not in joined or flag not in joined:
        return False
    if flag == "--run" and "--once" in joined:
        return False
    norm = str(target_dir.resolve()).lower()
    return norm in joined or "sentinelsensor" in joined or "sentinel_sensor" in joined


def _find_live_sensor_pids(target_dir: Path, flag: str = "--run") -> List[int]:
    pids: List[int] = []
    pf = _controller_pid_file(target_dir) if flag == "--controller" else _pid_file(target_dir)
    if pf.exists():
        try:
            rec = json.loads(pf.read_text(encoding="utf-8"))
            pid = int(rec.get("pid") or 0)
            if pid > 0 and psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                expected_ct = rec.get("create_time")
                ct_ok = expected_ct is None or abs(proc.create_time() - float(expected_ct)) < 3.0
                if ct_ok and _matches_sensor_cmdline(proc.cmdline(), target_dir, flag=flag):
                    pids.append(pid)
        except Exception:
            pass

    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            pid = int(proc.info["pid"])
            if pid in pids:
                continue
            if _matches_sensor_cmdline(proc.info.get("cmdline") or [], target_dir, flag=flag):
                pids.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return pids


def _is_named_mutex_held(sensor_id: str) -> bool:
    if platform.system() != "Windows" or not sensor_id:
        return False
    clean_id = "".join(ch for ch in sensor_id if ch.isalnum() or ch in "-_")
    mutex_name = f"Local\\SentinelSOCSensor_{clean_id}"
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.OpenMutexW(0x00100000, False, mutex_name)  # SYNCHRONIZE
    if handle:
        kernel32.CloseHandle(handle)
        return True
    return False


def get_monitoring_state(install_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Inspect real OS process, named mutex, and persisted exit state (never inferred from heartbeats)."""
    target_dir = install_dir or get_user_install_dir()
    cfg_path = target_dir / "config.yaml"
    cfg = SensorConfig(str(cfg_path)) if cfg_path.exists() else SensorConfig()
    live_pids = _find_live_sensor_pids(target_dir, flag="--run")
    mutex_held = _is_named_mutex_held(cfg.sensor_id) if cfg.sensor_id else False
    recorded = read_monitoring_state(target_dir)

    if live_pids or mutex_held:
        pid = live_pids[0] if live_pids else recorded.get("pid")
        status = "Running"
        detail = recorded.get("detail") if recorded.get("status") == "Running" else "Sensor monitoring process is active."
    else:
        clear_pid_record(target_dir)
        pid = None
        if recorded.get("status") == "Error":
            status = "Error"
            detail = recorded.get("detail") or "Sensor exited unexpectedly."
        else:
            status = "Stopped"
            detail = recorded.get("detail") or "Monitoring stopped"

    return {
        "monitoring_status": status,
        "detail": detail,
        "pid": pid,
        "updated_at": recorded.get("updated_at"),
        "controller_running": bool(_find_live_sensor_pids(target_dir, flag="--controller")),
    }


def _resolve_runner_executable(prefer_windowless: bool = True) -> str:
    py_exe = Path(sys.executable)
    if platform.system() == "Windows" and prefer_windowless:
        pyw = py_exe.with_name("pythonw.exe")
        if pyw.exists():
            return str(pyw)
    return str(py_exe)


def start_user_monitoring(install_dir: Optional[Path] = None, wait_seconds: float = 2.5) -> Dict[str, Any]:
    """Explicitly launch the installed sensor in detached single-instance mode (zero logon tasks)."""
    target_dir = install_dir or get_user_install_dir()
    install_script = target_dir / "install.py"
    cfg_path = target_dir / "config.yaml"
    if not install_script.exists() or not cfg_path.exists():
        raise FileNotFoundError(f"Installed sensor or config.yaml not found in {target_dir}. Run --install-user first.")

    cfg = SensorConfig(str(cfg_path))
    if not (cfg.api_key and cfg.sensor_id):
        raise RuntimeError("Sensor is not enrolled. Enroll the sensor before starting monitoring.")

    current = get_monitoring_state(target_dir)
    if current["monitoring_status"] == "Running":
        return {
            "started": False,
            "already_running": True,
            **current,
            "sensor_id": cfg.sensor_id,
        }

    stop_sig = _stop_signal_file(target_dir)
    if stop_sig.exists():
        try:
            stop_sig.unlink()
        except OSError:
            pass

    runner = _resolve_runner_executable(prefer_windowless=True)
    cmd = [runner, str(install_script), "--run", "--config", str(cfg_path)]
    popen_kwargs: Dict[str, Any] = {
        "cwd": str(target_dir),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if platform.system() == "Windows":
        popen_kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    _write_pid_record(target_dir, proc.pid, cfg.sensor_id)
    write_monitoring_state(target_dir, "Running", "Monitoring started explicitly by user.", pid=proc.pid)

    deadline = time.time() + max(0.5, wait_seconds)
    while time.time() < deadline:
        rc = proc.poll()
        if rc is not None:
            clear_pid_record(target_dir, expected_pid=proc.pid)
            recorded = read_monitoring_state(target_dir)
            err_detail = recorded.get("detail") if recorded.get("status") == "Error" else f"Sensor process exited prematurely (code={rc})."
            write_monitoring_state(target_dir, "Error", err_detail, pid=None, exit_code=rc)
            return {
                "started": False,
                "already_running": False,
                "monitoring_status": "Error",
                "detail": err_detail,
                "pid": None,
                "sensor_id": cfg.sensor_id,
            }
        time.sleep(0.2)

    state = get_monitoring_state(target_dir)
    return {
        "started": state["monitoring_status"] == "Running",
        "already_running": False,
        **state,
        "sensor_id": cfg.sensor_id,
    }


def stop_user_monitoring(install_dir: Optional[Path] = None, timeout_seconds: float = 6.0) -> Dict[str, Any]:
    """Gracefully stop running sensor monitoring processes and preserve telemetry buffer & config."""
    target_dir = install_dir or get_user_install_dir()
    pids = _find_live_sensor_pids(target_dir, flag="--run")
    if not pids:
        clear_pid_record(target_dir)
        write_monitoring_state(target_dir, "Stopped", "Monitoring is stopped.", pid=None, exit_code=0)
        return {"stopped": True, "was_running": False, "stopped_pids": [], "monitoring_status": "Stopped"}

    _stop_signal_file(target_dir).write_text(_utc_now_iso(), encoding="utf-8")

    deadline = time.time() + max(1.0, timeout_seconds)
    while time.time() < deadline:
        remaining = [pid for pid in pids if psutil.pid_exists(pid)]
        if not remaining:
            break
        time.sleep(0.25)

    for pid in pids:
        try:
            if psutil.pid_exists(pid):
                p = psutil.Process(pid)
                p.terminate()
                p.wait(timeout=3)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
            try:
                if psutil.pid_exists(pid):
                    psutil.Process(pid).kill()
            except Exception:
                pass

    stop_sig = _stop_signal_file(target_dir)
    if stop_sig.exists():
        try:
            stop_sig.unlink()
        except OSError:
            pass
    clear_pid_record(target_dir)
    write_monitoring_state(target_dir, "Stopped", "Monitoring stopped by user.", pid=None, exit_code=0)

    # Belt-and-suspenders: if the stopped process hadn't synced Stopped (e.g., busy OS call was terminated), sync best-effort.
    cfg_path = target_dir / "config.yaml"
    if cfg_path.exists():
        try:
            import httpx
            from sentinel_sensor import SENSOR_VERSION
            cfg = SensorConfig(str(cfg_path))
            if cfg.server_url and cfg.api_key:
                verify_ssl = bool(cfg.data["server"].get("verify_ssl", True))
                with httpx.Client(timeout=2.0, verify=verify_ssl) as hc:
                    hc.post(
                        f"{cfg.server_url}/api/v1/sensors/monitoring-state",
                        headers={"X-Sensor-Key": cfg.api_key},
                        json={"status": "Stopped", "detail": "Monitoring stopped explicitly by user.", "sensor_version": SENSOR_VERSION},
                    )
        except Exception:
            pass

    return {"stopped": True, "was_running": True, "stopped_pids": pids, "monitoring_status": "Stopped"}


def install_user_level(source_sensor_dir: Path, server_url: str, install_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Install sensor files at user level with NO automatic Windows logon startup (explicit user control)."""
    target_dir = install_dir or get_user_install_dir()
    target_dir.mkdir(parents=True, exist_ok=True)

    pkg_src = source_sensor_dir / "sentinel_sensor"
    pkg_dst = target_dir / "sentinel_sensor"
    if pkg_dst.exists():
        shutil.rmtree(pkg_dst)
    shutil.copytree(pkg_src, pkg_dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for fname in ("install.py", "requirements.txt", "config.example.yaml"):
        src_file = source_sensor_dir / fname
        if src_file.exists():
            shutil.copy2(src_file, target_dir / fname)

    cfg_path = target_dir / "config.yaml"
    cfg = SensorConfig(str(cfg_path))
    cfg.config_path = str(cfg_path)
    cfg.data["server"]["url"] = server_url.rstrip("/")
    cfg.data["buffer"]["db_path"] = str(target_dir / "sentinel_sensor_buffer.db")
    cfg.data["logging"]["file_path"] = str(target_dir / "sentinel_sensor.log")
    cfg.save()

    if platform.system() == "Windows":
        remove_windows_logon_startup()
    write_monitoring_state(target_dir, "Stopped", "Installed in user-controlled mode (no auto-start).", pid=None)

    return {
        "install_dir": str(target_dir),
        "config_path": str(cfg_path),
        "version": SENSOR_VERSION,
        "auto_start_enabled": False,
        "task_name": WINDOWS_TASK_NAME if platform.system() == "Windows" else None,
        "task_registered": False,
        "startup_run_registered": False,
        "task_message": "Automatic Windows logon startup disabled by policy; start monitoring explicitly.",
    }


def update_user_level(source_sensor_dir: Path, install_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Update sensor code cleanly inside user install directory without overwriting existing config/keys."""
    target_dir = install_dir or get_user_install_dir()
    if not target_dir.exists():
        raise FileNotFoundError(f"Sensor install directory not found: {target_dir}. Run --install-user first.")
    pkg_dst = target_dir / "sentinel_sensor"
    if pkg_dst.exists():
        shutil.rmtree(pkg_dst)
    shutil.copytree(source_sensor_dir / "sentinel_sensor", pkg_dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for fname in ("install.py", "requirements.txt"):
        src_file = source_sensor_dir / fname
        if src_file.exists():
            shutil.copy2(src_file, target_dir / fname)
    return {"install_dir": str(target_dir), "updated_version": SENSOR_VERSION}


def _stop_sensor_processes(target_dir: Path) -> int:
    res = stop_user_monitoring(target_dir, timeout_seconds=4.0)
    ctrl_pids = _find_live_sensor_pids(target_dir, flag="--controller")
    stopped_ctrl = 0
    for pid in ctrl_pids:
        if pid == os.getpid():
            continue
        try:
            p = psutil.Process(pid)
            p.terminate()
            try:
                p.wait(timeout=3)
            except psutil.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
            stopped_ctrl += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
            continue
    return len(res.get("stopped_pids") or []) + stopped_ctrl


def uninstall_user_level(install_dir: Optional[Path] = None, local_sensor_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Cleanly stop sensor processes, remove any legacy scheduled task, and delete sensor artifacts."""
    target_dir = install_dir or get_user_install_dir()
    cleanup = remove_windows_logon_startup()
    stopped_procs = _stop_sensor_processes(target_dir)

    removed_dir = False
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
        removed_dir = not target_dir.exists()

    removed_local_files = []
    if local_sensor_dir and local_sensor_dir.exists():
        for fname in ("config.yaml", "sentinel_sensor_buffer.db", "sentinel_sensor.log"):
            fpath = local_sensor_dir / fname
            if fpath.exists():
                try:
                    fpath.unlink()
                    removed_local_files.append(fname)
                except OSError:
                    pass

    return {
        "task_removed": cleanup["task_removed"],
        "startup_run_removed": cleanup["hkcu_run_removed"],
        "stopped_processes": stopped_procs,
        "removed_install_dir": removed_dir,
        "removed_local_files": removed_local_files,
    }


def get_install_status(install_dir: Optional[Path] = None) -> Dict[str, Any]:
    target_dir = install_dir or get_user_install_dir()
    cfg_path = target_dir / "config.yaml"
    cfg = SensorConfig(str(cfg_path)) if cfg_path.exists() else SensorConfig()
    task_present = False
    startup_run_present = False
    if platform.system() == "Windows":
        q = subprocess.run(["schtasks", "/query", "/tn", WINDOWS_TASK_NAME], capture_output=True, text=True, timeout=10)
        task_present = q.returncode == 0
        startup_run_present = _has_hkcu_run_entry()

    mon = get_monitoring_state(target_dir)
    pending_buffered = 0
    if cfg_path.exists():
        buf_path = cfg.data["buffer"]["db_path"]
        if os.path.exists(buf_path):
            try:
                pending_buffered = LocalBufferStorage(db_path=buf_path).pending_count()
            except Exception:
                pending_buffered = 0

    return {
        "version": SENSOR_VERSION,
        "install_dir": str(target_dir),
        "installed": target_dir.exists(),
        "auto_start_enabled": bool(task_present or startup_run_present),
        "scheduled_task_present": task_present,
        "startup_run_key_present": startup_run_present,
        "enrolled": bool(cfg.api_key and cfg.sensor_id),
        "sensor_id": cfg.sensor_id or None,
        "server_url": cfg.server_url,
        "monitoring_status": mon["monitoring_status"],
        "monitoring_detail": mon["detail"],
        "monitoring_pid": mon["pid"],
        "controller_running": mon["controller_running"],
        "pending_buffered_events": pending_buffered,
        "log_path": cfg.data["logging"]["file_path"] if cfg_path.exists() else None,
        "log_exists": os.path.exists(cfg.data["logging"]["file_path"]) if cfg_path.exists() else False,
    }
