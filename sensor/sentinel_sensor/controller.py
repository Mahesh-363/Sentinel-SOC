"""Strictly localhost-bound Local Sensor Controller enabling explicit Start/Stop from authenticated browsers.

Security boundaries:
- Binds exclusively to 127.0.0.1 (never 0.0.0.0) and rejects non-loopback sockets.
- Enforces explicit Origin validation (no '*' wildcards) and requires X-Sentinel-Grant custom header.
- Verifies HMAC-SHA256 signature using local SHA-256(api_key) without ever accepting arbitrary commands or paths.
- Tracks single-use nonces with expiry to prevent grant replay attacks.
- Performs ZERO monitoring, heartbeats, or telemetry collection itself.
"""
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple

from sentinel_sensor.config import SensorConfig
from sentinel_sensor.lifecycle import (
    DEFAULT_CONTROLLER_PORT,
    get_monitoring_state,
    get_user_install_dir,
    start_user_monitoring,
    stop_user_monitoring,
)

logger = logging.getLogger("sentinel_sensor.controller")

_DEFAULT_ALLOWED_ORIGINS: Set[str] = {
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://[::1]:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://[::1]:3001",
    "http://localhost:3100",
    "http://127.0.0.1:3100",
}


def get_allowed_controller_origins() -> Set[str]:
    origins = set(_DEFAULT_ALLOWED_ORIGINS)
    extra = (os.environ.get("SENTINEL_CONTROLLER_ALLOWED_ORIGINS") or "").strip()
    if extra:
        for item in extra.split(","):
            cleaned = item.strip().rstrip("/")
            if cleaned and cleaned != "*":
                origins.add(cleaned)
    return origins


def compute_grant_signature(key_hash: str, sensor_id: str, org_id: str, user_id: str, action: str, exp: int, nonce: str) -> str:
    msg = f"{sensor_id}:{org_id}:{user_id}:{action}:{exp}:{nonce}".encode("utf-8")
    return hmac.new(key_hash.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class LocalControllerEngine:
    """Thread-safe grant verifier and fixed-action dispatcher for a single installed sensor."""

    def __init__(self, install_dir: Optional[Path] = None):
        self.install_dir = install_dir or get_user_install_dir()
        self._lock = threading.Lock()
        self._used_nonces: Dict[str, int] = {}

    def _prune_nonces(self, now: int) -> None:
        expired = [k for k, exp_ts in self._used_nonces.items() if exp_ts < now]
        for k in expired:
            del self._used_nonces[k]

    def _load_installed_identity(self) -> Tuple[str, str]:
        cfg_path = self.install_dir / "config.yaml"
        if not cfg_path.exists():
            return "", ""
        cfg = SensorConfig(str(cfg_path))
        return cfg.sensor_id or "", cfg.api_key or ""

    def verify_grant(self, raw_header: Optional[str], expected_action: str) -> Tuple[int, Dict[str, Any]]:
        if not raw_header or not raw_header.strip():
            return 401, {"error": "Missing X-Sentinel-Grant header"}

        try:
            grant = json.loads(raw_header)
        except Exception:
            return 400, {"error": "Invalid X-Sentinel-Grant payload"}

        if not isinstance(grant, dict):
            return 400, {"error": "Malformed control grant"}

        sensor_id = str(grant.get("sensor_id") or "")
        org_id = str(grant.get("organization_id") or "")
        user_id = str(grant.get("user_id") or "")
        action = str(grant.get("action") or "")
        nonce = str(grant.get("nonce") or "")
        signature = str(grant.get("signature") or "")
        try:
            exp = int(grant.get("exp") or 0)
        except (TypeError, ValueError):
            return 400, {"error": "Invalid grant expiration"}

        if action != expected_action or expected_action not in ("status", "start", "stop"):
            return 403, {"error": "Action mismatch"}

        local_sensor_id, local_api_key = self._load_installed_identity()
        if not local_sensor_id or not local_api_key:
            return 404, {"error": "No enrolled local sensor on this host", "local_host_match": False}

        if sensor_id != local_sensor_id:
            return 404, {"error": "Sensor is not hosted on this computer", "local_host_match": False}

        now = int(time.time())
        if exp < now or exp > now + 300:
            return 401, {"error": "Control grant expired or invalid window"}

        if not nonce or len(nonce) < 12:
            return 400, {"error": "Invalid grant nonce"}

        local_key_hash = hashlib.sha256(local_api_key.encode("utf-8")).hexdigest()
        expected_sig = compute_grant_signature(local_key_hash, sensor_id, org_id, user_id, action, exp, nonce)
        if not hmac.compare_digest(signature, expected_sig):
            return 403, {"error": "Invalid control grant signature"}

        with self._lock:
            self._prune_nonces(now)
            if nonce in self._used_nonces:
                return 409, {"error": "Control grant replay rejected"}
            self._used_nonces[nonce] = exp

        return 200, {"sensor_id": local_sensor_id}

    def execute_action(self, raw_grant: Optional[str], action: str) -> Tuple[int, Dict[str, Any]]:
        code, info = self.verify_grant(raw_grant, action)
        if code != 200:
            return code, info

        if action == "status":
            mon = get_monitoring_state(self.install_dir)
            return 200, {
                "local_host_match": True,
                "sensor_id": info["sensor_id"],
                "monitoring_status": mon["monitoring_status"],
                "detail": mon["detail"],
                "pid": mon["pid"],
                "updated_at": mon["updated_at"],
                "controller_running": True,
            }
        if action == "start":
            res = start_user_monitoring(self.install_dir)
            return (200 if res["monitoring_status"] == "Running" else 500), {
                "local_host_match": True,
                **res,
                "controller_running": True,
            }
        if action == "stop":
            res = stop_user_monitoring(self.install_dir)
            return 200, {
                "local_host_match": True,
                **res,
                "controller_running": True,
            }
        return 403, {"error": "Unsupported control action"}


def build_controller_server(
    host: str = "127.0.0.1",
    port: int = DEFAULT_CONTROLLER_PORT,
    install_dir: Optional[Path] = None,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "::1"):
        raise ValueError("Local controller must bind exclusively to localhost (127.0.0.1).")

    engine = LocalControllerEngine(install_dir=install_dir)
    allowed_origins = get_allowed_controller_origins()

    class ControllerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _is_loopback_client(self) -> bool:
            client_ip = self.client_address[0] if self.client_address else ""
            return client_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

        def _validated_origin(self) -> Optional[str]:
            origin = (self.headers.get("Origin") or "").strip().rstrip("/")
            if origin and origin in allowed_origins:
                return origin
            return None

        def _send_json(self, status_code: int, payload: Dict[str, Any], origin: Optional[str]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Sentinel-Grant")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            if not self._is_loopback_client():
                self._send_json(403, {"error": "Loopback access only"}, None)
                return
            origin = self._validated_origin()
            if not origin:
                self._send_json(403, {"error": "Disallowed CORS origin"}, None)
                return
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Sentinel-Grant")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "300")
            self.send_header("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")

        def do_GET(self) -> None:
            if not self._is_loopback_client():
                self._send_json(403, {"error": "Loopback access only"}, None)
                return
            origin = self._validated_origin()
            if self.path == "/health":
                # Minimal unprivileged readiness probe for UI detection; exposes zero secrets or sensor IDs.
                if not origin and self.headers.get("Origin"):
                    self._send_json(403, {"error": "Disallowed CORS origin"}, None)
                    return
                self._send_json(200, {"status": "ready", "mode": "controller_idle"}, origin)
                return
            if self.path == "/status":
                if not origin:
                    self._send_json(403, {"error": "Valid browser Origin required"}, None)
                    return
                code, body = engine.execute_action(self.headers.get("X-Sentinel-Grant"), "status")
                self._send_json(code, body, origin)
                return
            self._send_json(404, {"error": "Not found"}, origin)

        def do_POST(self) -> None:
            if not self._is_loopback_client():
                self._send_json(403, {"error": "Loopback access only"}, None)
                return
            origin = self._validated_origin()
            if not origin:
                self._send_json(403, {"error": "Disallowed CORS origin"}, None)
                return
            if self.path == "/start":
                code, body = engine.execute_action(self.headers.get("X-Sentinel-Grant"), "start")
                self._send_json(code, body, origin)
                return
            if self.path == "/stop":
                code, body = engine.execute_action(self.headers.get("X-Sentinel-Grant"), "stop")
                self._send_json(code, body, origin)
                return
            self._send_json(404, {"error": "Not found"}, origin)

    return ThreadingHTTPServer((host, port), ControllerHandler)


def run_controller_forever(host: str = "127.0.0.1", port: int = DEFAULT_CONTROLLER_PORT, install_dir: Optional[Path] = None) -> None:
    target_dir = install_dir or get_user_install_dir()
    pid_path = target_dir / "controller.pid"
    target_dir.mkdir(parents=True, exist_ok=True)
    server = build_controller_server(host=host, port=port, install_dir=target_dir)
    pid_path.write_text(json.dumps({"pid": os.getpid(), "port": port}), encoding="utf-8")
    logger.info("Sentinel Local Sensor Controller listening on http://%s:%s (idle; monitoring stopped until started).", host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            pid_path.unlink()
        except OSError:
            pass
