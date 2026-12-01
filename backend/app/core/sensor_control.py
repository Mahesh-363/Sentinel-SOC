"""Backend-side signed local-control capability grants & honest sensor monitoring-status helpers.

Never spawns OS processes from the backend API (prevents cloud-backend local execution).
Never exposes raw sensor api_key or api_key_hash to browser clients.
"""
import hashlib
import hmac
import secrets
import time
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from fastapi import HTTPException, status

from backend.app.config import settings
from backend.app.models.assets import Sensor
from backend.app.models.auth import Organization, User

ALLOWED_MONITORING_STATUSES = {"Running", "Stopped", "Error"}
ALLOWED_CONTROL_ACTIONS = {"status", "start", "stop"}


def reconcile_sensor_monitoring_status(
    sensor: Sensor,
    compute_conn_status: Callable[[Sensor, Optional[datetime]], str],
    now: Optional[datetime] = None,
) -> bool:
    """Reconcile stored monitoring_status honestly without inferring Running from enrollment or heartbeats."""
    current_time = now or datetime.utcnow()
    conn_state = compute_conn_status(sensor, current_time)
    changed = False

    if sensor.status == "Revoked" or not sensor.is_token_used:
        if sensor.monitoring_status != "Stopped":
            sensor.monitoring_status = "Stopped"
            sensor.monitoring_status_detail = "Sensor revoked" if sensor.status == "Revoked" else "Pending enrollment"
            sensor.monitoring_status_updated_at = current_time
            changed = True
        return changed

    if sensor.monitoring_status == "Running" and conn_state in ("Offline", "Error"):
        sensor.monitoring_status = "Error"
        sensor.monitoring_status_detail = "Sensor monitoring stopped sending heartbeats or terminated unexpectedly."
        sensor.monitoring_status_updated_at = current_time
        changed = True
    return changed


def issue_sensor_control_grant(
    sensor: Sensor,
    org: Organization,
    user: User,
    action: str,
    ttl_seconds: int = 60,
) -> Dict[str, Any]:
    """Issue a short-lived HMAC-SHA256 signed capability grant bound to a single sensor & action."""
    if action not in ALLOWED_CONTROL_ACTIONS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported control action")
    if sensor.is_demo:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Synthetic Demo Mode sensors cannot execute host control actions")
    if not sensor.is_token_used or not sensor.api_key_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Sensor must be enrolled before control actions")
    if sensor.status == "Revoked":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Sensor credentials have been revoked")

    exp = int(time.time()) + max(15, min(120, ttl_seconds))
    nonce = secrets.token_hex(16)
    msg = f"{sensor.id}:{org.id}:{user.id}:{action}:{exp}:{nonce}".encode("utf-8")
    sig = hmac.new(sensor.api_key_hash.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    return {
        "controller_url": f"http://127.0.0.1:{settings.SENSOR_CONTROLLER_PORT}",
        "grant": {
            "sensor_id": sensor.id,
            "organization_id": org.id,
            "user_id": user.id,
            "action": action,
            "exp": exp,
            "nonce": nonce,
            "signature": sig,
        },
    }
