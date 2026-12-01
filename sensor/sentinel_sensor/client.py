"""HTTP transport client for Sentinel SOC Sensor using persistent async connection pooling."""
import logging
import platform
from typing import Any, Dict, List, Optional

import httpx

from sentinel_sensor.collectors.base import SENSOR_VERSION

logger = logging.getLogger("sentinel_sensor")


class SensorAPIClient:
    def __init__(
        self,
        server_url: str,
        api_key: Optional[str] = None,
        timeout: float = 60.0,
        verify_ssl: bool = True,
    ):
        self.server_url = server_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self.timeout, verify=self.verify_ssl)
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def _get_headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-Sensor-Key"] = self.api_key
        return headers

    async def enroll(self, enrollment_token: str, capabilities: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        url = f"{self.server_url}/api/v1/sensors/enroll"
        payload = {
            "enrollment_token": enrollment_token,
            "hostname": platform.node(),
            "os_type": platform.system(),
            "os_version": f"{platform.system()} {platform.release()} ({platform.version()})",
            "sensor_version": SENSOR_VERSION,
            "capabilities": capabilities or {
                "system_metrics": "Available",
                "connections": "Available",
                "host_posture": "Available",
                "security_logs": "Pending",
                "device_discovery": "Available",
            },
        }
        res = await self._get_client().post(url, json=payload)
        if res.status_code == 200:
            data = res.json()
            self.api_key = data.get("api_key")
            return {"success": True, "data": data}
        return {"success": False, "status_code": res.status_code, "error": res.text}

    async def send_heartbeat(self, metrics: Dict[str, Any], capabilities: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not self.api_key:
            return {"success": False, "commands": [], "status_code": 0}
        url = f"{self.server_url}/api/v1/sensors/heartbeat"
        payload = {
            "sensor_version": SENSOR_VERSION,
            "os_version": metrics.get("os_version"),
            "cpu_percent": metrics.get("cpu_percent"),
            "memory_percent": metrics.get("memory_percent"),
            "disk_percent": metrics.get("disk_percent"),
            "active_connections_count": metrics.get("active_connections_count", 0),
            "capabilities": capabilities,
            "metadata": {"hostname": metrics.get("hostname"), "sensor_version": SENSOR_VERSION},
        }
        try:
            res = await self._get_client().post(url, json=payload, headers=self._get_headers())
            if res.status_code == 200:
                data = res.json()
                return {
                    "success": True,
                    "commands": data.get("dispatched_commands", []),
                    "permissions": data.get("permissions"),
                    "scan_scope": data.get("scan_scope"),
                    "latest_sensor_version": data.get("latest_sensor_version"),
                    "update_available": bool(data.get("update_available", False)),
                    "status_code": 200,
                }
            logger.warning("Heartbeat rejected by %s (status=%s): %s", url, res.status_code, res.text[:200])
            return {"success": False, "commands": [], "status_code": res.status_code}
        except Exception as exc:
            logger.warning("Heartbeat request failed for %s: %s", url, exc)
            return {"success": False, "commands": [], "status_code": 0}

    async def send_posture_report(self, report: Dict[str, Any]) -> bool:
        if not self.api_key:
            logger.warning("Host posture upload skipped: sensor API key is not configured.")
            return False
        url = f"{self.server_url}/api/v1/sensors/posture"
        try:
            res = await self._get_client().post(url, json=report, headers=self._get_headers())
            if res.status_code == 200:
                return True
            logger.warning("Host posture upload failed for %s (status=%s): %s", url, res.status_code, res.text[:200])
            return False
        except Exception as exc:
            logger.warning("Host posture upload failed for %s: %s", url, exc)
            return False

    async def acknowledge_command(
        self,
        command_id: str,
        action: str,
        status: str = "SUCCESS",
        details: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.api_key:
            return {"success": False, "error": "No API key"}
        url = f"{self.server_url}/api/v1/sensors/commands/acknowledge"
        payload = {"command_id": command_id, "action": action, "status": status, "details": details}
        try:
            res = await self._get_client().post(url, json=payload, headers=self._get_headers())
            if res.status_code == 200:
                return {"success": True, "data": res.json()}
            return {"success": False, "status_code": res.status_code, "error": res.text}
        except Exception as exc:
            return {"success": False, "error": str(exc)}

    async def send_telemetry_batch(
        self,
        events: List[Dict[str, Any]],
        discovered_devices: List[Dict[str, Any]],
        connections: List[Dict[str, Any]],
        gateway_ip: Optional[str] = None,
        subnet_cidr: Optional[str] = None,
        interface_name: Optional[str] = None,
        wifi_ssid: Optional[str] = None,
        hotspot_active: bool = False,
        internet_context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if not self.api_key:
            return False
        url = f"{self.server_url}/api/v1/sensors/telemetry"
        payload: Dict[str, Any] = {
            "sensor_version": SENSOR_VERSION,
            "events": events,
            "discovered_devices": discovered_devices,
            "active_connections_sample": connections,
            "gateway_ip": gateway_ip,
            "subnet_cidr": subnet_cidr,
            "interface_name": interface_name,
            "wifi_ssid": wifi_ssid,
            "hotspot_active": bool(hotspot_active),
        }
        if internet_context:
            payload["internet_context"] = internet_context
        try:
            res = await self._get_client().post(url, json=payload, headers=self._get_headers())
            if res.status_code == 200:
                return True
            logger.warning("Telemetry upload failed for %s (status=%s): %s", url, res.status_code, res.text[:200])
            return False
        except Exception as exc:
            logger.warning("Telemetry upload failed for %s: %s", url, exc)
            return False

    async def send_network_scan_result(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Upload consented M03/M04 local network scan results to backend."""
        if not self.api_key:
            return {"success": False, "status_code": 0, "permanent_reject": False, "error": "No API key"}
        url = f"{self.server_url}/api/v1/sensors/network-scan-result"
        try:
            res = await self._get_client().post(url, json=payload, headers=self._get_headers())
            if res.status_code == 200:
                return {"success": True, "status_code": 200, "permanent_reject": False, "data": res.json()}
            is_permanent = res.status_code in (400, 403, 422)
            logger.warning("Network scan upload rejected for %s (status=%s): %s", url, res.status_code, res.text[:200])
            return {
                "success": False,
                "status_code": res.status_code,
                "permanent_reject": is_permanent,
                "error": res.text[:300],
            }
        except Exception as exc:
            logger.warning("Network scan upload failed for %s: %s", url, exc)
            return {"success": False, "status_code": 0, "permanent_reject": False, "error": str(exc)}

    async def report_monitoring_state(self, status: str, detail: Optional[str] = None) -> bool:
        """Report real sensor monitoring lifecycle transitions (Running / Stopped / Error) to backend."""
        if not self.api_key:
            return False
        url = f"{self.server_url}/api/v1/sensors/monitoring-state"
        payload = {"status": status, "detail": detail, "sensor_version": SENSOR_VERSION}
        try:
            res = await self._get_client().post(url, json=payload, headers=self._get_headers(), timeout=5.0)
            return res.status_code == 200
        except Exception as exc:
            logger.warning("Monitoring state report (%s) failed for %s: %s", status, url, exc)
            return False
