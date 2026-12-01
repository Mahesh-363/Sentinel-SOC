"""Cross-platform host posture dispatcher supporting Windows 11 first and future Linux/macOS parity."""
import platform
from typing import Any, Dict, List, Optional

from sentinel_sensor.collectors.base import SENSOR_VERSION, make_finding, utc_now_iso
from sentinel_sensor.collectors.network import collect_network_interfaces


def collect_host_posture(
    permissions: Optional[Dict[str, Any]] = None,
    cached_software: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Dispatch host security posture collection based on operating system."""
    os_name = platform.system()
    if os_name == "Windows":
        from sentinel_sensor.collectors.windows.posture import collect_windows_posture
        return collect_windows_posture(permissions=permissions, cached_software=cached_software)

    net_info = collect_network_interfaces()
    collected_at = utc_now_iso()
    if os_name == "Linux":
        # STUB: Extended Linux posture checks (UFW/nftables, unattended-upgrades, SSH config) planned post-Phase 2
        return {
            "sensor_version": SENSOR_VERSION,
            "os_platform": "Linux",
            "os_version": f"{platform.system()} {platform.release()}",
            "is_elevated": False,
            "collected_at": collected_at,
            "private_ips": net_info.get("private_ips", []),
            "mac_addresses": net_info.get("mac_addresses", []),
            "listening_ports": [],
            "installed_software": [],
            "capabilities": {"host_posture": "Partial (Linux basic stub)", "security_logs": "Available"},
            "findings": [
                make_finding(
                    "linux-posture-stub",
                    "linux_posture",
                    "Linux Extended Posture Checks Not Yet Implemented",
                    "Informational",
                    "pass",
                    f"OS={platform.system()} {platform.release()}",
                    "Linux extended posture collectors use the shared posture contract in future platform parity.",
                    timestamp=collected_at,
                )
            ],
        }

    # STUB: macOS host posture adapter reserved for multi-OS expansion
    return {
        "sensor_version": SENSOR_VERSION,
        "os_platform": os_name or "macOS",
        "os_version": f"{platform.system()} {platform.release()}",
        "is_elevated": False,
        "collected_at": collected_at,
        "private_ips": net_info.get("private_ips", []),
        "mac_addresses": net_info.get("mac_addresses", []),
        "listening_ports": [],
        "installed_software": [],
        "capabilities": {"host_posture": f"Stub ({os_name})"},
        "findings": [],
    }
