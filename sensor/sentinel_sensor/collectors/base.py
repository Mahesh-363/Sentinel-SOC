"""Shared contracts, version constant, and cross-platform Finding factory for Sentinel Sensor."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SENSOR_VERSION = "3.0.0"

DEFAULT_SECURITY_EVENT_IDS: List[int] = [
    4624,  # Successful logon
    4625,  # Failed logon
    4648,  # Logon with explicit credentials
    4672,  # Special privileges assigned
    4720,  # User account created
    4726,  # User account deleted
    4732,  # Member added to security-enabled local group
    4740,  # Account locked out
    1102,  # Security audit log cleared
    7045,  # New service installed (System)
    1116,  # Defender malware detection
    1117,  # Defender remediation action
    5001,  # Defender real-time protection disabled
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def make_finding(
    finding_id: str,
    source_check: str,
    title: str,
    severity: str,
    status: str,
    evidence: str,
    recommendation: str,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a normalized host posture Finding dictionary."""
    return {
        "id": finding_id,
        "source_check": source_check,
        "title": title,
        "severity": severity,
        "status": status,
        "evidence": evidence,
        "recommendation": recommendation,
        "timestamp": timestamp or utc_now_iso(),
    }
