"""Deterministic event normalization and deduplication hashing for M08 Log Management."""
import hashlib
import json
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

_CATEGORY_MAP = {
    "auth_failure": ("auth_failure", "authentication"),
    "failed_login": ("auth_failure", "authentication"),
    "auth_success": ("auth_success", "authentication"),
    "explicit_credentials": ("auth_explicit_credentials", "authentication"),
    "account_management": ("account_management", "identity"),
    "account_lockout": ("account_lockout", "authentication"),
    "privilege_assigned": ("privilege_assigned", "privilege"),
    "privilege_escalation": ("privilege_escalation", "privilege"),
    "port_scan": ("port_scan", "network"),
    "outbound_conn": ("outbound_conn", "network"),
    "network_connection": ("network_connection", "network"),
    "dns_query": ("dns_query", "network"),
    "lan_device": ("lan_device", "network"),
    "process_exec": ("process_exec", "endpoint"),
    "service_installed": ("service_installed", "endpoint"),
    "audit_log_cleared": ("audit_log_cleared", "system"),
    "malware_detection": ("malware_detection", "malware"),
    "defender_disabled": ("defender_disabled", "malware"),
    "aws_event": ("aws_event", "cloud"),
    "aws_iam": ("aws_iam", "cloud"),
    "aws_s3": ("aws_s3", "cloud"),
    "aws_guardduty": ("aws_guardduty", "cloud"),
    "simulated_test": ("simulated_test", "simulation"),
}


def normalize_event_metadata(
    *,
    organization_id: str,
    is_demo: bool,
    event_type: str,
    title: str,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    asset_id: Optional[str] = None,
    raw_payload: Optional[Dict[str, Any]] = None,
    timestamp: Optional[datetime] = None,
    source_type: Optional[str] = None,
    source_channel: Optional[str] = None,
    source_record_id: Optional[str] = None,
    external_event_id: Optional[str] = None,
    source_hostname: Optional[str] = None,
) -> Tuple[str, str, Optional[str], Optional[str], Optional[str], Optional[str], Optional[str], str]:
    """
    Normalize event classification and compute a deterministic SHA-256 dedup_hash.
    Returns:
      (normalized_event_type, event_category, source_type, source_channel,
       source_record_id, external_event_id, source_hostname, dedup_hash)
    """
    payload = raw_payload or {}
    norm_type, category = _CATEGORY_MAP.get(
        (event_type or "").lower(),
        ((event_type or "unknown").lower(), "general"),
    )

    eff_source_type = source_type or payload.get("source_type") or (
        "windows_event_log" if payload.get("channel") in ("Security", "System", "Microsoft-Windows-Windows Defender/Operational")
        else "linux_auth_log" if payload.get("log_line") is not None
        else "endpoint_sensor"
    )
    eff_channel = source_channel or payload.get("channel") or payload.get("log_path")
    eff_record_id = source_record_id or (
        str(payload["record_id"]) if payload.get("record_id") is not None
        else str(payload["line_offset"]) if payload.get("line_offset") is not None
        else None
    )
    eff_ext_id = external_event_id or (
        str(payload["event_id"]) if payload.get("event_id") is not None else None
    )
    eff_hostname = source_hostname or payload.get("computer") or payload.get("hostname")

    ts_iso = timestamp.replace(microsecond=0).isoformat() if timestamp else ""
    if eff_record_id and eff_channel:
        # Source-anchored deterministic identity (Windows EventRecordID or Linux inode+offset)
        identity_parts = [
            organization_id,
            "1" if is_demo else "0",
            str(eff_source_type),
            str(eff_channel),
            str(eff_record_id),
            str(eff_ext_id or ""),
            str(asset_id or ""),
        ]
    else:
        identity_parts = [
            organization_id,
            "1" if is_demo else "0",
            str(eff_source_type),
            str(asset_id or ""),
            str(norm_type),
            str(title or "").strip(),
            str(source_ip or ""),
            str(destination_ip or ""),
            ts_iso,
            json.dumps(payload, sort_keys=True, default=str) if payload else "",
        ]

    dedup_hash = hashlib.sha256("|".join(identity_parts).encode("utf-8")).hexdigest()
    return (
        norm_type,
        category,
        eff_source_type,
        eff_channel,
        eff_record_id,
        eff_ext_id,
        eff_hostname,
        dedup_hash,
    )
