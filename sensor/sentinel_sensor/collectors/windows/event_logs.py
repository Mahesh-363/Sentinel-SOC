"""Read-only Windows Event Log collector scoped strictly to security-relevant Event IDs."""
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from sentinel_sensor.collectors.base import DEFAULT_SECURITY_EVENT_IDS
from sentinel_sensor.collectors.windows.parsers import is_access_denied_output

_SECURITY_IDS = {4624, 4625, 4648, 4672, 4720, 4726, 4732, 4740, 1102}
_DEFENDER_IDS = {1116, 1117, 5001}
_SYSTEM_IDS = {7045}

_CHANNEL_MAP: List[Tuple[str, set[int]]] = [
    ("Security", _SECURITY_IDS),
    ("Microsoft-Windows-Windows Defender/Operational", _DEFENDER_IDS),
    ("System", _SYSTEM_IDS),
]


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_wevtutil_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parse raw wevtutil /f:xml output into normalized Sentinel security event dictionaries."""
    cleaned = (xml_text or "").strip()
    if not cleaned:
        return []
    wrapped = cleaned if cleaned.startswith("<Events>") else f"<Events>{cleaned}</Events>"
    root = ET.fromstring(wrapped)

    parsed_events: List[Dict[str, Any]] = []
    for ev_el in root:
        if _local_tag(ev_el.tag) != "Event":
            continue
        sys_data: Dict[str, Any] = {}
        ev_data: Dict[str, str] = {}
        for child in ev_el:
            cname = _local_tag(child.tag)
            if cname == "System":
                for s_el in child:
                    stag = _local_tag(s_el.tag)
                    if stag == "TimeCreated":
                        sys_data["timestamp"] = s_el.attrib.get("SystemTime")
                    elif stag == "Provider":
                        sys_data["provider"] = s_el.attrib.get("Name")
                    else:
                        sys_data[stag] = (s_el.text or "").strip()
            elif cname == "EventData":
                idx = 0
                for d_el in child:
                    if _local_tag(d_el.tag) == "Data":
                        key = d_el.attrib.get("Name") or f"param{idx + 1}"
                        ev_data[key] = (d_el.text or "").strip()
                        idx += 1

        event_id = int(sys_data.get("EventID") or 0)
        record_id = int(sys_data.get("EventRecordID") or 0)
        channel = sys_data.get("Channel") or "WindowsEventLog"
        parsed_events.append(_normalize_windows_event(event_id, record_id, channel, sys_data, ev_data))
    return parsed_events


def _normalize_windows_event(
    event_id: int,
    record_id: int,
    channel: str,
    sys_data: Dict[str, Any],
    ev_data: Dict[str, str],
) -> Dict[str, Any]:
    src_ip = ev_data.get("IpAddress") or ev_data.get("SourceAddress")
    if src_ip in ("-", "::1", ""):
        src_ip = None

    event_type, severity, title = "host_security_event", "Informational", f"Windows Event ID {event_id}"
    if event_id == 4625:
        event_type, severity, title = "auth_failure", "Medium", f"Windows Failed Logon (4625): {ev_data.get('TargetUserName', 'unknown')}"
    elif event_id == 4624:
        event_type, severity, title = "auth_success", "Informational", f"Windows Successful Logon (4624): {ev_data.get('TargetUserName', 'unknown')}"
    elif event_id == 4672:
        event_type, severity, title = "privilege_assigned", "Low", f"Special Privileges Assigned (4672): {ev_data.get('SubjectUserName', 'unknown')}"
    elif event_id in (4720, 4726, 4732):
        event_type, severity, title = "account_management", "Medium", f"Local Account/Group Change ({event_id}): {ev_data.get('TargetUserName', 'unknown')}"
    elif event_id == 4740:
        event_type, severity, title = "account_lockout", "Medium", f"Account Locked Out (4740): {ev_data.get('TargetUserName', 'unknown')}"
    elif event_id == 1102:
        event_type, severity, title = "audit_log_cleared", "High", "Windows Security Audit Log Cleared (1102)"
    elif event_id == 7045:
        event_type, severity, title = "service_installed", "Low", f"New Windows Service Installed (7045): {ev_data.get('ServiceName') or ev_data.get('param1', 'unknown')}"
    elif event_id in (1116, 1117):
        sev_name = ev_data.get("Severity Name") or "Medium"
        severity = sev_name if sev_name in ("Informational", "Low", "Medium", "High", "Critical") else "Medium"
        event_type = "malware_detection"
        title = f"Defender Event ({event_id}): {ev_data.get('Threat Name', 'Threat Detected')}"
    elif event_id == 5001:
        event_type, severity, title = "defender_disabled", "High", "Microsoft Defender Real-Time Protection Disabled (5001)"

    return {
        "event_type": event_type,
        "severity": severity,
        "title": title[:200],
        "description": f"Channel={channel}, EventID={event_id}, RecordID={record_id}, Computer={sys_data.get('Computer', '')}",
        "source_ip": src_ip,
        "timestamp": sys_data.get("timestamp"),
        "raw_payload": {
            "channel": channel,
            "event_id": event_id,
            "record_id": record_id,
            "provider": sys_data.get("provider"),
            "data": ev_data,
        },
    }


def _build_xpath(event_ids: List[int], min_record_id: Optional[int]) -> str:
    id_expr = " or ".join(f"EventID={eid}" for eid in sorted(event_ids))
    if min_record_id is not None:
        return f"*[System[({id_expr}) and EventRecordID>{min_record_id}]]"
    return f"*[System[({id_expr}) and TimeCreated[timediff(@SystemTime)<=86400000]]]"


def collect_windows_security_events(
    allowed_ids: Optional[List[int]] = None,
    cursor_store: Any = None,
    max_events: int = 25,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Query configured Windows security-relevant Event IDs read-only without requesting UAC."""
    configured = set(int(x) for x in (allowed_ids if allowed_ids is not None else DEFAULT_SECURITY_EVENT_IDS))
    events: List[Dict[str, Any]] = []
    caps: Dict[str, str] = {}

    for channel, channel_ids in _CHANNEL_MAP:
        target_ids = sorted(configured & channel_ids)
        if not target_ids:
            continue
        cursor_key = f"win_evtx:{channel}"
        raw_cursor = cursor_store.get_cursor(cursor_key) if cursor_store else None
        min_record_id = int(raw_cursor) if raw_cursor and raw_cursor.isdigit() else None
        xpath = _build_xpath(target_ids, min_record_id)
        try:
            proc = subprocess.run(
                ["wevtutil", "qe", channel, f"/q:{xpath}", f"/c:{max(1, min(100, max_events))}", "/rd:true", "/f:xml"],
                capture_output=True, text=True, timeout=10,
            )
            if is_access_denied_output(proc.returncode, proc.stdout, proc.stderr):
                if channel == "Security":
                    caps["security_logs"] = "requires administrator"
                caps[f"event_channel:{channel}"] = "requires administrator"
                continue
            if proc.returncode == 0 and proc.stdout.strip():
                ch_events = parse_wevtutil_xml(proc.stdout)
                if ch_events:
                    max_rec = max(int(e["raw_payload"].get("record_id") or 0) for e in ch_events)
                    if cursor_store and max_rec > (min_record_id or 0):
                        cursor_store.set_cursor(cursor_key, str(max_rec))
                    events.extend(ch_events)
            elif proc.returncode == 0 and min_record_id is not None:
                # Handle Event Log clear / record gap: check latest EventRecordID in channel
                probe = subprocess.run(
                    ["wevtutil", "qe", channel, "/c:1", "/rd:true", "/f:xml"],
                    capture_output=True, text=True, timeout=5,
                )
                if probe.returncode == 0 and probe.stdout.strip():
                    probe_events = parse_wevtutil_xml(probe.stdout)
                    if probe_events:
                        latest_rec = int(probe_events[0]["raw_payload"].get("record_id") or 0)
                        if latest_rec < min_record_id and cursor_store:
                            cursor_store.set_cursor(cursor_key, str(latest_rec))
            if channel == "Security":
                caps["security_logs"] = "Available"
            caps[f"event_channel:{channel}"] = "Available"
        except Exception as exc:
            caps[f"event_channel:{channel}"] = f"Unavailable: {exc}"

    if "security_logs" not in caps:
        caps["security_logs"] = "Available" if any(v == "Available" for k, v in caps.items() if k.startswith("event_channel:")) else "Unavailable"
    return events[:max_events], caps
