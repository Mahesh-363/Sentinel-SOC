"""Cross-platform security event log collector with persistent cursor tracking."""
import json
import os
import platform
from typing import Any, Dict, List, Optional, Tuple


def collect_linux_security_events(
    auth_log_paths: Optional[List[str]] = None,
    cursor_store: Any = None,
    max_events: int = 25,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """
    Tail Linux auth logs incrementally using persistent (inode, offset) cursors.
    Handles log rotation, file truncation, and collector restarts without re-sending old lines.
    """
    paths = auth_log_paths or ["/var/log/auth.log", "/var/log/secure"]
    events: List[Dict[str, Any]] = []
    any_accessible = False

    for path in paths:
        if not (os.path.exists(path) and os.access(path, os.R_OK)):
            continue
        any_accessible = True
        cursor_key = f"linux_log:{path}"
        prev_inode: Optional[int] = None
        prev_offset: int = 0
        if cursor_store:
            raw_cur = cursor_store.get_cursor(cursor_key)
            if raw_cur:
                try:
                    parsed = json.loads(raw_cur)
                    prev_inode = parsed.get("inode")
                    prev_offset = int(parsed.get("offset", 0))
                except Exception:
                    prev_inode = None
                    prev_offset = 0

        try:
            st = os.stat(path)
            cur_inode = getattr(st, "st_ino", None)
            cur_size = st.st_size

            # Rotation or truncation detection
            if prev_inode is not None and cur_inode is not None and cur_inode != prev_inode:
                offset = 0
            elif cur_size < prev_offset:
                offset = 0
            else:
                offset = prev_offset

            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(offset)
                while len(events) < max_events:
                    line_start = f.tell()
                    line = f.readline()
                    if not line:
                        break
                    offset = f.tell()
                    lowered = line.lower()
                    if "failed password" in lowered or "authentication failure" in lowered:
                        events.append({
                            "event_type": "auth_failure",
                            "severity": "Medium",
                            "title": "Local Linux Authentication Failure",
                            "description": line.strip()[:200],
                            "source_type": "linux_auth_log",
                            "source_channel": path,
                            "source_record_id": f"{cur_inode or 0}:{line_start}",
                            "raw_payload": {
                                "source_type": "linux_auth_log",
                                "log_path": path,
                                "inode": cur_inode,
                                "line_offset": line_start,
                                "log_line": line.strip(),
                            },
                        })

            if cursor_store:
                cursor_store.set_cursor(
                    cursor_key,
                    json.dumps({"inode": cur_inode, "offset": offset}),
                )
            return events[:max_events], {"security_logs": "Available"}
        except Exception:
            return [], {"security_logs": "Unavailable"}

    if not any_accessible:
        return [], {"security_logs": "requires administrator"}
    return events[:max_events], {"security_logs": "Available"}


def collect_security_events_with_status(
    allowed_ids: Optional[List[int]] = None,
    cursor_store: Any = None,
    max_events: int = 25,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Collect security-relevant OS events and return explicit capability statuses."""
    os_name = platform.system()
    if os_name == "Windows":
        from sentinel_sensor.collectors.windows.event_logs import collect_windows_security_events
        return collect_windows_security_events(
            allowed_ids=allowed_ids,
            cursor_store=cursor_store,
            max_events=max_events,
        )

    if os_name == "Linux":
        return collect_linux_security_events(
            cursor_store=cursor_store,
            max_events=max_events,
        )

    # STUB: macOS Unified Log security collector reserved for future macOS support
    return [], {"security_logs": f"Not implemented on {os_name}"}


def collect_security_events(
    allowed_ids: Optional[List[int]] = None,
    cursor_store: Any = None,
    max_events: int = 25,
) -> List[Dict[str, Any]]:
    """Backwards-compatible security log collector returning event list only."""
    events, _ = collect_security_events_with_status(
        allowed_ids=allowed_ids,
        cursor_store=cursor_store,
        max_events=max_events,
    )
    return events
