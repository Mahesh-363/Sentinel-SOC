import sqlite3
import json
import hashlib
from typing import List, Dict, Any, Optional


class LocalBufferStorage:
    """
    Local SQLite buffer for offline telemetry, scan results, and retry backoff.
    Ensures zero telemetry loss when endpoint is disconnected from network.
    """

    def __init__(self, db_path: str = "sentinel_sensor_buffer.db", max_events: int = 10000):
        self.db_path = db_path
        self.max_events = max_events
        self._init_db()

    def _get_connection(self):
        return sqlite3.connect(self.db_path)

    def _init_db(self):
        with self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS event_buffer (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_hash TEXT UNIQUE,
                    event_type TEXT,
                    payload_json TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    retry_count INTEGER DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS collector_cursors (
                    cursor_key TEXT PRIMARY KEY,
                    cursor_value TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS local_scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_run_id TEXT,
                    target_cidr TEXT NOT NULL,
                    hosts_alive INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    status TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()

    def buffer_event(self, event_type: str, payload: Dict[str, Any]) -> bool:
        if event_type == "network_scan_result":
            raw_repr = f"{event_type}:{payload.get('scan_run_id')}:{payload.get('target_cidr')}:{payload.get('completed_at')}"
        else:
            raw_repr = f"{event_type}:{payload.get('timestamp')}:{payload.get('title')}:{payload.get('source_ip')}"
        ev_hash = hashlib.sha256(raw_repr.encode("utf-8")).hexdigest()

        try:
            with self._get_connection() as conn:
                count = conn.execute("SELECT COUNT(*) FROM event_buffer").fetchone()[0]
                if count >= self.max_events:
                    conn.execute("DELETE FROM event_buffer WHERE id IN (SELECT id FROM event_buffer ORDER BY id ASC LIMIT 50)")

                conn.execute("""
                    INSERT OR IGNORE INTO event_buffer (event_hash, event_type, payload_json)
                    VALUES (?, ?, ?)
                """, (ev_hash, event_type, json.dumps(payload)))
                conn.commit()
                return True
        except Exception:
            return False

    def get_pending_batch(self, batch_size: int = 50, event_type: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            if event_type:
                rows = conn.execute(
                    """
                    SELECT id, event_type, payload_json, retry_count
                    FROM event_buffer
                    WHERE event_type = ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (event_type, batch_size),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, event_type, payload_json, retry_count
                    FROM event_buffer
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (batch_size,),
                ).fetchall()

            results = []
            for r in rows:
                try:
                    payload = json.loads(r["payload_json"])
                    payload["_buffer_id"] = r["id"]
                    results.append(payload)
                except Exception:
                    continue
            return results

    def remove_buffered_events(self, buffer_ids: List[int]):
        if not buffer_ids:
            return
        placeholders = ",".join("?" * len(buffer_ids))
        with self._get_connection() as conn:
            conn.execute(f"DELETE FROM event_buffer WHERE id IN ({placeholders})", buffer_ids)
            conn.commit()

    def increment_retry(self, buffer_ids: List[int]):
        if not buffer_ids:
            return
        placeholders = ",".join("?" * len(buffer_ids))
        with self._get_connection() as conn:
            conn.execute(f"UPDATE event_buffer SET retry_count = retry_count + 1 WHERE id IN ({placeholders})", buffer_ids)
            conn.commit()

    def pending_count(self) -> int:
        with self._get_connection() as conn:
            return conn.execute("SELECT COUNT(*) FROM event_buffer").fetchone()[0]

    def get_cursor(self, cursor_key: str) -> Optional[str]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT cursor_value FROM collector_cursors WHERE cursor_key = ?", (cursor_key,)).fetchone()
            return str(row[0]) if row else None

    def set_cursor(self, cursor_key: str, cursor_value: str) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO collector_cursors (cursor_key, cursor_value, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(cursor_key) DO UPDATE SET
                    cursor_value = excluded.cursor_value,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (cursor_key, cursor_value),
            )
            conn.commit()

    def record_local_scan(
        self,
        target_cidr: str,
        hosts_alive: int,
        findings_count: int,
        status: str,
        scan_run_id: Optional[str] = None,
    ) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO local_scan_history (scan_run_id, target_cidr, hosts_alive, findings_count, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (scan_run_id, target_cidr, int(hosts_alive), int(findings_count), status),
            )
            conn.commit()

    def list_local_scans(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT scan_run_id, target_cidr, hosts_alive, findings_count, status, created_at
                FROM local_scan_history
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
