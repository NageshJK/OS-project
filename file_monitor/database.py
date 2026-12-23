"""SQLite persistence layer for the File Access Monitoring System.

Concurrency & Thread-Safety Design:
- Python's ``sqlite3`` connection objects are bound to the thread that created
  them unless ``check_same_thread=False`` is abused, which can corrupt state on
  concurrent writes. Instead, this module creates one ``sqlite3.Connection``
  per thread via ``threading.local()`` and tracks open handles for clean
  shutdown.
- SQLite is configured in WAL (Write-Ahead Logging) mode so the Flask API
  threads can run concurrent ``SELECT`` queries while the Watchdog / auditor
  worker threads append events without blocking each other.
- Every SQL statement uses ``?`` placeholders (parameterized queries) to
  prevent SQL injection regardless of file names or search strings.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class DatabaseError(RuntimeError):
    """Raised when a SQLite operation fails with a clear contextual message."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Database:
    """Thread-safe SQLite repository for filesystem events and security alerts."""

    def __init__(self, db_path: str | os.PathLike[str]) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._connections_lock = threading.Lock()
        self._all_connections: list[sqlite3.Connection] = []
        self._write_lock = threading.Lock()
        self.init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        """Return a thread-local SQLite connection, creating it if needed."""
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn

        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Unable to open SQLite database '{self.db_path}': {exc}"
            ) from exc

        self._local.conn = conn
        with self._connections_lock:
            self._all_connections.append(conn)
        return conn

    def close_all(self) -> None:
        """Close all thread-local connections (useful during shutdown and tests)."""
        with self._connections_lock:
            for conn in self._all_connections:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._all_connections.clear()
        if hasattr(self._local, "conn"):
            delattr(self._local, "conn")

    def init_schema(self) -> None:
        """Create tables and indexes if they do not already exist."""
        ddl = """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            src_path TEXT NOT NULL,
            dest_path TEXT,
            is_directory INTEGER NOT NULL DEFAULT 0,
            event_source TEXT NOT NULL DEFAULT 'fs_change',
            severity TEXT NOT NULL DEFAULT 'info',
            actor_process TEXT,
            actor_user TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);
        CREATE INDEX IF NOT EXISTS idx_events_source ON events(event_source);
        CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            file_path TEXT,
            event_id INTEGER,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            acknowledged_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged);

        CREATE TABLE IF NOT EXISTS raw_audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            event_record_id INTEGER NOT NULL,
            computer_name TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            user_sid TEXT NOT NULL,
            username TEXT NOT NULL,
            domain TEXT NOT NULL,
            logon_id TEXT NOT NULL,
            object_type TEXT NOT NULL,
            full_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            handle_id TEXT NOT NULL,
            access_list TEXT NOT NULL,
            access_mask_raw TEXT NOT NULL,
            access_mask_decoded TEXT NOT NULL,
            access_category TEXT NOT NULL,
            process_name TEXT NOT NULL,
            process_id INTEGER,
            result TEXT NOT NULL,
            confirmed_delete INTEGER NOT NULL DEFAULT 0,
            is_background_process INTEGER NOT NULL DEFAULT 0,
            access_group_id INTEGER,
            UNIQUE(computer_name, event_record_id, timestamp_utc)
        );

        CREATE INDEX IF NOT EXISTS idx_raw_audit_ts ON raw_audit_events(timestamp_utc);
        CREATE INDEX IF NOT EXISTS idx_raw_audit_user ON raw_audit_events(username);
        CREATE INDEX IF NOT EXISTS idx_raw_audit_path ON raw_audit_events(full_path);
        CREATE INDEX IF NOT EXISTS idx_raw_audit_group ON raw_audit_events(access_group_id);
        CREATE INDEX IF NOT EXISTS idx_raw_audit_handle ON raw_audit_events(handle_id, process_id, logon_id);

        CREATE TABLE IF NOT EXISTS file_accesses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            last_timestamp_utc TEXT NOT NULL,
            username TEXT NOT NULL,
            domain TEXT NOT NULL,
            user_sid TEXT NOT NULL,
            logon_id TEXT NOT NULL,
            file_name TEXT NOT NULL,
            full_path TEXT NOT NULL,
            object_type TEXT NOT NULL,
            access_type TEXT NOT NULL,
            access_mask_decoded TEXT NOT NULL,
            process_name TEXT NOT NULL,
            process_id INTEGER,
            handle_id TEXT NOT NULL,
            result TEXT NOT NULL,
            primary_event_id INTEGER NOT NULL,
            confirmed_delete INTEGER NOT NULL DEFAULT 0,
            is_background_process INTEGER NOT NULL DEFAULT 0,
            watchdog_event_id INTEGER,
            raw_count INTEGER NOT NULL DEFAULT 1
        );

        CREATE INDEX IF NOT EXISTS idx_accesses_ts ON file_accesses(timestamp_utc);
        CREATE INDEX IF NOT EXISTS idx_accesses_user ON file_accesses(username);
        CREATE INDEX IF NOT EXISTS idx_accesses_path ON file_accesses(full_path);
        CREATE INDEX IF NOT EXISTS idx_accesses_type ON file_accesses(access_type);
        CREATE INDEX IF NOT EXISTS idx_accesses_result ON file_accesses(result);

        CREATE TABLE IF NOT EXISTS audit_bookmarks (
            computer_name TEXT PRIMARY KEY,
            last_record_id INTEGER NOT NULL DEFAULT 0,
            last_timestamp_utc TEXT,
            gap_detected INTEGER NOT NULL DEFAULT 0,
            gap_message TEXT,
            log_max_size_bytes INTEGER
        );

        CREATE TABLE IF NOT EXISTS folder_policies (
            folder_path TEXT PRIMARY KEY,
            is_sensitive INTEGER NOT NULL DEFAULT 0,
            allowed_accounts TEXT NOT NULL DEFAULT '[]',
            sacl_added_by_fileguard INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        """
        with self._write_lock:
            conn = self._get_connection()
            try:
                conn.executescript(ddl)
                # Additive alert columns for threshold & supporting_events
                cols = {
                    r["name"]
                    for r in conn.execute("PRAGMA table_info(alerts)").fetchall()
                }
                if "threshold" not in cols:
                    conn.execute("ALTER TABLE alerts ADD COLUMN threshold TEXT;")
                if "supporting_events" not in cols:
                    conn.execute("ALTER TABLE alerts ADD COLUMN supporting_events TEXT;")
                conn.commit()
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to initialize database schema: {exc}") from exc

    def insert_event(
        self,
        *,
        event_type: str,
        src_path: str,
        dest_path: str | None = None,
        is_directory: bool = False,
        event_source: str = "fs_change",
        severity: str = "info",
        timestamp: str | None = None,
        actor_process: str | None = None,
        actor_user: str | None = None,
    ) -> int:
        """Insert a single filesystem or OS audit event and return its row ID."""
        ts = timestamp or utc_now_iso()
        sql = """
        INSERT INTO events (
            timestamp, event_type, src_path, dest_path,
            is_directory, event_source, severity, actor_process, actor_user
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            ts,
            event_type,
            src_path,
            dest_path,
            1 if is_directory else 0,
            event_source,
            severity,
            actor_process,
            actor_user,
        )
        with self._write_lock:
            conn = self._get_connection()
            try:
                cur = conn.execute(sql, params)
                conn.commit()
                return int(cur.lastrowid)
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to insert event for '{src_path}': {exc}") from exc

    def insert_alert(
        self,
        *,
        rule_name: str,
        severity: str,
        message: str,
        file_path: str | None = None,
        event_id: int | None = None,
        timestamp: str | None = None,
        threshold: str | None = None,
        supporting_events: list[int] | None = None,
    ) -> int:
        """Insert a security alert and return its row ID."""
        ts = timestamp or utc_now_iso()
        supp_json = json.dumps(supporting_events) if supporting_events is not None else None
        sql = """
        INSERT INTO alerts (
            timestamp, rule_name, severity, message, file_path, event_id,
            acknowledged, threshold, supporting_events
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
        """
        params = (ts, rule_name, severity, message, file_path, event_id, threshold, supp_json)
        with self._write_lock:
            conn = self._get_connection()
            try:
                cur = conn.execute(sql, params)
                conn.commit()
                return int(cur.lastrowid)
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to insert alert '{rule_name}': {exc}") from exc

    @staticmethod
    def _build_event_filters(
        *,
        event_type: str | None = None,
        search: str | None = None,
        since: str | None = None,
        until: str | None = None,
        severity: str | None = None,
        event_source: str | None = None,
    ) -> tuple[str, list[Any]]:
        """Build a parameterized WHERE clause for querying events."""
        clauses: list[str] = []
        params: list[Any] = []

        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip().lower())

        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().lower())

        if event_source:
            clauses.append("event_source = ?")
            params.append(event_source.strip().lower())

        if search:
            like_val = f"%{search.strip()}%"
            clauses.append("(src_path LIKE ? OR COALESCE(dest_path, '') LIKE ?)")
            params.extend([like_val, like_val])

        if since:
            clauses.append("timestamp >= ?")
            params.append(since.strip())

        if until:
            until_val = until.strip()
            if len(until_val) == 10:
                until_val = until_val + "T23:59:59.999999Z"
            clauses.append("timestamp <= ?")
            params.append(until_val)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return where_sql, params

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        """Convert a sqlite3.Row into a JSON-serializable dict."""
        data = dict(row)
        if "is_directory" in data:
            data["is_directory"] = bool(data["is_directory"])
        if "acknowledged" in data:
            data["acknowledged"] = bool(data["acknowledged"])
        return data

    def get_events(
        self,
        *,
        page: int = 1,
        per_page: int = 25,
        event_type: str | None = None,
        search: str | None = None,
        since: str | None = None,
        until: str | None = None,
        severity: str | None = None,
        event_source: str | None = None,
    ) -> dict[str, Any]:
        """Return paginated events matching optional filter criteria."""
        page = max(1, int(page))
        per_page = max(1, min(200, int(per_page)))
        offset = (page - 1) * per_page

        where_sql, params = self._build_event_filters(
            event_type=event_type,
            search=search,
            since=since,
            until=until,
            severity=severity,
            event_source=event_source,
        )

        conn = self._get_connection()
        try:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM events {where_sql}",
                params,
            ).fetchone()
            total = int(count_row["cnt"]) if count_row else 0

            rows = conn.execute(
                f"""
                SELECT id, timestamp, event_type, src_path, dest_path,
                       is_directory, event_source, severity, actor_process, actor_user
                FROM events
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to query events: {exc}") from exc

        pages = max(1, (total + per_page - 1) // per_page)
        return {
            "items": [self._row_to_dict(r) for r in rows],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": pages,
        }

    def export_events(
        self,
        *,
        event_type: str | None = None,
        search: str | None = None,
        since: str | None = None,
        until: str | None = None,
        severity: str | None = None,
        event_source: str | None = None,
        limit: int = 10000,
    ) -> list[dict[str, Any]]:
        """Return matching events (up to limit) for CSV export."""
        limit = max(1, min(50000, int(limit)))
        where_sql, params = self._build_event_filters(
            event_type=event_type,
            search=search,
            since=since,
            until=until,
            severity=severity,
            event_source=event_source,
        )
        conn = self._get_connection()
        try:
            rows = conn.execute(
                f"""
                SELECT id, timestamp, event_type, src_path, dest_path,
                       is_directory, event_source, severity, actor_process, actor_user
                FROM events
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to export events: {exc}") from exc
        return [self._row_to_dict(r) for r in rows]

    def get_recent_events(self, limit: int = 25, after_id: int = 0) -> list[dict[str, Any]]:
        """Return newest events, or events strictly newer than ``after_id``."""
        limit = max(1, min(200, int(limit)))
        conn = self._get_connection()
        try:
            if after_id > 0:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, event_type, src_path, dest_path,
                           is_directory, event_source, severity, actor_process, actor_user
                    FROM events
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (int(after_id), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, event_type, src_path, dest_path,
                           is_directory, event_source, severity, actor_process, actor_user
                    FROM events
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch recent events: {exc}") from exc
        return [self._row_to_dict(r) for r in rows]

    def get_stats(self, *, bucket: str = "hour", top_n: int = 8) -> dict[str, Any]:
        """Compute aggregate statistics for the dashboard and CLI stats command."""
        bucket_mode = "day" if bucket == "day" else "hour"
        substr_len = 10 if bucket_mode == "day" else 13
        top_n = max(1, min(50, int(top_n)))

        conn = self._get_connection()
        try:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM events").fetchone()
            total_events = int(total_row["cnt"]) if total_row else 0

            type_rows = conn.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM events GROUP BY event_type ORDER BY cnt DESC"
            ).fetchall()
            counts_by_type = {r["event_type"]: int(r["cnt"]) for r in type_rows}

            source_rows = conn.execute(
                "SELECT event_source, COUNT(*) AS cnt FROM events GROUP BY event_source"
            ).fetchall()
            counts_by_source = {r["event_source"]: int(r["cnt"]) for r in source_rows}

            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM events GROUP BY severity"
            ).fetchall()
            counts_by_severity = {r["severity"]: int(r["cnt"]) for r in sev_rows}

            timeline_rows = conn.execute(
                """
                SELECT substr(timestamp, 1, ?) AS bucket_key, COUNT(*) AS cnt
                FROM events
                GROUP BY bucket_key
                ORDER BY bucket_key DESC
                LIMIT 48
                """,
                (substr_len,),
            ).fetchall()
            timeline = [
                {
                    "bucket": (
                        r["bucket_key"] + ":00Z" if bucket_mode == "hour" else r["bucket_key"]
                    ),
                    "count": int(r["cnt"]),
                }
                for r in reversed(timeline_rows)
            ]

            top_rows = conn.execute(
                """
                SELECT src_path, COUNT(*) AS cnt, MAX(timestamp) AS last_seen
                FROM events
                GROUP BY src_path
                ORDER BY cnt DESC, last_seen DESC
                LIMIT ?
                """,
                (top_n,),
            ).fetchall()
            top_paths = [
                {
                    "path": r["src_path"],
                    "count": int(r["cnt"]),
                    "last_seen": r["last_seen"],
                }
                for r in top_rows
            ]

            alert_total_row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
            alert_unack_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE acknowledged = 0"
            ).fetchone()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to compute statistics: {exc}") from exc

        return {
            "total_events": total_events,
            "counts_by_type": counts_by_type,
            "counts_by_source": counts_by_source,
            "counts_by_severity": counts_by_severity,
            "timeline_bucket": bucket_mode,
            "timeline": timeline,
            "top_paths": top_paths,
            "total_alerts": int(alert_total_row["cnt"]) if alert_total_row else 0,
            "unacknowledged_alerts": int(alert_unack_row["cnt"]) if alert_unack_row else 0,
        }

    def get_alerts(
        self,
        *,
        acknowledged: bool | None = None,
        severity: str | None = None,
        page: int = 1,
        per_page: int = 25,
    ) -> dict[str, Any]:
        """Return paginated security alerts."""
        page = max(1, int(page))
        per_page = max(1, min(200, int(per_page)))
        offset = (page - 1) * per_page

        clauses: list[str] = []
        params: list[Any] = []
        if acknowledged is not None:
            clauses.append("acknowledged = ?")
            params.append(1 if acknowledged else 0)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().lower())

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self._get_connection()
        try:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM alerts {where_sql}",
                params,
            ).fetchone()
            total = int(count_row["cnt"]) if count_row else 0

            rows = conn.execute(
                f"""
                SELECT id, timestamp, rule_name, severity, message,
                       file_path, event_id, acknowledged, acknowledged_at,
                       threshold, supporting_events
                FROM alerts
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to query alerts: {exc}") from exc

        pages = max(1, (total + per_page - 1) // per_page)
        return {
            "items": [self._row_to_dict(r) for r in rows],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": pages,
        }

    def get_recent_alerts(self, after_id: int = 0, limit: int = 20) -> list[dict[str, Any]]:
        """Return unacknowledged or newly created alerts after ``after_id``."""
        conn = self._get_connection()
        try:
            if after_id > 0:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, rule_name, severity, message,
                           file_path, event_id, acknowledged, acknowledged_at
                    FROM alerts
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (int(after_id), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, rule_name, severity, message,
                           file_path, event_id, acknowledged, acknowledged_at
                    FROM alerts
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (int(limit),),
                ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch recent alerts: {exc}") from exc
        return [self._row_to_dict(r) for r in rows]

    def acknowledge_alert(self, alert_id: int) -> bool:
        """Mark a single alert as acknowledged. Returns True if found."""
        now_iso = utc_now_iso()
        with self._write_lock:
            conn = self._get_connection()
            try:
                cur = conn.execute(
                    """
                    UPDATE alerts
                    SET acknowledged = 1, acknowledged_at = COALESCE(acknowledged_at, ?)
                    WHERE id = ?
                    """,
                    (now_iso, int(alert_id)),
                )
                conn.commit()
                return cur.rowcount > 0
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to acknowledge alert {alert_id}: {exc}") from exc

    def acknowledge_all_alerts(self) -> int:
        """Acknowledge all open alerts and return the number updated."""
        now_iso = utc_now_iso()
        with self._write_lock:
            conn = self._get_connection()
            try:
                cur = conn.execute(
                    """
                    UPDATE alerts
                    SET acknowledged = 1, acknowledged_at = ?
                    WHERE acknowledged = 0
                    """,
                    (now_iso,),
                )
                conn.commit()
                return int(cur.rowcount)
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to acknowledge all alerts: {exc}") from exc

    # -------------------- Windows File Access Auditing Methods --------------------

    @staticmethod
    def _parse_iso_utc(ts_str: str) -> datetime | None:
        try:
            cleaned = ts_str.rstrip("Z")
            # Python fromisoformat handles up to 6 fractional digits; Windows XML can have 7
            if "." in cleaned:
                head, frac = cleaned.split(".", 1)
                cleaned = f"{head}.{frac[:6]}"
            return datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
        except Exception:
            return None

    def get_bookmark(self, computer_name: str) -> dict[str, Any] | None:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT * FROM audit_bookmarks WHERE computer_name = ?",
            (computer_name,),
        ).fetchone()
        return self._row_to_dict(row) if row else None

    def save_bookmark(
        self,
        *,
        computer_name: str,
        last_record_id: int,
        last_timestamp_utc: str | None = None,
        gap_detected: bool = False,
        gap_message: str | None = None,
        log_max_size_bytes: int | None = None,
    ) -> None:
        with self._write_lock:
            conn = self._get_connection()
            try:
                conn.execute(
                    """
                    INSERT INTO audit_bookmarks (
                        computer_name, last_record_id, last_timestamp_utc,
                        gap_detected, gap_message, log_max_size_bytes
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(computer_name) DO UPDATE SET
                        last_record_id = excluded.last_record_id,
                        last_timestamp_utc = COALESCE(excluded.last_timestamp_utc, audit_bookmarks.last_timestamp_utc),
                        gap_detected = excluded.gap_detected,
                        gap_message = excluded.gap_message,
                        log_max_size_bytes = COALESCE(excluded.log_max_size_bytes, audit_bookmarks.log_max_size_bytes)
                    """,
                    (
                        computer_name,
                        int(last_record_id),
                        last_timestamp_utc,
                        1 if gap_detected else 0,
                        gap_message,
                        log_max_size_bytes,
                    ),
                )
                conn.commit()
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to save audit bookmark: {exc}") from exc

    def record_raw_audit_and_group(
        self,
        *,
        event_id: int,
        event_record_id: int,
        computer_name: str,
        timestamp_utc: str,
        user_sid: str,
        username: str,
        domain: str,
        logon_id: str,
        object_type: str,
        full_path: str,
        file_name: str,
        handle_id: str,
        access_list: str,
        access_mask_raw: str,
        access_mask_decoded: str,
        access_category: str,
        process_name: str,
        process_id: int | None,
        result: str,
        is_background_process: bool,
        grouping_window_seconds: float = 3.0,
    ) -> dict[str, Any]:
        """Insert a deduplicated raw Security event and group it into ``file_accesses``.

        For Event ID 4660 (object deleted, which has no path), correlates against
        prior 4663 records by (handle_id, process_id, logon_id) and marks the
        corresponding ``file_accesses`` row as ``confirmed_delete = 1``.
        """
        with self._write_lock:
            conn = self._get_connection()
            try:
                # 1. Handle Event ID 4660 deletion confirmation
                if event_id == 4660:
                    match = conn.execute(
                        """
                        SELECT id, full_path, file_name, access_group_id
                        FROM raw_audit_events
                        WHERE event_id = 4663
                          AND handle_id = ?
                          AND logon_id = ?
                          AND COALESCE(process_id, -1) = COALESCE(?, -1)
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (handle_id, logon_id, process_id),
                    ).fetchone()

                    resolved_path = match["full_path"] if match else full_path
                    resolved_name = match["file_name"] if match else file_name
                    group_id = match["access_group_id"] if match else None

                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO raw_audit_events (
                            event_id, event_record_id, computer_name, timestamp_utc,
                            user_sid, username, domain, logon_id, object_type,
                            full_path, file_name, handle_id, access_list,
                            access_mask_raw, access_mask_decoded, access_category,
                            process_name, process_id, result, confirmed_delete,
                            is_background_process, access_group_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (
                            event_id,
                            event_record_id,
                            computer_name,
                            timestamp_utc,
                            user_sid,
                            username,
                            domain,
                            logon_id,
                            object_type,
                            resolved_path,
                            resolved_name,
                            handle_id,
                            access_list,
                            access_mask_raw,
                            access_mask_decoded,
                            "Delete",
                            process_name,
                            process_id,
                            result,
                            1 if is_background_process else 0,
                            group_id,
                        ),
                    )
                    if cur.rowcount == 0:
                        return {"inserted": False, "duplicate": True, "access_id": group_id}

                    if group_id is not None:
                        conn.execute(
                            """
                            UPDATE file_accesses
                            SET confirmed_delete = 1,
                                access_type = 'Delete',
                                last_timestamp_utc = ?,
                                raw_count = raw_count + 1
                            WHERE id = ?
                            """,
                            (timestamp_utc, group_id),
                        )
                    conn.commit()
                    return {
                        "inserted": True,
                        "duplicate": False,
                        "access_id": group_id,
                        "full_path": resolved_path,
                        "confirmed_delete": True,
                    }

                # 2. Deduplicate raw event
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO raw_audit_events (
                        event_id, event_record_id, computer_name, timestamp_utc,
                        user_sid, username, domain, logon_id, object_type,
                        full_path, file_name, handle_id, access_list,
                        access_mask_raw, access_mask_decoded, access_category,
                        process_name, process_id, result, confirmed_delete,
                        is_background_process, access_group_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)
                    """,
                    (
                        event_id,
                        event_record_id,
                        computer_name,
                        timestamp_utc,
                        user_sid,
                        username,
                        domain,
                        logon_id,
                        object_type,
                        full_path,
                        file_name,
                        handle_id,
                        access_list,
                        access_mask_raw,
                        access_mask_decoded,
                        access_category,
                        process_name,
                        process_id,
                        result,
                        1 if is_background_process else 0,
                    ),
                )
                if cur.rowcount == 0:
                    return {"inserted": False, "duplicate": True, "access_id": None}

                raw_row_id = int(cur.lastrowid)

                # 3. Group into file_accesses (same account, process, file, handle, result within window)
                existing_group = None
                dt_curr = self._parse_iso_utc(timestamp_utc)
                if event_id != 1102 and dt_curr is not None:
                    cand = conn.execute(
                        """
                        SELECT id, last_timestamp_utc, access_mask_decoded, access_type
                        FROM file_accesses
                        WHERE username = ? AND domain = ? AND process_name = ?
                          AND full_path = ? AND handle_id = ? AND result = ?
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (username, domain, process_name, full_path, handle_id, result),
                    ).fetchone()
                    if cand:
                        dt_prev = self._parse_iso_utc(cand["last_timestamp_utc"])
                        if dt_prev is not None and abs((dt_curr - dt_prev).total_seconds()) <= grouping_window_seconds:
                            existing_group = cand

                if existing_group is not None:
                    access_id = int(existing_group["id"])
                    merged_rights = existing_group["access_mask_decoded"]
                    for part in access_mask_decoded.split(", "):
                        if part and part not in merged_rights:
                            merged_rights = f"{merged_rights}, {part}" if merged_rights != "Not available" else part
                    # Preserve stronger category: Delete > Write > Read > Other
                    rank = {"Other": 0, "Read": 1, "Write": 2, "Delete": 3}
                    final_cat = (
                        access_category
                        if rank.get(access_category, 0) > rank.get(existing_group["access_type"], 0)
                        else existing_group["access_type"]
                    )
                    conn.execute(
                        """
                        UPDATE file_accesses
                        SET last_timestamp_utc = ?,
                            access_mask_decoded = ?,
                            access_type = ?,
                            raw_count = raw_count + 1
                        WHERE id = ?
                        """,
                        (timestamp_utc, merged_rights, final_cat, access_id),
                    )
                    is_new_group = False
                else:
                    acc_cur = conn.execute(
                        """
                        INSERT INTO file_accesses (
                            timestamp_utc, last_timestamp_utc, username, domain,
                            user_sid, logon_id, file_name, full_path, object_type,
                            access_type, access_mask_decoded, process_name, process_id,
                            handle_id, result, primary_event_id, confirmed_delete,
                            is_background_process, raw_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1)
                        """,
                        (
                            timestamp_utc,
                            timestamp_utc,
                            username,
                            domain,
                            user_sid,
                            logon_id,
                            file_name,
                            full_path,
                            object_type,
                            access_category,
                            access_mask_decoded,
                            process_name,
                            process_id,
                            handle_id,
                            result,
                            event_id,
                            1 if is_background_process else 0,
                        ),
                    )
                    access_id = int(acc_cur.lastrowid)
                    is_new_group = True

                conn.execute(
                    "UPDATE raw_audit_events SET access_group_id = ? WHERE id = ?",
                    (access_id, raw_row_id),
                )
                conn.commit()
                return {
                    "inserted": True,
                    "duplicate": False,
                    "access_id": access_id,
                    "raw_id": raw_row_id,
                    "is_new_group": is_new_group,
                    "full_path": full_path,
                    "confirmed_delete": False,
                }
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to record raw audit event: {exc}") from exc

    def link_watchdog_event(
        self,
        *,
        watchdog_event_id: int,
        event_type: str,
        src_path: str,
        dest_path: str | None = None,
        timestamp_utc: str | None = None,
        window_seconds: float = 5.0,
    ) -> dict[str, Any]:
        """Link a Watchdog change event to a matching recent audit access by path + time."""
        ts = timestamp_utc or utc_now_iso()
        dt_wd = self._parse_iso_utc(ts)
        if dt_wd is None:
            return {"matched": False, "username": "Unknown"}

        since_iso = (dt_wd - timedelta(seconds=window_seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        until_iso = (dt_wd + timedelta(seconds=window_seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        paths = [os.path.normpath(src_path)]
        if dest_path:
            paths.append(os.path.normpath(dest_path))

        with self._write_lock:
            conn = self._get_connection()
            try:
                placeholders = ",".join("?" for _ in paths)
                row = conn.execute(
                    f"""
                    SELECT id, username, domain
                    FROM file_accesses
                    WHERE full_path IN ({placeholders})
                      AND timestamp_utc >= ? AND timestamp_utc <= ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    [*paths, since_iso, until_iso],
                ).fetchone()
                if not row:
                    return {"matched": False, "username": "Unknown"}

                access_id = int(row["id"])
                if event_type == "deleted":
                    conn.execute(
                        "UPDATE file_accesses SET watchdog_event_id = ?, confirmed_delete = 1 WHERE id = ?",
                        (watchdog_event_id, access_id),
                    )
                else:
                    conn.execute(
                        "UPDATE file_accesses SET watchdog_event_id = ? WHERE id = ?",
                        (watchdog_event_id, access_id),
                    )
                conn.commit()
                return {
                    "matched": True,
                    "access_id": access_id,
                    "username": row["username"],
                    "domain": row["domain"],
                }
            except sqlite3.Error:
                return {"matched": False, "username": "Unknown"}

    @staticmethod
    def _build_access_filters(
        *,
        username: str | None = None,
        file_name: str | None = None,
        search: str | None = None,
        access_type: str | None = None,
        result: str | None = None,
        since: str | None = None,
        until: str | None = None,
        hide_background: bool = False,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if username:
            clauses.append("(username LIKE ? OR domain LIKE ?)")
            like_u = f"%{username.strip()}%"
            params.extend([like_u, like_u])
        if file_name:
            clauses.append("(file_name LIKE ? OR full_path LIKE ?)")
            like_f = f"%{file_name.strip()}%"
            params.extend([like_f, like_f])
        if search:
            clauses.append("(username LIKE ? OR file_name LIKE ? OR full_path LIKE ? OR process_name LIKE ?)")
            like_s = f"%{search.strip()}%"
            params.extend([like_s, like_s, like_s, like_s])
        if access_type:
            clauses.append("access_type = ?")
            params.append(access_type.strip())
        if result:
            clauses.append("result = ?")
            params.append(result.strip())
        if since:
            clauses.append("timestamp_utc >= ?")
            params.append(since.strip())
        if until:
            u = until.strip()
            if len(u) == 10:
                u = u + "T23:59:59.999999Z"
            clauses.append("timestamp_utc <= ?")
            params.append(u)
        if hide_background:
            clauses.append("is_background_process = 0")

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return where_sql, params

    def get_access_logs(
        self,
        *,
        page: int = 1,
        per_page: int = 25,
        username: str | None = None,
        file_name: str | None = None,
        search: str | None = None,
        access_type: str | None = None,
        result: str | None = None,
        since: str | None = None,
        until: str | None = None,
        hide_background: bool = False,
    ) -> dict[str, Any]:
        page = max(1, int(page))
        per_page = max(1, min(200, int(per_page)))
        offset = (page - 1) * per_page

        where_sql, params = self._build_access_filters(
            username=username,
            file_name=file_name,
            search=search,
            access_type=access_type,
            result=result,
            since=since,
            until=until,
            hide_background=hide_background,
        )

        conn = self._get_connection()
        try:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM file_accesses {where_sql}",
                params,
            ).fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            rows = conn.execute(
                f"""
                SELECT *
                FROM file_accesses
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to query file_accesses: {exc}") from exc

        pages = max(1, (total + per_page - 1) // per_page)
        items = []
        for r in rows:
            d = self._row_to_dict(r)
            d["confirmed_delete"] = bool(d.get("confirmed_delete"))
            d["is_background_process"] = bool(d.get("is_background_process"))
            items.append(d)

        return {
            "items": items,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": pages,
        }

    def get_access_log_detail(self, access_id: int) -> dict[str, Any] | None:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT * FROM file_accesses WHERE id = ?",
            (int(access_id),),
        ).fetchone()
        if not row:
            return None
        access = self._row_to_dict(row)
        access["confirmed_delete"] = bool(access.get("confirmed_delete"))
        access["is_background_process"] = bool(access.get("is_background_process"))

        raw_rows = conn.execute(
            "SELECT * FROM raw_audit_events WHERE access_group_id = ? ORDER BY id ASC",
            (int(access_id),),
        ).fetchall()
        access["raw_events"] = [self._row_to_dict(rr) for rr in raw_rows]
        return access

    def export_access_logs(
        self,
        *,
        username: str | None = None,
        file_name: str | None = None,
        search: str | None = None,
        access_type: str | None = None,
        result: str | None = None,
        since: str | None = None,
        until: str | None = None,
        hide_background: bool = False,
        limit: int = 10000,
    ) -> list[dict[str, Any]]:
        where_sql, params = self._build_access_filters(
            username=username,
            file_name=file_name,
            search=search,
            access_type=access_type,
            result=result,
            since=since,
            until=until,
            hide_background=hide_background,
        )
        conn = self._get_connection()
        rows = conn.execute(
            f"SELECT * FROM file_accesses {where_sql} ORDER BY id DESC LIMIT ?",
            [*params, max(1, min(50000, int(limit)))],
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_access_stats(self, *, local_today_utc_start: str | None = None) -> dict[str, Any]:
        """Compute Dashboard metrics from grouped ``file_accesses`` (not raw events)."""
        conn = self._get_connection()
        try:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM file_accesses").fetchone()
            total_accesses = int(total_row["cnt"]) if total_row else 0

            users_row = conn.execute(
                "SELECT COUNT(DISTINCT username) AS cnt FROM file_accesses WHERE username != 'Not available'"
            ).fetchone()
            unique_users = int(users_row["cnt"]) if users_row else 0

            today_start = local_today_utc_start or datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00Z")
            today_row = conn.execute(
                "SELECT COUNT(DISTINCT full_path) AS cnt FROM file_accesses WHERE timestamp_utc >= ?",
                (today_start,),
            ).fetchone()
            files_today = int(today_row["cnt"]) if today_row else 0

            most_file_row = conn.execute(
                """
                SELECT full_path, file_name, COUNT(*) AS cnt
                FROM file_accesses
                WHERE full_path != 'Not available'
                GROUP BY full_path
                ORDER BY cnt DESC
                LIMIT 1
                """
            ).fetchone()
            most_accessed_file = (
                {
                    "full_path": most_file_row["full_path"],
                    "file_name": most_file_row["file_name"],
                    "count": int(most_file_row["cnt"]),
                }
                if most_file_row
                else None
            )

            most_user_row = conn.execute(
                """
                SELECT username, domain, COUNT(*) AS cnt
                FROM file_accesses
                WHERE username != 'Not available'
                GROUP BY username, domain
                ORDER BY cnt DESC
                LIMIT 1
                """
            ).fetchone()
            most_active_user = (
                {
                    "username": most_user_row["username"],
                    "domain": most_user_row["domain"],
                    "count": int(most_user_row["cnt"]),
                }
                if most_user_row
                else None
            )

            type_rows = conn.execute(
                "SELECT access_type, COUNT(*) AS cnt FROM file_accesses GROUP BY access_type"
            ).fetchall()
            counts_by_access_type = {r["access_type"]: int(r["cnt"]) for r in type_rows}

            by_user_rows = conn.execute(
                """
                SELECT username, COUNT(*) AS cnt
                FROM file_accesses
                GROUP BY username
                ORDER BY cnt DESC
                LIMIT 10
                """
            ).fetchall()
            by_user = [{"username": r["username"], "count": int(r["cnt"])} for r in by_user_rows]

            suspicious_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE acknowledged = 0"
            ).fetchone()
            suspicious_alerts = int(suspicious_row["cnt"]) if suspicious_row else 0
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to compute access stats: {exc}") from exc

        return {
            "total_accesses": total_accesses,
            "unique_users": unique_users,
            "files_accessed_today": files_today,
            "most_accessed_file": most_accessed_file,
            "most_active_user": most_active_user,
            "read_operations": counts_by_access_type.get("Read", 0),
            "write_operations": counts_by_access_type.get("Write", 0),
            "counts_by_access_type": counts_by_access_type,
            "by_user": by_user,
            "suspicious_access_attempts": suspicious_alerts,
        }

    def get_folder_policies(self) -> list[dict[str, Any]]:
        conn = self._get_connection()
        rows = conn.execute("SELECT * FROM folder_policies ORDER BY folder_path ASC").fetchall()
        out = []
        for r in rows:
            d = self._row_to_dict(r)
            d["is_sensitive"] = bool(d.get("is_sensitive"))
            d["sacl_added_by_fileguard"] = bool(d.get("sacl_added_by_fileguard"))
            try:
                d["allowed_accounts"] = json.loads(d.get("allowed_accounts") or "[]")
            except json.JSONDecodeError:
                d["allowed_accounts"] = []
            out.append(d)
        return out

    def upsert_folder_policy(
        self,
        *,
        folder_path: str,
        is_sensitive: bool | None = None,
        allowed_accounts: list[str] | None = None,
        sacl_added_by_fileguard: bool | None = None,
    ) -> None:
        norm = str(Path(os.path.realpath(folder_path)))
        now_iso = utc_now_iso()
        with self._write_lock:
            conn = self._get_connection()
            existing = conn.execute(
                "SELECT * FROM folder_policies WHERE folder_path = ?",
                (norm,),
            ).fetchone()
            sens_val = (
                (1 if is_sensitive else 0)
                if is_sensitive is not None
                else (int(existing["is_sensitive"]) if existing else 0)
            )
            acc_val = (
                json.dumps(allowed_accounts)
                if allowed_accounts is not None
                else (existing["allowed_accounts"] if existing else "[]")
            )
            sacl_val = (
                (1 if sacl_added_by_fileguard else 0)
                if sacl_added_by_fileguard is not None
                else (int(existing["sacl_added_by_fileguard"]) if existing else 0)
            )
            conn.execute(
                """
                INSERT INTO folder_policies (
                    folder_path, is_sensitive, allowed_accounts, sacl_added_by_fileguard, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(folder_path) DO UPDATE SET
                    is_sensitive = excluded.is_sensitive,
                    allowed_accounts = excluded.allowed_accounts,
                    sacl_added_by_fileguard = excluded.sacl_added_by_fileguard,
                    updated_at = excluded.updated_at
                """,
                (norm, sens_val, acc_val, sacl_val, now_iso),
            )
            conn.commit()
