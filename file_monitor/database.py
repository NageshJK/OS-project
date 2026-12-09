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

import os
import sqlite3
import threading
from datetime import datetime, timezone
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
        """
        with self._write_lock:
            conn = self._get_connection()
            try:
                conn.executescript(ddl)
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
    ) -> int:
        """Insert a security alert and return its row ID."""
        ts = timestamp or utc_now_iso()
        sql = """
        INSERT INTO alerts (
            timestamp, rule_name, severity, message, file_path, event_id, acknowledged
        ) VALUES (?, ?, ?, ?, ?, ?, 0)
        """
        params = (ts, rule_name, severity, message, file_path, event_id)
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
                       file_path, event_id, acknowledged, acknowledged_at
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
