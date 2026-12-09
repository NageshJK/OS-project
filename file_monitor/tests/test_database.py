"""Unit tests for SQLite persistence, filtering, stats, and thread safety."""

from __future__ import annotations

import threading

import database as db_mod


def test_wal_mode_and_indexes_enabled(db: db_mod.Database):
    conn = db._get_connection()
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert str(mode).lower() == "wal"

    indexes = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    assert "idx_events_timestamp" in indexes
    assert "idx_events_event_type" in indexes


def test_insert_query_filter_and_sql_injection_safety(db: db_mod.Database):
    db.insert_event(
        event_type="created",
        src_path="/sandbox/alpha.txt",
        event_source="fs_change",
        severity="info",
        timestamp="2026-12-06T10:00:00.000000Z",
    )
    db.insert_event(
        event_type="moved",
        src_path="/sandbox/beta.txt",
        dest_path="/sandbox/beta.locked",
        event_source="fs_change",
        severity="critical",
        timestamp="2026-12-06T11:00:00.000000Z",
    )
    db.insert_event(
        event_type="accessed",
        src_path="/sandbox/secret.txt",
        event_source="os_audit",
        severity="info",
        timestamp="2026-12-06T11:30:00.000000Z",
        actor_process="cat",
        actor_user="alice",
    )

    res = db.get_events(search="beta", event_type="moved", severity="critical")
    assert res["total"] == 1
    assert res["items"][0]["dest_path"] == "/sandbox/beta.locked"

    # Parameterized queries must treat SQL injection payload as harmless literal text
    malicious = db.get_events(search="'; DROP TABLE events; --")
    assert malicious["total"] == 0
    assert db.get_events()["total"] == 3

    # Filter by event_source and date window
    audit_only = db.get_events(
        event_source="os_audit",
        since="2026-12-06T11:00:00Z",
        until="2026-12-06",
    )
    assert audit_only["total"] == 1
    assert audit_only["items"][0]["actor_process"] == "cat"


def test_stats_and_alert_acknowledgement(db: db_mod.Database):
    ev_id = db.insert_event(
        event_type="deleted",
        src_path="/sandbox/doc.txt",
        severity="high",
        timestamp="2026-12-06T09:15:00.000000Z",
    )
    db.insert_event(
        event_type="created",
        src_path="/sandbox/doc.txt",
        severity="info",
        timestamp="2026-12-06T09:10:00.000000Z",
    )
    alert_id = db.insert_alert(
        rule_name="mass_deletion",
        severity="high",
        message="5 deletes in 10s",
        file_path="/sandbox/doc.txt",
        event_id=ev_id,
    )

    stats = db.get_stats(bucket="hour")
    assert stats["total_events"] == 2
    assert stats["counts_by_type"]["deleted"] == 1
    assert stats["counts_by_type"]["created"] == 1
    assert stats["top_paths"][0]["path"] == "/sandbox/doc.txt"
    assert stats["top_paths"][0]["count"] == 2
    assert stats["unacknowledged_alerts"] == 1

    assert db.acknowledge_alert(alert_id) is True
    assert db.acknowledge_alert(999999) is False
    assert db.get_stats()["unacknowledged_alerts"] == 0


def test_multithreaded_writes_and_reads(db: db_mod.Database):
    errors: list[Exception] = []

    def writer(tid: int) -> None:
        try:
            for i in range(15):
                db.insert_event(
                    event_type="modified",
                    src_path=f"/sandbox/t{tid}_{i}.txt",
                )
        except Exception as exc:
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(15):
                db.get_stats()
                db.get_events(per_page=10)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(t,)) for t in range(4)]
    threads.extend(threading.Thread(target=reader) for _ in range(2))
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    assert errors == []
    assert db.get_stats()["total_events"] == 60
