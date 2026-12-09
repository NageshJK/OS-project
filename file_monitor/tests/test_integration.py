"""End-to-end integration test: real Watchdog filesystem events -> SQLite DB."""

from __future__ import annotations

import time
from pathlib import Path

import database as db_mod
import monitor as monitor_mod


def _wait_until(predicate, timeout: float = 6.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def test_real_fs_lifecycle_records_db_rows(temp_env):
    cfg = dict(temp_env["cfg"])
    cfg["debounce_seconds"] = 0.05  # fast debounce for deterministic integration test
    watch_dir: Path = temp_env["watch_dir"]

    db = db_mod.Database(cfg["db_path"])
    service = monitor_mod.MonitorService(cfg, db=db, mode="integration_test")

    try:
        status = service.start()
        assert status["running"] is True
        time.sleep(0.3)  # allow observer thread to arm native OS watch

        target = watch_dir / "integration_sample.txt"
        renamed = watch_dir / "integration_renamed.txt"

        # 1. Create
        target.write_text("initial content\n", encoding="utf-8")
        assert _wait_until(
            lambda: any(
                e["event_type"] == "created" and e["src_path"].endswith("integration_sample.txt")
                for e in db.get_events(per_page=50)["items"]
            )
        ), "Expected 'created' event to be recorded in SQLite"

        # 2. Modify (after debounce window)
        time.sleep(0.15)
        with target.open("a", encoding="utf-8") as fh:
            fh.write("appended line\n")
        assert _wait_until(
            lambda: any(
                e["event_type"] == "modified" and e["src_path"].endswith("integration_sample.txt")
                for e in db.get_events(per_page=50)["items"]
            )
        ), "Expected 'modified' event to be recorded in SQLite"

        # 3. Rename / Move
        target.rename(renamed)
        assert _wait_until(
            lambda: any(
                e["event_type"] == "moved"
                and e["src_path"].endswith("integration_sample.txt")
                and (e["dest_path"] or "").endswith("integration_renamed.txt")
                for e in db.get_events(per_page=50)["items"]
            )
        ), "Expected 'moved' event with both src_path and dest_path"

        # 4. Delete
        renamed.unlink()
        assert _wait_until(
            lambda: any(
                e["event_type"] == "deleted" and e["src_path"].endswith("integration_renamed.txt")
                for e in db.get_events(per_page=50)["items"]
            )
        ), "Expected 'deleted' event to be recorded in SQLite"

        all_events = db.get_events(per_page=50)["items"]
        for ev in all_events:
            assert ev["event_source"] == "fs_change"
            assert ev["timestamp"].endswith("Z")
    finally:
        service.shutdown()
