"""Unit tests for debouncing, ignore patterns, and internal file exclusions."""

from __future__ import annotations

from pathlib import Path

import database as db_mod
import monitor as monitor_mod


def test_modify_debouncer_collapses_bursts():
    debouncer = monitor_mod.ModifyDebouncer(window_seconds=1.0)
    path = "/sandbox/report.docx"

    assert debouncer.should_emit(path, now_monotonic=10.0) is True
    assert debouncer.should_emit(path, now_monotonic=10.2) is False
    assert debouncer.should_emit(path, now_monotonic=10.95) is False
    # After window elapses, emit again
    assert debouncer.should_emit(path, now_monotonic=11.05) is True


def test_ignore_patterns_and_self_exclusion(temp_env, db: db_mod.Database):
    svc = monitor_mod.MonitorService(temp_env["cfg"], db=db, mode="test")
    try:
        watch_dir: Path = temp_env["watch_dir"]

        # App's own DB, WAL, state, and log files must always be ignored
        assert svc.should_ignore(str(temp_env["db_path"])) is True
        assert svc.should_ignore(f"{temp_env['db_path']}-wal") is True
        assert svc.should_ignore(str(temp_env["state_file"])) is True
        assert svc.should_ignore(str(temp_env["log_file"])) is True

        # Temp / swap ignore patterns
        assert svc.should_ignore(str(watch_dir / "draft.tmp")) is True
        assert svc.should_ignore(str(watch_dir / ".notes.swp")) is True
        assert svc.should_ignore(str(watch_dir / "Thumbs.db")) is True

        # Normal file must NOT be ignored
        normal = str(watch_dir / "notes.txt")
        assert svc.should_ignore(normal) is False

        # Debounced modify burst inside MonitorService
        first_id = svc.handle_fs_event(
            event_type="modified", src_path=normal, now_monotonic=1.0
        )
        second_id = svc.handle_fs_event(
            event_type="modified", src_path=normal, now_monotonic=1.05
        )
        ignored_id = svc.handle_fs_event(
            event_type="created", src_path=str(watch_dir / "temp.tmp"), now_monotonic=1.1
        )

        assert first_id is not None
        assert second_id is None
        assert ignored_id is None
        assert db.get_stats()["total_events"] == 1
    finally:
        svc.shutdown()
