"""Tests for Flask REST API, security headers, single-instance lock, and CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import app as app_mod
import cli as cli_mod
import database as db_mod
import monitor as monitor_mod


def test_flask_api_endpoints_and_headers(temp_env):
    application = app_mod.create_app(config_path=temp_env["cfg_path"])
    client = application.test_client()
    service: monitor_mod.MonitorService = application.extensions["monitor_service"]

    try:
        # Security headers on index and API
        home = client.get("/")
        assert home.status_code == 200
        assert home.headers.get("X-Content-Type-Options") == "nosniff"
        assert home.headers.get("X-Frame-Options") == "SAMEORIGIN"
        assert "script-src 'self'" in (home.headers.get("Content-Security-Policy") or "")

        # Status + Start + Stop
        st = client.get("/api/status").get_json()
        assert st["running"] is False
        assert "os_audit" in st

        started = client.post("/api/start", json={})
        assert started.status_code == 200
        assert started.get_json()["running"] is True

        stopped = client.post("/api/stop")
        assert stopped.status_code == 200
        assert stopped.get_json()["running"] is False

        # Reject invalid broad path via /api/config
        bad_cfg = client.put("/api/config", json={"watch_path": "/"})
        assert bad_cfg.status_code == 400

        # Insert an event and test /api/events, /api/stats, /api/events/export
        db: db_mod.Database = application.extensions["monitor_db"]
        ev_id = db.insert_event(
            event_type="created",
            src_path=str(temp_env["watch_dir"] / "api_test.txt"),
            severity="info",
        )
        al_id = db.insert_alert(
            rule_name="suspicious_extension",
            severity="high",
            message="Suspicious file",
            event_id=ev_id,
        )

        ev_res = client.get("/api/events?type=created").get_json()
        assert ev_res["total"] == 1

        csv_res = client.get("/api/events/export")
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.content_type
        assert "api_test.txt" in csv_res.get_data(as_text=True)

        stats_res = client.get("/api/stats?bucket=day").get_json()
        assert stats_res["total_events"] == 1
        assert stats_res["unacknowledged_alerts"] == 1

        ack_res = client.post(f"/api/alerts/{al_id}/ack")
        assert ack_res.status_code == 200
        assert ack_res.get_json()["acknowledged"] is True
    finally:
        service.shutdown()


def test_single_instance_conflict_detection(temp_env, monkeypatch):
    # Simulate an active external PID holding the state file for the same DB
    state_file = Path(temp_env["state_file"])
    state_file.write_text(
        json.dumps(
            {
                "pid": 999998,
                "mode": "cli",
                "db_path": str(temp_env["db_path"]),
                "watch_path": str(temp_env["watch_dir"]),
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(monitor_mod, "is_pid_alive", lambda pid: pid == 999998)

    svc = monitor_mod.MonitorService(temp_env["cfg"], mode="dashboard")
    try:
        with pytest.raises(monitor_mod.MonitorConflictError):
            svc.start()
    finally:
        svc.shutdown()
        state_file.unlink(missing_ok=True)


def test_cli_status_events_and_stats(temp_env, capsys):
    db = db_mod.Database(temp_env["db_path"])
    db.insert_event(event_type="created", src_path="/demo/file.txt")
    db.close_all()

    rc_status = cli_mod.main(["--config", str(temp_env["cfg_path"]), "status", "--json"])
    assert rc_status == 0
    out_status = json.loads(capsys.readouterr().out)
    assert out_status["total_events"] == 1

    rc_events = cli_mod.main(["--config", str(temp_env["cfg_path"]), "events", "--limit", "5"])
    assert rc_events == 0
    assert "/demo/file.txt" in capsys.readouterr().out

    rc_stats = cli_mod.main(["--config", str(temp_env["cfg_path"]), "stats"])
    assert rc_stats == 0
    assert "Total Events:" in capsys.readouterr().out
