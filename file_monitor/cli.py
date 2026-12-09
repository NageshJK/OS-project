"""Command-line interface (argparse) for the File Access Monitoring System.

Process Model:
- ``cli.py`` and ``app.py`` (Flask dashboard) share the same ``MonitorService``
  engine from ``monitor.py`` and write to the same SQLite database.
- ``cli.py start`` runs ``MonitorService`` in the foreground and writes a PID
  and metadata lock/state file (``monitor_state.json``).
- ``cli.py stop`` and ``cli.py status`` inspect that state file.
- Starting a second monitor against the same SQLite database while one is
  already running (CLI or Flask dashboard) is detected and rejected cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

try:
    from . import auditor as auditor_mod
    from . import config as config_mod
    from . import database as db_mod
    from . import monitor as monitor_mod
except ImportError:
    import auditor as auditor_mod
    import config as config_mod
    import database as db_mod
    import monitor as monitor_mod


def _cmd_start(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load_config(args.config)
        if args.path is not None:
            cfg["watch_path"] = args.path
        if args.recursive is not None:
            cfg["recursive"] = args.recursive
        if args.allow_broad:
            cfg["allow_broad"] = True

        cfg = config_mod.validate_config(cfg, ensure_watch_dir=True)
    except config_mod.ConfigError as exc:
        print(f"[ERROR] Invalid configuration/path: {exc}", file=sys.stderr)
        return 2

    service = monitor_mod.MonitorService(cfg, mode="cli")
    auditor_status = auditor_mod.create_auditor(
        enabled=bool(cfg.get("os_audit", {}).get("enabled", True))
    ).status()

    print(f"Starting File Access Monitor on: {cfg['watch_path']}")
    print(f"Recursive: {cfg['recursive']} | Debounce: {cfg['debounce_seconds']}s")
    print(f"Database:  {cfg['db_path']}")
    if auditor_status["available"]:
        print(f"OS Audit:  enabled ({auditor_status['backend']})")
    else:
        print(f"OS Audit:  unavailable ({auditor_status['reason']})")
    print("Press Ctrl+C (or run `python cli.py stop` in another terminal) to stop.")

    try:
        return monitor_mod.run_cli_foreground(service)
    except monitor_mod.MonitorConflictError as exc:
        print(f"[CONFLICT] {exc}", file=sys.stderr)
        service.shutdown()
        return 1
    except monitor_mod.MonitorError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        service.shutdown()
        return 1


def _cmd_stop(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load_config(args.config)
    except config_mod.ConfigError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    state_file = Path(cfg["state_file"])
    state = monitor_mod.read_state_file(state_file)
    if not state:
        print("Monitor is not running (no state file found).")
        return 0

    pid = int(state.get("pid") or 0)
    mode = state.get("mode", "unknown")
    if not monitor_mod.is_pid_alive(pid):
        try:
            state_file.unlink(missing_ok=True)
        except OSError:
            pass
        print(f"Cleaned up stale state file for inactive PID {pid}.")
        return 0

    if mode == "dashboard":
        print(
            f"Monitor is running in-process inside the Flask dashboard (PID {pid}). "
            "Use the Stop button in the web UI or POST /api/stop so the web server stays up."
        )
        return 1

    # Signal foreground CLI monitor cleanly via stop sentinel (cross-platform) + SIGTERM
    stop_sentinel = Path(f"{cfg['state_file']}.stop")
    stop_sentinel.write_text("stop\n", encoding="utf-8")

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not monitor_mod.is_pid_alive(pid):
            break
        time.sleep(0.15)

    if monitor_mod.is_pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as exc:
            print(f"[ERROR] Failed to stop PID {pid}: {exc}", file=sys.stderr)
            return 1
        time.sleep(0.4)

    for p in (state_file, stop_sentinel):
        if not monitor_mod.is_pid_alive(pid):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    print(f"Stopped CLI monitor (PID {pid}).")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load_config(args.config)
    except config_mod.ConfigError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    state = monitor_mod.read_state_file(cfg["state_file"])
    active = False
    if state:
        pid = int(state.get("pid") or 0)
        active = monitor_mod.is_pid_alive(pid)
        if not active:
            state = None

    auditor_status = auditor_mod.create_auditor(
        enabled=bool(cfg.get("os_audit", {}).get("enabled", True))
    ).status()

    db = db_mod.Database(cfg["db_path"])
    try:
        stats = db.get_stats()
    finally:
        db.close_all()

    payload: dict[str, Any] = {
        "running": active,
        "monitor": state,
        "configured_watch_path": cfg["watch_path"],
        "db_path": cfg["db_path"],
        "total_events": stats["total_events"],
        "unacknowledged_alerts": stats["unacknowledged_alerts"],
        "os_audit": auditor_status,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    if active and state:
        print(
            f"Status:       RUNNING (mode={state.get('mode')}, PID={state.get('pid')})"
        )
        print(f"Watching:     {state.get('watch_path')} (recursive={state.get('recursive')})")
        print(f"Started at:   {state.get('started_at')}")
    else:
        print("Status:       STOPPED")
        print(f"Watch path:   {cfg['watch_path']}")

    print(f"Database:     {cfg['db_path']} ({stats['total_events']} events, {stats['unacknowledged_alerts']} open alerts)")
    if auditor_status["available"]:
        print(f"OS Auditing:  Available ({auditor_status['backend']})")
    else:
        print(f"OS Auditing:  Unavailable ({auditor_status['reason']})")
    return 0


def _cmd_events(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load_config(args.config)
    except config_mod.ConfigError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    db = db_mod.Database(cfg["db_path"])
    try:
        res = db.get_events(
            page=1,
            per_page=args.limit,
            event_type=args.type,
            search=args.search,
            since=args.since,
            until=args.until,
            severity=args.severity,
        )
    finally:
        db.close_all()

    if args.json:
        print(json.dumps(res, indent=2))
        return 0

    items = res["items"]
    if not items:
        print("No matching events found.")
        return 0

    print(f"Showing {len(items)} of {res['total']} event(s):")
    print("-" * 100)
    for ev in items:
        dest = f" -> {ev['dest_path']}" if ev.get("dest_path") else ""
        kind = "DIR " if ev.get("is_directory") else "FILE"
        print(
            f"[{ev['id']:>4}] {ev['timestamp']} | {ev['event_source']:<9} | "
            f"{ev['severity']:<8} | {ev['event_type']:<8} | {kind} | "
            f"{ev['src_path']}{dest}"
        )
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    try:
        cfg = config_mod.load_config(args.config)
    except config_mod.ConfigError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    db = db_mod.Database(cfg["db_path"])
    try:
        stats = db.get_stats(bucket=args.bucket)
    finally:
        db.close_all()

    if args.json:
        print(json.dumps(stats, indent=2))
        return 0

    print(f"Total Events:          {stats['total_events']}")
    print(f"Total Alerts:          {stats['total_alerts']} ({stats['unacknowledged_alerts']} unacknowledged)")
    print("\nEvents by Type:")
    if stats["counts_by_type"]:
        for k, v in stats["counts_by_type"].items():
            print(f"  {k:<12} {v}")
    else:
        print("  (none)")

    print("\nEvents by Source:")
    if stats["counts_by_source"]:
        for k, v in stats["counts_by_source"].items():
            print(f"  {k:<12} {v}")
    else:
        print("  (none)")

    print("\nTop Active Paths:")
    if stats["top_paths"]:
        for item in stats["top_paths"]:
            print(f"  {item['count']:>4}  {item['path']}")
    else:
        print("  (none)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog="file-monitor",
        description="Real-time File Access Monitoring System CLI",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional path to config.json (defaults to file_monitor/config.json)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_start = subparsers.add_parser("start", help="Start monitoring in the foreground")
    p_start.add_argument(
        "--path",
        default=None,
        help="Directory to monitor (default: ./monitored_files)",
    )
    rec_group = p_start.add_mutually_exclusive_group()
    rec_group.add_argument(
        "--recursive",
        dest="recursive",
        action="store_true",
        default=None,
        help="Monitor subdirectories recursively",
    )
    rec_group.add_argument(
        "--no-recursive",
        dest="recursive",
        action="store_false",
        default=None,
        help="Monitor only the top-level directory",
    )
    p_start.add_argument(
        "--allow-broad",
        action="store_true",
        default=False,
        help="Allow monitoring broad/system directories (use with caution)",
    )
    p_start.set_defaults(func=_cmd_start)

    p_stop = subparsers.add_parser("stop", help="Stop an active CLI monitor")
    p_stop.set_defaults(func=_cmd_stop)

    p_status = subparsers.add_parser("status", help="Show monitor and OS audit status")
    p_status.add_argument("--json", action="store_true", help="Output status as JSON")
    p_status.set_defaults(func=_cmd_status)

    p_events = subparsers.add_parser("events", help="Query recorded events")
    p_events.add_argument("--type", default=None, help="Filter by event_type (created, modified, deleted, moved)")
    p_events.add_argument("--severity", default=None, help="Filter by severity (info, low, medium, high, critical)")
    p_events.add_argument("--search", default=None, help="Substring search in file paths")
    p_events.add_argument("--since", default=None, help="Start UTC ISO timestamp or YYYY-MM-DD")
    p_events.add_argument("--until", default=None, help="End UTC ISO timestamp or YYYY-MM-DD")
    p_events.add_argument("--limit", type=int, default=25, help="Maximum rows to display (default: 25)")
    p_events.add_argument("--json", action="store_true", help="Output events as JSON")
    p_events.set_defaults(func=_cmd_events)

    p_stats = subparsers.add_parser("stats", help="Display summary statistics")
    p_stats.add_argument("--bucket", choices=["hour", "day"], default="hour", help="Timeline grouping")
    p_stats.add_argument("--json", action="store_true", help="Output stats as JSON")
    p_stats.set_defaults(func=_cmd_stats)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
