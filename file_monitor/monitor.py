"""Core File Access Monitoring engine built on Watchdog.

OS Concepts Implemented Here:
- Watchdog selects the native OS directory change notification backend:
    * Linux: ``inotify`` (kernel watches inodes/directories via file descriptors).
    * Windows: ``ReadDirectoryChangesW`` (Win32 overlapped I/O on a dir handle).
    * macOS: ``FSEvents`` (kernel coalesced directory-level change stream).
- Watchdog detects filesystem *changes* (created, modified, deleted, moved).
  Recent Watchdog versions on Linux may emit ``opened``/``closed`` inotify
  events if unfiltered, which we explicitly avoid treating as cross-platform
  "read detection"; true read auditing lives in ``auditor.py``.
- Debouncing: editors and OS utilities often emit multiple ``modified`` events
  in a few milliseconds when truncating, writing buffers, and updating metadata.
  ``ModifyDebouncer`` collapses rapid duplicate ``modified`` events on the same
  path within ``debounce_seconds``.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import platform
import signal
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

try:
    from . import alerts as alerts_mod
    from . import auditor as auditor_mod
    from . import config as config_mod
    from . import database as db_mod
except ImportError:
    import alerts as alerts_mod
    import auditor as auditor_mod
    import config as config_mod
    import database as db_mod


class MonitorError(RuntimeError):
    """Base error for MonitorService lifecycle failures."""


class MonitorConflictError(MonitorError):
    """Raised when another monitor process already holds the DB/state lock."""


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` currently exists on this OS."""
    if pid <= 0:
        return False
    if platform.system() == "Windows":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
        )
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return True
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return True


def read_state_file(state_file: str | os.PathLike[str]) -> dict[str, Any] | None:
    """Read monitor state JSON if present and valid."""
    path = Path(state_file)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


class ModifyDebouncer:
    """Suppresses rapid duplicate 'modified' events on the same path."""

    def __init__(self, window_seconds: float = 1.0) -> None:
        self.window_seconds = max(0.0, float(window_seconds))
        self._lock = threading.Lock()
        self._last_seen: dict[tuple[str, bool], float] = {}

    def should_emit(
        self,
        path: str,
        is_directory: bool = False,
        now_monotonic: float | None = None,
    ) -> bool:
        """Return True if this modify event should be recorded, False if debounced."""
        if self.window_seconds <= 0.0:
            return True

        now = time.monotonic() if now_monotonic is None else float(now_monotonic)
        key = (os.path.normcase(path), bool(is_directory))

        with self._lock:
            last = self._last_seen.get(key)
            if last is not None and (now - last) < self.window_seconds:
                return False
            self._last_seen[key] = now

            # Keep cache bounded during long monitoring sessions
            if len(self._last_seen) > 2048:
                cutoff = now - max(self.window_seconds, 10.0)
                self._last_seen = {
                    k: ts for k, ts in self._last_seen.items() if ts >= cutoff
                }
            return True


class _WatchdogHandler(FileSystemEventHandler):
    """Bridges Watchdog filesystem change callbacks into MonitorService."""

    def __init__(self, service: "MonitorService") -> None:
        super().__init__()
        self._service = service

    def on_created(self, event: FileSystemEvent) -> None:
        self._service.handle_fs_event(
            event_type="created",
            src_path=event.src_path,
            dest_path=None,
            is_directory=bool(event.is_directory),
        )

    def on_modified(self, event: FileSystemEvent) -> None:
        # Directory mtime updates fire whenever a child is created/deleted;
        # ignore directory-level 'modified' noise while still capturing file edits.
        if event.is_directory:
            return
        self._service.handle_fs_event(
            event_type="modified",
            src_path=event.src_path,
            dest_path=None,
            is_directory=False,
        )

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._service.handle_fs_event(
            event_type="deleted",
            src_path=event.src_path,
            dest_path=None,
            is_directory=bool(event.is_directory),
        )

    def on_moved(self, event: FileSystemEvent) -> None:
        dest = getattr(event, "dest_path", None)
        self._service.handle_fs_event(
            event_type="moved",
            src_path=event.src_path,
            dest_path=dest,
            is_directory=bool(event.is_directory),
        )


class MonitorService:
    """Unified file monitoring service shared by both the CLI and Flask API.

    Only one MonitorService instance may actively write to a given SQLite DB
    at a time. Process ownership is coordinated via ``state_file`` containing
    the active PID, mode ('cli' or 'dashboard'), and target database path.
    """

    def __init__(
        self,
        cfg: dict[str, Any],
        db: db_mod.Database | None = None,
        mode: str = "dashboard",
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
        on_access: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.cfg = config_mod.validate_config(cfg, ensure_watch_dir=True)
        self.db = db or db_mod.Database(self.cfg["db_path"])
        self.mode = mode
        self._on_event = on_event
        self._on_alert = on_alert
        self._on_access = on_access

        self._lock = threading.RLock()
        self._observer: Any = None
        self._auditor: auditor_mod.AccessAuditor = auditor_mod.NullAuditor(
            "Not started yet", platform.system()
        )
        self._debouncer = ModifyDebouncer(self.cfg["debounce_seconds"])
        self._alert_engine = alerts_mod.AlertEngine(self.cfg["alerts"])
        os_audit_cfg = self.cfg.get("os_audit", {})
        self._access_alert_engine = alerts_mod.AccessAlertEngine(
            self.cfg.get("access_alerts", {}),
            sensitive_folders=os_audit_cfg.get("sensitive_folders", []),
            folder_allowed_accounts=os_audit_cfg.get("folder_allowed_accounts", {}),
        )
        self._running = False
        self._started_at: str | None = None
        self._events_recorded = 0
        self._last_error: str | None = None
        self._health_stop = threading.Event()
        self._health_thread: threading.Thread | None = None

        self._logger = self._setup_logger()
        self._excluded_paths = self._build_excluded_paths()

    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger(f"file_monitor.{id(self)}")
        logger.setLevel(logging.INFO)
        if not logger.handlers:
            log_path = Path(self.cfg["log_file"])
            log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(log_path, encoding="utf-8")
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            )
            logger.addHandler(handler)
        return logger

    def _close_logger(self) -> None:
        for handler in list(self._logger.handlers):
            try:
                handler.close()
            except Exception:
                pass
            self._logger.removeHandler(handler)

    def _build_excluded_paths(self) -> set[str]:
        """Compute canonical paths that must never be logged as monitored events."""
        db_p = self.cfg["db_path"]
        state_p = self.cfg["state_file"]
        log_p = self.cfg["log_file"]
        candidates = [
            db_p,
            f"{db_p}-wal",
            f"{db_p}-shm",
            f"{db_p}-journal",
            state_p,
            f"{state_p}.stop",
            log_p,
            str(config_mod.DEFAULT_CONFIG_PATH),
        ]
        return {os.path.normcase(os.path.realpath(p)) for p in candidates}

    def should_ignore(self, raw_path: str | None) -> bool:
        """Return True if ``raw_path`` matches internal files or ignore globs."""
        if not raw_path:
            return False
        norm_real = os.path.normcase(os.path.realpath(raw_path))
        if norm_real in self._excluded_paths:
            return True

        basename = os.path.basename(raw_path)
        for pattern in self.cfg.get("ignore_patterns", []):
            if fnmatch.fnmatch(basename, pattern) or fnmatch.fnmatch(
                basename.lower(), pattern.lower()
            ):
                return True
            if ("/" in pattern or "\\" in pattern) and fnmatch.fnmatch(
                raw_path, pattern
            ):
                return True
        return False

    def reload_config(self, new_cfg: dict[str, Any]) -> None:
        """Apply updated runtime settings (ignore patterns, debounce, alerts)."""
        validated = config_mod.validate_config(new_cfg, ensure_watch_dir=True)
        with self._lock:
            self.cfg = validated
            self._debouncer = ModifyDebouncer(validated["debounce_seconds"])
            self._alert_engine.update_config(validated["alerts"])
            os_audit_cfg = validated.get("os_audit", {})
            self._access_alert_engine.update_config(
                validated.get("access_alerts", {}),
                sensitive_folders=os_audit_cfg.get("sensitive_folders", []),
                folder_allowed_accounts=os_audit_cfg.get("folder_allowed_accounts", {}),
            )
            self._excluded_paths = self._build_excluded_paths()

    def _check_single_instance_lock(self) -> None:
        """Ensure no other live monitor process is already using the same DB."""
        state = read_state_file(self.cfg["state_file"])
        if not state:
            return
        other_pid = int(state.get("pid") or 0)
        other_db = os.path.normcase(os.path.realpath(str(state.get("db_path", ""))))
        my_db = os.path.normcase(os.path.realpath(self.cfg["db_path"]))
        if other_pid == os.getpid():
            return
        if other_db == my_db and is_pid_alive(other_pid):
            other_mode = state.get("mode", "unknown")
            raise MonitorConflictError(
                f"Another monitor ({other_mode}, PID {other_pid}) is already running on "
                f"database '{self.cfg['db_path']}'. Stop it first."
            )
        # Clean up stale state file from a dead process
        self._remove_state_file()

    def _write_state_file(self) -> None:
        state_path = Path(self.cfg["state_file"])
        state_path.parent.mkdir(parents=True, exist_ok=True)
        stop_sentinel = Path(f"{self.cfg['state_file']}.stop")
        if stop_sentinel.exists():
            try:
                stop_sentinel.unlink()
            except OSError:
                pass

        payload = {
            "pid": os.getpid(),
            "mode": self.mode,
            "watch_path": self.cfg["watch_path"],
            "recursive": bool(self.cfg["recursive"]),
            "db_path": self.cfg["db_path"],
            "started_at": self._started_at,
            "status": "running",
        }
        tmp_path = state_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, state_path)

    def _remove_state_file(self) -> None:
        for p in (Path(self.cfg["state_file"]), Path(f"{self.cfg['state_file']}.stop")):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def start(self) -> dict[str, Any]:
        """Start Watchdog observer and optional OS-level auditor."""
        with self._lock:
            if self._running:
                return self.status()

            # Re-validate watch path right before starting
            watch_path = config_mod.validate_watch_path(
                self.cfg["watch_path"],
                allow_broad=bool(self.cfg.get("allow_broad", False)),
                must_exist=True,
            )
            self.cfg["watch_path"] = str(watch_path)

            self._check_single_instance_lock()

            observer = Observer()
            handler = _WatchdogHandler(self)
            try:
                observer.schedule(
                    handler,
                    str(watch_path),
                    recursive=bool(self.cfg["recursive"]),
                )
                observer.start()
            except Exception as exc:
                self._last_error = f"Failed to start filesystem observer: {exc}"
                try:
                    observer.stop()
                except Exception:
                    pass
                raise MonitorError(self._last_error) from exc

            self._observer = observer
            self._running = True
            self._last_error = None
            self._started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            self._write_state_file()

            # Initialize OS-level read auditor (degrades gracefully to NullAuditor)
            os_audit_cfg = self.cfg.get("os_audit", {})
            self._auditor = auditor_mod.create_auditor(
                enabled=bool(os_audit_cfg.get("enabled", True)),
                poll_interval=float(os_audit_cfg.get("poll_interval_seconds", 2.0)),
                db=self.db,
                watch_path=watch_path,
            )
            self._auditor.start(
                watch_path=watch_path,
                recursive=bool(self.cfg["recursive"]),
                collect_actor_info=bool(os_audit_cfg.get("collect_actor_info", True)),
                callback=self.handle_audit_event,
            )

            self._health_stop.clear()
            self._health_thread = threading.Thread(
                target=self._health_loop,
                name="MonitorHealthCheck",
                daemon=True,
            )
            self._health_thread.start()

            self._logger.info(
                "Monitoring started on %s (recursive=%s, mode=%s)",
                watch_path,
                self.cfg["recursive"],
                self.mode,
            )
            return self.status()

    def _health_loop(self) -> None:
        """Detect unexpected observer crashes or deleted watched directories."""
        while not self._health_stop.wait(2.0):
            with self._lock:
                if not self._running:
                    return
                watch_path = Path(self.cfg["watch_path"])
                obs_alive = self._observer is not None and self._observer.is_alive()

            if not watch_path.exists():
                self._logger.error("Monitored folder was removed: %s", watch_path)
                self._last_error = f"Monitored folder no longer exists: {watch_path}"
                self.stop()
                return
            if not obs_alive:
                self._logger.error("Watchdog observer thread terminated unexpectedly")
                self._last_error = "Filesystem observer stopped unexpectedly"
                self.stop()
                return

    def stop(self) -> dict[str, Any]:
        """Stop Watchdog observer, OS auditor, and release lock state file."""
        self._health_stop.set()
        with self._lock:
            observer = self._observer
            auditor = self._auditor
            was_running = self._running
            self._observer = None
            self._running = False

        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=3.0)
            except Exception as exc:
                self._last_error = f"Error stopping observer: {exc}"

        try:
            auditor.stop()
        except Exception:
            pass

        self._remove_state_file()
        if was_running:
            self._logger.info("Monitoring stopped")
        return self.status()

    def shutdown(self) -> None:
        """Stop monitoring and close logger/database handles."""
        self.stop()
        self._close_logger()
        self.db.close_all()

    def handle_fs_event(
        self,
        *,
        event_type: str,
        src_path: str,
        dest_path: str | None = None,
        is_directory: bool = False,
        now_monotonic: float | None = None,
    ) -> int | None:
        """Process a Watchdog filesystem change event."""
        if self.should_ignore(src_path) and (not dest_path or self.should_ignore(dest_path)):
            return None
        if dest_path and self.should_ignore(dest_path) and self.should_ignore(src_path):
            return None

        if event_type == "modified":
            if not self._debouncer.should_emit(
                src_path, is_directory=is_directory, now_monotonic=now_monotonic
            ):
                return None

        return self._record_event(
            event_type=event_type,
            src_path=src_path,
            dest_path=dest_path,
            is_directory=is_directory,
            event_source="fs_change",
            now_monotonic=now_monotonic,
        )

    def handle_audit_event(self, audit_event: auditor_mod.AuditEvent) -> int | None:
        """Process a real OS-level access event emitted by an AccessAuditor."""
        if audit_event.src_path != "Not available" and self.should_ignore(audit_event.src_path):
            return None

        parsed = audit_event.parsed_security
        if parsed is not None:
            grp_win = float(
                self.cfg.get("os_audit", {}).get("access_grouping_window_seconds", 3.0)
            )
            try:
                rec_res = self.db.record_raw_audit_and_group(
                    event_id=parsed.event_id,
                    event_record_id=parsed.event_record_id,
                    computer_name=parsed.computer_name,
                    timestamp_utc=parsed.timestamp_utc,
                    user_sid=parsed.user_sid,
                    username=parsed.username,
                    domain=parsed.domain,
                    logon_id=parsed.logon_id,
                    object_type=parsed.object_type,
                    full_path=parsed.full_path,
                    file_name=parsed.file_name,
                    handle_id=parsed.handle_id,
                    access_list=parsed.access_list,
                    access_mask_raw=parsed.access_mask_raw,
                    access_mask_decoded=parsed.access_mask_decoded,
                    access_category=parsed.access_category,
                    process_name=parsed.process_name,
                    process_id=parsed.process_id,
                    result=parsed.result,
                    is_background_process=parsed.is_background_process,
                    grouping_window_seconds=grp_win,
                )
            except db_mod.DatabaseError as exc:
                self._last_error = str(exc)
                self._logger.error("Failed to store audit event: %s", exc)
                return None

            if rec_res.get("duplicate"):
                return None

            access_id = rec_res.get("access_id")
            resolved_path = rec_res.get("full_path") or parsed.full_path

            # Evaluate the 6 access-audit rules + 1102 log cleared
            acc_triggers = self._access_alert_engine.evaluate(
                event_id=parsed.event_id,
                username=parsed.username,
                domain=parsed.domain,
                full_path=resolved_path,
                access_category=parsed.access_category,
                result=parsed.result,
                confirmed_delete=bool(rec_res.get("confirmed_delete")),
                access_row_id=access_id,
            )
            for trig in acc_triggers:
                try:
                    alert_id = self.db.insert_alert(
                        rule_name=trig.rule_name,
                        severity=trig.severity,
                        message=trig.message,
                        file_path=trig.file_path,
                        event_id=access_id,
                        timestamp=parsed.timestamp_utc,
                        threshold=trig.threshold,
                        supporting_events=trig.supporting_events,
                    )
                    if self._on_alert:
                        self._on_alert(
                            {
                                "id": alert_id,
                                "timestamp": parsed.timestamp_utc,
                                "rule_name": trig.rule_name,
                                "severity": trig.severity,
                                "message": trig.message,
                                "file_path": trig.file_path,
                                "event_id": access_id,
                                "threshold": trig.threshold,
                                "supporting_events": trig.supporting_events,
                                "acknowledged": False,
                            }
                        )
                except db_mod.DatabaseError as exc:
                    self._logger.error("Access alert insert failed: %s", exc)

            if self._on_access and access_id is not None and rec_res.get("is_new_group"):
                try:
                    detail = self.db.get_access_log_detail(access_id)
                    if detail:
                        self._on_access(detail)
                except Exception:
                    pass

            # Also log into legacy events table only for non-1102 if needed? No —
            # keep raw/grouped accesses in file_accesses & raw_audit_events, and
            # also emit os_audit summary into events if desired? Let's record
            # in events as os_audit so existing Live Events / History still show them!
            if parsed.event_id == 1102 or parsed.full_path == "Not available":
                return access_id

        collect_actor = bool(self.cfg.get("os_audit", {}).get("collect_actor_info", True))
        return self._record_event(
            event_type=audit_event.event_type,
            src_path=audit_event.src_path,
            dest_path=None,
            is_directory=audit_event.is_directory,
            event_source="os_audit",
            timestamp=audit_event.timestamp,
            actor_process=audit_event.actor_process if collect_actor else None,
            actor_user=audit_event.actor_user if collect_actor else None,
        )

    def _record_event(
        self,
        *,
        event_type: str,
        src_path: str,
        dest_path: str | None = None,
        is_directory: bool = False,
        event_source: str = "fs_change",
        timestamp: str | None = None,
        actor_process: str | None = None,
        actor_user: str | None = None,
        now_monotonic: float | None = None,
    ) -> int | None:
        triggers, severity = self._alert_engine.evaluate(
            event_type=event_type,
            src_path=src_path,
            dest_path=dest_path,
            is_directory=is_directory,
            now_monotonic=now_monotonic,
        )

        ts = timestamp or db_mod.utc_now_iso()
        try:
            event_id = self.db.insert_event(
                event_type=event_type,
                src_path=src_path,
                dest_path=dest_path,
                is_directory=is_directory,
                event_source=event_source,
                severity=severity,
                timestamp=ts,
                actor_process=actor_process,
                actor_user=actor_user,
            )
            self._events_recorded += 1
            if event_source == "fs_change":
                self.db.link_watchdog_event(
                    watchdog_event_id=event_id,
                    event_type=event_type,
                    src_path=src_path,
                    dest_path=dest_path,
                    timestamp_utc=ts,
                )
        except db_mod.DatabaseError as exc:
            self._last_error = str(exc)
            self._logger.error("Database insert failed: %s", exc)
            return None

        event_payload = {
            "id": event_id,
            "timestamp": ts,
            "event_type": event_type,
            "src_path": src_path,
            "dest_path": dest_path,
            "is_directory": is_directory,
            "event_source": event_source,
            "severity": severity,
            "actor_process": actor_process,
            "actor_user": actor_user,
        }
        if self._on_event:
            try:
                self._on_event(event_payload)
            except Exception:
                pass

        for trig in triggers:
            try:
                alert_id = self.db.insert_alert(
                    rule_name=trig.rule_name,
                    severity=trig.severity,
                    message=trig.message,
                    file_path=trig.file_path,
                    event_id=event_id,
                    timestamp=ts,
                )
                alert_payload = {
                    "id": alert_id,
                    "timestamp": ts,
                    "rule_name": trig.rule_name,
                    "severity": trig.severity,
                    "message": trig.message,
                    "file_path": trig.file_path,
                    "event_id": event_id,
                    "acknowledged": False,
                }
                if self._on_alert:
                    self._on_alert(alert_payload)
            except db_mod.DatabaseError as exc:
                self._logger.error("Alert insert failed: %s", exc)

        return event_id

    def status(self) -> dict[str, Any]:
        """Return combined status of local monitor, external lock, and OS auditor."""
        with self._lock:
            running = self._running
            started_at = self._started_at
            events_recorded = self._events_recorded
            last_error = self._last_error

        external_monitor = None
        if not running:
            ext = read_state_file(self.cfg["state_file"])
            if ext:
                ext_pid = int(ext.get("pid") or 0)
                if ext_pid != os.getpid() and is_pid_alive(ext_pid):
                    external_monitor = ext

        auditor_status = self._auditor.status()
        if not running:
            # Preview current OS availability even while idle
            preview = auditor_mod.create_auditor(
                enabled=bool(self.cfg.get("os_audit", {}).get("enabled", True)),
                poll_interval=float(
                    self.cfg.get("os_audit", {}).get("poll_interval_seconds", 2.0)
                ),
                db=self.db,
                watch_path=Path(self.cfg["watch_path"]),
            )
            auditor_status = preview.status()

        if running:
            watchdog_state = "Running"
        elif last_error:
            watchdog_state = "Monitoring error"
        else:
            watchdog_state = "Stopped"

        return {
            "running": running,
            "watchdog_status": watchdog_state,
            "mode": self.mode,
            "pid": os.getpid(),
            "watch_path": self.cfg["watch_path"],
            "recursive": bool(self.cfg["recursive"]),
            "db_path": self.cfg["db_path"],
            "started_at": started_at,
            "events_recorded": events_recorded,
            "last_error": last_error,
            "external_monitor": external_monitor,
            "os_audit": auditor_status,
        }


def run_cli_foreground(service: MonitorService) -> int:
    """Run ``service`` in the foreground until Ctrl+C, SIGTERM, or stop sentinel."""
    stop_requested = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    prev_int = signal.signal(signal.SIGINT, _handle_signal)
    prev_term = signal.signal(signal.SIGTERM, _handle_signal)

    stop_sentinel = Path(f"{service.cfg['state_file']}.stop")
    try:
        service.start()
        while not stop_requested.is_set():
            if stop_sentinel.exists():
                break
            if not service.status()["running"]:
                break
            stop_requested.wait(0.3)
    finally:
        service.shutdown()
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
    return 0
