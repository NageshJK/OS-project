"""OS-level file access (read/open) auditing backends.

Why Watchdog Cannot Detect File Reads:
- OS directory change notification APIs -- Linux ``inotify`` (by default in
  Watchdog's standard change handlers), Windows ``ReadDirectoryChangesW``, and
  macOS ``FSEvents`` -- are designed to notify applications when filesystem
  structure or file contents *change* (create, write/modify, rename, delete).
- Reading a file only opens a kernel file descriptor / handle and copies pages
  from the page cache into user space; it does not mutate directory entries or
  data blocks (aside from optional atime updates, which modern systems defer or
  disable via ``relatime``/``noatime``).
- Detecting *who* read a file requires kernel-level security auditing subsystems
  with elevated privileges (Linux ``auditd``, Windows Security Event Log ID
  4663 + SACL, or macOS Endpoint Security / ``fs_usage``).

This module isolates those OS-specific auditing backends behind an abstract
``AccessAuditor`` interface and degrades gracefully to ``NullAuditor`` when
privileges or OS subsystems are unavailable. It NEVER fabricates audit events.
"""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import subprocess
import threading
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


try:
    from . import windows_audit as win_audit
except ImportError:
    import windows_audit as win_audit


@dataclass(frozen=True)
class AuditEvent:
    """Normalized OS-level file access event emitted by an AccessAuditor."""

    event_type: str
    src_path: str
    is_directory: bool = False
    timestamp: str | None = None
    actor_process: str | None = None
    actor_user: str | None = None
    parsed_security: win_audit.ParsedSecurityEvent | None = None


class AccessAuditor(ABC):
    """Abstract base class for OS-level file read/access auditing backends."""

    backend_name: str = "abstract"

    @abstractmethod
    def check_availability(self) -> tuple[bool, str]:
        """Check whether this backend can run on the current host and privileges."""

    @abstractmethod
    def start(
        self,
        watch_path: Path,
        recursive: bool,
        collect_actor_info: bool,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        """Start auditing the target folder and invoke ``callback`` on real events."""

    @abstractmethod
    def stop(self) -> None:
        """Stop background auditing and release OS rules/resources."""

    @abstractmethod
    def status(self) -> dict[str, Any]:
        """Return structured status metadata for the API and dashboard."""


class NullAuditor(AccessAuditor):
    """Graceful fallback when OS-level read auditing is unavailable or disabled."""

    backend_name = "null"

    def __init__(self, reason: str, platform_name: str | None = None) -> None:
        self._reason = reason
        self._platform = platform_name or platform.system()

    def check_availability(self) -> tuple[bool, str]:
        return False, self._reason

    def start(
        self,
        watch_path: Path,
        recursive: bool,
        collect_actor_info: bool,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        return None

    def stop(self) -> None:
        return None

    def status(self) -> dict[str, Any]:
        return {
            "available": False,
            "running": False,
            "backend": self.backend_name,
            "platform": self._platform,
            "reason": self._reason,
            "collect_actor_info": False,
        }


class LinuxAuditdAuditor(AccessAuditor):
    """Linux auditd backend using ``auditctl`` watch rules and ``ausearch``.

    Requires root privileges (or CAP_AUDIT_CONTROL / CAP_AUDIT_READ) and the
    ``auditd`` userspace utilities.
    """

    backend_name = "linux_auditd"
    AUDIT_KEY = "file_monitor_os_audit"

    def __init__(self, poll_interval: float = 2.0) -> None:
        self._poll_interval = max(0.5, float(poll_interval))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._watch_path: Path | None = None
        self._collect_actor_info = False
        self._seen_serials: set[str] = set()
        self._rule_added = False
        self._last_error: str | None = None

    def check_availability(self) -> tuple[bool, str]:
        if platform.system() != "Linux":
            return False, "Linux auditd backend only runs on Linux."
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return (
                False,
                "Requires root privileges (sudo / CAP_AUDIT_CONTROL) for Linux auditd",
            )
        if not shutil.which("auditctl") or not shutil.which("ausearch"):
            return (
                False,
                "auditd utilities (auditctl/ausearch) are not installed",
            )
        return True, "Linux auditd available"

    def start(
        self,
        watch_path: Path,
        recursive: bool,
        collect_actor_info: bool,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        available, reason = self.check_availability()
        if not available:
            self._last_error = reason
            return

        self._watch_path = watch_path
        self._collect_actor_info = collect_actor_info
        self._stop_event.clear()
        self._seen_serials.clear()
        self._last_error = None

        cmd = [
            "auditctl",
            "-a",
            "always,exit",
            "-F",
            f"dir={watch_path}",
            "-F",
            "perm=r",
            "-k",
            self.AUDIT_KEY,
        ]
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=5)
            self._rule_added = True
        except (OSError, subprocess.SubprocessError) as exc:
            self._last_error = f"Failed to install auditd rule: {exc}"
            self._rule_added = False
            return

        self._thread = threading.Thread(
            target=self._poll_loop,
            args=(callback,),
            name="LinuxAuditdPoller",
            daemon=True,
        )
        self._thread.start()

    def _poll_loop(self, callback: Callable[[AuditEvent], None]) -> None:
        while not self._stop_event.is_set():
            try:
                proc = subprocess.run(
                    ["ausearch", "-k", self.AUDIT_KEY, "-ts", "recent", "-i"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0 and proc.stdout:
                    self._parse_ausearch_output(proc.stdout, callback)
            except (OSError, subprocess.SubprocessError) as exc:
                self._last_error = f"ausearch error: {exc}"
            self._stop_event.wait(self._poll_interval)

    def _parse_ausearch_output(
        self, output: str, callback: Callable[[AuditEvent], None]
    ) -> None:
        """Parse ``ausearch -i`` records separated by '----'."""
        blocks = output.split("----")
        for block in blocks:
            if not block.strip():
                continue
            serial_match = re.search(r"msg=audit\(([^)]+)\)", block)
            serial = serial_match.group(1) if serial_match else ""
            if serial and serial in self._seen_serials:
                continue

            name_match = re.search(r"type=PATH\b[^\n]*\bname=([^\s]+)", block)
            if not name_match:
                continue
            raw_path = name_match.group(1).strip('"')
            if self._watch_path and not raw_path.startswith(str(self._watch_path)):
                continue

            if serial:
                self._seen_serials.add(serial)
                if len(self._seen_serials) > 5000:
                    self._seen_serials.clear()

            actor_process = None
            actor_user = None
            if self._collect_actor_info:
                comm_match = re.search(r"\bcomm=([^\s]+)", block)
                uid_match = re.search(r"\bauid=([^\s]+)", block)
                if comm_match:
                    actor_process = comm_match.group(1).strip('"')
                if uid_match:
                    actor_user = uid_match.group(1).strip('"')

            callback(
                AuditEvent(
                    event_type="accessed",
                    src_path=raw_path,
                    is_directory=os.path.isdir(raw_path),
                    actor_process=actor_process,
                    actor_user=actor_user,
                )
            )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

        if self._rule_added and self._watch_path is not None:
            try:
                subprocess.run(
                    [
                        "auditctl",
                        "-d",
                        "always,exit",
                        "-F",
                        f"dir={self._watch_path}",
                        "-F",
                        "perm=r",
                        "-k",
                        self.AUDIT_KEY,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                pass
            self._rule_added = False

    def status(self) -> dict[str, Any]:
        avail, reason = self.check_availability()
        return {
            "available": avail,
            "running": bool(self._thread and self._thread.is_alive()),
            "backend": self.backend_name,
            "platform": "Linux",
            "reason": self._last_error or reason,
            "collect_actor_info": self._collect_actor_info,
        }


class WindowsSecurityAuditor(AccessAuditor):
    """Windows Security Event Log auditor for Event IDs 4663, 4656, 4660, 1102.

    Requires Administrator privileges (``SeSecurityPrivilege``), the Windows
    'Audit File System' policy (GUID {0CCE921D-69AE-11D9-BED3-505054503030}),
    and an NTFS SACL configured on the target directory.
    """

    backend_name = "windows_security_4663"

    def __init__(self, poll_interval: float = 2.0, db: Any = None) -> None:
        self._poll_interval = max(0.5, float(poll_interval))
        self._db = db
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._watch_path: Path | None = None
        self._collect_actor_info = True
        self._computer_name = os.environ.get("COMPUTERNAME") or platform.node() or "LOCALHOST"
        self._last_record_id = 0
        self._gap_detected = False
        self._gap_message: str | None = None
        self._log_max_size_bytes: int | None = None
        self._last_error: str | None = None

    @staticmethod
    def _is_windows_admin() -> bool:
        return win_audit.is_elevated()

    def _query_log_metadata(self) -> tuple[int, int | None]:
        """Return (oldest_record_id_approx_or_max_size, max_size_bytes) from wevtutil gli Security."""
        max_size: int | None = None
        try:
            proc = subprocess.run(
                ["wevtutil", "gli", "Security"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if line.lower().startswith("maxlogsize:") or line.lower().startswith("maxsize:"):
                        val_str = line.split(":", 1)[1].strip()
                        try:
                            max_size = int(val_str)
                        except ValueError:
                            pass
        except Exception:
            pass
        return 0, max_size

    def _fetch_boundary_record_id(self, newest: bool = True) -> int:
        try:
            args = [
                "wevtutil",
                "qe",
                "Security",
                "/q:*[System[(EventID=4663 or EventID=4656 or EventID=4660 or EventID=1102)]]",
                "/c:1",
                "/f:xml",
            ]
            if newest:
                args.insert(4, "/rd:true")
            proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
            if proc.returncode == 0 and proc.stdout.strip():
                root = ET.fromstring(f"<Events>{proc.stdout}</Events>")
                rec_el = root.find(".//{*}EventRecordID")
                if rec_el is not None and rec_el.text:
                    return int(rec_el.text)
        except Exception:
            pass
        return 0

    def check_availability(self) -> tuple[bool, str]:
        if platform.system() != "Windows":
            return False, "Windows Security Event Log backend only runs on Windows."
        priv = win_audit.check_security_privilege(enable=True)
        if not priv["elevated"]:
            return False, "Administrator privileges required (run terminal as Administrator)"
        if not shutil.which("wevtutil"):
            return False, "wevtutil.exe is not available on PATH"
        try:
            probe = subprocess.run(
                ["wevtutil", "gli", "Security"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if probe.returncode != 0:
                return False, "Cannot query Windows Security Event Log (missing SeSecurityPrivilege)"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Failed to probe Windows Security log: {exc}"

        policy = win_audit.check_file_system_audit_policy()
        if not policy["configured"]:
            return (
                False,
                f"Windows auditing not configured ({policy['raw_setting']}). Run: {policy['command']}",
            )
        return True, "Windows Security Event Log (4663/4656/4660/1102) active"

    def start(
        self,
        watch_path: Path,
        recursive: bool,
        collect_actor_info: bool,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        self._watch_path = watch_path
        available, reason = self.check_availability()
        if not available:
            self._last_error = reason
            return

        self._collect_actor_info = collect_actor_info
        self._stop_event.clear()
        self._last_error = None
        _, self._log_max_size_bytes = self._query_log_metadata()

        # Resume from saved bookmark if present; detect rollover/clear gaps
        bookmark = self._db.get_bookmark(self._computer_name) if self._db else None
        if bookmark and int(bookmark.get("last_record_id") or 0) > 0:
            saved_id = int(bookmark["last_record_id"])
            oldest_id = self._fetch_boundary_record_id(newest=False)
            newest_id = self._fetch_boundary_record_id(newest=True)
            if oldest_id > 0 and saved_id < oldest_id:
                self._gap_detected = True
                self._gap_message = (
                    f"Security log gap detected: saved bookmark #{saved_id} is older than "
                    f"oldest available record #{oldest_id}. Consider increasing Security log size."
                )
            elif newest_id > 0 and newest_id < saved_id:
                self._gap_detected = True
                self._gap_message = (
                    f"Security log appears to have been cleared or reset (saved #{saved_id}, current newest #{newest_id})."
                )
                saved_id = 0
            self._last_record_id = saved_id
        else:
            self._last_record_id = self._fetch_boundary_record_id(newest=True)

        if self._db:
            self._db.save_bookmark(
                computer_name=self._computer_name,
                last_record_id=self._last_record_id,
                gap_detected=self._gap_detected,
                gap_message=self._gap_message,
                log_max_size_bytes=self._log_max_size_bytes,
            )

        self._thread = threading.Thread(
            target=self._poll_loop,
            args=(callback,),
            name="WindowsSecurityAuditPoller",
            daemon=True,
        )
        self._thread.start()

    def _poll_loop(self, callback: Callable[[AuditEvent], None]) -> None:
        watch_prefix = str(self._watch_path).rstrip("\\/").lower() if self._watch_path else ""
        while not self._stop_event.is_set():
            try:
                query = (
                    "*[System[(EventID=4663 or EventID=4656 or EventID=4660 or EventID=1102) "
                    f"and (EventRecordID>{self._last_record_id})]]"
                )
                proc = subprocess.run(
                    ["wevtutil", "qe", "Security", f"/q:{query}", "/c:100", "/f:xml"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    self._process_xml_batch(proc.stdout, watch_prefix, callback)
            except (OSError, subprocess.SubprocessError) as exc:
                self._last_error = f"wevtutil polling failed: {exc}"
            self._stop_event.wait(self._poll_interval)

    def _process_xml_batch(
        self,
        xml_fragment: str,
        watch_prefix: str,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        parsed_events = win_audit.parse_security_events_xml(xml_fragment)
        if not parsed_events:
            return

        max_rec = self._last_record_id
        latest_ts: str | None = None
        for ev in parsed_events:
            if ev.event_record_id > max_rec:
                max_rec = ev.event_record_id
                latest_ts = ev.timestamp_utc

            # Keep 1102 (log cleared) and 4660 (handle-correlated deletion, no path in XML);
            # filter 4663/4656 to the monitored folder prefix.
            if ev.event_id in (4663, 4656) and ev.full_path != "Not available":
                if watch_prefix and not ev.full_path.lower().startswith(watch_prefix):
                    continue

            ev_type = "accessed"
            if ev.event_id == 4660 or ev.access_category == "Delete":
                ev_type = "deleted"
            elif ev.access_category == "Write":
                ev_type = "modified"

            callback(
                AuditEvent(
                    event_type=ev_type,
                    src_path=ev.full_path,
                    is_directory=(ev.object_type.lower() == "directory") or os.path.isdir(ev.full_path),
                    timestamp=ev.timestamp_utc,
                    actor_process=ev.process_name if self._collect_actor_info else None,
                    actor_user=ev.username if self._collect_actor_info else None,
                    parsed_security=ev,
                )
            )

        if max_rec > self._last_record_id:
            self._last_record_id = max_rec
            if self._db:
                self._db.save_bookmark(
                    computer_name=self._computer_name,
                    last_record_id=self._last_record_id,
                    last_timestamp_utc=latest_ts,
                    gap_detected=self._gap_detected,
                    gap_message=self._gap_message,
                    log_max_size_bytes=self._log_max_size_bytes,
                )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

    def status(self) -> dict[str, Any]:
        avail, reason = self.check_availability()
        running = bool(self._thread and self._thread.is_alive())
        priv = win_audit.check_security_privilege(enable=False)
        policy = win_audit.check_file_system_audit_policy()
        sacl = (
            win_audit.inspect_folder_sacl(self._watch_path)
            if self._watch_path
            else None
        )

        if running:
            state_label = "Running"
        elif self._last_error and avail:
            state_label = "Monitoring error"
        elif not priv["elevated"]:
            state_label = "Administrator privileges required"
        elif not policy["configured"]:
            state_label = "Windows auditing not configured"
        else:
            state_label = "Stopped"

        size_warning = None
        if self._log_max_size_bytes is not None and self._log_max_size_bytes < 64 * 1024 * 1024:
            size_warning = (
                f"Security log max size is {self._log_max_size_bytes // (1024 * 1024)} MB; "
                "consider increasing to at least 64 MB to avoid rollover gaps."
            )

        return {
            "available": avail,
            "running": running,
            "state_label": state_label,
            "backend": self.backend_name,
            "platform": "Windows",
            "reason": self._last_error or reason,
            "collect_actor_info": self._collect_actor_info,
            "privileges": priv,
            "audit_policy": policy,
            "sacl": sacl,
            "gap_detected": self._gap_detected,
            "gap_message": self._gap_message,
            "log_size_warning": size_warning,
        }


class MacOSEndpointAuditor(AccessAuditor):
    """macOS placeholder documenting FSEvents read limitations.

    macOS FSEvents reports filesystem changes only. Read/open auditing requires
    root privileges with ``fs_usage`` or a signed Endpoint Security system
    extension (``com.apple.developer.endpoint-security.client`` entitlement).
    """

    backend_name = "macos_limited"

    def check_availability(self) -> tuple[bool, str]:
        return (
            False,
            "macOS read auditing is unavailable without root fs_usage or an Apple Endpoint Security entitlement",
        )

    def start(
        self,
        watch_path: Path,
        recursive: bool,
        collect_actor_info: bool,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        return None

    def stop(self) -> None:
        return None

    def status(self) -> dict[str, Any]:
        avail, reason = self.check_availability()
        return {
            "available": avail,
            "running": False,
            "backend": self.backend_name,
            "platform": "Darwin",
            "reason": reason,
            "collect_actor_info": False,
        }


def create_auditor(
    enabled: bool = True,
    poll_interval: float = 2.0,
    db: Any = None,
    watch_path: Path | None = None,
) -> AccessAuditor:
    """Auto-detect platform and privileges, returning an active backend or NullAuditor."""
    sys_name = platform.system()
    if not enabled:
        return NullAuditor("OS-level read auditing disabled in configuration", sys_name)

    candidate: AccessAuditor
    if sys_name == "Linux":
        candidate = LinuxAuditdAuditor(poll_interval=poll_interval)
    elif sys_name == "Windows":
        candidate = WindowsSecurityAuditor(poll_interval=poll_interval, db=db)
        if watch_path is not None:
            candidate._watch_path = watch_path
        # On Windows, return WindowsSecurityAuditor even when unprivileged so its
        # status() exposes granular privilege/policy/SACL state; start() safely no-ops.
        return candidate
    elif sys_name == "Darwin":
        candidate = MacOSEndpointAuditor()
    else:
        return NullAuditor(f"No OS-level read auditor implemented for '{sys_name}'", sys_name)

    available, reason = candidate.check_availability()
    if not available:
        return NullAuditor(reason, sys_name)
    return candidate
