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


@dataclass(frozen=True)
class AuditEvent:
    """Normalized OS-level file access event emitted by an AccessAuditor."""

    event_type: str
    src_path: str
    is_directory: bool = False
    timestamp: str | None = None
    actor_process: str | None = None
    actor_user: str | None = None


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
    """Windows Security Event Log (Event ID 4663) auditor.

    Requires Administrator privileges (``SeSecurityPrivilege``), the Windows
    'Audit File System' policy enabled, and a SACL configured on the target
    directory. Reads Event ID 4663 entries via ``wevtutil``.
    """

    backend_name = "windows_security_4663"

    def __init__(self, poll_interval: float = 2.0) -> None:
        self._poll_interval = max(0.5, float(poll_interval))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._watch_path: Path | None = None
        self._collect_actor_info = False
        self._last_record_id = 0
        self._last_error: str | None = None

    @staticmethod
    def _is_windows_admin() -> bool:
        if platform.system() != "Windows":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def check_availability(self) -> tuple[bool, str]:
        if platform.system() != "Windows":
            return False, "Windows Security Event Log backend only runs on Windows."
        if not self._is_windows_admin():
            return (
                False,
                "Requires Administrator privileges (SeSecurityPrivilege) to read Security Event ID 4663 and a folder SACL",
            )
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
                return (
                    False,
                    "Cannot query Windows Security Event Log (missing SeSecurityPrivilege)",
                )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Failed to probe Windows Security log: {exc}"

        return True, "Windows Security Event Log (ID 4663) accessible (ensure folder SACL is configured)"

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
        self._last_error = None
        self._last_record_id = self._fetch_latest_record_id()

        self._thread = threading.Thread(
            target=self._poll_loop,
            args=(callback,),
            name="WindowsSecurity4663Poller",
            daemon=True,
        )
        self._thread.start()

    def _fetch_latest_record_id(self) -> int:
        try:
            proc = subprocess.run(
                [
                    "wevtutil",
                    "qe",
                    "Security",
                    "/q:*[System[(EventID=4663)]]",
                    "/c:1",
                    "/rd:true",
                    "/f:xml",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                wrapped = f"<Events>{proc.stdout}</Events>"
                root = ET.fromstring(wrapped)
                rec_el = root.find(".//{*}EventRecordID")
                if rec_el is not None and rec_el.text:
                    return int(rec_el.text)
        except Exception:
            pass
        return 0

    def _poll_loop(self, callback: Callable[[AuditEvent], None]) -> None:
        watch_prefix = str(self._watch_path).rstrip("\\/").lower() if self._watch_path else ""
        while not self._stop_event.is_set():
            try:
                query = f"*[System[(EventID=4663) and (EventRecordID>{self._last_record_id})]]"
                proc = subprocess.run(
                    ["wevtutil", "qe", "Security", f"/q:{query}", "/c:50", "/f:xml"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    self._parse_events_xml(proc.stdout, watch_prefix, callback)
            except (OSError, subprocess.SubprocessError) as exc:
                self._last_error = f"wevtutil polling failed: {exc}"
            self._stop_event.wait(self._poll_interval)

    def _parse_events_xml(
        self,
        xml_fragment: str,
        watch_prefix: str,
        callback: Callable[[AuditEvent], None],
    ) -> None:
        try:
            root = ET.fromstring(f"<Events>{xml_fragment}</Events>")
        except ET.ParseError:
            return

        for event_el in root.findall(".//{*}Event"):
            rec_el = event_el.find(".//{*}EventRecordID")
            if rec_el is not None and rec_el.text:
                rec_id = int(rec_el.text)
                if rec_id > self._last_record_id:
                    self._last_record_id = rec_id

            data_map: dict[str, str] = {}
            for data_el in event_el.findall(".//{*}EventData/{*}Data"):
                name = data_el.attrib.get("Name")
                if name:
                    data_map[name] = data_el.text or ""

            obj_name = data_map.get("ObjectName", "")
            if not obj_name:
                continue
            norm_obj = os.path.realpath(obj_name)
            if watch_prefix and not norm_obj.lower().startswith(watch_prefix):
                continue

            access_mask_str = data_map.get("AccessMask", "0x0")
            try:
                mask = int(access_mask_str, 16)
            except ValueError:
                mask = 0
            if (mask & 0x1) == 0:
                continue

            actor_process = None
            actor_user = None
            if self._collect_actor_info:
                actor_process = data_map.get("ProcessName") or None
                actor_user = data_map.get("SubjectUserName") or None

            callback(
                AuditEvent(
                    event_type="accessed",
                    src_path=norm_obj,
                    is_directory=os.path.isdir(norm_obj),
                    actor_process=actor_process,
                    actor_user=actor_user,
                )
            )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

    def status(self) -> dict[str, Any]:
        avail, reason = self.check_availability()
        return {
            "available": avail,
            "running": bool(self._thread and self._thread.is_alive()),
            "backend": self.backend_name,
            "platform": "Windows",
            "reason": self._last_error or reason,
            "collect_actor_info": self._collect_actor_info,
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


def create_auditor(enabled: bool = True, poll_interval: float = 2.0) -> AccessAuditor:
    """Auto-detect platform and privileges, returning an active backend or NullAuditor."""
    sys_name = platform.system()
    if not enabled:
        return NullAuditor("OS-level read auditing disabled in configuration", sys_name)

    candidate: AccessAuditor
    if sys_name == "Linux":
        candidate = LinuxAuditdAuditor(poll_interval=poll_interval)
    elif sys_name == "Windows":
        candidate = WindowsSecurityAuditor(poll_interval=poll_interval)
    elif sys_name == "Darwin":
        candidate = MacOSEndpointAuditor()
    else:
        return NullAuditor(f"No OS-level read auditor implemented for '{sys_name}'", sys_name)

    available, reason = candidate.check_availability()
    if not available:
        return NullAuditor(reason, sys_name)
    return candidate
