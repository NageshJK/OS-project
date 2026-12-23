"""Windows Security Event Log & NTFS SACL auditing helpers for FileGuard OS.

This module provides:
- Elevation and ``SeSecurityPrivilege`` checks via Win32 ``advapi32`` / ``kernel32``.
- Language-independent "File System" audit policy inspection using GUID
  ``{0CCE921D-69AE-11D9-BED3-505054503030}`` via ``auditpol.exe``.
- NTFS filesystem verification and non-destructive SACL inspection / addition /
  removal (using PowerShell ``Get-Acl`` / ``Set-Acl`` with explicit argument
  arrays, never joining user paths into shell strings).
- Access mask decoding (combining standard + file-specific rights), hex-to-int
  Process ID conversion, background-process classification, and XML parsing for
  Windows Security Event IDs 4663, 4656 (Audit Failure), 4660, and 1102.
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FILE_SYSTEM_SUBCATEGORY_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"
AUDITPOL_ENABLE_COMMAND = (
    f'auditpol /set /subcategory:"{FILE_SYSTEM_SUBCATEGORY_GUID}" '
    "/success:enable /failure:enable"
)

# File-specific & standard rights (matching Windows FileSystemRights / AccessMask)
ACCESS_MASK_FLAGS: list[tuple[int, str]] = [
    (0x00000001, "ReadData"),
    (0x00000002, "WriteData"),
    (0x00000004, "AppendData"),
    (0x00000008, "ReadEA"),
    (0x00000010, "WriteEA"),
    (0x00000020, "Execute"),
    (0x00000040, "DeleteChild"),
    (0x00000080, "ReadAttributes"),
    (0x00000100, "WriteAttributes"),
    (0x00010000, "DELETE"),
    (0x00020000, "READ_CONTROL"),
    (0x00040000, "WRITE_DAC"),
    (0x00080000, "WRITE_OWNER"),
    (0x00100000, "SYNCHRONIZE"),
]

# Required SACL rights bitmask:
# ReadData (0x1) | WriteData (0x2) | AppendData (0x4) | DeleteChild (0x40) | DELETE (0x10000)
FILEGUARD_SACL_MASK = 0x00010047

# Known noisy/background Windows processes (labeled, never hidden by default)
BACKGROUND_PROCESS_EXES = {
    "msmpeng.exe",
    "mpcmdrun.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "svchost.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "vssvc.exe",
    "wbengine.exe",
    "onedrive.exe",
    "dllhost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "sihost.exe",
}


@dataclass(frozen=True)
class ParsedSecurityEvent:
    """Structured representation of a Windows Security Event Log entry."""

    event_id: int
    event_record_id: int
    computer_name: str
    timestamp_utc: str
    user_sid: str
    username: str
    domain: str
    logon_id: str
    object_type: str
    full_path: str
    file_name: str
    handle_id: str
    access_list: str
    access_mask_raw: str
    access_mask_decoded: str
    access_category: str  # Read | Write | Delete | Other
    process_name: str
    process_id: int | None
    result: str  # Success | Failure | Unknown
    is_background_process: bool


def is_elevated() -> bool:
    """Return True if running with Administrator privileges on Windows."""
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def check_security_privilege(enable: bool = False) -> dict[str, Any]:
    """Check (and optionally enable) SeSecurityPrivilege on the current process token."""
    if platform.system() != "Windows":
        return {
            "elevated": False,
            "has_se_security_privilege": False,
            "enabled": False,
            "reason": "Not running on Windows",
        }

    elevated = is_elevated()
    if not elevated:
        return {
            "elevated": False,
            "has_se_security_privilege": False,
            "enabled": False,
            "reason": "Process is not elevated (run terminal as Administrator)",
        }

    try:
        import ctypes.wintypes as wintypes

        advapi32 = ctypes.windll.advapi32
        kernel32 = ctypes.windll.kernel32

        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.OpenProcessToken.restype = wintypes.BOOL

        TOKEN_QUERY = 0x0008
        TOKEN_ADJUST_PRIVILEGES = 0x0020
        SE_PRIVILEGE_ENABLED = 0x00000002

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", ctypes.c_uint32), ("HighPart", ctypes.c_int32)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", ctypes.c_uint32)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [
                ("PrivilegeCount", ctypes.c_uint32),
                ("Privileges", LUID_AND_ATTRIBUTES * 1),
            ]

        advapi32.LookupPrivilegeValueW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.POINTER(LUID),
        ]
        advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

        advapi32.AdjustTokenPrivileges.argtypes = [
            wintypes.HANDLE,
            wintypes.BOOL,
            ctypes.POINTER(TOKEN_PRIVILEGES),
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL

        token = wintypes.HANDLE()
        desired = TOKEN_QUERY | (TOKEN_ADJUST_PRIVILEGES if enable else 0)
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), desired, ctypes.byref(token)):
            return {
                "elevated": True,
                "has_se_security_privilege": False,
                "enabled": False,
                "reason": "OpenProcessToken failed",
            }

        try:
            luid = LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeSecurityPrivilege", ctypes.byref(luid)):
                return {
                    "elevated": True,
                    "has_se_security_privilege": False,
                    "enabled": False,
                    "reason": "LookupPrivilegeValueW failed for SeSecurityPrivilege",
                }

            if enable:
                tp = TOKEN_PRIVILEGES()
                tp.PrivilegeCount = 1
                tp.Privileges[0].Luid = luid
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
                advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)

            # Query current privilege list
            buf_size = ctypes.c_uint32(0)
            advapi32.GetTokenInformation(token, 3, None, 0, ctypes.byref(buf_size))
            if buf_size.value == 0:
                return {
                    "elevated": True,
                    "has_se_security_privilege": False,
                    "enabled": False,
                    "reason": "Unable to query token privileges",
                }
            buf = ctypes.create_string_buffer(buf_size.value)
            if not advapi32.GetTokenInformation(token, 3, buf, buf_size, ctypes.byref(buf_size)):
                return {
                    "elevated": True,
                    "has_se_security_privilege": False,
                    "enabled": False,
                    "reason": "GetTokenInformation failed",
                }

            count = ctypes.c_uint32.from_buffer_copy(buf.raw[:4]).value
            offset = 4
            item_size = ctypes.sizeof(LUID_AND_ATTRIBUTES)
            for _ in range(count):
                entry = LUID_AND_ATTRIBUTES.from_buffer_copy(buf.raw[offset : offset + item_size])
                offset += item_size
                if entry.Luid.LowPart == luid.LowPart and entry.Luid.HighPart == luid.HighPart:
                    is_en = bool(entry.Attributes & SE_PRIVILEGE_ENABLED)
                    return {
                        "elevated": True,
                        "has_se_security_privilege": True,
                        "enabled": is_en,
                        "reason": "SeSecurityPrivilege enabled" if is_en else "SeSecurityPrivilege present but disabled",
                    }

            return {
                "elevated": True,
                "has_se_security_privilege": False,
                "enabled": False,
                "reason": "SeSecurityPrivilege not held by token",
            }
        finally:
            kernel32.CloseHandle(token)
    except Exception as exc:
        return {
            "elevated": elevated,
            "has_se_security_privilege": False,
            "enabled": False,
            "reason": f"Privilege check error: {exc}",
        }


def check_file_system_audit_policy() -> dict[str, Any]:
    """Check Object Access -> File System audit policy using its language-neutral GUID."""
    if platform.system() != "Windows":
        return {
            "configured": False,
            "success": False,
            "failure": False,
            "raw_setting": "Not Windows",
            "command": AUDITPOL_ENABLE_COMMAND,
            "gpo_warning": "Group Policy may override local auditpol settings in domain environments.",
        }

    if not shutil.which("auditpol"):
        return {
            "configured": False,
            "success": False,
            "failure": False,
            "raw_setting": "auditpol.exe not found",
            "command": AUDITPOL_ENABLE_COMMAND,
            "gpo_warning": "Group Policy may override local auditpol settings in domain environments.",
        }

    try:
        proc = subprocess.run(
            ["auditpol", "/get", f"/subcategory:{FILE_SYSTEM_SUBCATEGORY_GUID}", "/r"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return {
                "configured": False,
                "success": False,
                "failure": False,
                "raw_setting": (proc.stderr or proc.stdout or "auditpol requires elevation").strip(),
                "command": AUDITPOL_ENABLE_COMMAND,
                "gpo_warning": "Group Policy may override local auditpol settings in domain environments.",
            }

        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        setting = ""
        for ln in reversed(lines):
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) >= 5 and FILE_SYSTEM_SUBCATEGORY_GUID.lower() in ln.lower():
                setting = parts[4]
                break
        if not setting and len(lines) >= 2:
            setting = lines[-1].split(",")[-1].strip()

        low = setting.lower()
        has_success = "success" in low
        has_failure = "failure" in low
        return {
            "configured": has_success and has_failure,
            "success": has_success,
            "failure": has_failure,
            "raw_setting": setting or "Unknown",
            "command": AUDITPOL_ENABLE_COMMAND,
            "gpo_warning": "Note: Domain or local Group Policy may override auditpol settings.",
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "configured": False,
            "success": False,
            "failure": False,
            "raw_setting": f"auditpol check failed: {exc}",
            "command": AUDITPOL_ENABLE_COMMAND,
            "gpo_warning": "Group Policy may override local auditpol settings in domain environments.",
        }


def is_ntfs_volume(folder_path: str | Path) -> tuple[bool, str]:
    """Return (True, 'NTFS') if folder resides on an NTFS volume."""
    if platform.system() != "Windows":
        return False, platform.system()
    try:
        resolved = Path(os.path.realpath(str(folder_path)))
        root = resolved.anchor or (resolved.drive + "\\")
        fs_buf = ctypes.create_unicode_buffer(64)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            root, None, 0, None, None, None, fs_buf, len(fs_buf)
        )
        if not ok:
            return False, "Unknown"
        fs_name = fs_buf.value or "Unknown"
        return fs_name.upper() == "NTFS", fs_name
    except Exception:
        return False, "Unknown"


def inspect_folder_sacl(folder_path: str | Path) -> dict[str, Any]:
    """Inspect whether ``folder_path`` is NTFS and has FileGuard/auditing SACL entries."""
    resolved = str(Path(os.path.realpath(str(folder_path))))
    ntfs_ok, fs_name = is_ntfs_volume(resolved)
    if not ntfs_ok:
        return {
            "path": resolved,
            "is_ntfs": False,
            "filesystem": fs_name,
            "has_sacl": False,
            "has_fileguard_sacl": False,
            "rules": [],
            "error": f"Filesystem is {fs_name}; NTFS is required for Windows SACLs.",
        }

    priv = check_security_privilege(enable=True)
    if not priv["enabled"]:
        return {
            "path": resolved,
            "is_ntfs": True,
            "filesystem": fs_name,
            "has_sacl": False,
            "has_fileguard_sacl": False,
            "rules": [],
            "error": priv["reason"],
        }

    ps_script = (
        "$p = $env:FG_TARGET_PATH; "
        "$acl = Get-Acl -LiteralPath $p -Audit; "
        "$rules = @($acl.GetAuditRules($true, $true, [System.Security.Principal.NTAccount]) | ForEach-Object { "
        "[PSCustomObject]@{ "
        "identity = $_.IdentityReference.Value; "
        "rights = $_.FileSystemRights.ToString(); "
        "rights_int = [int]$_.FileSystemRights; "
        "audit_flags = $_.AuditFlags.ToString(); "
        "inheritance = $_.InheritanceFlags.ToString(); "
        "propagation = $_.PropagationFlags.ToString(); "
        "is_inherited = $_.IsInherited "
        "} }); "
        "$rules | ConvertTo-Json -Compress"
    )
    env = os.environ.copy()
    env["FG_TARGET_PATH"] = resolved
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return {
                "path": resolved,
                "is_ntfs": True,
                "filesystem": fs_name,
                "has_sacl": False,
                "has_fileguard_sacl": False,
                "rules": [],
                "error": (proc.stderr or "Get-Acl -Audit failed").strip(),
            }
        raw = proc.stdout.strip()
        parsed = json.loads(raw) if raw else []
        if isinstance(parsed, dict):
            parsed = [parsed]
        has_fg = any(
            (int(r.get("rights_int", 0)) & FILEGUARD_SACL_MASK) == FILEGUARD_SACL_MASK
            and "Success" in str(r.get("audit_flags", ""))
            and "Failure" in str(r.get("audit_flags", ""))
            for r in parsed
        )
        return {
            "path": resolved,
            "is_ntfs": True,
            "filesystem": fs_name,
            "has_sacl": len(parsed) > 0,
            "has_fileguard_sacl": has_fg,
            "rules": parsed,
            "error": None,
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {
            "path": resolved,
            "is_ntfs": True,
            "filesystem": fs_name,
            "has_sacl": False,
            "has_fileguard_sacl": False,
            "rules": [],
            "error": str(exc),
        }


def add_fileguard_sacl(folder_path: str | Path) -> dict[str, Any]:
    """Add (never replace) inheritable Success+Failure SACL entry for FileGuard OS."""
    resolved = str(Path(os.path.realpath(str(folder_path))))
    ntfs_ok, fs_name = is_ntfs_volume(resolved)
    if not ntfs_ok:
        return {"ok": False, "error": f"Target '{resolved}' is on {fs_name}, not NTFS."}

    priv = check_security_privilege(enable=True)
    if not priv["enabled"]:
        return {"ok": False, "error": priv["reason"]}

    # Inheritable Success+Failure audit rule for ReadData/ListDirectory, WriteData,
    # AppendData, Delete, and DeleteSubdirectoriesAndFiles on Everyone (S-1-1-0).
    ps_script = (
        "$p = $env:FG_TARGET_PATH; "
        "$acl = Get-Acl -LiteralPath $p -Audit; "
        "$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0'); "
        "$rights = [System.Security.AccessControl.FileSystemRights]("
        "'ReadData, WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles'); "
        "$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'; "
        "$prop = [System.Security.AccessControl.PropagationFlags]::None; "
        "$flags = [System.Security.AccessControl.AuditFlags]'Success, Failure'; "
        "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, $rights, $inherit, $prop, $flags); "
        "$acl.AddAuditRule($rule); "
        "Set-Acl -LiteralPath $p -AclObject $acl"
    )
    env = os.environ.copy()
    env["FG_TARGET_PATH"] = resolved
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or "Set-Acl failed").strip()}
        return {"ok": True, "sacl": inspect_folder_sacl(resolved)}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)}


def remove_fileguard_sacl(folder_path: str | Path) -> dict[str, Any]:
    """Remove only the exact SACL audit entry added by FileGuard OS."""
    resolved = str(Path(os.path.realpath(str(folder_path))))
    priv = check_security_privilege(enable=True)
    if not priv["enabled"]:
        return {"ok": False, "error": priv["reason"]}

    ps_script = (
        "$p = $env:FG_TARGET_PATH; "
        "$acl = Get-Acl -LiteralPath $p -Audit; "
        "$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0'); "
        "$rights = [System.Security.AccessControl.FileSystemRights]("
        "'ReadData, WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles'); "
        "$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'; "
        "$prop = [System.Security.AccessControl.PropagationFlags]::None; "
        "$flags = [System.Security.AccessControl.AuditFlags]'Success, Failure'; "
        "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, $rights, $inherit, $prop, $flags); "
        "$removed = $acl.RemoveAuditRuleSpecific($rule); "
        "Set-Acl -LiteralPath $p -AclObject $acl; "
        "Write-Output $removed"
    )
    env = os.environ.copy()
    env["FG_TARGET_PATH"] = resolved
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return {"ok": False, "error": (proc.stderr or "RemoveAuditRuleSpecific failed").strip()}
        return {"ok": True, "removed": proc.stdout.strip().lower() == "true", "sacl": inspect_folder_sacl(resolved)}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)}


def decode_access_mask(raw_mask: str | int | None) -> tuple[str, str]:
    """Decode a Windows AccessMask into (comma-separated rights, high-level category)."""
    if raw_mask is None or str(raw_mask).strip() == "":
        return "Not available", "Other"

    try:
        mask_int = int(str(raw_mask).strip(), 0)
    except ValueError:
        return "Not available", "Other"

    if mask_int == 0:
        return "None", "Other"

    names = [label for bit, label in ACCESS_MASK_FLAGS if (mask_int & bit) != 0]
    decoded = ", ".join(names) if names else f"0x{mask_int:x}"

    # Categorize into Read / Write / Delete / Other
    if mask_int & 0x00010040:  # DELETE or DeleteChild
        category = "Delete"
    elif mask_int & 0x00000116:  # WriteData | AppendData | WriteEA | WriteAttributes
        category = "Write"
    elif mask_int & 0x00000089:  # ReadData | ReadEA | ReadAttributes
        category = "Read"
    else:
        category = "Other"

    return decoded, category


def parse_hex_pid(raw_pid: str | int | None) -> int | None:
    """Convert a hex or decimal ProcessId string (e.g. '0x1a2c') to int."""
    if raw_pid is None or str(raw_pid).strip() == "":
        return None
    try:
        return int(str(raw_pid).strip(), 0)
    except ValueError:
        return None


def is_background_process(process_name: str | None) -> bool:
    """Return True if process executable is a known background indexer/AV/OS service."""
    if not process_name:
        return False
    exe = os.path.basename(process_name.strip()).lower()
    return exe in BACKGROUND_PROCESS_EXES


def _normalize_utc_timestamp(raw_ts: str | None) -> str:
    if not raw_ts:
        return "Not available"
    s = raw_ts.strip()
    if s.endswith("Z"):
        return s
    return s + "Z"


def parse_security_events_xml(xml_fragment: str) -> list[ParsedSecurityEvent]:
    """Parse ``wevtutil /f:xml`` output for Event IDs 4663, 4656, 4660, and 1102."""
    if not xml_fragment or not xml_fragment.strip():
        return []

    try:
        root = ET.fromstring(f"<Events>{xml_fragment}</Events>")
    except ET.ParseError:
        return []

    results: list[ParsedSecurityEvent] = []
    for ev_el in root.findall(".//{*}Event"):
        eid_el = ev_el.find(".//{*}System/{*}EventID")
        rec_el = ev_el.find(".//{*}System/{*}EventRecordID")
        comp_el = ev_el.find(".//{*}System/{*}Computer")
        time_el = ev_el.find(".//{*}System/{*}TimeCreated")
        kw_el = ev_el.find(".//{*}System/{*}Keywords")

        if eid_el is None or not eid_el.text:
            continue
        try:
            event_id = int(eid_el.text.strip())
            record_id = int(rec_el.text.strip()) if (rec_el is not None and rec_el.text) else 0
        except ValueError:
            continue

        if event_id not in (4663, 4656, 4660, 1102):
            continue

        computer = (comp_el.text or "").strip() if comp_el is not None else "Not available"
        ts_utc = _normalize_utc_timestamp(
            time_el.attrib.get("SystemTime") if time_el is not None else None
        )

        kw_val = 0
        if kw_el is not None and kw_el.text:
            try:
                kw_val = int(kw_el.text.strip(), 0)
            except ValueError:
                kw_val = 0

        # Windows Audit Success = 0x0020000000000000, Audit Failure = 0x0010000000000000
        if kw_val & 0x0010000000000000:
            result_str = "Failure"
        elif kw_val & 0x0020000000000000:
            result_str = "Success"
        elif event_id == 4656:
            result_str = "Failure"
        else:
            result_str = "Success"

        data_map: dict[str, str] = {}
        for d_el in ev_el.findall(".//{*}EventData/{*}Data"):
            name = d_el.attrib.get("Name")
            if name:
                data_map[name] = (d_el.text or "").strip()

        # 1102 uses UserData/LogFileCleared
        if event_id == 1102 and not data_map:
            user_el = ev_el.find(".//{*}UserData//{*}SubjectUserName")
            dom_el = ev_el.find(".//{*}UserData//{*}SubjectDomainName")
            sid_el = ev_el.find(".//{*}UserData//{*}SubjectUserSid")
            lid_el = ev_el.find(".//{*}UserData//{*}SubjectLogonId")
            data_map["SubjectUserName"] = (user_el.text or "").strip() if user_el is not None else ""
            data_map["SubjectDomainName"] = (dom_el.text or "").strip() if dom_el is not None else ""
            data_map["SubjectUserSid"] = (sid_el.text or "").strip() if sid_el is not None else ""
            data_map["SubjectLogonId"] = (lid_el.text or "").strip() if lid_el is not None else ""

        full_path = data_map.get("ObjectName") or "Not available"
        if full_path != "Not available":
            full_path = os.path.normpath(full_path)
        file_name = (
            os.path.basename(full_path) if full_path != "Not available" else "Not available"
        )
        raw_mask = data_map.get("AccessMask") or ""
        decoded_mask, category = decode_access_mask(raw_mask)
        if event_id == 4660:
            category = "Delete"
            if decoded_mask == "Not available":
                decoded_mask = "ObjectDeleted"

        proc_name = data_map.get("ProcessName") or "Not available"
        pid_int = parse_hex_pid(data_map.get("ProcessId"))

        results.append(
            ParsedSecurityEvent(
                event_id=event_id,
                event_record_id=record_id,
                computer_name=computer or "Not available",
                timestamp_utc=ts_utc,
                user_sid=data_map.get("SubjectUserSid") or "Not available",
                username=data_map.get("SubjectUserName") or "Not available",
                domain=data_map.get("SubjectDomainName") or "Not available",
                logon_id=data_map.get("SubjectLogonId") or "Not available",
                object_type=data_map.get("ObjectType") or ("SecurityLog" if event_id == 1102 else "Not available"),
                full_path=full_path,
                file_name=file_name,
                handle_id=data_map.get("HandleId") or "Not available",
                access_list=data_map.get("AccessList") or "Not available",
                access_mask_raw=raw_mask or "Not available",
                access_mask_decoded=decoded_mask,
                access_category=category,
                process_name=proc_name,
                process_id=pid_int,
                result=result_str,
                is_background_process=is_background_process(proc_name),
            )
        )

    return results
