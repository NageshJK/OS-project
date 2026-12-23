"""Configuration management, defaults, validation, and path security helpers.

All user-supplied paths are normalized (symlinks resolved) and checked against
dangerous broad targets (filesystem root, drive roots, OS system directories)
unless ``allow_broad`` is explicitly enabled.
"""

from __future__ import annotations

import copy
import json
import os
import platform
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"
DEFAULT_WATCH_DIR = BASE_DIR / "monitored_files"
DEFAULT_DB_PATH = BASE_DIR / "file_monitor.db"
DEFAULT_STATE_FILE = BASE_DIR / "monitor_state.json"
DEFAULT_LOG_FILE = BASE_DIR / "file_monitor.log"

DEFAULT_IGNORE_PATTERNS: list[str] = [
    "*.tmp",
    "*.temp",
    "*.swp",
    "*.swo",
    "*.swx",
    "*~",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.part",
    "*.crdownload",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.log",
]

DEFAULT_CONFIG: dict[str, Any] = {
    "watch_path": str(DEFAULT_WATCH_DIR),
    "recursive": True,
    "allow_broad": False,
    "debounce_seconds": 1.0,
    "ignore_patterns": list(DEFAULT_IGNORE_PATTERNS),
    "db_path": str(DEFAULT_DB_PATH),
    "state_file": str(DEFAULT_STATE_FILE),
    "log_file": str(DEFAULT_LOG_FILE),
    "host": "127.0.0.1",
    "port": 5000,
    "debug": False,
    "os_audit": {
        "enabled": True,
        "collect_actor_info": True,
        "poll_interval_seconds": 2.0,
        "access_grouping_window_seconds": 3.0,
        "hide_background_processes": False,
        "sensitive_folders": [],
        "folder_allowed_accounts": {},
    },
    "access_alerts": {
        "many_files_count": 50,
        "many_files_window_seconds": 300.0,
        "burst_access_count": 100,
        "burst_access_window_seconds": 60.0,
        "sensitive_folder_count": 10,
        "sensitive_folder_window_seconds": 600.0,
        "denied_count": 5,
        "denied_window_seconds": 300.0,
        "unexpected_account_enabled": True,
        "sensitive_delete_enabled": True,
    },
    "alerts": {
        "mass_delete_count": 5,
        "mass_delete_window_seconds": 10.0,
        "burst_modify_count": 10,
        "burst_modify_window_seconds": 10.0,
        "suspicious_extensions": [
            ".exe",
            ".bat",
            ".cmd",
            ".ps1",
            ".vbs",
            ".js",
            ".hta",
            ".scr",
            ".dll",
            ".sh",
        ],
        "ransomware_extensions": [
            ".locked",
            ".encrypted",
            ".enc",
            ".crypt",
            ".crypto",
            ".locky",
            ".wannacry",
            ".crypted",
            ".ransom",
        ],
        "working_hours_enabled": True,
        "working_hours_start": "08:00",
        "working_hours_end": "20:00",
    },
}


class ConfigError(ValueError):
    """Raised when configuration values or paths fail validation."""


def _is_windows_protected_dir(resolved: Path) -> bool:
    """Return True if resolved path is a Windows drive root or OS system folder."""
    if len(resolved.parts) <= 1 or resolved == resolved.parent:
        return True

    system_roots: list[Path] = []
    for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        val = os.environ.get(env_key)
        if val:
            system_roots.append(Path(os.path.realpath(val)))

    drive = resolved.drive or "C:"
    for rel in ("Windows", "Program Files", "Program Files (x86)", "ProgramData"):
        system_roots.append(Path(os.path.realpath(f"{drive}\\{rel}")))

    resolved_lower = str(resolved).rstrip("\\/").lower()
    for sys_dir in system_roots:
        sys_str = str(sys_dir).rstrip("\\/").lower()
        if resolved_lower == sys_str or resolved_lower.startswith(sys_str + "\\"):
            return True
    return False


def _is_posix_protected_dir(resolved: Path) -> bool:
    """Return True if resolved path is '/', a system root, or inside core OS dirs."""
    if len(resolved.parts) <= 1 or resolved == resolved.parent:
        return True

    exact_blocked = {
        "/bin",
        "/sbin",
        "/usr",
        "/etc",
        "/var",
        "/lib",
        "/lib64",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/root",
        "/System",
        "/Library",
        "/Applications",
        "/private",
        "/Volumes",
        "/home",
        "/Users",
    }
    prefix_blocked = (
        "/bin/",
        "/sbin/",
        "/usr/",
        "/etc/",
        "/lib/",
        "/lib64/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/boot/",
        "/System/",
        "/private/etc/",
        "/private/var/db/",
        "/private/var/root/",
    )

    posix_str = resolved.as_posix().rstrip("/") or "/"
    if posix_str in exact_blocked:
        return True
    for prefix in prefix_blocked:
        if posix_str.startswith(prefix) or posix_str == prefix.rstrip("/"):
            return True
    return False


def validate_watch_path(
    raw_path: str | os.PathLike[str],
    allow_broad: bool = False,
    must_exist: bool = True,
) -> Path:
    """Normalize and validate a directory path for monitoring.

    Resolves symlinks and relative segments so traversal tricks like ``../../``
    cannot disguise a protected system path. Rejects filesystem roots, drive
    roots, and OS system directories unless ``allow_broad=True``.
    """
    if raw_path is None or str(raw_path).strip() == "":
        raise ConfigError("Watch path cannot be empty.")

    raw_str = str(raw_path).strip()
    if "\x00" in raw_str:
        raise ConfigError("Watch path contains invalid null byte.")

    expanded = os.path.expanduser(raw_str)
    resolved = Path(os.path.realpath(os.path.abspath(expanded)))

    if not allow_broad:
        if platform.system() == "Windows":
            if _is_windows_protected_dir(resolved):
                raise ConfigError(
                    f"Refusing to monitor broad or system directory '{resolved}'. "
                    "Choose a dedicated folder (or pass --allow-broad if intended)."
                )
        else:
            if _is_posix_protected_dir(resolved):
                raise ConfigError(
                    f"Refusing to monitor broad or system directory '{resolved}'. "
                    "Choose a dedicated folder (or pass --allow-broad if intended)."
                )

    if must_exist:
        if not resolved.exists():
            raise ConfigError(f"Watch path does not exist: '{resolved}'")
        if not resolved.is_dir():
            raise ConfigError(f"Watch path is not a directory: '{resolved}'")

    return resolved


def validate_file_path(raw_path: str | os.PathLike[str], label: str = "path") -> Path:
    """Normalize a file path (for DB, state, or log files) without traversal leaks."""
    if raw_path is None or str(raw_path).strip() == "":
        raise ConfigError(f"{label} cannot be empty.")
    raw_str = str(raw_path).strip()
    if "\x00" in raw_str:
        raise ConfigError(f"{label} contains invalid null byte.")
    return Path(os.path.realpath(os.path.abspath(os.path.expanduser(raw_str))))


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override dictionary into a copy of base."""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _validate_hhmm(value: str, field_name: str) -> str:
    """Validate 24-hour HH:MM time string."""
    if not isinstance(value, str) or len(value.strip()) != 5 or value.strip()[2] != ":":
        raise ConfigError(f"{field_name} must be in HH:MM 24-hour format.")
    hh_str, mm_str = value.strip().split(":", 1)
    try:
        hh, mm = int(hh_str), int(mm_str)
    except ValueError as exc:
        raise ConfigError(f"{field_name} must be in HH:MM 24-hour format.") from exc
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ConfigError(f"{field_name} out of range (00:00-23:59).")
    return f"{hh:02d}:{mm:02d}"


def validate_config(cfg: dict[str, Any], ensure_watch_dir: bool = False) -> dict[str, Any]:
    """Validate and normalize a complete configuration dictionary."""
    merged = _deep_merge(DEFAULT_CONFIG, cfg)

    merged["allow_broad"] = bool(merged.get("allow_broad", False))
    merged["recursive"] = bool(merged.get("recursive", True))
    merged["debug"] = bool(merged.get("debug", False))

    watch_raw = merged["watch_path"]
    if ensure_watch_dir and str(watch_raw) == str(DEFAULT_WATCH_DIR):
        DEFAULT_WATCH_DIR.mkdir(parents=True, exist_ok=True)

    watch_resolved = validate_watch_path(
        watch_raw,
        allow_broad=merged["allow_broad"],
        must_exist=True,
    )
    merged["watch_path"] = str(watch_resolved)

    try:
        debounce = float(merged.get("debounce_seconds", 1.0))
    except (TypeError, ValueError) as exc:
        raise ConfigError("debounce_seconds must be a number.") from exc
    if debounce < 0 or debounce > 60:
        raise ConfigError("debounce_seconds must be between 0 and 60.")
    merged["debounce_seconds"] = debounce

    patterns = merged.get("ignore_patterns", [])
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise ConfigError("ignore_patterns must be a list of strings.")
    merged["ignore_patterns"] = [p.strip() for p in patterns if p.strip()]

    merged["db_path"] = str(validate_file_path(merged["db_path"], "db_path"))
    merged["state_file"] = str(validate_file_path(merged["state_file"], "state_file"))
    merged["log_file"] = str(validate_file_path(merged["log_file"], "log_file"))

    try:
        port = int(merged.get("port", 5000))
    except (TypeError, ValueError) as exc:
        raise ConfigError("port must be an integer.") from exc
    if not (1 <= port <= 65535):
        raise ConfigError("port must be between 1 and 65535.")
    merged["port"] = port

    host = str(merged.get("host", "127.0.0.1")).strip() or "127.0.0.1"
    merged["host"] = host

    os_audit = merged.get("os_audit", {})
    os_audit["enabled"] = bool(os_audit.get("enabled", True))
    os_audit["collect_actor_info"] = bool(os_audit.get("collect_actor_info", True))
    os_audit["hide_background_processes"] = bool(os_audit.get("hide_background_processes", False))
    try:
        poll_sec = float(os_audit.get("poll_interval_seconds", 2.0))
    except (TypeError, ValueError) as exc:
        raise ConfigError("os_audit.poll_interval_seconds must be a number.") from exc
    if poll_sec < 0.5 or poll_sec > 60:
        raise ConfigError("os_audit.poll_interval_seconds must be between 0.5 and 60.")
    os_audit["poll_interval_seconds"] = poll_sec

    try:
        grp_win = float(os_audit.get("access_grouping_window_seconds", 3.0))
    except (TypeError, ValueError) as exc:
        raise ConfigError("os_audit.access_grouping_window_seconds must be a number.") from exc
    if grp_win < 0.5 or grp_win > 60:
        raise ConfigError("os_audit.access_grouping_window_seconds must be between 0.5 and 60.")
    os_audit["access_grouping_window_seconds"] = grp_win

    sens = os_audit.get("sensitive_folders", [])
    if not isinstance(sens, list) or not all(isinstance(p, str) for p in sens):
        raise ConfigError("os_audit.sensitive_folders must be a list of folder paths.")
    os_audit["sensitive_folders"] = [
        str(Path(os.path.realpath(os.path.abspath(p.strip()))))
        for p in sens
        if p.strip()
    ]

    allowed_map = os_audit.get("folder_allowed_accounts", {})
    if not isinstance(allowed_map, dict):
        raise ConfigError("os_audit.folder_allowed_accounts must be an object.")
    norm_allowed: dict[str, list[str]] = {}
    for folder_k, acct_list in allowed_map.items():
        if not isinstance(folder_k, str) or not isinstance(acct_list, list):
            continue
        norm_key = str(Path(os.path.realpath(os.path.abspath(folder_k.strip()))))
        norm_allowed[norm_key] = [str(a).strip() for a in acct_list if str(a).strip()]
    os_audit["folder_allowed_accounts"] = norm_allowed
    merged["os_audit"] = os_audit

    acc_alerts = merged.get("access_alerts", {})
    for int_f in ("many_files_count", "burst_access_count", "sensitive_folder_count", "denied_count"):
        try:
            v = int(acc_alerts[int_f])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"access_alerts.{int_f} must be an integer.") from exc
        if v < 1 or v > 100000:
            raise ConfigError(f"access_alerts.{int_f} must be between 1 and 100000.")
        acc_alerts[int_f] = v
    for flt_f in (
        "many_files_window_seconds",
        "burst_access_window_seconds",
        "sensitive_folder_window_seconds",
        "denied_window_seconds",
    ):
        try:
            vf = float(acc_alerts[flt_f])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"access_alerts.{flt_f} must be a number.") from exc
        if vf < 1.0 or vf > 86400.0:
            raise ConfigError(f"access_alerts.{flt_f} must be between 1 and 86400 seconds.")
        acc_alerts[flt_f] = vf
    acc_alerts["unexpected_account_enabled"] = bool(acc_alerts.get("unexpected_account_enabled", True))
    acc_alerts["sensitive_delete_enabled"] = bool(acc_alerts.get("sensitive_delete_enabled", True))
    merged["access_alerts"] = acc_alerts

    alerts = merged.get("alerts", {})
    for int_field in ("mass_delete_count", "burst_modify_count"):
        try:
            val = int(alerts[int_field])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"alerts.{int_field} must be an integer.") from exc
        if val < 1 or val > 10000:
            raise ConfigError(f"alerts.{int_field} must be between 1 and 10000.")
        alerts[int_field] = val

    for float_field in ("mass_delete_window_seconds", "burst_modify_window_seconds"):
        try:
            val_f = float(alerts[float_field])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"alerts.{float_field} must be a number.") from exc
        if val_f < 1.0 or val_f > 3600.0:
            raise ConfigError(f"alerts.{float_field} must be between 1 and 3600 seconds.")
        alerts[float_field] = val_f

    for ext_field in ("suspicious_extensions", "ransomware_extensions"):
        exts = alerts.get(ext_field, [])
        if not isinstance(exts, list) or not all(isinstance(e, str) for e in exts):
            raise ConfigError(f"alerts.{ext_field} must be a list of strings.")
        normalized_exts: list[str] = []
        for ext in exts:
            cleaned = ext.strip().lower()
            if not cleaned:
                continue
            if not cleaned.startswith("."):
                cleaned = "." + cleaned
            normalized_exts.append(cleaned)
        alerts[ext_field] = normalized_exts

    alerts["working_hours_enabled"] = bool(alerts.get("working_hours_enabled", True))
    alerts["working_hours_start"] = _validate_hhmm(
        str(alerts.get("working_hours_start", "08:00")),
        "alerts.working_hours_start",
    )
    alerts["working_hours_end"] = _validate_hhmm(
        str(alerts.get("working_hours_end", "20:00")),
        "alerts.working_hours_end",
    )
    merged["alerts"] = alerts

    return merged


def load_config(config_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load configuration from JSON file, creating defaults if missing."""
    DEFAULT_WATCH_DIR.mkdir(parents=True, exist_ok=True)
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH

    if not path.exists():
        cfg = validate_config(copy.deepcopy(DEFAULT_CONFIG), ensure_watch_dir=True)
        save_config(cfg, path)
        return cfg

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to load config from '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Config file '{path}' must contain a JSON object.")

    return validate_config(data, ensure_watch_dir=True)


def save_config(cfg: dict[str, Any], config_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Validate and persist configuration to disk."""
    validated = validate_config(cfg, ensure_watch_dir=True)
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(validated, indent=2) + "\n", encoding="utf-8")
    return validated
