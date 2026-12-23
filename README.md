# FileGuard OS — Real-Time File Access Monitoring System

A cross-platform (Windows, Linux, macOS) **File Access Monitoring System** built with Python, Watchdog, Flask, SQLite (WAL mode), and Chart.js (vendored locally for offline use).

It monitors a chosen folder in real time, debounces noisy modification bursts, evaluates security alert rules (mass deletions, ransomware-like renames, suspicious executables, off-hours activity), stores metadata in SQLite, and clearly separates **filesystem change monitoring (`fs_change`)** from **privileged OS-level read auditing (`os_audit`)**.

---

## Architecture

```text
+-------------------------------------------------------------------------+
|                        Browser Dashboard (Offline)                      |
|   Sidebar | KPI Cards | Chart.js (local) | Live SSE | History | Alerts  |
+------------------------------------+------------------------------------+
                                     | HTTP JSON + Server-Sent Events (SSE)
                                     v
+-------------------------------------------------------------------------+
|                     Flask Web Server (app.py, 127.0.0.1)                |
|  /api/status  /api/start  /api/stop  /api/events  /api/stats  /api/cfg  |
+------------------------------------+------------------------------------+
                                     |
          shares MonitorService      |      shares MonitorService
          (in-process mode)          |      (foreground CLI mode)
                                     v
+-------------------------------------------------------------------------+
|                    MonitorService (monitor.py)                          |
|  - Single-instance lock via monitor_state.json (PID + db_path check)    |
|  - Watchdog Observer -> ModifyDebouncer -> Ignore Patterns              |
|  - AlertEngine (alerts.py): sliding windows & extension rules           |
|  - AccessAuditor (auditor.py): Linux auditd / Win 4663 / NullAuditor    |
+------------------------------------+------------------------------------+
                                     | Parameterized SQL (thread-local)
                                     v
+-------------------------------------------------------------------------+
|                 SQLite Database (database.py, WAL mode)                 |
|     events (indexed: timestamp, event_type, source, severity)           |
|     alerts (severity, acknowledged status)                              |
+-------------------------------------------------------------------------+
```

---

## Operating Systems Concepts Explained

1. **Kernel Change-Notification APIs (Watchdog Backends)**:
   - **Linux (`inotify`)**: Uses kernel file descriptors (`inotify_init1`, `inotify_add_watch`) to push directory/inode change events from kernel space to user space without polling.
   - **Windows (`ReadDirectoryChangesW`)**: Uses a Win32 directory handle and overlapped asynchronous I/O to receive change buffers from the NTFS/filesystem driver.
   - **macOS (`FSEvents`)**: Uses a kernel-coalesced directory event stream optimized for low overhead across folder trees.
2. **Why Reads Are Not Visible to Change-Notification APIs**:
   - Opening a file with `O_RDONLY` / `GENERIC_READ` allocates a kernel file descriptor / handle and copies pages from the OS page cache into user memory. It does **not** mutate directory entries or file contents (and modern filesystems defer `atime` updates via `relatime`/`noatime`).
   - Note: Recent Watchdog versions on Linux can emit `opened`/`closed` events via `inotify` (`IN_OPEN`, `IN_CLOSE_*`), but this behavior is Linux-specific, noisy, and does not capture process/user identity reliably—so this system strictly separates Watchdog (`fs_change`) from OS security auditing (`os_audit`).
3. **Privileged OS Audit Subsystems (`auditor.py`)**:
   - **Linux `auditd`**: Hooks syscalls (`open`, `openat`) inside the kernel and logs `SYSCALL`/`PATH` records queried via `ausearch`. Requires `root` / `CAP_AUDIT_CONTROL`.
   - **Windows Security Event ID 4663**: Emitted by the Windows Security Reference Monitor when an object has a SACL (System Access Control List) and Object Access auditing is enabled. Requires Administrator (`SeSecurityPrivilege`).
   - **macOS**: `FSEvents` does not emit read events; read auditing requires `root` + `fs_usage` or an Apple Endpoint Security entitlement.
4. **Debouncing**:
   - Text editors and OS shells often perform multiple rapid `write`/`flush`/`utime` calls when saving one file. `ModifyDebouncer` collapses duplicate `modified` events on the same path inside a configurable window (default `1.0s`).
5. **SQLite Thread Safety & WAL Mode**:
   - Python `sqlite3.Connection` objects belong to the thread that created them. `database.py` creates one connection per thread via `threading.local()`, guards writes with a mutex, and enables `PRAGMA journal_mode=WAL` so Flask reader threads do not block Watchdog writer threads.

---

## Installation & Running

### 1. Create a virtual environment & install dependencies

**Windows (PowerShell):**
```powershell
cd file_monitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
cd file_monitor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Web Dashboard
```bash
python app.py
```
Open `http://127.0.0.1:5000` in your browser and click **Start Monitor** (defaults to `./monitored_files`).

### 3. Run via CLI
```bash
# Start foreground monitor on default ./monitored_files
python cli.py start

# Or monitor a specific folder
python cli.py start --path ./monitored_files --recursive

# In another terminal: inspect status, events, stats, or stop
python cli.py status
python cli.py events --type modified --limit 20
python cli.py stats --bucket hour
python cli.py stop
```

> **Process Model Note:** Both `cli.py` and `app.py` use `MonitorService` and coordinate via `monitor_state.json`. Starting two monitors against the same SQLite DB simultaneously is detected and rejected.

### 4. Run Automated Tests
```bash
pytest -v
```

---

## Enabling OS-Level Read Auditing (Optional)

When running unprivileged, the dashboard automatically displays:
`OS-level read auditing: unavailable (<reason>)` and continues recording `fs_change` events.

- **Linux (`auditd`)**:
  1. Install `auditd`: `sudo apt install auditd` (or `dnf install audit`).
  2. Run the monitor or dashboard with `sudo`: `sudo .venv/bin/python app.py`.
- **Windows (Event ID 4663)**:
  1. Enable **Audit File System**: run `auditpol /set /subcategory:"File System" /success:enable` in an elevated Administrator prompt.
  2. Right-click the watched folder -> **Properties -> Security -> Advanced -> Auditing -> Add**, select `Users` (or `Everyone`), check **Read data / List folder**, and apply.
  3. Run `python app.py` from an **Administrator** PowerShell/Terminal.
- **macOS**:
  - Limited by OS design; `FSEvents` only provides changes. Full read auditing requires `sudo fs_usage` or a signed Endpoint Security system extension.

---

## Configuration Reference (`config.json`)

Created automatically on first run (editable via JSON or the **Settings** tab):

| Key | Default | Description |
| --- | --- | --- |
| `watch_path` | `./monitored_files` | Target directory (system/root paths blocked unless `allow_broad=true`) |
| `recursive` | `true` | Watch subdirectories recursively |
| `debounce_seconds` | `1.0` | Window in seconds to collapse repeated `modified` bursts |
| `ignore_patterns` | `["*.tmp", "*.swp", ...]` | Filename globs ignored by Watchdog (DB/log/state files are always excluded) |
| `host` / `port` / `debug` | `127.0.0.1` / `5000` / `false` | Flask bind address and debug flag |
| `os_audit.enabled` | `true` | Auto-detect and use privileged OS auditor when available |
| `os_audit.collect_actor_info` | `false` | Opt-in to store process name & user on `os_audit` events only |
| `alerts.mass_delete_count` / `_window_seconds` | `5` / `10.0` | Trigger `high` alert on N deletions within T seconds |
| `alerts.burst_modify_count` / `_window_seconds` | `10` / `10.0` | Trigger `medium` alert on N modifications within T seconds |
| `alerts.suspicious_extensions` | `[".exe", ".bat", ".ps1", ...]` | Trigger `high` alert when created/moved into watched folder |
| `alerts.ransomware_extensions` | `[".locked", ".encrypted", ...]` | Trigger `critical` alert on suspicious rename/creation |
| `alerts.working_hours_enabled` / `start` / `end` | `true` / `08:00` / `20:00` | Trigger `medium` alert for activity outside working hours |

---

## Limitations

- Watchdog (`fs_change`) cannot detect file reads (`cat`, `type`, `open(..., "r")`).
- Rapid create-then-immediate-delete of short-lived files may coalesce on some OS backends before user-space reads the path.
- File contents are **never** read, hashed, or stored (metadata-only monitoring).

---

## College Presentation Demo Script (2 Minutes)

1. Start the server: `python app.py` and open `http://127.0.0.1:5000`.
2. Point out the **OS-level read auditing** status banner explaining why standard Watchdog hooks only detect changes, not reads.
3. Click **Start Monitor**, toggle **Dark / Light Mode** to show responsive UI.
4. In a second terminal, run the demo workload generator:
   ```bash
   python tests/simulate_activity.py
   ```
5. Watch **Live Events**, **Charts**, and **Toast Notifications** fire in real time for `suspicious_extension` (`.ps1`), `ransomware_extension` (`.locked`), and `mass_deletion`.
6. Open **History**, search for `.locked`, click **Export CSV**, and open **Alerts** to acknowledge the triggered alerts.
