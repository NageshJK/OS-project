"""Flask web server and JSON REST API for the File Access Monitoring System.

Security Defaults:
- Binds to ``127.0.0.1`` (loopback only) and runs with ``debug=False`` by default.
- All rendered file paths are returned as JSON data and escaped client-side;
  strict security headers (``X-Content-Type-Options``, ``X-Frame-Options``,
  ``Content-Security-Policy``) are attached to every response.
- All user-supplied paths and rule parameters are validated through ``config.py``.
"""

from __future__ import annotations

import atexit
import csv
import io
import json
import queue
import re
import secrets
import threading
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

try:
    from . import config as config_mod
    from . import database as db_mod
    from . import monitor as monitor_mod
    from . import windows_audit as win_audit
except ImportError:
    import config as config_mod
    import database as db_mod
    import monitor as monitor_mod
    import windows_audit as win_audit


_ALLOWED_HOST_RE = re.compile(r"^(127\.0\.0\.1|localhost)(:\d{1,5})?$", re.IGNORECASE)


def _neutralize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection for cells starting with =, +, -, @, tab, or CR."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


class _StreamBroker:
    """Thread-safe fan-out queue for Server-Sent Events (SSE) clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[tuple[str, dict[str, Any]]]] = set()

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, kind: str, payload: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((kind, payload))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((kind, payload))
                except queue.Empty:
                    pass


def _parse_bool_arg(value: str | None) -> bool | None:
    if value is None or value == "" or value.lower() == "all":
        return None
    if value.lower() in ("1", "true", "yes"):
        return True
    if value.lower() in ("0", "false", "no"):
        return False
    return None


def create_app(
    config_path: str | Path | None = None,
    cfg_override: dict[str, Any] | None = None,
) -> Flask:
    """Create and configure the Flask application instance."""
    cfg_file = Path(config_path) if config_path else config_mod.DEFAULT_CONFIG_PATH
    cfg = config_mod.load_config(cfg_file)
    if cfg_override:
        cfg = config_mod.validate_config({**cfg, **cfg_override}, ensure_watch_dir=True)

    base_dir = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(base_dir / "templates"),
        static_folder=str(base_dir / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    db = db_mod.Database(cfg["db_path"])
    broker = _StreamBroker()
    shutdown_event = threading.Event()

    service = monitor_mod.MonitorService(
        cfg,
        db=db,
        mode="dashboard",
        on_event=lambda ev: broker.publish("event", ev),
        on_alert=lambda al: broker.publish("alert", al),
        on_access=lambda ac: broker.publish("access", ac),
    )

    csrf_token = secrets.token_urlsafe(32)
    app.extensions["monitor_service"] = service
    app.extensions["monitor_db"] = db
    app.extensions["monitor_config_path"] = cfg_file
    app.extensions["stream_shutdown"] = shutdown_event
    app.extensions["csrf_token"] = csrf_token

    @app.before_request
    def _security_checks() -> tuple[Response, int] | None:
        host_hdr = request.headers.get("Host", "")
        if host_hdr and not _ALLOWED_HOST_RE.match(host_hdr.strip()):
            return jsonify({"error": "Invalid Host header."}), 403

        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("Origin", "")
            referer = request.headers.get("Referer", "")
            ua = request.headers.get("User-Agent", "")
            for hdr_val in (origin, referer):
                if hdr_val and not (
                    hdr_val.startswith("http://127.0.0.1")
                    or hdr_val.startswith("http://localhost")
                ):
                    return jsonify({"error": "Cross-site request blocked."}), 403

            # Require valid CSRF token for browser requests (or whenever token header is sent)
            sent_token = request.headers.get("X-CSRF-Token", "")
            if origin or referer or "Mozilla" in ua or sent_token:
                if not sent_token or not secrets.compare_digest(sent_token, csrf_token):
                    return jsonify({"error": "Missing or invalid CSRF token."}), 403
        return None

    @app.after_request
    def _security_headers(resp: Response) -> Response:
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self';",
        )
        return resp

    @app.get("/")
    def index() -> str:
        return render_template("index.html", csrf_token=csrf_token)

    @app.get("/api/status")
    def api_status() -> Response:
        return jsonify(service.status())

    @app.post("/api/start")
    def api_start() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True)
        if body is not None and not isinstance(body, dict):
            return jsonify({"error": "JSON body must be an object."}), 400

        if body:
            updated_cfg = dict(service.cfg)
            if "watch_path" in body and body["watch_path"] is not None:
                updated_cfg["watch_path"] = str(body["watch_path"])
            if "recursive" in body:
                updated_cfg["recursive"] = bool(body["recursive"])
            if "allow_broad" in body:
                updated_cfg["allow_broad"] = bool(body["allow_broad"])
            try:
                validated = config_mod.validate_config(updated_cfg, ensure_watch_dir=True)
                service.reload_config(validated)
            except config_mod.ConfigError as exc:
                return jsonify({"error": str(exc)}), 400

        try:
            status = service.start()
            return jsonify(status)
        except config_mod.ConfigError as exc:
            return jsonify({"error": str(exc)}), 400
        except monitor_mod.MonitorConflictError as exc:
            return jsonify({"error": str(exc)}), 409
        except monitor_mod.MonitorError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.post("/api/stop")
    def api_stop() -> Response:
        status = service.stop()
        return jsonify(status)

    @app.get("/api/events")
    def api_events() -> tuple[Response, int] | Response:
        try:
            page = int(request.args.get("page", 1))
            per_page = int(request.args.get("per_page", 25))
        except ValueError:
            return jsonify({"error": "page and per_page must be integers."}), 400

        event_type = request.args.get("type") or request.args.get("event_type") or None
        search = request.args.get("search") or None
        since = request.args.get("since") or None
        until = request.args.get("until") or None
        severity = request.args.get("severity") or None
        source = request.args.get("source") or request.args.get("event_source") or None

        try:
            result = db.get_events(
                page=page,
                per_page=per_page,
                event_type=event_type,
                search=search,
                since=since,
                until=until,
                severity=severity,
                event_source=source,
            )
            return jsonify(result)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.get("/api/events/export")
    def api_events_export() -> tuple[Response, int] | Response:
        event_type = request.args.get("type") or request.args.get("event_type") or None
        search = request.args.get("search") or None
        since = request.args.get("since") or None
        until = request.args.get("until") or None
        severity = request.args.get("severity") or None
        source = request.args.get("source") or request.args.get("event_source") or None

        try:
            rows = db.export_events(
                event_type=event_type,
                search=search,
                since=since,
                until=until,
                severity=severity,
                event_source=source,
            )
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "event_type",
                "src_path",
                "dest_path",
                "is_directory",
                "event_source",
                "severity",
                "actor_process",
                "actor_user",
            ]
        )
        for row in rows:
            writer.writerow(
                [
                    row.get("id"),
                    row.get("timestamp"),
                    row.get("event_type"),
                    row.get("src_path"),
                    row.get("dest_path") or "",
                    row.get("is_directory"),
                    row.get("event_source"),
                    row.get("severity"),
                    row.get("actor_process") or "",
                    row.get("actor_user") or "",
                ]
            )

        return Response(
            buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="file_events.csv"'},
        )

    @app.get("/api/stats")
    def api_stats() -> tuple[Response, int] | Response:
        bucket = request.args.get("bucket", "hour")
        if bucket not in ("hour", "day"):
            return jsonify({"error": "bucket must be 'hour' or 'day'."}), 400
        try:
            top_n = int(request.args.get("top_n", 8))
        except ValueError:
            return jsonify({"error": "top_n must be an integer."}), 400

        try:
            stats = db.get_stats(bucket=bucket, top_n=top_n)
            return jsonify(stats)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.get("/api/alerts")
    def api_alerts() -> tuple[Response, int] | Response:
        try:
            page = int(request.args.get("page", 1))
            per_page = int(request.args.get("per_page", 25))
        except ValueError:
            return jsonify({"error": "page and per_page must be integers."}), 400

        acknowledged = _parse_bool_arg(request.args.get("acknowledged"))
        severity = request.args.get("severity") or None

        try:
            result = db.get_alerts(
                acknowledged=acknowledged,
                severity=severity,
                page=page,
                per_page=per_page,
            )
            return jsonify(result)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.post("/api/alerts/<int:alert_id>/ack")
    def api_ack_alert(alert_id: int) -> tuple[Response, int] | Response:
        try:
            found = db.acknowledge_alert(alert_id)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500
        if not found:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        return jsonify({"acknowledged": True, "id": alert_id})

    @app.post("/api/alerts/ack-all")
    def api_ack_all_alerts() -> tuple[Response, int] | Response:
        try:
            updated = db.acknowledge_all_alerts()
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500
        return jsonify({"acknowledged_count": updated})

    @app.get("/api/config")
    def api_get_config() -> Response:
        return jsonify(service.cfg)

    @app.route("/api/config", methods=["PUT", "POST"])
    def api_update_config() -> tuple[Response, int] | Response:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Request body must be a JSON object."}), 400

        merged = config_mod._deep_merge(service.cfg, payload)
        try:
            saved = config_mod.save_config(merged, cfg_file)
        except config_mod.ConfigError as exc:
            return jsonify({"error": str(exc)}), 400
        except OSError as exc:
            return jsonify({"error": f"Failed to write configuration: {exc}"}), 500

        was_running = service.status()["running"]
        path_or_rec_changed = (
            saved["watch_path"] != service.cfg["watch_path"]
            or saved["recursive"] != service.cfg["recursive"]
        )
        service.reload_config(saved)

        if was_running and path_or_rec_changed:
            try:
                service.stop()
                service.start()
            except monitor_mod.MonitorError as exc:
                return jsonify({"error": str(exc), "config": saved}), 500

        return jsonify({"config": service.cfg, "status": service.status()})

    # -------------------- User Access Logs & Windows Audit Endpoints --------------------

    @app.get("/api/access-logs")
    def api_access_logs() -> tuple[Response, int] | Response:
        try:
            page = int(request.args.get("page", 1))
            per_page = int(request.args.get("per_page", 25))
        except ValueError:
            return jsonify({"error": "page and per_page must be integers."}), 400

        hide_bg = _parse_bool_arg(request.args.get("hide_background"))
        if hide_bg is None:
            hide_bg = bool(service.cfg.get("os_audit", {}).get("hide_background_processes", False))

        try:
            res = db.get_access_logs(
                page=page,
                per_page=per_page,
                username=request.args.get("username") or None,
                file_name=request.args.get("file_name") or None,
                search=request.args.get("search") or None,
                access_type=request.args.get("access_type") or None,
                result=request.args.get("result") or None,
                since=request.args.get("since") or None,
                until=request.args.get("until") or None,
                hide_background=hide_bg,
            )
            return jsonify(res)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.get("/api/access-logs/<int:access_id>")
    def api_access_log_detail(access_id: int) -> tuple[Response, int] | Response:
        try:
            detail = db.get_access_log_detail(access_id)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500
        if not detail:
            return jsonify({"error": f"Access record {access_id} not found."}), 404
        return jsonify(detail)

    @app.get("/api/access-logs/export")
    def api_access_logs_export() -> tuple[Response, int] | Response:
        hide_bg = _parse_bool_arg(request.args.get("hide_background"))
        if hide_bg is None:
            hide_bg = bool(service.cfg.get("os_audit", {}).get("hide_background_processes", False))

        try:
            rows = db.export_access_logs(
                username=request.args.get("username") or None,
                file_name=request.args.get("file_name") or None,
                search=request.args.get("search") or None,
                access_type=request.args.get("access_type") or None,
                result=request.args.get("result") or None,
                since=request.args.get("since") or None,
                until=request.args.get("until") or None,
                hide_background=hide_bg,
            )
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp_utc",
                "username",
                "domain",
                "user_sid",
                "file_name",
                "full_path",
                "access_type",
                "access_mask_decoded",
                "process_name",
                "process_id",
                "result",
                "primary_event_id",
                "confirmed_delete",
                "is_background_process",
                "raw_count",
            ]
        )
        for row in rows:
            writer.writerow(
                [
                    _neutralize_csv_cell(row.get("id")),
                    _neutralize_csv_cell(row.get("timestamp_utc")),
                    _neutralize_csv_cell(row.get("username")),
                    _neutralize_csv_cell(row.get("domain")),
                    _neutralize_csv_cell(row.get("user_sid")),
                    _neutralize_csv_cell(row.get("file_name")),
                    _neutralize_csv_cell(row.get("full_path")),
                    _neutralize_csv_cell(row.get("access_type")),
                    _neutralize_csv_cell(row.get("access_mask_decoded")),
                    _neutralize_csv_cell(row.get("process_name")),
                    _neutralize_csv_cell(row.get("process_id") if row.get("process_id") is not None else "Not available"),
                    _neutralize_csv_cell(row.get("result")),
                    _neutralize_csv_cell(row.get("primary_event_id")),
                    _neutralize_csv_cell(bool(row.get("confirmed_delete"))),
                    _neutralize_csv_cell(bool(row.get("is_background_process"))),
                    _neutralize_csv_cell(row.get("raw_count")),
                ]
            )

        return Response(
            buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="user_access_logs.csv"'},
        )

    @app.get("/api/access-stats")
    def api_access_stats() -> tuple[Response, int] | Response:
        today_start = request.args.get("today_utc_start") or None
        try:
            stats = db.get_access_stats(local_today_utc_start=today_start)
            return jsonify(stats)
        except db_mod.DatabaseError as exc:
            return jsonify({"error": str(exc)}), 500

    @app.get("/api/windows-audit/status")
    def api_windows_audit_status() -> Response:
        st = service.status()
        watch_path = service.cfg["watch_path"]
        sacl = win_audit.inspect_folder_sacl(watch_path)
        policies = db.get_folder_policies()
        return jsonify(
            {
                "watchdog_status": st.get("watchdog_status"),
                "os_audit": st.get("os_audit"),
                "sacl": sacl,
                "folder_policies": policies,
                "auditpol_command": win_audit.AUDITPOL_ENABLE_COMMAND,
            }
        )

    @app.post("/api/windows-audit/sacl/add")
    def api_windows_audit_sacl_add() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        target = body.get("path") or service.cfg["watch_path"]
        try:
            resolved = str(config_mod.validate_watch_path(target, allow_broad=bool(service.cfg.get("allow_broad", False))))
        except config_mod.ConfigError as exc:
            return jsonify({"error": str(exc)}), 400
        res = win_audit.add_fileguard_sacl(resolved)
        if not res.get("ok"):
            return jsonify({"error": res.get("error", "Failed to add SACL.")}), 400
        db.upsert_folder_policy(folder_path=resolved, sacl_added_by_fileguard=True)
        return jsonify(res)

    @app.post("/api/windows-audit/sacl/remove")
    def api_windows_audit_sacl_remove() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True) or {}
        target = body.get("path") or service.cfg["watch_path"]
        try:
            resolved = str(config_mod.validate_watch_path(target, allow_broad=bool(service.cfg.get("allow_broad", False))))
        except config_mod.ConfigError as exc:
            return jsonify({"error": str(exc)}), 400
        res = win_audit.remove_fileguard_sacl(resolved)
        if not res.get("ok"):
            return jsonify({"error": res.get("error", "Failed to remove SACL.")}), 400
        db.upsert_folder_policy(folder_path=resolved, sacl_added_by_fileguard=False)
        return jsonify(res)

    @app.post("/api/windows-audit/folder-policy")
    def api_windows_audit_folder_policy() -> tuple[Response, int] | Response:
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "JSON body must be an object."}), 400
        target = body.get("folder_path") or service.cfg["watch_path"]
        try:
            resolved = str(config_mod.validate_watch_path(target, allow_broad=bool(service.cfg.get("allow_broad", False))))
        except config_mod.ConfigError as exc:
            return jsonify({"error": str(exc)}), 400

        is_sens = bool(body.get("is_sensitive", False))
        allowed = body.get("allowed_accounts", [])
        if not isinstance(allowed, list):
            return jsonify({"error": "allowed_accounts must be a list."}), 400
        clean_allowed = [str(a).strip() for a in allowed if str(a).strip()]

        db.upsert_folder_policy(
            folder_path=resolved,
            is_sensitive=is_sens,
            allowed_accounts=clean_allowed,
        )
        # Sync into config + live AccessAlertEngine
        os_audit_cfg = dict(service.cfg.get("os_audit", {}))
        sens_list = [p for p in os_audit_cfg.get("sensitive_folders", []) if p != resolved]
        if is_sens:
            sens_list.append(resolved)
        os_audit_cfg["sensitive_folders"] = sens_list
        allowed_map = dict(os_audit_cfg.get("folder_allowed_accounts", {}))
        if clean_allowed:
            allowed_map[resolved] = clean_allowed
        else:
            allowed_map.pop(resolved, None)
        os_audit_cfg["folder_allowed_accounts"] = allowed_map
        saved = config_mod.save_config({**service.cfg, "os_audit": os_audit_cfg}, cfg_file)
        service.reload_config(saved)
        return jsonify({"ok": True, "folder_policies": db.get_folder_policies()})

    @app.get("/api/stream")
    def api_stream() -> Response:
        """Server-Sent Events stream for real-time events and alerts."""
        q = broker.subscribe()

        @stream_with_context
        def event_generator():
            try:
                yield "event: connected\ndata: {}\n\n"
                while not shutdown_event.is_set():
                    try:
                        kind, payload = q.get(timeout=15.0)
                        yield f"event: {kind}\ndata: {json.dumps(payload)}\n\n"
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                broker.unsubscribe(q)

        return Response(
            event_generator(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    def _cleanup() -> None:
        shutdown_event.set()
        service.shutdown()

    atexit.register(_cleanup)
    return app


if __name__ == "__main__":
    application = create_app()
    svc: monitor_mod.MonitorService = application.extensions["monitor_service"]
    host = svc.cfg.get("host", "127.0.0.1")
    port = int(svc.cfg.get("port", 5000))
    debug = bool(svc.cfg.get("debug", False))
    print(f"File Access Monitor Dashboard running at http://{host}:{port}")
    try:
        application.run(host=host, port=port, debug=debug, threaded=True, use_reloader=False)
    finally:
        svc.shutdown()
