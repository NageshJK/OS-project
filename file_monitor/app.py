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
import threading
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

try:
    from . import config as config_mod
    from . import database as db_mod
    from . import monitor as monitor_mod
except ImportError:
    import config as config_mod
    import database as db_mod
    import monitor as monitor_mod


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
    )

    app.extensions["monitor_service"] = service
    app.extensions["monitor_db"] = db
    app.extensions["monitor_config_path"] = cfg_file
    app.extensions["stream_shutdown"] = shutdown_event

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
        return render_template("index.html")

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
