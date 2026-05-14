"""
app.py — Flask Web Application with Socket.IO
AI-Powered Network Intrusion Detection System

Routes:
  GET  /              → dashboard (requires login)
  GET  /login         → login page
  POST /login         → authenticate
  GET  /logout        → logout
  GET  /alerts        → alert management page
  GET  /analytics     → model analytics page
  GET  /settings      → settings page

API:
  GET  /api/stats               → live system stats
  GET  /api/alerts              → paginated alert list
  PATCH /api/alerts/<id>        → acknowledge / resolve
  DELETE /api/alerts/<id>       → delete alert
  GET  /api/alerts/export       → CSV download
  GET  /api/model/metrics       → latest ML metrics
  GET  /api/model/trend         → 7-day alert trend
  POST /api/sniffer/start       → start capture
  POST /api/sniffer/stop        → stop capture
  GET  /api/settings            → get current settings
  POST /api/settings            → update settings

Socket.IO events (server → client):
  stats_update   → periodic stats + sparkline point
  new_alert      → alert notification
"""

from __future__ import annotations

import csv
import io
import os
import threading
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, Response, flash, jsonify, redirect,
    render_template, request, session, url_for,
)
from flask_login import (
    LoginManager, UserMixin, current_user,
    login_required, login_user, logout_user,
)
from flask_socketio import SocketIO, emit

from config import config
from database import (
    Alert, NetworkEvent, SystemStat, db_session, get_alert_counts,
    get_daily_alert_trend, get_latest_model_metrics, get_recent_alerts,
    init_db,
)
from detection_engine import detection_engine
from logger import get_module_logger
from packet_sniffer import packet_sniffer
from chatbot import assistant

log = get_module_logger("app")

# ── Flask Setup ──────────────────────────────────────────────────────────────────
app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY=config.SECRET_KEY,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading",
    logger=False,
    engineio_logger=False,
)

# ── Flask-Login Setup ────────────────────────────────────────────────────────────
login_manager = LoginManager(app)
login_manager.login_view = "login_page"
login_manager.login_message_category = "warning"


class User(UserMixin):
    """Minimal in-memory user for single-admin setup."""
    def __init__(self, uid: str, username: str):
        self.id = uid
        self.username = username


_ADMIN_USER = User("1", config.ADMIN_USERNAME)


@login_manager.user_loader
def load_user(user_id: str):
    return _ADMIN_USER if user_id == "1" else None


# ── Background Stats Emitter ─────────────────────────────────────────────────────
_emitter_started = False
_emitter_lock = threading.Lock()


def _background_emitter():
    """Emit real-time stats every second via Socket.IO."""
    while True:
        try:
            stats = packet_sniffer.get_stats()
            counts = get_alert_counts()
            metrics = get_latest_model_metrics() or {}

            payload = {
                "timestamp": datetime.utcnow().isoformat(),
                "packets_per_sec": stats["packets_per_sec"],
                "bytes_per_sec": stats["bytes_per_sec"],
                "total_packets": stats["total_packets"],
                "total_alerts": stats["total_alerts"],
                "protocols": stats["protocols"],
                "alert_counts": counts,
                "model_accuracy": metrics.get("accuracy", 0.0),
                "sniffer_running": stats["running"],
                "sniffer_mode": stats["mode"],
            }
            socketio.emit("stats_update", payload, namespace="/")

            # Persist stat snapshot to DB every 5 seconds
            if int(time.time()) % 5 == 0:
                try:
                    import psutil
                    cpu_pct = psutil.cpu_percent(interval=None)
                    mem_pct = psutil.virtual_memory().percent
                except ImportError:
                    cpu_pct = mem_pct = None

                with db_session() as db:
                    db.add(SystemStat(
                        packets_sec=stats["packets_per_sec"],
                        bytes_sec=stats["bytes_per_sec"],
                        alerts_sec=0,
                        cpu_percent=cpu_pct,
                        memory_percent=mem_pct,
                    ))

        except Exception as exc:
            log.debug("Emitter error: %s", exc)

        time.sleep(1)


def _on_new_alert(alert: dict):
    """Callback: broadcast new alert to all connected clients."""
    socketio.emit("new_alert", alert, namespace="/")


def start_background_emitter():
    global _emitter_started
    with _emitter_lock:
        if not _emitter_started:
            t = threading.Thread(target=_background_emitter, daemon=True, name="nids-emitter")
            t.start()
            _emitter_started = True
            log.info("Background stats emitter started.")


# ── Helper ───────────────────────────────────────────────────────────────────────
def _login_required_api(f):
    """API version of @login_required — returns JSON 401."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return wrapper


# ══════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login_page():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username == config.ADMIN_USERNAME and password == config.ADMIN_PASSWORD:
            login_user(_ADMIN_USER, remember=True)
            log.info("Login success: %s", username)
            return redirect(url_for("dashboard"))
        else:
            error = "Invalid credentials."
            log.warning("Login failed for user: %s", username)

    return render_template("login.html", error=error, app_name=config.APP_NAME)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login_page"))


# ══════════════════════════════════════════════════════════════════════
# PAGE ROUTES
# ══════════════════════════════════════════════════════════════════════

@app.route("/")
@login_required
def dashboard():
    counts = get_alert_counts()
    metrics = get_latest_model_metrics() or {}
    stats = packet_sniffer.get_stats()
    recent = get_recent_alerts(limit=10)
    return render_template(
        "dashboard.html",
        app_name=config.APP_NAME,
        version=config.VERSION,
        counts=counts,
        metrics=metrics,
        stats=stats,
        recent_alerts=recent,
        active_page="dashboard",
    )


@app.route("/alerts")
@login_required
def alerts_page():
    severity   = request.args.get("severity", "")
    page       = int(request.args.get("page", 1))
    per_page   = 25
    counts     = get_alert_counts()

    with db_session() as db:
        q = db.query(Alert).order_by(Alert.timestamp.desc())
        if severity:
            q = q.filter(Alert.severity == severity.upper())
        total = q.count()
        alerts_list = [a.to_dict() for a in q.offset((page - 1) * per_page).limit(per_page).all()]

    return render_template(
        "alerts.html",
        app_name=config.APP_NAME,
        alerts=alerts_list,
        counts=counts,
        severity_filter=severity,
        page=page,
        per_page=per_page,
        total=total,
        total_pages=(total + per_page - 1) // per_page,
        active_page="alerts",
    )


@app.route("/analytics")
@login_required
def analytics_page():
    metrics = get_latest_model_metrics() or {}
    trend   = get_daily_alert_trend(days=7)
    counts  = get_alert_counts()
    return render_template(
        "analytics.html",
        app_name=config.APP_NAME,
        metrics=metrics,
        trend=trend,
        counts=counts,
        active_page="analytics",
    )


@app.route("/settings")
@login_required
def settings_page():
    current_settings = {
        "rf_confidence_threshold": config.RF_CONFIDENCE_THRESHOLD,
        "if_anomaly_threshold": config.IF_ANOMALY_THRESHOLD,
        "port_scan_threshold": config.PORT_SCAN_RATE_THRESHOLD,
        "syn_flood_threshold": config.SYN_FLOOD_THRESHOLD,
        "demo_mode": config.DEMO_MODE,
        "demo_packet_rate": config.DEMO_PACKET_RATE,
        "log_level": config.LOG_LEVEL,
        "capture_filter": config.CAPTURE_FILTER,
    }
    counts = get_alert_counts()
    return render_template(
        "settings.html",
        app_name=config.APP_NAME,
        settings=current_settings,
        counts=counts,
        active_page="settings",
    )


# ══════════════════════════════════════════════════════════════════════
# API — STATS
# ══════════════════════════════════════════════════════════════════════

@app.route("/api/stats")
@_login_required_api
def api_stats():
    stats  = packet_sniffer.get_stats()
    counts = get_alert_counts()
    return jsonify({**stats, "alert_counts": counts})


# ══════════════════════════════════════════════════════════════════════
# API — ALERTS
# ══════════════════════════════════════════════════════════════════════

@app.route("/api/alerts", methods=["GET"])
@_login_required_api
def api_alerts_list():
    severity = request.args.get("severity", "")
    limit    = min(int(request.args.get("limit", 50)), 500)
    alerts   = get_recent_alerts(limit=limit, severity=severity or None)
    return jsonify({"alerts": alerts, "count": len(alerts)})


@app.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
@_login_required_api
def api_alert_update(alert_id: int):
    data = request.get_json(force=True) or {}
    with db_session() as db:
        alert = db.query(Alert).get(alert_id)
        if not alert:
            return jsonify({"error": "Not found"}), 404
        if "acknowledged" in data:
            alert.acknowledged = bool(data["acknowledged"])
        if "resolved" in data:
            alert.resolved = bool(data["resolved"])
    return jsonify({"status": "ok", "id": alert_id})


@app.route("/api/alerts/<int:alert_id>", methods=["DELETE"])
@_login_required_api
def api_alert_delete(alert_id: int):
    with db_session() as db:
        alert = db.query(Alert).get(alert_id)
        if not alert:
            return jsonify({"error": "Not found"}), 404
        db.delete(alert)
    return jsonify({"status": "deleted", "id": alert_id})


@app.route("/api/alerts/export")
@_login_required_api
def api_alerts_export():
    """Download all alerts as a CSV file."""
    alerts = get_recent_alerts(limit=5000)
    buf = io.StringIO()
    fieldnames = [
        "id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
        "protocol", "attack_type", "severity", "confidence", "anomaly_score",
        "packet_size", "flags", "description", "acknowledged", "resolved", "source",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for a in alerts:
        writer.writerow(a)

    filename = f"nids_alerts_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


# ══════════════════════════════════════════════════════════════════════
# API — ML MODEL
# ══════════════════════════════════════════════════════════════════════

@app.route("/api/model/metrics")
@_login_required_api
def api_model_metrics():
    metrics = get_latest_model_metrics() or {}
    stats   = detection_engine.get_stats()
    return jsonify({**metrics, "runtime_stats": stats})


@app.route("/api/model/trend")
@_login_required_api
def api_model_trend():
    days  = int(request.args.get("days", 7))
    trend = get_daily_alert_trend(days=days)
    return jsonify({"trend": trend, "days": days})


# ══════════════════════════════════════════════════════════════════════
# API — SNIFFER CONTROL & SIMULATION
# ══════════════════════════════════════════════════════════════════════

@app.route("/api/simulate/attack", methods=["POST"])
@_login_required_api
def api_simulate_attack():
    data = request.get_json(force=True) or {}
    attack_type = data.get("attack_type", "SYN Flood")
    count = data.get("count", 25)
    
    if not packet_sniffer.is_running:
        return jsonify({"error": "Sniffer is not running."}), 400
        
    packet_sniffer.simulate_attack_burst(attack_type, count=count)
    return jsonify({"status": "attack_injected", "attack": attack_type})


@app.route("/api/chat", methods=["POST"])
@_login_required_api
def api_chat():
    """NetGuard AI Assistant endpoint."""
    data = request.get_json(force=True) or {}
    message = data.get("message", "")
    reply = assistant.get_response(message)
    return jsonify({"reply": reply})


@app.route("/api/sniffer/start", methods=["POST"])
@_login_required_api
def api_sniffer_start():
    data      = request.get_json(force=True) or {}
    mode      = data.get("mode", "demo")
    interface = data.get("interface", "")

    if packet_sniffer.is_running:
        return jsonify({"status": "already_running", "mode": packet_sniffer._mode})

    # Attach alert callback for real-time broadcast
    packet_sniffer._alert_cb = _on_new_alert
    ok = packet_sniffer.start(mode=mode, interface=interface)
    return jsonify({"status": "started" if ok else "error", "mode": mode})


@app.route("/api/sniffer/stop", methods=["POST"])
@_login_required_api
def api_sniffer_stop():
    packet_sniffer.stop()
    return jsonify({"status": "stopped"})


# ══════════════════════════════════════════════════════════════════════
# API — SETTINGS
# ══════════════════════════════════════════════════════════════════════

@app.route("/api/settings", methods=["GET", "POST"])
@_login_required_api
def api_settings():
    if request.method == "GET":
        return jsonify({
            "rf_confidence_threshold": config.RF_CONFIDENCE_THRESHOLD,
            "if_anomaly_threshold":    config.IF_ANOMALY_THRESHOLD,
            "port_scan_threshold":     config.PORT_SCAN_RATE_THRESHOLD,
            "syn_flood_threshold":     config.SYN_FLOOD_THRESHOLD,
            "demo_mode":               config.DEMO_MODE,
            "demo_packet_rate":        config.DEMO_PACKET_RATE,
            "log_level":               config.LOG_LEVEL,
        })

    data = request.get_json(force=True) or {}
    # Runtime-update thresholds (doesn't persist across restarts without .env)
    if "rf_confidence_threshold" in data:
        config.RF_CONFIDENCE_THRESHOLD = float(data["rf_confidence_threshold"])
    if "if_anomaly_threshold" in data:
        config.IF_ANOMALY_THRESHOLD = float(data["if_anomaly_threshold"])
    if "port_scan_threshold" in data:
        config.PORT_SCAN_RATE_THRESHOLD = int(data["port_scan_threshold"])
    if "syn_flood_threshold" in data:
        config.SYN_FLOOD_THRESHOLD = int(data["syn_flood_threshold"])
    if "demo_packet_rate" in data:
        config.DEMO_PACKET_RATE = float(data["demo_packet_rate"])

    return jsonify({"status": "ok"})


# ══════════════════════════════════════════════════════════════════════
# SOCKET.IO EVENTS
# ══════════════════════════════════════════════════════════════════════

@socketio.on("connect")
def on_connect():
    log.debug("Socket.IO client connected: %s", request.sid)


@socketio.on("disconnect")
def on_disconnect():
    log.debug("Socket.IO client disconnected: %s", request.sid)


@socketio.on("get_stats")
def on_get_stats():
    stats = packet_sniffer.get_stats()
    emit("stats_update", stats)


# ══════════════════════════════════════════════════════════════════════
# APP FACTORY
# ══════════════════════════════════════════════════════════════════════

def create_app() -> Flask:
    """Initialize DB, load models, start background emitter."""
    init_db()
    log.info("Database initialized.")

    detection_engine.load_model()

    # Auto-start demo sniffer so the dashboard has live data immediately
    packet_sniffer._alert_cb = _on_new_alert
    packet_sniffer.start(mode="demo")

    start_background_emitter()
    log.info("AI-NIDS app ready at http://%s:%s", config.HOST, config.PORT)
    return app


if __name__ == "__main__":
    create_app()
    socketio.run(app, host=config.HOST, port=config.PORT, debug=config.DEBUG)
