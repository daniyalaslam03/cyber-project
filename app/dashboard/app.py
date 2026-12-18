"""
Flask Dashboard for Hybrid Security Center
==========================================
Serves a dark-theme SOC UI with live alerts via SocketIO.

F1 hardening: /api/inject_alert validates its fields (400 on bad shapes,
429 past the per-app-instance sliding-window rate limit of 20 alerts / 10 s)
and labels every injected alert with "simulated": true. /api/health is a
cheap liveness probe. The background alert broadcaster logs exceptions
instead of dying silently.
"""
 
import os
import sys
import logging
import threading
import time
import ipaddress
import platform
import subprocess
import functools
import secrets
from collections import deque
from flask import Flask, render_template, jsonify, request, send_file
from flask_socketio import SocketIO, emit

from app.utils.report_gen import generate_report
from app.utils.stats import build_stats
from app.utils.risk_calculator import RiskCalculator

# F1: route dashboard log lines through the logging module (same pattern as
# app/nids/core.py and app/security_center.py) instead of letting the
# broadcaster thread die silently.
logger = logging.getLogger("hsc.dashboard")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("[DASH] %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False
 
def create_dashboard_app(hsc, run=True):
    """Create Flask app and inject the HSC instance for alert access.

    ``run`` keeps the historical behaviour: when True (the default, used by
    the orchestrator) the blocking SocketIO server is started before the app
    is returned. Pass ``run=False`` in tests to build the app, exercise its
    routes via Flask's test client, and never bind a network port.
    """
    template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
 
    app = Flask(__name__, template_folder=template_dir, static_folder=static_dir)
    app.config["SECRET_KEY"] = os.environ.get("HSC_SECRET_KEY", os.urandom(32).hex())
    socketio = SocketIO(app, cors_allowed_origins=None)
  
    # F1: per-app-instance sliding-window rate limit for /api/inject_alert.
    # The state lives in this closure (not module level) so every app
    # instance - including each test fixture that builds a fresh app -
    # starts with a clean counter. Operators can inject at most
    # INJECT_RATE_LIMIT alerts per rolling INJECT_WINDOW_SECONDS window.
    INJECT_RATE_LIMIT = 20
    INJECT_WINDOW_SECONDS = 10.0
    inject_request_times = deque()

    # F9: optional API protection. If the HSC_API_TOKEN environment variable
    # is set, every /api/* route answers 401 unless the caller presents the
    # token (X-HSC-Token header or ?token= query parameter). When it is NOT
    # set the API stays open - the default, so the demo and the existing
    # test-suite behaviour are unchanged. secrets.compare_digest gives a
    # constant-time comparison (no new dependencies).
    api_token = os.environ.get("HSC_API_TOKEN", "").strip()

    def require_token(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if api_token:
                supplied = (
                    request.headers.get("X-HSC-Token")
                    or request.args.get("token")
                    or ""
                )
                if not secrets.compare_digest(supplied, api_token):
                    return jsonify({"error": "Missing or invalid API token"}), 401
            return view(*args, **kwargs)
        return wrapper
  
    @socketio.on("connect")
    def on_socket_connect(auth=None):
        # When a token is configured the live stream must be protected too,
        # otherwise anyone could subscribe to alerts without the token.
        if not api_token:
            return True
        supplied = ""
        if isinstance(auth, dict):
            supplied = str(auth.get("token") or "")
        supplied = supplied or request.args.get("token", "")
        if not secrets.compare_digest(supplied, api_token):
            return False
        return True

    def firewall_enabled():
        return os.environ.get("HSC_ENABLE_FIREWALL", "0").lower() in {"1", "true", "yes"}

    # Background broadcaster is explicitly stoppable so repeated app starts
    # and clean shutdowns do not leak daemon threads.
    broadcaster_stop = threading.Event()
    setattr(hsc, "_dashboard_stop_event", broadcaster_stop)

    def alert_broadcaster():
        last_version = -1
        while not broadcaster_stop.wait(2):
            # F1 crash-proofing: any unexpected error in the HSC object or in
            # socketio.emit must not kill this daemon thread - otherwise the
            # dashboard goes dark with no diagnostics. Log and keep looping.
            try:
                alerts = hsc.get_recent_alerts(limit=50)
                with hsc._alerts_lock:
                    version = hsc._alert_version
                if version != last_version:
                    socketio.emit("new_alerts", {"alerts": alerts, "count": len(alerts)})
                    socketio.emit("risk_update", {"score": hsc.get_risk_score()})
                    last_version = version
            except Exception:
                logger.exception("alert_broadcaster iteration failed; continuing")
 
    broadcaster_thread = threading.Thread(target=alert_broadcaster, daemon=True)
    broadcaster_thread.start()
 
    @app.route("/")
    def index():
        return render_template("index.html")
 
    @app.route("/api/alerts")
    @require_token  # F9
    def api_alerts():
        return jsonify({"alerts": hsc.get_recent_alerts(limit=100), "score": hsc.get_risk_score()})

    @app.route("/api/status")
    @require_token
    def api_status():
        """What the sensors are doing right now (mode, counters, switches)."""
        getter = getattr(hsc, "get_status", None)
        status = {}
        if callable(getter):
            try:
                status = dict(getter())
            except Exception:
                logger.exception("get_status failed; returning defaults")
        status.update({
            "firewall_enabled": firewall_enabled(),
            "auth_required": bool(api_token),
            "ml_online_training": os.environ.get("HSC_ML_ONLINE_TRAINING", "0").lower() in {"1", "true", "yes"},
            "server_time": time.time(),
        })
        return jsonify(status)

    @app.route("/api/stats")
    @require_token
    def api_stats():
        """Aggregates for the charts plus the CURRENT risk score.

        The score is returned here (not only over the socket) because it
        decays as alerts age out of the 15-minute window; polling this
        endpoint lets the gauge fall again even when no new alert arrives.
        """
        now = time.time()
        alerts = hsc.get_recent_alerts(limit=1000)
        stats = build_stats(alerts, now)
        stats["score"] = hsc.get_risk_score()
        stats["level"] = RiskCalculator().get_level(stats["score"])
        stats["server_time"] = now
        return jsonify(stats)

    @app.route("/api/inject_alert", methods=["POST"])
    @require_token  # F9
    def api_inject_alert():
        # F1: rate-limit BEFORE any validation work. Sliding window of the
        # last INJECT_WINDOW_SECONDS; the oldest entries fall out as new
        # requests arrive. Over the limit -> 429, nothing is injected.
        now = time.monotonic()
        while inject_request_times and now - inject_request_times[0] > INJECT_WINDOW_SECONDS:
            inject_request_times.popleft()
        if len(inject_request_times) >= INJECT_RATE_LIMIT:
            return (
                jsonify({
                    "error": (
                        f"Rate limit exceeded: max {INJECT_RATE_LIMIT} alerts "
                        f"per {int(INJECT_WINDOW_SECONDS)} s"
                    )
                }),
                429,
            )
        inject_request_times.append(now)

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Expected a JSON object"}), 400
        alert_type = data.get("type")
        if not isinstance(alert_type, str) or not alert_type.strip():
            return jsonify({"error": "A non-empty alert type is required"}), 400
        # F1 validation: severity must be a non-empty string from the fixed
        # set used by the whole pipeline. A malformed value (number, list,
        # None) would otherwise reach the risk calculator and the DB
        # persistence layer; reject it at the boundary instead.
        severity = data.get("severity", "CRITICAL")
        if not isinstance(severity, str) or not severity.strip():
            return jsonify({"error": "severity must be a non-empty string"}), 400
        severity = severity.strip().upper()
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            return (
                jsonify({"error": "severity must be one of LOW/MEDIUM/HIGH/CRITICAL"}),
                400,
            )
        # F1 validation: every remaining field must be a plain string if
        # present (numbers/objects/arrays are rejected, not coerced, so
        # downstream consumers never see a malformed alert shape).
        src_ip = data.get("src_ip", "localhost")
        dst_ip = data.get("dst_ip", "localhost")
        mitre_id = data.get("mitre_id", "T0000")
        mitre_technique = data.get("mitre_technique", "Unknown Technique")
        details = data.get("details", "")
        file_path = data.get("file", "")
        timestamp = data.get("timestamp", time.strftime("%H:%M:%S"))
        for field, value in (
            ("src_ip", src_ip),
            ("dst_ip", dst_ip),
            ("mitre_id", mitre_id),
            ("mitre_technique", mitre_technique),
            ("details", details),
            ("file", file_path),
            ("timestamp", timestamp),
        ):
            if not isinstance(value, str):
                return jsonify({"error": f"field '{field}' must be a string"}), 400

        # Create alert dict matching expected format
        # F1: the "simulated" flag marks dashboard-injected alerts as
        # synthetic demo events (never live NIDS detections) so the feed
        # and the PDF export can label them accordingly.
        alert = {
            "source": "DEMO_INJECT",
            "type": alert_type.strip(),
            "severity": severity,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "mitre_id": mitre_id,
            "mitre_technique": mitre_technique,
            "details": details,
            "file": file_path,
            "timestamp": timestamp,
            "simulated": True,
        }
        
        # Inject alert into HSC pipeline
        hsc.inject_alert(alert)
        
        return jsonify({"status": "injected", "alert": alert})
  
    @app.route("/api/health")
    @require_token  # F9
    def api_health():
        # F1: cheap liveness probe. A 200 with a numeric alert count proves
        # the dashboard app and the HSC pipeline are reachable and healthy.
        return jsonify({"status": "ok", "alerts": len(hsc.get_recent_alerts(limit=1000))})
 
    @app.route("/api/block_ip", methods=["POST"])
    @require_token  # F9
    def api_block_ip():
        if not firewall_enabled():
            return jsonify({"error": "Firewall actions are disabled; set HSC_ENABLE_FIREWALL=1 for an isolated lab"}), 403
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not data.get("ip"):
            return jsonify({"error": "A valid IP address is required"}), 400
        try:
            ip = str(ipaddress.ip_address(data["ip"]))
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid IP address"}), 400
        system = platform.system()
        try:
            if system == "Windows":
                cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
                       f"name=HSC_BLOCK_{ip}", "dir=in", f"remoteip={ip}", "action=block"]
            else:
                cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
            if result.returncode:
                return jsonify({"error": result.stderr.strip() or "Firewall command failed"}), 500
            return jsonify({"status": "blocked", "ip": ip})
        except (OSError, subprocess.TimeoutExpired) as e:
            return jsonify({"error": str(e)}), 500
 
    @app.route("/api/export_report")
    @require_token  # F9
    def api_export_report():
        alerts = hsc.get_recent_alerts(limit=100)
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        runtime_dir = os.environ.get("HSC_RUNTIME_DIR", os.path.join(os.getcwd(), "runtime"))
        report_path = os.path.join(runtime_dir, "reports", "executive_summary.pdf")
        path = generate_report(alerts, output_path=report_path)
        return send_file(path, as_attachment=True, download_name="executive_summary.pdf")
 
    # Run socketio (blocking) - unless the caller (tests) only wants the
    # built app without a network server.
    if run:
        host = os.environ.get("HSC_HOST", "127.0.0.1")
        port = int(os.environ.get("HSC_PORT", "5000"))
        socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
    return app
