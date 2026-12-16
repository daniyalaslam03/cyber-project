"""
Flask Dashboard for Hybrid Security Center
==========================================
Serves a dark-theme SOC UI with live alerts via SocketIO.
"""
 
import os
import threading
import time
import ipaddress
import platform
import subprocess
from flask import Flask, render_template, jsonify, request, send_file
from flask_socketio import SocketIO, emit
 
from app.utils.report_gen import generate_report
 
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
 
    # Background thread to broadcast new alerts to connected clients
    def alert_broadcaster():
        last_version = -1
        while True:
            time.sleep(2)
            alerts = hsc.get_recent_alerts(limit=50)
            with hsc._alerts_lock:
                version = hsc._alert_version
            if version != last_version:
                socketio.emit("new_alerts", {"alerts": alerts, "count": len(alerts)})
                socketio.emit("risk_update", {"score": hsc.get_risk_score()})
                last_version = version
 
    broadcaster_thread = threading.Thread(target=alert_broadcaster, daemon=True)
    broadcaster_thread.start()
 
    @app.route("/")
    def index():
        return render_template("index.html")
 
    @app.route("/api/alerts")
    def api_alerts():
        return jsonify({"alerts": hsc.get_recent_alerts(limit=100), "score": hsc.get_risk_score()})
 
    @app.route("/api/inject_alert", methods=["POST"])
    def api_inject_alert():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Expected a JSON object"}), 400
        alert_type = data.get("type")
        if not isinstance(alert_type, str) or not alert_type.strip():
            return jsonify({"error": "A non-empty alert type is required"}), 400
        severity = data.get("severity", "CRITICAL")
        src_ip = data.get("src_ip", "localhost")
        dst_ip = data.get("dst_ip", "localhost")
        mitre_id = data.get("mitre_id", "T0000")
        mitre_technique = data.get("mitre_technique", "Unknown Technique")
        details = data.get("details", "")
        file_path = data.get("file", "")
        timestamp = data.get("timestamp", time.strftime("%H:%M:%S"))
        
        # Create alert dict matching expected format
        alert = {
            "source": "DEMO_INJECT",
            "type": alert_type,
            "severity": severity,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "mitre_id": mitre_id,
            "mitre_technique": mitre_technique,
            "details": details,
            "file": file_path,
            "timestamp": timestamp
        }
        
        # Inject alert into HSC pipeline
        hsc.inject_alert(alert)
        
        return jsonify({"status": "injected", "alert": alert})
 
    @app.route("/api/block_ip", methods=["POST"])
    def api_block_ip():
        if os.environ.get("HSC_ENABLE_FIREWALL", "0").lower() not in {"1", "true", "yes"}:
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
    def api_export_report():
        alerts = hsc.get_recent_alerts(limit=100)
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        report_path = os.path.join(project_root, "reports", "executive_summary.pdf")
        path = generate_report(alerts, output_path=report_path)
        return send_file(path, as_attachment=True, download_name="executive_summary.pdf")
 
    # Run socketio (blocking) - unless the caller (tests) only wants the
    # built app without a network server.
    if run:
        host = os.environ.get("HSC_HOST", "127.0.0.1")
        port = int(os.environ.get("HSC_PORT", "5000"))
        socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
    return app
