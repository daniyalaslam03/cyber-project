"""
Hybrid Security Center - Main Orchestrator
==========================================
Starts NIDS (live sniffing or PCAP replay), Guardian (host), and Dashboard together.
"""

import threading
import time
import os
import sys
import logging
from datetime import datetime
from queue import Queue

# Add parent to path so we can import app modules. Launchers set
# HSC_RUNTIME_DIR before importing this module; tests may isolate via CWD.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _PROJECT_ROOT)

# Console logging for the orchestrator (task: use logging, not bare print,
# in new code). Existing print() calls in this file are left as-is to keep
# demo console output stable.
logger = logging.getLogger("hsc")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("[HSC] %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False

from app.utils.mitre_map import get_mitre_info
from app.utils.risk_calculator import RiskCalculator
from app.nids.core import HSCNidsWrapper, NIDS_AVAILABLE, PLAYBACK_AVAILABLE
from app.guardian.monitor import start_guardian, stop_guardian, is_guardian_running
from app.dashboard.app import create_dashboard_app


class HybridSecurityCenter:
    MAX_STORED_ALERTS = 1000

    def __init__(self, protected_folder=None, capture_iface="Wi-Fi",
                 pcap_path=None, pcap_replay=False):
        self.alert_queue = Queue()
        self.alerts = []
        self._alerts_lock = threading.RLock()
        self._alert_version = 0
        self.risk_calc = RiskCalculator()
        self.protected_folder = protected_folder
        self.capture_iface = capture_iface
        self.pcap_path = pcap_path
        self.pcap_replay = pcap_replay
        self.running = False
        self.nids_thread = None
        self.guardian_thread = None
        self.dashboard_app = None
        self.nids_wrapper = None
        self.started_at = time.time()
        self._next_alert_id = 1

    # ------------------------------------------------------------------
    # Alert Pipeline (every sensor pushes here)
    # ------------------------------------------------------------------
    def _persist_alert_db(self, alert: dict):
        """Task 6.2: persist alerts into the NIDS SQLite DB for durability.

        The NIDS engine owns the DB connection and stores it under HSC_RUNTIME_DIR.
        Failures are logged but never break the in-memory alert pipeline.
        """
        try:
            # The engine is a top-level module once app.nids.core has been
            # imported (done at module load above).
            from Network_Intrusion_Detection_System import save_alert_db
        except ImportError:
            return  # NIDS core unavailable (no scapy); pipeline still works
        try:
            save_alert_db(
                ts=str(alert.get("timestamp", "")),
                src=str(alert.get("src_ip", "")),
                dst=str(alert.get("dst_ip", "")),
                proto=str(alert.get("proto", "")),
                sport=alert.get("sport"),
                dport=alert.get("dport"),
                attack_type=str(alert.get("type", "UNKNOWN")),
                severity=str(alert.get("severity", "LOW")),
                details=str(alert.get("details", "")),
            )
        except Exception as e:
            logger.warning("Could not persist alert to NIDS DB: %s", e)

    def emit_alert(self, alert: dict):
        """Called by NIDS, Guardian, or Infostealer when a threat is detected."""
        alert = dict(alert)
        alert["timestamp"] = alert.get("timestamp", datetime.now().strftime("%H:%M:%S"))
        alert["_risk_observed_at"] = time.time()
        alert["mitre"] = get_mitre_info(alert.get("type", ""))
        # Host-layer detectors do not tag a source; label them so the
        # dashboard can tell Guardian alerts from NIDS ones.
        if not alert.get("source") and str(alert.get("type", "")).upper() in {"RANSOMWARE", "INFOSTEALER"}:
            alert["source"] = "GUARDIAN"
        with self._alerts_lock:
            # Stable id so the UI can animate only genuinely new alerts.
            alert["id"] = self._next_alert_id
            self._next_alert_id += 1
            self.alerts.append(alert)
            if len(self.alerts) > self.MAX_STORED_ALERTS:
                del self.alerts[:-self.MAX_STORED_ALERTS]
            self._alert_version += 1
        self.alert_queue.put(alert)
        self._persist_alert_db(alert)  # Task 6.2: DB durability
        print(f"[!] ALERT: {alert.get('type')} | {alert.get('severity')} | {alert.get('src_ip','N/A')}")

    def inject_alert(self, alert: dict):
        """Public method to inject a simulated/demo alert into the pipeline."""
        self.emit_alert(alert)

    def get_recent_alerts(self, limit=50):
        with self._alerts_lock:
            return list(reversed(self.alerts[-limit:]))

    def get_risk_score(self):
        with self._alerts_lock:
            return self.risk_calc.calculate(self.alerts, now=time.time())

    def get_status(self):
        """Snapshot of what the sensors are doing (for the dashboard)."""
        wrapper = self.nids_wrapper
        replay_thread = getattr(wrapper, "replay_thread", None)
        if self.pcap_replay and self.pcap_path:
            mode = "replay"
        elif NIDS_AVAILABLE:
            mode = "live"
        else:
            mode = "idle"
        replay_active = bool(replay_thread and replay_thread.is_alive())
        return {
            "mode": mode,
            "nids_available": bool(NIDS_AVAILABLE),
            "nids_running": bool(wrapper and wrapper.running and (mode == "live" or replay_active)),
            "replay_finished": bool(mode == "replay" and wrapper and replay_thread and not replay_active),
            "pcap": os.path.basename(self.pcap_path) if (mode == "replay" and self.pcap_path) else None,
            "iface": self.capture_iface if mode == "live" else None,
            "packets_processed": int(getattr(wrapper, "packets_processed", 0) or 0),
            "rule_errors": int(getattr(wrapper, "rule_errors", 0) or 0),
            "guardian_running": is_guardian_running(),
            "protected_folder": os.path.basename(os.path.normpath(self.protected_folder)) if self.protected_folder else None,
            "uptime_seconds": int(time.time() - self.started_at),
        }

    # ------------------------------------------------------------------
    # NIDS Worker (Live Sniffing or PCAP Replay)
    # ------------------------------------------------------------------
    def _nids_worker(self):
        print("[*] NIDS worker starting...")
        if not NIDS_AVAILABLE:
            print("[!] NIDS core not available. Check app/nids/Network_Intrusion_Detection_System.py")
            return

        self.nids_wrapper = HSCNidsWrapper(self.emit_alert)
        try:
            if self.pcap_replay and self.pcap_path:
                print(f"[*] NIDS PCAP replay mode: {self.pcap_path}")
                self.nids_wrapper.start_pcap_replay(self.pcap_path, loop=False)
            else:
                # This blocks until stop is called
                self.nids_wrapper.start_sniffing(self.capture_iface)
        except Exception as e:
            print(f"[!] NIDS sniffer error: {e}")

    # ------------------------------------------------------------------
    # Guardian Worker
    # ------------------------------------------------------------------
    def _guardian_worker(self):
        print("[*] Guardian worker starting...")
        start_guardian(
            protected_folder=self.protected_folder,
            alert_callback=self.emit_alert
        )

    # ------------------------------------------------------------------
    # Start / Stop
    # ------------------------------------------------------------------
    def start(self):
        self.running = True

        # Start NIDS thread (live sniffing or PCAP replay)
        self.nids_thread = threading.Thread(target=self._nids_worker, daemon=True)
        self.nids_thread.start()

        # Start Guardian thread
        self.guardian_thread = threading.Thread(target=self._guardian_worker, daemon=True)
        self.guardian_thread.start()

        # Create and start dashboard (blocks main thread)
        self.dashboard_app = create_dashboard_app(self)
        print("[+] Hybrid Security Center is LIVE")

    def stop(self):
        """Stop sensors and join their workers without leaving background threads."""
        self.running = False
        if self.nids_wrapper:
            self.nids_wrapper.stop()
        dashboard_stop = getattr(self, "_dashboard_stop_event", None)
        if dashboard_stop is not None:
            dashboard_stop.set()
        # Stop the observer first; its worker loop then exits.
        stop_guardian()
        current = threading.current_thread()
        for worker in (self.nids_thread, self.guardian_thread):
            if worker and worker is not current and worker.is_alive():
                worker.join(timeout=6)


def main():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    runtime_dir = os.environ.get("HSC_RUNTIME_DIR", os.path.join(project_root, "runtime"))
    os.makedirs(runtime_dir, exist_ok=True)
    os.environ.setdefault("HSC_RUNTIME_DIR", runtime_dir)
    protected_folder = os.environ.get(
        "HSC_PROTECTED_FOLDER", os.path.join(runtime_dir, "protected")
    )
    capture_iface = os.environ.get("HSC_CAPTURE_IFACE", "")
    pcap_replay = os.environ.get("HSC_PCAP_REPLAY", "1").lower() in {"1", "true", "yes"}
    pcap_path = os.environ.get(
        "HSC_PCAP_PATH", os.path.join(project_root, "data", "sample_attacks.pcap")
    )

    os.makedirs(protected_folder, exist_ok=True)

    hsc = HybridSecurityCenter(
        protected_folder=protected_folder,
        capture_iface=capture_iface,
        pcap_path=pcap_path,
        pcap_replay=pcap_replay,
    )
    try:
        hsc.start()
    except KeyboardInterrupt:
        hsc.stop()
        print("\n[!] HSC stopped.")


if __name__ == "__main__":
    main()
