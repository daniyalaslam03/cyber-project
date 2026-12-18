"""F8: configuration centralization + NIDS wrapper hardening tests.

What this file asserts (and nothing more):
  - app/config.py is the single source of truth for HOME_IP: the default
    value is preserved and the HSC_HOME_IP environment variable overrides it.
  - The NIDS engine no longer hardcodes the address: its HOME_IP is the
    value imported from app/config.py.
  - HSCNidsWrapper._last_alert_time is bounded: once the cap is exceeded the
    oldest keys are evicted, so a long live session stays constant-memory.
  - Rule failures in the replay loop are counted in wrapper.rule_errors
    (plus packets_processed) instead of being swallowed silently.
  - stop_guardian() stops and joins registered watchdog observers cleanly
    and is safe to call more than once.

Run with: python -m pytest tests/test_f8_hardening.py -v
"""
from __future__ import annotations

import atexit
import importlib
import os
import sys
import tempfile

# Ensure the project root is importable (same pattern as the other test files).
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# CWD isolation: the NIDS engine (imported transitively via app.nids.core)
# creates pcaps/ and reports/ relative to the CWD at import time and opens
# its SQLite DB with a CWD-relative path. Move into a temp directory BEFORE
# importing anything from the project so test runs never create or touch
# files in the project folder (same pattern as test_dashboard_api.py).
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-f8-cwd-")
os.chdir(str(_TEST_CWD.name))

# Add the engine directory to sys.path so its top-level module is importable.
_ENGINE_DIR = os.path.join(PROJECT_ROOT, "app", "nids")
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)


def _cleanup_engine_db():
    """Close the engine's SQLite handle at exit (Windows handle noise)."""
    try:
        import Network_Intrusion_Detection_System as engine
        if getattr(engine, "conn", None) is not None:
            engine.conn.close()
    except Exception:
        pass


atexit.register(_cleanup_engine_db)

from app.guardian import monitor  # noqa: E402
from app.nids import core  # noqa: E402
import app.config as config  # noqa: E402
import Network_Intrusion_Detection_System as nids_module  # noqa: E402


class TestF8Config:
    def test_default_home_ip_preserved(self):
        assert config.HOME_IP == "127.0.0.1"

    def test_env_override_changes_home_ip(self, monkeypatch):
        monkeypatch.setenv("HSC_HOME_IP", "10.9.8.7")
        importlib.reload(config)
        try:
            assert config.HOME_IP == "10.9.8.7"
        finally:
            monkeypatch.delenv("HSC_HOME_IP", raising=False)
            importlib.reload(config)  # back to the default

    def test_engine_home_ip_comes_from_config(self):
        # The engine module imported its value from app/config.py at import
        # time; after the override test restores the default it must match.
        assert nids_module.HOME_IP == config.HOME_IP


class TestF8BoundedAlertState:
    def test_last_alert_time_stays_at_cap(self):
        wrapper = core.HSCNidsWrapper(lambda a: None)
        wrapper.max_alert_state_keys = 8
        wrapper.use_packet_time = True

        emitted = []

        def collect(alert):
            emitted.append(alert)

        wrapper.alert_callback = collect
        t = 0.0
        for i in range(20):
            # +6 s per packet so the 5 s cooldown never suppresses a fresh
            # key; a distinct source address per iteration.
            t += 6.0
            wrapper.last_packet_time = t
            wrapper.generate_alert(
                f"10.0.0.{i}", "192.168.0.1", "TCP", 1234, 80,
                "SYN_FLOOD", "HIGH",
            )

        assert len(emitted) == 20, "every fresh key must still emit"
        assert len(wrapper._last_alert_time) == 8, "state must stay at the cap"
        # Oldest keys are evicted first: the earliest source is gone,
        # the most recent one is present.
        srcs = [k[1] for k in wrapper._last_alert_time]
        assert "10.0.0.0" not in srcs
        assert "10.0.0.19" in srcs


class TestF8RuleErrorCounters:
    def test_rule_errors_are_counted_not_silent(self, tmp_path, monkeypatch):
        from scapy.all import IP, TCP, wrpcap

        pcap = tmp_path / "f8_rule_errors.pcap"
        wrpcap(str(pcap), [IP(src="1.2.3.4") / TCP() for _ in range(5)])

        def boom(pkt, app):
            raise RuntimeError("synthetic rule failure")

        monkeypatch.setattr(core, "process_packet", boom)

        wrapper = core.HSCNidsWrapper(lambda a: None)
        wrapper.start_pcap_replay(str(pcap), loop=False, delay=0)
        wrapper.replay_thread.join(timeout=60)
        wrapper.stop()

        assert wrapper.packets_processed == 5
        assert wrapper.rule_errors == 5

    def test_stop_logs_once(self):
        wrapper = core.HSCNidsWrapper(lambda a: None)
        wrapper.packets_processed = 3
        wrapper.rule_errors = 1
        wrapper.stop()
        wrapper.stop()  # second stop must be a no-op, not an error
        assert getattr(wrapper, "_stop_logged") is True


class TestF8GuardianCleanStop:
    def test_stop_guardian_stops_and_joins_observers(self, tmp_path):
        from watchdog.observers import Observer

        handler = monitor.GuardianEventHandler(lambda a: None, str(tmp_path))
        observer = Observer()
        observer.schedule(handler, str(tmp_path), recursive=True)
        observer.start()
        with monitor._active_observers_lock:
            monitor._active_observers.append(observer)

        monitor.stop_guardian()

        assert not observer.is_alive()
        assert monitor._active_observers == []

    def test_stop_guardian_is_idempotent(self, tmp_path):
        with monitor._active_observers_lock:
            monitor._active_observers.clear()
        monitor.stop_guardian()
        monitor.stop_guardian()  # must not raise
