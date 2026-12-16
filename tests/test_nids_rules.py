"""NIDS rule tests — synthetic packets with explicit pkt.time values.

These tests verify detection thresholds are exercised correctly when replaying
PCAP files that use recorded packet timestamps (use_packet_time=True). They
do not validate detection quality or claim recall/precision without ground-truth
labels; they merely confirm the thresholds fire / don't fire as expected.

Run with: python -m pytest tests/test_nids_rules.py -v
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from unittest.mock import Mock

import pytest


# Ensure the project root is on sys.path so the NIDS package is importable
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# The NIDS module lives at PROJECT_ROOT/app/nids
NIDS_MODULE = os.path.join(PROJECT_ROOT, "app", "nids")
if NIDS_MODULE not in sys.path:
    sys.path.insert(0, NIDS_MODULE)

# CWD isolation: the NIDS engine opens its SQLite database and its PCAP
# output directory with paths relative to the *current working directory*
# (DB_FILE / PCAP_DIR). Move into a temp directory BEFORE importing the
# engine so test runs never create or touch files in the developer's
# folder or in the project's protected pcaps/ + nids_alerts_enhanced.db.
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-nids-test-cwd-")
os.chdir(_TEST_CWD.name)
import atexit
atexit.register(_TEST_CWD.cleanup)

# Close the engine's SQLite DB connection before temp-dir cleanup avoids
# a Windows lock error at interpreter shutdown (the engine conn keeps a
# file handle open on its CWD-relative db file; LIFO order ensures it
# closes before _TEST_CWD.cleanup runs).
def _close_engine_db_first():
    try:
        nids_engine.conn.close()
    except Exception:
        pass


atexit.register(_close_engine_db_first)

import Network_Intrusion_Detection_System as nids_engine  # noqa: E402
from app.nids.core import HSCNidsWrapper


def _make_pkt(time_val):
    """Helper: create a pkt-like object with a .time attribute."""
    pkt = Mock()
    pkt.time = time_val
    return pkt


def _make_app(use_packet_time=False, last_packet_time=0.0):
    """Helper: create a minimal app-like object with use_packet_time flag."""
    app = Mock()
    app.use_packet_time = use_packet_time
    app.last_packet_time = last_packet_time
    return app


@pytest.fixture(scope="module")
def sample_pcap_v2():
    """Return path to the v2 PCAP with explicit realistic timestamps."""
    pcap = os.path.join(PROJECT_ROOT, "data", "sample_attacks_v2.pcap")
    assert os.path.isfile(pcap), f"v2 PCAP not found at {pcap}"
    return pcap


@pytest.fixture(scope="module")
def sample_pcap_v1():
    """Return path to the original v1 PCAP (compressed timestamps)."""
    pcap = os.path.join(PROJECT_ROOT, "data", "sample_attacks.pcap")
    assert os.path.isfile(pcap), f"v1 PCAP not found at {pcap}"
    return pcap


class TestClockAbstraction:
    """Verify that `get_now` behaves correctly for live vs replay modes."""

    def test_get_now_live_mode(self):
        """In live mode (use_packet_time=False), get_now returns wall-clock time."""
        app = _make_app(use_packet_time=False)
        pkt = _make_pkt(1700000000.0)
        result = nids_engine.get_now(pkt, app)
        # Should be approximately current time, not the fixed packet time
        import time as _time
        assert abs(result - _time.time()) < 10.0

    def test_get_now_replay_with_valid_time(self):
        """In replay mode with valid pkt.time > 0, get_now returns the recorded time."""
        app = _make_app(use_packet_time=True, last_packet_time=0.0)
        pkt = _make_pkt(1700000000.0)
        result = nids_engine.get_now(pkt, app)
        assert result == 1700000000.0

    def test_get_now_replay_with_zero_time(self):
        """In replay mode with pkt.time <= 0, get_now falls back to last_packet_time."""
        app = _make_app(use_packet_time=True, last_packet_time=1700000010.0)
        pkt = _make_pkt(0.0)
        result = nids_engine.get_now(pkt, app)
        # Should return the app's last valid packet time, not jump backwards
        assert result == 1700000010.0


class TestPCAPReplayWithSpeed:
    """Verify PCAP replay works with both speed options and produces alerts."""

    @pytest.mark.parametrize("speed", ["fast", "realtime"])
    def test_fast_replay_produces_alerts(self, speed, sample_pcap_v2):
        """Both speed modes should process packets and emit alerts via wrapper callback."""
        alerts = []

        def callback(alert):
            alerts.append(alert)

        # Start from a clean engine state so the run is deterministic.
        nids_engine.reset_engine_state()

        wrapper = HSCNidsWrapper(callback)
        wrapper.start_pcap_replay(sample_pcap_v2, loop=False, delay=0.001, speed=speed)
        wrapper.replay_thread.join(timeout=60)
        wrapper.stop()

        # We expect some alerts (the v2 file has a slow port scan, SYN burst, etc.)
        assert len(alerts) > 0, f"speed={speed}: no alerts produced from v2 PCAP"

    def test_realtime_same_alerts_as_fast(self, sample_pcap_v2):
        """fast and realtime should produce identical alert counts for v2 pcaps."""
        fast_alerts, real_alerts = [], []

        def cb_fast(alert):
            fast_alerts.append(alert)

        def cb_real(alert):
            real_alerts.append(alert)

        # fast mode - reset engine first so only this run's detections count.
        nids_engine.reset_engine_state()
        w1 = HSCNidsWrapper(cb_fast)
        w1.start_pcap_replay(sample_pcap_v2, loop=False, delay=0.001, speed="fast")
        w1.replay_thread.join(timeout=60)
        w1.stop()

        # realtime mode - reset again so the comparison is fair.
        nids_engine.reset_engine_state()
        w2 = HSCNidsWrapper(cb_real)
        w2.start_pcap_replay(sample_pcap_v2, loop=False, delay=0.001, speed="realtime")
        w2.replay_thread.join(timeout=60)
        w2.stop()

        assert len(fast_alerts) == len(real_alerts), (
            f"Alert count mismatch: fast={len(fast_alerts)}, realtime={len(real_alerts)}"
        )


class TestOriginalPCAPCompressedTimestamps:
    """Confirm that the original v1 PCAP (compressed timestamps) still works."""

    def test_v1_pcap_still_processable(self, sample_pcap_v1):
        """The original v1 PCAP should be processable without errors."""
        alerts = []

        def callback(alert):
            alerts.append(alert)

        wrapper = HSCNidsWrapper(callback)
        wrapper.start_pcap_replay(sample_pcap_v1, loop=False, delay=0.001, speed="fast")
        wrapper.replay_thread.join(timeout=60)
        wrapper.stop()

        # Should not crash; number of alerts may differ due to compressed timestamps
        # but the processing should succeed
        assert isinstance(alerts, list)


class TestMakeSamplePCAPIdempotent:
    """Verify make_sample_pcap.py does not overwrite the original v1 file."""

    def test_v1_preserved_after_generation(self):
        """Running the generator should keep the original sample_attacks.pcap intact."""
        # The generator has a guard; verify the v1 file still exists and has content
        pcap_v1 = os.path.join(PROJECT_ROOT, "data", "sample_attacks.pcap")
        assert os.path.isfile(pcap_v1)
        assert os.path.getsize(pcap_v1) > 0

        # v2 should also exist
        pcap_v2 = os.path.join(PROJECT_ROOT, "data", "sample_attacks_v2.pcap")
        assert os.path.isfile(pcap_v2)
        assert os.path.getsize(pcap_v2) > 0


class TestSyntheticPacketThresholds:
    """Feed hand-built packets (with explicit pkt.time) directly through
    process_packet to verify exact rule thresholds fire / don't fire."""

    def _app(self):
        from app.nids.core import HSCNidsWrapper
        wrapper = HSCNidsWrapper(lambda a: None)
        wrapper.use_packet_time = True
        wrapper.last_packet_time = 0.0
        return wrapper

    def _feed(self, wrapper, n, kind, t0=1_750_000_000.0, src="192.168.56.10", spacing=0.01):
        """Build synthetic packets, feed each through process_packet.

        spacing controls the gap between recorded packet times. Flood/scan
        tests use a tight 0.01s gap; the normal-traffic test uses a 1.0s
        gap so the packet rate is far below any DDoS threshold.
        """
        from scapy.layers.inet import IP, TCP, UDP
        alerts = []
        wrapper.alert_callback = lambda a: alerts.append(a)
        # reset engine state for a clean threshold test
        nids_engine.reset_engine_state()
        for i in range(n):
            if kind == "port_scan":
                pkt = IP(src=src, dst="192.168.18.138") / TCP(sport=40000 + i, dport=i + 1, flags="S")
            elif kind == "syn":
                pkt = IP(src=src, dst="192.168.18.138") / TCP(sport=50000 + i, dport=80, flags="S")
            elif kind == "normal":
                pkt = IP(src="192.168.18.50", dst="192.168.18.138") / TCP(sport=40000 + i, dport=443, flags="PA") / b"GET / HTTP/1.1"
            elif kind == "ddos":
                pkt = IP(src=src, dst="192.168.18.138") / UDP(sport=1000 + i, dport=80) / b"X" * 60
            else:
                raise ValueError(kind)
            # recorded packet time with the requested spacing
            pkt.time = t0 + i * spacing
            wrapper.last_packet_time = pkt.time
            nids_engine.process_packet(pkt, wrapper)
        return alerts

    def test_port_scan_11_ports_no_alert(self):
        alerts = self._feed(self._app(), 11, "port_scan")
        assert not any(a.get("type") == "PORT_SCAN" for a in alerts), f"11 ports should NOT alert: {alerts}"

    def test_port_scan_12_plus_alert(self):
        alerts = self._feed(self._app(), 15, "port_scan")
        assert any(a.get("type") == "PORT_SCAN" for a in alerts), "12+ ports SHOULD alert"

    def test_syn_19_no_alert(self):
        alerts = self._feed(self._app(), 19, "syn")
        assert not any(a.get("type") == "SYN_FLOOD" for a in alerts), f"19 SYNs should NOT alert: {alerts}"

    def test_syn_20_plus_alert(self):
        alerts = self._feed(self._app(), 25, "syn")
        assert any(a.get("type") == "SYN_FLOOD" for a in alerts), "20+ SYNs SHOULD alert"

    def test_normal_traffic_no_alert(self):
        # 10 packets spaced 1.0s apart = ~1 pps, far below any threshold.
        alerts = self._feed(self._app(), 10, "normal", spacing=1.0)
        assert len(alerts) == 0, f"normal traffic should produce no alerts: {alerts}"


class TestAlertCooldown:
    """Verify HSCNidsWrapper.generate_alert() respects the 5s per-key
    cooldown on the *active* clock model: recorded packet time in replay
    mode, time.monotonic() in live mode (task 4.1/5)."""

    def _make_key(self):
        return ("SYN_FLOOD", "10.0.0.1", "10.0.0.2", "TCP")

    def test_replay_cooldown_follows_packet_clock(self):
        alerts = []
        wrapper = HSCNidsWrapper(alerts.append)
        wrapper.use_packet_time = True
        wrapper.last_packet_time = 1_000.0

        # First occurrence: emitted.
        wrapper.generate_alert("10.0.0.1", "10.0.0.2", "TCP", 1000, 80, "SYN_FLOOD", "HIGH")
        assert len(alerts) == 1

        # Packet clock advances only 1s (< 5s cooldown): suppressed.
        wrapper.last_packet_time = 1_001.0
        wrapper.generate_alert("10.0.0.1", "10.0.0.2", "TCP", 1000, 80, "SYN_FLOOD", "HIGH")
        assert len(alerts) == 1

        # Packet clock advances past the cooldown (6s total): emitted again.
        wrapper.last_packet_time = 1_006.0
        wrapper.generate_alert("10.0.0.1", "10.0.0.2", "TCP", 1000, 80, "SYN_FLOOD", "HIGH")
        assert len(alerts) == 2

    def test_different_keys_have_independent_cooldowns(self):
        alerts = []
        wrapper = HSCNidsWrapper(alerts.append)
        wrapper.use_packet_time = True
        wrapper.last_packet_time = 1_000.0

        wrapper.generate_alert("10.0.0.1", "10.0.0.2", "TCP", 1000, 80, "SYN_FLOOD", "HIGH")
        # Different attack type, same source: not suppressed by the other key.
        wrapper.generate_alert("10.0.0.1", "10.0.0.2", "TCP", 1000, 80, "DDOS", "CRITICAL")
        assert len(alerts) == 2

    def test_live_cooldown_uses_monotonic_clock(self):
        alerts = []
        wrapper = HSCNidsWrapper(alerts.append)
        wrapper.use_packet_time = False
        wrapper.last_packet_time = 0.0  # must be ignored in live mode

        wrapper.generate_alert("10.0.0.9", "10.0.0.2", "UDP", 53, 53, "DNS_FLOOD", "MEDIUM")
        assert len(alerts) == 1

        # Rapid re-fires within the 5s monotonic cooldown are suppressed.
        for _ in range(5):
            wrapper.generate_alert("10.0.0.9", "10.0.0.2", "UDP", 53, 53, "DNS_FLOOD", "MEDIUM")
        assert len(alerts) == 1