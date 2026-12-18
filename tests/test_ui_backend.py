"""Tests for the dashboard redesign backend: stats aggregation, status/stats
endpoints, alert ids, plus the Guardian rename and honeytoken-open handling.

Offline only: temp dirs, no network port, no real file-system watcher.
Run with: python -m pytest tests/test_ui_backend.py -v
"""
from __future__ import annotations

import atexit
import os
import sys
import tempfile
from types import SimpleNamespace

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# The NIDS engine opens CWD-relative files at import: isolate the CWD first.
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-ui-test-cwd-")
os.chdir(_TEST_CWD.name)
NIDS_MODULE = os.path.join(PROJECT_ROOT, "app", "nids")
if NIDS_MODULE not in sys.path:
    sys.path.insert(0, NIDS_MODULE)

import app.dashboard.app as dashboard_app_module  # noqa: E402
from app.security_center import HybridSecurityCenter  # noqa: E402
from app.utils.stats import build_stats  # noqa: E402
from app.guardian import monitor as monitor_module  # noqa: E402
from app.guardian import ransomware_engine as re_module  # noqa: E402
import Network_Intrusion_Detection_System as nids_engine  # noqa: E402


def _close_engine_db_first():
    try:
        nids_engine.conn.close()
    except Exception:
        pass


atexit.register(_TEST_CWD.cleanup)
atexit.register(_close_engine_db_first)

NOW = 1_800_000_030.0   # mid-minute, so "5 s ago" is in the newest bucket


# ---------------------------------------------------------------- stats
class TestBuildStats:
    def test_empty_input_gives_zeroed_structure(self):
        stats = build_stats([], NOW)
        assert stats["total"] == 0
        assert stats["by_type"] == [] and stats["top_sources"] == []
        assert len(stats["timeline"]["buckets"]) == 30
        assert all(sum(v) == 0 for v in stats["timeline"]["series"].values())

    def test_counts_by_severity_and_type(self):
        alerts = [
            {"type": "ddos", "severity": "critical", "src_ip": "1.1.1.1"},
            {"type": "DDOS", "severity": "CRITICAL", "src_ip": "1.1.1.1"},
            {"type": "PORT_SCAN", "severity": "LOW", "src_ip": "2.2.2.2"},
        ]
        stats = build_stats(alerts, NOW)
        assert stats["by_severity"]["CRITICAL"] == 2 and stats["by_severity"]["LOW"] == 1
        assert stats["by_type"][0] == {"type": "DDOS", "count": 2}

    def test_malformed_values_never_crash(self):
        alerts = [{"severity": 5, "type": None, "src_ip": None}, "junk", None, {"severity": ["x"]}]
        stats = build_stats(alerts, NOW)
        assert stats["total"] == 2          # the two dict alerts; non-dicts are skipped
        assert stats["by_severity"]["LOW"] == 2

    def test_top_sources_ignore_local_and_track_worst_severity(self):
        alerts = [
            {"type": "A", "severity": "LOW", "src_ip": "9.9.9.9"},
            {"type": "A", "severity": "HIGH", "src_ip": "9.9.9.9"},
            {"type": "A", "severity": "CRITICAL", "src_ip": "localhost"},
            {"type": "A", "severity": "CRITICAL", "src_ip": "127.0.0.1"},
        ]
        sources = build_stats(alerts, NOW)["top_sources"]
        assert sources == [{"ip": "9.9.9.9", "count": 2, "severity": "HIGH"}]

    def test_timeline_places_alerts_in_the_right_bucket(self):
        alerts = [
            {"severity": "HIGH", "_risk_observed_at": NOW - 5},            # newest bucket
            {"severity": "HIGH", "_risk_observed_at": NOW - 125},          # two minutes earlier
            {"severity": "HIGH", "_risk_observed_at": NOW - 99999},        # outside the window
            {"severity": "HIGH"},                                          # no timestamp: totals only
        ]
        stats = build_stats(alerts, NOW)
        high = stats["timeline"]["series"]["HIGH"]
        assert high[-1] == 1 and high[-3] == 1 and sum(high) == 2
        assert stats["total"] == 4
        assert stats["timeline"]["buckets"][-1] <= NOW < stats["timeline"]["buckets"][-1] + 60


# ---------------------------------------------------------------- endpoints
@pytest.fixture()
def hsc():
    return HybridSecurityCenter()


@pytest.fixture()
def client(hsc):
    return dashboard_app_module.create_dashboard_app(hsc, run=False).test_client()


class TestStatusAndStatsApi:
    def test_status_reports_idle_orchestrator(self, client):
        data = client.get("/api/status").get_json()
        assert data["mode"] in {"live", "idle", "replay"}
        assert data["firewall_enabled"] is False
        assert data["auth_required"] is False
        assert isinstance(data["server_time"], float)
        assert data["packets_processed"] == 0

    def test_status_reflects_replay_configuration(self, tmp_path):
        pcap = tmp_path / "demo.pcap"
        pcap.write_bytes(b"")
        hsc = HybridSecurityCenter(pcap_path=str(pcap), pcap_replay=True, protected_folder=str(tmp_path / "prot"))
        status = hsc.get_status()
        assert status["mode"] == "replay" and status["pcap"] == "demo.pcap"
        assert status["protected_folder"] == "prot"

    def test_firewall_flag_follows_environment(self, client, monkeypatch):
        monkeypatch.setenv("HSC_ENABLE_FIREWALL", "1")
        assert client.get("/api/status").get_json()["firewall_enabled"] is True

    def test_stats_returns_score_level_and_aggregates(self, client, hsc):
        hsc.inject_alert({"type": "DDOS", "severity": "CRITICAL", "src_ip": "8.8.4.4"})
        data = client.get("/api/stats").get_json()
        assert data["total"] == 1 and data["score"] == 25 and data["level"] == "SAFE"
        assert data["top_sources"][0]["ip"] == "8.8.4.4"
        assert sum(data["timeline"]["series"]["CRITICAL"]) == 1

    def test_stats_score_decays_without_new_alerts(self, client, hsc):
        hsc.inject_alert({"type": "DDOS", "severity": "CRITICAL"})
        hsc.alerts[0]["_risk_observed_at"] -= 16 * 60      # older than the 15-minute window
        assert client.get("/api/stats").get_json()["score"] == 0

    def test_token_protects_new_endpoints(self, hsc, monkeypatch):
        monkeypatch.setenv("HSC_API_TOKEN", "s3cret")
        c = dashboard_app_module.create_dashboard_app(hsc, run=False).test_client()
        for path in ("/api/status", "/api/stats"):
            assert c.get(path).status_code == 401
            assert c.get(path, headers={"X-HSC-Token": "s3cret"}).status_code == 200


class TestAlertIds:
    def test_ids_are_unique_and_increasing(self, hsc):
        for _ in range(3):
            hsc.inject_alert({"type": "X", "severity": "LOW"})
        ids = [a["id"] for a in hsc.alerts]
        assert ids == sorted(set(ids)) and ids[0] == 1

    def test_host_alerts_are_labelled_guardian(self, hsc):
        hsc.emit_alert({"type": "RANSOMWARE", "severity": "CRITICAL"})
        hsc.emit_alert({"type": "PORT_SCAN", "severity": "LOW", "source": "NIDS"})
        assert hsc.alerts[0]["source"] == "GUARDIAN" and hsc.alerts[1]["source"] == "NIDS"


class TestIndexPage:
    def test_page_ships_local_vendor_scripts_only(self, client):
        body = client.get("/").data.decode()
        assert "vendor/socket.io.min.js" in body and "vendor/chart.umd.js" in body
        assert "http://" not in body and "https://" not in body
        for path in ("/static/vendor/socket.io.min.js", "/static/vendor/chart.umd.js"):
            assert client.get(path).status_code == 200


# ---------------------------------------------------------------- guardian
def _ev(src, dest=None):
    return SimpleNamespace(src_path=src, dest_path=dest, is_directory=False, is_symlink=False)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    protected = tmp_path / "protected"
    protected.mkdir()
    monkeypatch.setattr(re_module, "BACKUP_ROOT", str(tmp_path / "backups"))
    alerts = []
    for i in range(8):
        (protected / f"d{i}.txt").write_text("data")
    handler = monitor_module.GuardianEventHandler(alerts.append, str(protected))
    return SimpleNamespace(protected=protected, alerts=alerts, handler=handler)


class TestGuardianRenames:
    def test_rename_to_ransom_extension_alerts_and_restores_original(self, env):
        src, dest = env.protected / "d0.txt", env.protected / "d0.txt.locked"
        os.rename(src, dest)
        env.handler.on_moved(_ev(str(src), str(dest)))
        alerts = [a for a in env.alerts if a["type"] == "RANSOMWARE"]
        assert len(alerts) == 1 and alerts[0]["reason"] == "suspicious_extension"
        assert src.read_text() == "data"           # original recovered from the first-known-good backup

    def test_bulk_innocent_renames_trip_the_rapid_change_heuristic(self, env):
        for i in range(6):
            src, dest = env.protected / f"d{i}.txt", env.protected / f"d{i}.bak"
            os.rename(src, dest)
            env.handler.on_moved(_ev(str(src), str(dest)))
        assert any(a["reason"] == "rapid_file_changes" for a in env.alerts if a["type"] == "RANSOMWARE")

    def test_single_innocent_rename_is_quiet(self, env):
        src, dest = env.protected / "d1.txt", env.protected / "renamed.txt"
        os.rename(src, dest)
        env.handler.on_moved(_ev(str(src), str(dest)))
        assert env.alerts == []

    def test_renaming_the_honeytoken_alerts(self, env):
        token = env.protected / "passwords_honeytoken.txt"
        assert token.exists()
        dest = env.protected / "stolen.txt"
        os.rename(token, dest)
        env.handler.on_moved(_ev(str(token), str(dest)))
        assert any(a["type"] == "INFOSTEALER" for a in env.alerts)

    def test_directory_moves_are_ignored(self, env):
        env.handler.on_moved(SimpleNamespace(src_path="a", dest_path="b.locked", is_directory=True))
        assert env.alerts == []


class TestHoneytokenOpen:
    def test_opening_the_honeytoken_alerts_once_per_burst(self, env):
        token = str(env.protected / "passwords_honeytoken.txt")
        for _ in range(4):                       # one read can emit several open events
            env.handler.on_opened(_ev(token))
        assert [a["type"] for a in env.alerts].count("INFOSTEALER") == 1

    def test_opening_normal_files_is_ignored(self, env):
        env.handler.on_opened(_ev(str(env.protected / "d2.txt")))
        assert env.alerts == []
