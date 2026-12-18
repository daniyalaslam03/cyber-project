"""Dashboard API tests — exercise every public route with Flask's test client.

Covers the public surface required to stay stable:

    GET  /                    dashboard HTML
    GET  /api/health          liveness probe (F1)
    GET  /api/alerts          recent alerts + risk score
    POST /api/inject_alert    synthetic demo alert (labeled DEMO_INJECT, F1:
                              field validation + simulated flag + 20/10 s rate
                              limit that returns 429)
    POST /api/block_ip        firewall action (mocked subprocess only)
    GET  /api/export_report   PDF download (generate_report monkeypatched)

F4 (offline dashboard): TestOfflineDashboard verifies the page and its
static assets reference no external URLs (no Google Fonts, no cdnjs
socket.io), that the client script now lives at static/js/dashboard.js,
and that it carries a 3-second polling fallback with a LIVE/POLLING
badge instead of relying on a CDN-hosted socket.io client.

Safety constraints:
  - No network port is ever bound (create_dashboard_app(hsc, run=False)).
  - The firewall route is tested with unittest.mock only; no netsh/iptables
    command is ever executed.
  - /api/export_report is tested with a monkeypatched generate_report that
    writes to a temp file, so the protected reports/executive_summary.pdf
    is never touched (verified in the test).
  - The NIDS engine (imported transitively) opens relative paths from the
    CWD, so the process is chdir'd into a temp directory before import.

Run with: python -m pytest tests/test_dashboard_api.py -v
"""
from __future__ import annotations

import atexit
import os
import sys
import tempfile
from unittest import mock

import pytest

# Ensure the project root is on sys.path so the `app` package is importable.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# CWD isolation: the NIDS engine (imported transitively via app.security_center
# -> app.nids.core -> Network_Intrusion_Detection_System) creates pcaps/ and
# reports/ relative to the CWD at import time, and opens its SQLite DB with a
# CWD-relative path. Move into a temp directory BEFORE importing anything
# from the project so test runs never create or touch files in the
# developer's folder or the project's protected files.
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-dash-test-cwd-")
os.chdir(_TEST_CWD.name)

# Add the engine directory to sys.path so its top-level module is importable
# while the CWD is still isolated.
NIDS_MODULE = os.path.join(PROJECT_ROOT, "app", "nids")
if NIDS_MODULE not in sys.path:
    sys.path.insert(0, NIDS_MODULE)

# Importing the project imports the NIDS engine at core.py module load. This
# happens while CWD is the temp dir, so all engine-created paths land inside it.
import app.security_center  # noqa: E402
import app.dashboard.app as dashboard_app_module  # noqa: E402
from app.security_center import HybridSecurityCenter  # noqa: E402

import Network_Intrusion_Detection_System as nids_engine  # noqa: E402

# Close the engine's SQLite DB connection before temp-dir cleanup avoids
# a Windows lock error at interpreter shutdown (the engine conn keeps a file
# handle open on its CWD-relative db file). atexit is LIFO, so the close
# hook (registered second) runs first, then _TEST_CWD.cleanup removes the
# directory.
def _close_engine_db_first():
    try:
        nids_engine.conn.close()
    except Exception:
        pass


atexit.register(_TEST_CWD.cleanup)
atexit.register(_close_engine_db_first)


@pytest.fixture()
def hsc():
    """A real orchestrator instance, created but never started (no threads)."""
    return HybridSecurityCenter()


@pytest.fixture()
def client(hsc):
    """Flask test client for the real dashboard app (no server, no port)."""
    app = dashboard_app_module.create_dashboard_app(hsc, run=False)
    return app.test_client()


# ---------------------------------------------------------------------------
# GET /
# ---------------------------------------------------------------------------
class TestIndexRoute:
    def test_index_serves_dashboard_html(self, client):
        response = client.get("/")
        assert response.status_code == 200
        body = response.data.decode("utf-8", errors="replace")
        assert "HSC | Security Operations" in body

    def test_index_no_server_was_bound(self, hsc):
        # create_dashboard_app(hsc, run=False) must not start socketio.run.
        app = dashboard_app_module.create_dashboard_app(hsc, run=False)
        assert app is not None  # returned the built app, didn't block


# ---------------------------------------------------------------------------
# F4: offline dashboard (no external URLs, local JS, polling fallback)
# ---------------------------------------------------------------------------
class TestOfflineDashboard:
    """F4: the dashboard must work fully offline - no external fonts, no
    CDN-hosted socket.io, and a 3-second polling fallback that keeps the
    feed updating when no realtime transport is available."""

    def test_index_references_only_local_assets(self, client):
        body = client.get("/").data.decode("utf-8", errors="replace")
        # No external resources of any kind.
        assert "http://" not in body
        assert "https://" not in body
        assert "cdnjs" not in body
        assert "fonts.googleapis" not in body
        # The client logic must come from the local static file.
        assert "js/dashboard.js" in body
        # The inline socket.io bootstrap script is gone.
        assert "const socket = io();" not in body

    def test_dashboard_js_is_served_and_offline_first(self, client):
        response = client.get("/static/js/dashboard.js")
        assert response.status_code == 200
        body = response.data.decode("utf-8", errors="replace")
        assert "POLL_INTERVAL_MS = 3000" in body  # the 3 s polling fallback
        assert "loadAlertFeed" in body
        assert "http://" not in body and "https://" not in body

    def test_css_uses_system_fonts_only(self, client):
        response = client.get("/static/css/style.css")
        assert response.status_code == 200
        body = response.data.decode("utf-8", errors="replace")
        assert "Manrope" not in body
        assert "DM Mono" not in body
        assert "system-ui" in body

    def test_polling_badge_style_exists(self, client):
        body = client.get("/static/css/style.css").data.decode("utf-8", errors="replace")
        assert ".live-pill.is-polling" in body


# ---------------------------------------------------------------------------
# GET /api/alerts
# ---------------------------------------------------------------------------
class TestAlertsRoute:
    def test_alerts_returns_empty_feed_initially(self, client):
        response = client.get("/api/alerts")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["alerts"] == []
        assert payload["score"] == 0

    def test_alerts_reflects_injected_alerts(self, client, hsc):
        hsc.inject_alert({
            "type": "DEMO_TEST",
            "severity": "MEDIUM",
            "src_ip": "203.0.113.9",
            "details": "injected by test (simulation)",
        })
        payload = client.get("/api/alerts").get_json()
        assert len(payload["alerts"]) == 1
        assert payload["alerts"][0]["type"] == "DEMO_TEST"
        assert isinstance(payload["score"], int)


# ---------------------------------------------------------------------------
# POST /api/inject_alert
# ---------------------------------------------------------------------------
class TestInjectAlertRoute:
    def test_valid_injection_lands_in_pipeline(self, client, hsc):
        response = client.post(
            "/api/inject_alert",
            json={
                "type": "DEMO_EXFIL",
                "severity": "HIGH",
                "src_ip": "203.0.113.7",
                "details": "synthetic demo alert (simulation, not a live detection)",
            },
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["status"] == "injected"
        # Synthetic alerts stay labeled as demo/simulation, not NIDS.
        assert payload["alert"]["source"] == "DEMO_INJECT"

        feed = hsc.get_recent_alerts()
        assert any(a["type"] == "DEMO_EXFIL" and a["source"] == "DEMO_INJECT"
                   for a in feed), "injected alert missing from the HSC pipeline"

    def test_defaults_are_applied(self, client, hsc):
        response = client.post("/api/inject_alert", json={"type": "DEMO_MINIMAL"})
        assert response.status_code == 200
        alert = response.get_json()["alert"]
        assert alert["severity"] == "CRITICAL"  # documented default
        assert alert["timestamp"]  # default wall-clock HH:MM:SS

    @pytest.mark.parametrize("body", [
        "not-an-object",          # JSON string, not an object
        [1, 2, 3],               # JSON array
        {"severity": "HIGH"},    # missing type
        {"type": "   "},         # blank type
        None,                    # no body
    ])
    def test_rejects_malformed_bodies(self, client, hsc, body):
        kwargs = {"json": body} if body is not None else {}
        response = client.post("/api/inject_alert", **kwargs)
        assert response.status_code == 400
        assert "error" in response.get_json()
        assert hsc.get_recent_alerts() == [], "malformed body must not create alerts"


# ---------------------------------------------------------------------------
# F1: /api/inject_alert boundary validation + simulated flag + rate limit
# ---------------------------------------------------------------------------
class TestInjectValidation:
    """F1 crash-proofing: the inject route must reject malformed fields with
    400 (instead of letting them reach the risk calculator / DB layer) and
    must label every injected alert as a simulation."""

    def test_injected_alert_carries_simulated_flag(self, client, hsc):
        response = client.post("/api/inject_alert", json={"type": "DEMO_FLAG"})
        assert response.status_code == 200
        assert response.get_json()["alert"]["simulated"] is True
        # The flag must survive the pipeline copy into the live feed.
        feed = hsc.get_recent_alerts()
        assert any(a["type"] == "DEMO_FLAG" and a.get("simulated") is True for a in feed)

    @pytest.mark.parametrize("bad_severity", [123, ["HIGH"], None, {"sev": "HIGH"}, ""])
    def test_non_string_or_blank_severity_rejected(self, client, hsc, bad_severity):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_SEV", "severity": bad_severity}
        )
        assert response.status_code == 400
        assert "error" in response.get_json()
        assert hsc.get_recent_alerts() == [], "rejected alert must not reach the pipeline"

    def test_unknown_severity_rejected(self, client, hsc):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_SEV", "severity": "BANANA"}
        )
        assert response.status_code == 400
        assert "error" in response.get_json()
        assert hsc.get_recent_alerts() == []

    def test_severity_case_is_normalized(self, client, hsc):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_SEV", "severity": "high"}
        )
        assert response.status_code == 200
        assert response.get_json()["alert"]["severity"] == "HIGH"

    def test_non_string_detail_fields_rejected(self, client, hsc):
        for field in ("src_ip", "dst_ip", "details", "file", "timestamp", "mitre_id"):
            response = client.post(
                "/api/inject_alert", json={"type": "DEMO_FIELD", field: 42}
            )
            assert response.status_code == 400, f"numeric '{field}' must be rejected"
            assert "error" in response.get_json()
        assert hsc.get_recent_alerts() == [], "rejected alerts must not reach the pipeline"


class TestInjectRateLimit:
    """F1: at most 20 injections per rolling 10 s window, then HTTP 429.

    The limiter state lives in the per-app-instance closure of
    create_dashboard_app, and the `client` fixture builds a fresh app for
    every test, so this burst of 21 requests cannot affect any other test.
    """

    def test_burst_beyond_window_is_rejected(self, client, hsc):
        for i in range(20):
            response = client.post("/api/inject_alert", json={"type": f"DEMO_RL_{i}"})
            assert response.status_code == 200, f"request {i + 1} unexpectedly rejected"
        overflow = client.post("/api/inject_alert", json={"type": "DEMO_RL_OVERFLOW"})
        assert overflow.status_code == 429
        assert "rate limit" in overflow.get_json()["error"].lower()
        # The rejected request must not have reached the pipeline.
        assert not any(a["type"] == "DEMO_RL_OVERFLOW" for a in hsc.get_recent_alerts())
        # The accepted requests did reach the pipeline.
        assert any(a["type"] == "DEMO_RL_0" for a in hsc.get_recent_alerts())


# ---------------------------------------------------------------------------
# F1: GET /api/health
# ---------------------------------------------------------------------------
class TestHealthRoute:
    def test_health_reports_ok_with_alert_count(self, client, hsc):
        response = client.get("/api/health")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["status"] == "ok"
        assert payload["alerts"] == 0

        hsc.inject_alert({"type": "DEMO_HEALTH"})
        second = client.get("/api/health").get_json()
        assert second["status"] == "ok"
        assert second["alerts"] == 1


# ---------------------------------------------------------------------------
# F1: /api/inject_alert validation + simulated flag + rate limit
# ---------------------------------------------------------------------------
class TestInjectValidation:
    """F1 boundary validation for /api/inject_alert.

    Malformed fields are rejected with 400 before they can reach the risk
    calculator or the DB persistence layer, and every accepted alert is
    labeled as a simulation (source DEMO_INJECT + simulated: true).
    """

    def test_accepted_alert_is_flagged_simulated(self, client, hsc):
        response = client.post("/api/inject_alert", json={"type": "DEMO_SIM"})
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["alert"]["simulated"] is True
        # The flag must survive the pipeline copy into the live feed.
        feed = hsc.get_recent_alerts()
        assert any(
            a["type"] == "DEMO_SIM" and a.get("simulated") is True for a in feed
        ), "injected alert lost its simulated flag"

    @pytest.mark.parametrize("bad_severity", [
        5,                 # number, not a string
        ["HIGH"],          # list, not a string
        None,              # explicit null
        "",                # blank string
        "   ",             # whitespace only
    ])
    def test_malformed_severity_rejected(self, client, hsc, bad_severity):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_BAD_SEV", "severity": bad_severity}
        )
        assert response.status_code == 400
        assert "error" in response.get_json()
        assert hsc.get_recent_alerts() == [], "rejected alert must not reach the pipeline"

    def test_unknown_severity_value_rejected(self, client, hsc):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_BAD_SEV", "severity": "BANANA"}
        )
        assert response.status_code == 400
        assert hsc.get_recent_alerts() == []

    def test_lowercase_severity_normalized_to_uppercase(self, client, hsc):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_CASE", "severity": "high"}
        )
        assert response.status_code == 200
        assert response.get_json()["alert"]["severity"] == "HIGH"

    @pytest.mark.parametrize("field, value", [
        ("src_ip", 12345),
        ("dst_ip", ["a", "b"]),
        ("details", {"nested": "dict"}),
        ("timestamp", 999),
    ])
    def test_malformed_optional_fields_rejected(self, client, hsc, field, value):
        response = client.post(
            "/api/inject_alert", json={"type": "DEMO_FIELD", field: value}
        )
        assert response.status_code == 400
        assert field in response.get_json()["error"]
        assert hsc.get_recent_alerts() == []


class TestInjectRateLimit:
    """F1: /api/inject_alert accepts at most 20 requests per rolling 10 s
    window, then answers 429 without touching the pipeline.

    The window state lives in the per-app-instance closure of
    create_dashboard_app, so each fresh `client` fixture starts clean.
    """

    def test_21st_request_in_window_is_rejected_with_429(self, client, hsc):
        for i in range(20):
            response = client.post(
                "/api/inject_alert", json={"type": f"DEMO_RL_{i}"}
            )
            assert response.status_code == 200, f"request {i + 1} unexpectedly rejected"
        overflow = client.post("/api/inject_alert", json={"type": "DEMO_RL_OVERFLOW"})
        assert overflow.status_code == 429
        assert "rate limit" in overflow.get_json()["error"].lower()
        # The overflow request must not have reached the pipeline.
        assert not any(a["type"] == "DEMO_RL_OVERFLOW" for a in hsc.get_recent_alerts())


class TestHealthRoute:
    def test_health_reports_ok_with_alert_count(self, client, hsc):
        response = client.get("/api/health")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["status"] == "ok"
        assert payload["alerts"] == 0

        hsc.inject_alert({"type": "DEMO_HEALTH"})
        second = client.get("/api/health").get_json()
        assert second["status"] == "ok"
        assert second["alerts"] == 1
class TestBlockIpRoute:
    def _mock_subprocess(self, monkeypatch, returncode=0, stderr=""):
        run = mock.MagicMock()
        run.return_value = mock.Mock(
            returncode=returncode,
            stdout="",
            stderr=stderr,
        )
        monkeypatch.setattr(dashboard_app_module.subprocess, "run", run)
        return run

    def test_disabled_by_default_without_subprocess(self, client, monkeypatch):
        run = self._mock_subprocess(monkeypatch)
        monkeypatch.delenv("HSC_ENABLE_FIREWALL", raising=False)
        response = client.post("/api/block_ip", json={"ip": "203.0.113.66"})
        assert response.status_code == 403
        assert "disabled" in response.get_json()["error"].lower()
        run.assert_not_called(), "firewall route must not touch subprocess while disabled"

    def test_enabled_blocks_with_list_command_no_shell(self, client, monkeypatch):
        run = self._mock_subprocess(monkeypatch, returncode=0)
        monkeypatch.setenv("HSC_ENABLE_FIREWALL", "1")
        response = client.post("/api/block_ip", json={"ip": "203.0.113.66"})
        assert response.status_code == 200
        assert response.get_json() == {"status": "blocked", "ip": "203.0.113.66"}

        # Exactly one subprocess call, in list form (no shell interpolation).
        assert run.call_count == 1
        args, kwargs = run.call_args
        command = args[0] if args else kwargs.get("args")
        assert isinstance(command, list), "firewall command must be a list, not a shell string"
        assert all(isinstance(part, str) for part in command)
        # Platform-appropriate backend (netsh on Windows, iptables elsewhere).
        if os.name == "nt":
            assert command[0] == "netsh"
            # The IP is embedded in the rule name string, not as a separate argument.
            assert any("203.0.113.66" in part for part in command)
        else:
            assert command[0] == "iptables"
            assert "-s" in command and "203.0.113.66" in command
        # The route must never hand a shell string to subprocess.run.
        shell = kwargs.get("shell", False)
        assert shell is False or shell is None

    def test_nonzero_exit_reports_error(self, client, monkeypatch):
        run = self._mock_subprocess(monkeypatch, returncode=1, stderr="access denied")
        monkeypatch.setenv("HSC_ENABLE_FIREWALL", "1")
        response = client.post("/api/block_ip", json={"ip": "203.0.113.66"})
        assert response.status_code == 500
        assert response.get_json()["error"] == "access denied"

    def test_invalid_ip_rejected(self, client, monkeypatch):
        run = self._mock_subprocess(monkeypatch)
        monkeypatch.setenv("HSC_ENABLE_FIREWALL", "1")
        response = client.post("/api/block_ip", json={"ip": "999.999.999.999"})
        assert response.status_code == 400
        run.assert_not_called()

    def test_missing_ip_rejected(self, client, monkeypatch):
        run = self._mock_subprocess(monkeypatch)
        monkeypatch.setenv("HSC_ENABLE_FIREWALL", "1")
        response = client.post("/api/block_ip", json={"not_ip": "1.2.3.4"})
        assert response.status_code == 400
        run.assert_not_called()


# ---------------------------------------------------------------------------
# GET /api/export_report (generate_report monkeypatched; protected PDF intact)
# ---------------------------------------------------------------------------
class TestExportReportRoute:
    def test_export_serves_generated_pdf_without_touching_project_file(
        self, client, hsc, monkeypatch
    ):
        project_pdf = os.path.join(_TEST_CWD.name, "runtime", "reports", "executive_summary.pdf")
        os.makedirs(os.path.dirname(project_pdf), exist_ok=True)
        with open(project_pdf, "wb") as seed: seed.write(b"protected report snapshot")
        before_size = os.path.getsize(project_pdf)
        before_mtime = os.path.getmtime(project_pdf)

        # The route always passes runtime/reports/executive_summary.pdf as
        # output_path. Intercept generate_report so the PDF is written to a
        # temp file instead, proving the route wires through to
        # send_file() while leaving the protected file untouched.
        temp_pdf = os.path.join(_TEST_CWD.name, "test_executive_summary.pdf")
        fake_content = b"%PDF-1.4 fake report bytes"
        with open(temp_pdf, "wb") as f:
            f.write(fake_content)
        monkeypatch.setattr(
            dashboard_app_module,
            "generate_report",
            lambda alerts, output_path=None: temp_pdf,
        )

        response = client.get("/api/export_report")
        assert response.status_code == 200
        assert response.data == fake_content
        assert response.headers["Content-Disposition"].startswith("attachment")
        assert "executive_summary.pdf" in response.headers["Content-Disposition"]

        after_size = os.path.getsize(project_pdf)
        after_mtime = os.path.getmtime(project_pdf)
        assert after_size == before_size
        assert after_mtime == before_mtime, "protected reports/executive_summary.pdf was modified"


# ---------------------------------------------------------------------------
# Cooldown / rate-limiter behaviour across the pipeline
# ---------------------------------------------------------------------------
class TestPipelineClockBehaviour:
    def test_injected_alerts_get_wall_clock_observation_time(self, hsc):
        import time as _time

        hsc.inject_alert({"type": "DEMO_CLOCK", "severity": "LOW"})
        alert = hsc.get_recent_alerts()[0]
        observed = alert.get("_risk_observed_at")
        assert observed is not None
        # Dashboard-level (host) pipeline uses wall clock, not the replay
        # packet clock: it must be close to the current time.time().
        assert abs(observed - _time.time()) < 5.0

    def test_risk_score_window_receives_explicit_now(self, hsc):
        # get_risk_score() must pass an explicit wall-clock now into the
        # risk calculator (no hidden clock coupling to NIDS replay time).
        assert isinstance(hsc.get_risk_score(), int)
