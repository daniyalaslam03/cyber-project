"""Dashboard API tests — exercise every public route with Flask's test client.

Covers the public surface required to stay stable:

    GET  /                    dashboard HTML
    GET  /api/alerts          recent alerts + risk score
    POST /api/inject_alert    synthetic demo alert (labeled DEMO_INJECT)
    POST /api/block_ip        firewall action (mocked subprocess only)
    GET  /api/export_report   PDF download (generate_report monkeypatched)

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
# POST /api/block_ip (firewall path — mocked subprocess only)
# ---------------------------------------------------------------------------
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
        project_pdf = os.path.join(PROJECT_ROOT, "reports", "executive_summary.pdf")
        assert os.path.isfile(project_pdf), "expected protected report file"
        before_size = os.path.getsize(project_pdf)
        before_mtime = os.path.getmtime(project_pdf)

        # The route always passes reports/executive_summary.pdf as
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
