"""F9: optional API token protection tests.

What this file asserts (and nothing more):
  - With HSC_API_TOKEN unset (the default), every /api/* route stays open,
    so the demo and the existing test-suite behaviour are unchanged.
  - With HSC_API_TOKEN set, /api/* routes answer 401 without the token and
    200 with it, whether presented as the X-HSC-Token header or the
    ?token= query parameter (the query form covers the /api/export_report
    download link).
  - The index page (/) stays open even when a token is set - F9 protects
    the API, not the static UI shell.

Run with: python -m pytest tests/test_f9_api_token.py -v
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
from types import SimpleNamespace

import pytest

# Same import / CWD-isolation pattern as the other test files.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-f9-cwd-")
os.chdir(str(_TEST_CWD.name))

from app.dashboard.app import create_dashboard_app  # noqa: E402


def make_fake_hsc():
    """Just enough of the orchestrator for the dashboard routes."""
    return SimpleNamespace(
        get_recent_alerts=lambda limit=100: [],
        get_risk_score=lambda: 0,
        inject_alert=lambda alert: None,
        _alerts_lock=threading.RLock(),
        _alert_version=0,
    )


def build_app(monkeypatch, token=None):
    if token is None:
        monkeypatch.delenv("HSC_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("HSC_API_TOKEN", token)
    return create_dashboard_app(make_fake_hsc(), run=False)


class TestApiOpenByDefault:
    def test_no_token_env_means_open_access(self, monkeypatch):
        app = build_app(monkeypatch)
        client = app.test_client()
        assert client.get("/api/alerts").status_code == 200
        assert client.get("/api/health").status_code == 200


class TestApiProtectedWithToken:
    def test_missing_token_is_401(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        response = client.get("/api/alerts")
        assert response.status_code == 401
        assert "token" in response.get_json()["error"]

    def test_wrong_token_is_401(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        response = client.get("/api/alerts", headers={"X-HSC-Token": "nope"})
        assert response.status_code == 401

    def test_header_token_is_accepted(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        assert client.get("/api/alerts", headers={"X-HSC-Token": "sekret"}).status_code == 200

    def test_query_param_token_is_accepted(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        assert client.get("/api/health?token=sekret").status_code == 200

    def test_post_routes_are_protected_too(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        assert client.post("/api/inject_alert", json={"type": "DDOS"}).status_code == 401
        response = client.post(
            "/api/inject_alert", json={"type": "DDOS"}, headers={"X-HSC-Token": "sekret"}
        )
        assert response.status_code == 200
        assert client.post("/api/block_ip", json={"ip": "1.2.3.4"}).status_code == 401

    def test_index_stays_open_when_token_set(self, monkeypatch):
        app = build_app(monkeypatch, token="sekret")
        client = app.test_client()
        assert client.get("/").status_code == 200
