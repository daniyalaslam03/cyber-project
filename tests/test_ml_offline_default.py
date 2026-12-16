"""Task 6.4: online ML stays off by default; plumbing verified with a mock model.

What this file asserts (and nothing more):
  - ML_ONLINE_TRAINING_ENABLED is False under the default environment
    (HSC_ML_ONLINE_TRAINING unset), so the offline/evaluation pipeline never
    trains or uses an ML model.
  - With training disabled and no model, ml_predict() is a no-op returning a
    neutral 0.0 score and never trains.
  - With a *mocked* model and the feature gates monkeypatched, ml_predict()
    returns the model's decision score and check_ml_anomaly() emits / omits
    the ML_ANOMALY alert on that score.

This verifies wiring only. It does NOT claim ML detection is validated:
no trained model, no labelled data, no recall/precision claims.

Run with: python -m pytest tests/test_ml_offline_default.py -v
"""
from __future__ import annotations

import atexit
import os
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

# Ensure the project root is on sys.path so the NIDS package is importable.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

NIDS_MODULE = os.path.join(PROJECT_ROOT, "app", "nids")
if NIDS_MODULE not in sys.path:
    sys.path.insert(0, NIDS_MODULE)

# CWD isolation: the NIDS engine creates pcaps/ + reports/ and opens its
# SQLite DB relative to the CWD at import time.
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-ml-test-cwd-")
os.chdir(_TEST_CWD.name)
atexit.register(_TEST_CWD.cleanup)

import Network_Intrusion_Detection_System as nids_engine  # noqa: E402
from scapy.all import IP, TCP  # noqa: E402

# The engine's SQLite connection keeps a handle open on its CWD-relative
# db file; close it before the temp dir is removed (atexit is LIFO: this
# hook is registered after the cleanup hook, so it runs first at exit).
def _close_engine_db_first():
    try:
        nids_engine.conn.close()
    except Exception:
        pass


atexit.register(_close_engine_db_first)


def test_online_training_disabled_by_default():
    # ML_ONLINE_TRAINING_ENABLED is read from HSC_ML_ONLINE_TRAINING at
    # module import time, defaulting to "0" (off). In a clean test process
    # the variable is unset, so the import-time value must be False: the
    # offline/evaluation pipeline never trains or uses a model by default.
    assert nids_engine.ML_ONLINE_TRAINING_ENABLED is False
    assert os.environ.get("HSC_ML_ONLINE_TRAINING") in (None, "0"), (
        "test environment must not force online training on"
    )


def test_ml_predict_noop_when_disabled_and_no_model(monkeypatch):
    monkeypatch.setattr(nids_engine, "ML_ONLINE_TRAINING_ENABLED", False)
    monkeypatch.setattr(nids_engine, "ml_model", None)
    buffer_before = len(nids_engine.ml_feature_buffer)

    score = nids_engine.ml_predict([0.0, 64, 1234, 80, 0, 0])

    assert score == 0.0
    assert nids_engine.ml_initialized is False
    assert len(nids_engine.ml_feature_buffer) == buffer_before, (
        "disabled ML must not buffer features"
    )


def test_ml_predict_returns_model_score_when_enabled(monkeypatch):
    fake_model = Mock()
    fake_model.decision_function.return_value = [-0.5]
    monkeypatch.setattr(nids_engine, "ML_ONLINE_TRAINING_ENABLED", True)
    monkeypatch.setattr(nids_engine, "ml_model", fake_model)
    # The engine gates the scoring path on SKLEARN_AVAILABLE; patch the gate
    # so the plumbing is exercised regardless of the local sklearn install.
    monkeypatch.setattr(nids_engine, "SKLEARN_AVAILABLE", True)

    score = nids_engine.ml_predict([0.0, 64, 1234, 80, 0, 0])

    assert score == -0.5
    fake_model.decision_function.assert_called_once()


def test_ml_anomaly_alert_fires_below_threshold(monkeypatch):
    fake_model = Mock()
    fake_model.decision_function.return_value = [-0.9]  # below -0.2 threshold
    monkeypatch.setattr(nids_engine, "ML_ONLINE_TRAINING_ENABLED", True)
    monkeypatch.setattr(nids_engine, "ml_model", fake_model)
    monkeypatch.setattr(nids_engine, "SKLEARN_AVAILABLE", True)

    alerts = []
    app = SimpleNamespace(generate_alert=Mock())

    pkt = IP(src="10.0.0.9", dst="10.0.0.1") / TCP(sport=55555, dport=80)
    nids_engine.check_ml_anomaly(pkt, "10.0.0.9", "10.0.0.1", app)

    app.generate_alert.assert_called_once()
    args = app.generate_alert.call_args[0]
    # (src, dst, proto, sport, dport, attack_type, severity, details)
    assert args[5] == "ML_ANOMALY"
    assert args[6] == "HIGH"
    assert "ML anomaly" in args[7]


def test_ml_anomaly_no_alert_above_threshold(monkeypatch):
    fake_model = Mock()
    fake_model.decision_function.return_value = [0.5]  # above -0.2 threshold
    monkeypatch.setattr(nids_engine, "ML_ONLINE_TRAINING_ENABLED", True)
    monkeypatch.setattr(nids_engine, "ml_model", fake_model)
    monkeypatch.setattr(nids_engine, "SKLEARN_AVAILABLE", True)

    alerts = []
    app = SimpleNamespace(generate_alert=Mock())

    pkt = IP(src="10.0.0.9", dst="10.0.0.1") / TCP(sport=55555, dport=80)
    nids_engine.check_ml_anomaly(pkt, "10.0.0.9", "10.0.0.1", app)

    app.generate_alert.assert_not_called()


def test_ml_anomaly_noop_when_sklearn_gate_closed(monkeypatch):
    # When the SKLEARN_AVAILABLE gate is closed, check_ml_anomaly must
    # return without emitting anything, even if a model object exists.
    fake_model = Mock()
    monkeypatch.setattr(nids_engine, "ml_model", fake_model)
    monkeypatch.setattr(nids_engine, "SKLEARN_AVAILABLE", False)

    app = SimpleNamespace(generate_alert=Mock())
    pkt = IP(src="10.0.0.9", dst="10.0.0.1") / TCP(sport=1, dport=2)
    nids_engine.check_ml_anomaly(pkt, "10.0.0.9", "10.0.0.1", app)

    app.generate_alert.assert_not_called()
    fake_model.decision_function.assert_not_called()
