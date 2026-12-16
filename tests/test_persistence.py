"""Task 6.2 smoke test: emit_alert() persists alerts into the NIDS SQLite DB.

Runs the real code path (HybridSecurityCenter.emit_alert -> save_alert_db)
against a temp DB. The NIDS engine opens nids_alerts_enhanced.db with a
CWD-relative path, so this process chdirs into a temp directory BEFORE
importing any project module. The project's own nids_alerts_enhanced.db is
never touched.

Run with: python -m pytest tests/test_persistence.py -v
"""
from __future__ import annotations

import atexit
import os
import sqlite3
import sys
import tempfile

import pytest

# Ensure the project root is on sys.path so the `app` package is importable.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# CWD isolation: the NIDS engine (imported transitively) creates pcaps/ and
# reports/ and opens its SQLite DB relative to the CWD at import time.
# Move into a temp directory first so no project file is created or touched.
_TEST_CWD = tempfile.TemporaryDirectory(prefix="hsc-persist-test-cwd-")
os.chdir(_TEST_CWD.name)
atexit.register(_TEST_CWD.cleanup)

import Network_Intrusion_Detection_System as nids_engine  # noqa: E402
from app.security_center import HybridSecurityCenter  # noqa: E402

# The engine's SQLite connection keeps a handle open on its CWD-relative
# db file; close it before the temp dir is removed (atexit is LIFO: this
# hook is registered after the cleanup hook, so it runs first at exit).
def _close_engine_db_first():
    try:
        nids_engine.conn.close()
    except Exception:
        pass


atexit.register(_close_engine_db_first)

MARKER_TYPE = "PERSISTENCE_SMOKE"  # unique marker to avoid rows from other tests


def _rows_for(marker: str):
    """Query the engine's own connection (the DB the engine actually writes to)."""
    return nids_engine.cur.execute(
        "SELECT attack_type, severity, src, dst, proto, sport, dport, details "
        "FROM alerts WHERE attack_type = ? ORDER BY id",
        (marker,),
    ).fetchall()


def test_emit_alert_persists_full_alert():
    hsc = HybridSecurityCenter()
    hsc.emit_alert({
        "source": "NIDS",
        "type": MARKER_TYPE,
        "severity": "HIGH",
        "src_ip": "203.0.113.55",
        "dst_ip": "10.0.0.1",
        "proto": "TCP",
        "sport": 55551,
        "dport": 443,
        "details": "persistence smoke (simulation)",
        "timestamp": "12:00:00",
    })

    rows = _rows_for(MARKER_TYPE)
    assert len(rows) >= 1
    row = rows[-1]
    assert row[0] == MARKER_TYPE
    assert row[1] == "HIGH"
    assert row[2] == "203.0.113.55"
    assert row[3] == "10.0.0.1"
    assert row[4] == "TCP"
    assert row[5] == 55551
    assert row[6] == 443
    assert row[7] == "persistence smoke (simulation)"


def test_emit_alert_persists_missing_ports_as_null():
    hsc = HybridSecurityCenter()
    hsc.emit_alert({
        "source": "DEMO_INJECT",
        "type": MARKER_TYPE,
        "severity": "MEDIUM",
        "src_ip": "localhost",
        "details": "no ports on this alert (simulation)",
    })

    rows = _rows_for(MARKER_TYPE)
    assert len(rows) >= 2
    row = rows[-1]
    assert row[5] is None  # sport NULL
    assert row[6] is None  # dport NULL
    assert row[1] == "MEDIUM"


def test_injected_alert_reaches_db_via_inject_api():
    hsc = HybridSecurityCenter()
    hsc.inject_alert({"type": MARKER_TYPE, "severity": "LOW"})
    assert len(_rows_for(MARKER_TYPE)) >= 1, "inject_alert() must persist via emit_alert"
