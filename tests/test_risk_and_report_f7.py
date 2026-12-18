"""F7: incident-grouped risk scoring + PDF report hardening tests.

What this file asserts (and nothing more):
  - RiskCalculator groups alerts by (type, src_ip, dst_ip, proto): the first
    alert of an incident gets its full severity weight, each repeat gets
    20%, and repeats are capped (10 per incident).
  - The 15-minute observation window still excludes stale alerts.
  - Malformed alerts (unknown severity, missing fields) never crash.
  - generate_report() writes a valid PDF (%PDF header) to the path it is
    given (a temp file here), so the protected reports/executive_summary.pdf
    is never written by tests.

Run with: python -m pytest tests/test_risk_and_report_f7.py -v
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.utils.risk_calculator import RiskCalculator
from app.utils.report_gen import generate_report


def make_alerts(count, severity="CRITICAL", **fields):
    base = {"type": "DDOS", "src_ip": "10.0.0.1", "dst_ip": "192.168.0.1",
            "proto": "UDP", "severity": severity}
    base.update(fields)
    return [dict(base) for _ in range(count)]


class TestIncidentGrouping:
    def test_first_alert_full_weight(self):
        calc = RiskCalculator()
        assert calc.calculate(make_alerts(1, "CRITICAL")) == 25
        assert calc.calculate(make_alerts(1, "HIGH")) == 15
        assert calc.calculate(make_alerts(1, "MEDIUM")) == 8
        assert calc.calculate(make_alerts(1, "LOW")) == 3

    def test_repeats_get_20_percent(self):
        calc = RiskCalculator()
        # 1 fresh CRITICAL (25) + 3 repeats (3 x 20% x 25 = 15) = 40
        assert calc.calculate(make_alerts(4, "CRITICAL")) == 40

    def test_repeats_are_capped_per_incident(self):
        calc = RiskCalculator()
        # 1 fresh CRITICAL (25) + capped 10 repeats (10 x 5 = 50) = 75,
        # no matter how many repeats follow.
        assert calc.calculate(make_alerts(50, "CRITICAL")) == 75

    def test_multiple_incidents_are_scored_separately(self):
        calc = RiskCalculator()
        alerts = make_alerts(1, "CRITICAL") + make_alerts(1, "HIGH", type="SYN_FLOOD", proto="TCP")
        # Two distinct incidents: 25 + 15 = 40
        assert calc.calculate(alerts) == 40

    def test_incident_uses_first_alert_severity(self):
        calc = RiskCalculator()
        # First alert MEDIUM (8); later CRITICAL repeats use the first
        # alert's severity: 8 + 1 x 0.2 x 8 = 9.6 -> 9 after int().
        alerts = make_alerts(1, "MEDIUM") + make_alerts(1, "CRITICAL")
        assert calc.calculate(alerts) == 9

    def test_empty_list_scores_zero(self):
        assert RiskCalculator().calculate([]) == 0

    def test_score_capped_at_100(self):
        calc = RiskCalculator()
        # Six distinct CRITICAL incidents: 6 x 25 = 150 -> capped at 100
        alerts = []
        for i in range(6):
            alerts += make_alerts(1, "CRITICAL", src_ip=f"10.0.0.{i}")
        assert calc.calculate(alerts) == 100

    def test_observation_window_still_applies(self):
        import time
        calc = RiskCalculator()
        now = time.time()
        stale = make_alerts(1, "CRITICAL")
        stale[0]["_risk_observed_at"] = now - 20 * 60  # older than 15 min
        fresh = make_alerts(1, "CRITICAL")
        fresh[0]["_risk_observed_at"] = now
        assert calc.calculate(stale, now=now) == 0
        assert calc.calculate(stale + fresh, now=now) == 25

    def test_malformed_fields_do_not_crash(self):
        calc = RiskCalculator()
        alerts = [
            {"type": "DDOS", "severity": None},          # None severity -> LOW weight
            {"type": 42, "severity": 3},                 # non-string fields coerced
            {"type": "NEW_THING", "severity": "BOGUS"},  # unknown severity -> LOW weight
        ]
        score = calc.calculate(alerts)
        assert score == 3 + 3 + 3  # all fall to the LOW weight of 3


class TestPdfReportF7:
    def test_generate_report_writes_valid_pdf_to_temp_path(self):
        """The PDF must be written to the path we pass (a temp file) and
        carry a valid %PDF header; the protected reports/ file is never
        touched by this test."""
        with tempfile.TemporaryDirectory(prefix="hsc-f7-pdf-") as temp_dir:
            out = os.path.join(temp_dir, "report.pdf")
            alerts = [
                {"type": "DDOS", "severity": "CRITICAL", "timestamp": "10:00:00",
                 "source": "NIDS", "src_ip": "10.0.0.1"},
                {"type": "RANSOMWARE", "severity": "CRITICAL", "timestamp": "10:01:00",
                 "source": "GUARDIAN", "simulated": True},
            ]
            generate_report(alerts, out)

            assert os.path.isfile(out)
            with open(out, "rb") as f:
                header = f.read(4)
            assert header == b"%PDF", f"not a PDF: {header!r}"
            # The protected report must not exist in this temp dir either.
            protected = os.path.join(temp_dir, "executive_summary.pdf")
            assert not os.path.exists(protected)
