"""
Risk Score Calculator
=====================
Computes a 0–100 risk score from alerts observed in the recent activity window.
"""

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}


class RiskCalculator:
    def __init__(self, window_seconds=15 * 60):
        self.window_seconds = window_seconds

    def calculate(self, alerts: list, now=None) -> int:
        """Score alerts seen in the last 15 minutes.

        Alerts without an internal observation time are retained for backwards
        compatibility with callers that supply plain alert dictionaries.
        """
        if now is None:
            import time
            now = time.time()
        score = 0
        for a in alerts:
            observed_at = a.get("_risk_observed_at")
            if observed_at is not None and now - observed_at > self.window_seconds:
                continue
            sev = a.get("severity", "LOW").upper()
            score += SEVERITY_WEIGHTS.get(sev, 3)
        return min(score, 100)

    def get_level(self, score: int) -> str:
        if score <= 30:
            return "SAFE"
        elif score <= 60:
            return "CAUTION"
        elif score <= 85:
            return "DANGER"
        return "CRITICAL"

    def get_color(self, score: int) -> str:
        if score <= 30:
            return "#4dff88"   # green
        elif score <= 60:
            return "#ffb300"   # yellow
        elif score <= 85:
            return "#ff8800"   # orange
        return "#ff4d4d"       # red
