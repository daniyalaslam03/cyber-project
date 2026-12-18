"""
Risk Score Calculator
====================
Computes a 0-100 risk score from alerts observed in the recent activity
window.

F7 incident grouping: instead of adding the full weight of every alert,
alerts are grouped by incident key (type, src_ip, dst_ip, proto). The
FIRST alert of an incident contributes its full severity weight; each
repeat of the same incident contributes REPEAT_WEIGHT_FACTOR (20%) of
that first weight. At most INCIDENT_REPEAT_COUNT repeats are counted,
so one noisy flood cannot keep pushing the score toward the cap.

Backwards compatibility: alerts without an internal observation time
(_risk_observed_at) are still counted - they simply cannot be windowed.
"""

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

# F7: repeat alerts of a known incident are discounted and capped.
REPEAT_WEIGHT_FACTOR = 0.2   # a repeat is worth 20% of a fresh alert
INCIDENT_REPEAT_CAP = 10     # count at most 10 repeats per incident


def incident_key(alert: dict) -> tuple:
    """Grouping key for an incident: same attack type on the same flow.

    All values are coerced to strings so a malformed alert (None/number
    fields from injected JSON) can never crash the score.
    """
    return (
        str(alert.get("type", "")).upper(),
        str(alert.get("src_ip", "")),
        str(alert.get("dst_ip", "")),
        str(alert.get("proto", "")).upper(),
    )


class RiskCalculator:
    def __init__(self, window_seconds=15 * 60):
        self.window_seconds = window_seconds

    def _severity_weight(self, alert: dict) -> int:
        # F1 crash-proofing: severity may be any JSON value (numbers, None,
        # objects from injected alerts). A non-string would crash .upper()
        # and take down the /api/alerts response. Coerce instead: unknown
        # values fall through to the LOW weight of 3 below.
        sev = alert.get("severity", "LOW")
        if not isinstance(sev, str):
            sev = "LOW" if sev is None else str(sev)
        return SEVERITY_WEIGHTS.get(sev.upper(), 3)

    def calculate(self, alerts: list, now=None) -> int:
        """Score alerts seen in the last 15 minutes (F7 incident scoring).

        For every incident the contribution is:
            weight + min(repeats, INCIDENT_REPEAT_CAP) * REPEAT_WEIGHT_FACTOR * weight
        where ``weight`` is the severity weight of the incident's FIRST
        alert (later repeats use the first alert's severity, not their own).
        """
        if now is None:
            import time
            now = time.time()

        incidents: dict = {}
        for a in alerts:
            observed_at = a.get("_risk_observed_at")
            if observed_at is not None and now - observed_at > self.window_seconds:
                continue
            key = incident_key(a)
            if key not in incidents:
                # First alert of this incident: record its severity weight.
                incidents[key] = (self._severity_weight(a), 0)
            else:
                base, repeats = incidents[key]
                # Repeat: add one discounted repeat, but never past the cap.
                incidents[key] = (base, min(repeats + 1, INCIDENT_REPEAT_CAP))

        score = sum(
            base + repeats * REPEAT_WEIGHT_FACTOR * base
            for base, repeats in incidents.values()
        )
        return int(min(score, 100))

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
