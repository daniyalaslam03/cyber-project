"""
Dashboard statistics
====================
Pure functions that turn the alert list into the aggregates the dashboard
charts need (timeline, per-type counts, top sources). Kept free of Flask
and of any global state so they are trivial to unit-test.

Alerts without an internal observation time (``_risk_observed_at``) are
still counted in the totals, they just cannot be placed on the timeline.
"""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(SEVERITIES), start=1)}
_LOCAL_VALUES = {"", "localhost", "127.0.0.1", "::1"}


def _severity(alert: dict) -> str:
    sev = alert.get("severity", "LOW")
    sev = sev.upper() if isinstance(sev, str) else "LOW"
    return sev if sev in SEVERITIES else "LOW"


def build_stats(alerts, now, window_minutes=30, bucket_seconds=60, top_n=5):
    """Aggregate ``alerts`` for the dashboard.

    Returns a JSON-serialisable dict:
      total, by_severity, by_type (sorted), top_sources (sorted) and a
      timeline whose ``buckets`` are bucket start times (epoch seconds) and
      whose ``series`` hold one count list per severity.
    """
    alerts = list(alerts or [])
    bucket_count = max(1, int(window_minutes * 60 // bucket_seconds))
    # Align the newest bucket to "now" so the chart always ends at the present.
    newest_start = int(now // bucket_seconds) * bucket_seconds
    first_start = newest_start - (bucket_count - 1) * bucket_seconds
    buckets = [first_start + i * bucket_seconds for i in range(bucket_count)]
    series = {sev: [0] * bucket_count for sev in SEVERITIES}

    by_severity = {sev: 0 for sev in SEVERITIES}
    by_type = {}
    sources = {}

    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        sev = _severity(alert)
        by_severity[sev] += 1

        alert_type = str(alert.get("type") or "UNKNOWN").upper()
        by_type[alert_type] = by_type.get(alert_type, 0) + 1

        src = str(alert.get("src_ip") or "")
        if src not in _LOCAL_VALUES:
            entry = sources.setdefault(src, {"ip": src, "count": 0, "severity": "LOW"})
            entry["count"] += 1
            if _SEVERITY_RANK[sev] > _SEVERITY_RANK[entry["severity"]]:
                entry["severity"] = sev

        observed = alert.get("_risk_observed_at")
        if isinstance(observed, (int, float)):
            index = int((observed - first_start) // bucket_seconds)
            if 0 <= index < bucket_count:
                series[sev][index] += 1

    return {
        "total": sum(by_severity.values()),
        "by_severity": by_severity,
        "by_type": [
            {"type": name, "count": count}
            for name, count in sorted(by_type.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "top_sources": sorted(
            sources.values(), key=lambda e: (-e["count"], e["ip"])
        )[:top_n],
        "timeline": {
            "bucket_seconds": bucket_seconds,
            "buckets": buckets,
            "series": series,
        },
    }
