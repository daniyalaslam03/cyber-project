"""Evaluate existing PCAP files through the offline HSC NIDS pipeline.

Each capture is processed in a fresh child process with its working directory
inside a temporary folder. This isolates NIDS databases and generated capture
artifacts from the project files. No live traffic is sent or sniffed.

Supported PCAPs:
  - data/sample_attacks.pcap    (original, compressed timestamps)
  - data/sample_attacks_v2.pcap (regenerated with explicit timestamps)

F5 labeled evaluation: when pcaps/labels.json is present, every capture with a
label gets precision/recall/F1 against the *unique alert types* observed in
the replay, plus a per-file miss/false-positive breakdown. Labels are
provenance-based justifications (documented in the label file), not
ground truth. Captures with expected=null are excluded from the metrics.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent
RESULT_PREFIX = "HSC_EVAL_RESULT="


def run_worker(pcap_path: Path, speed: str = "fast") -> dict:
    """Replay one capture and print a machine-readable summary for the parent."""
    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))

    from app.nids.core import HSCNidsWrapper, NIDS_AVAILABLE
    from app.utils.mitre_map import get_mitre_info
    from app.utils.risk_calculator import RiskCalculator
    from scapy.all import rdpcap

    if not NIDS_AVAILABLE:
        raise RuntimeError("NIDS dependencies are unavailable")

    import Network_Intrusion_Detection_System as nids_engine

    # Packet-by-packet capture export is not part of evaluation and can be
    # extremely slow for flood traces. The worker is isolated, so disable it
    # only in this child process.
    nids_engine.PCAP_SAVE_ENABLED = False

    packets = rdpcap(str(pcap_path))
    alerts = []

    def collect(alert):
        item = dict(alert)
        item["mitre"] = get_mitre_info(item.get("type", ""))
        alerts.append(item)

    wrapper = HSCNidsWrapper(collect)
    wrapper.start_pcap_replay(str(pcap_path), loop=False, delay=0.001, speed=speed)
    wrapper.replay_thread.join(timeout=120)
    if wrapper.replay_thread.is_alive():
        wrapper.stop()
        raise TimeoutError(f"Replay timed out for {pcap_path.name}")
    wrapper.stop()

    severity_counts = {}
    type_counts = {}
    unique_incidents = set()
    mapped_alerts = 0
    for alert in alerts:
        severity = str(alert.get("severity", "UNKNOWN")).upper()
        alert_type = alert.get("type", "UNKNOWN")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        type_counts[alert_type] = type_counts.get(alert_type, 0) + 1
        unique_incidents.add((alert_type, alert.get("src_ip"), alert.get("dst_ip"), alert.get("proto")))
        if alert["mitre"]["mitre_id"] != "T0000":
            mapped_alerts += 1

    return {
        "pcap": pcap_path.name,
        "packets": len(packets),
        "alerts": len(alerts),
        "unique_incidents": len(unique_incidents),
        "by_type": type_counts,
        "by_severity": severity_counts,
        "mitre_mapped": mapped_alerts,
        "mitre_total": len(alerts),
        "risk_score": RiskCalculator().calculate(alerts),
    }


def discover_pcaps() -> list[Path]:
    candidates = [PROJECT_ROOT / "data" / "sample_attacks.pcap"]
    v2 = PROJECT_ROOT / "data" / "sample_attacks_v2.pcap"
    if v2.is_file():
        candidates.append(v2)
    candidates.extend(sorted((PROJECT_ROOT / "pcaps").glob("*.pcap")))
    return [path for path in candidates if path.is_file()]


LABELS_PATH = PROJECT_ROOT / "pcaps" / "labels.json"


def load_labels() -> dict:
    """F5: load provenance labels keyed by capture file name.

    Returns {} when the file is absent (plain evaluation mode). A label entry
    with ``"expected": null`` is kept as a None value so the report can show
    the file as unlabeled and exclude it from the metrics.
    """
    if not LABELS_PATH.is_file():
        return {}
    data = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    labels: dict = {}
    for entry in data.get("labels", []):
        if "file" not in entry:
            continue
        expected = entry.get("expected")
        labels[entry["file"]] = set(expected) if expected else None
    return labels


def compute_label_metrics(expected: set, observed: set) -> dict:
    """F5: precision/recall/F1 over unique alert types for one capture.

    TP = expected & observed, FP = observed - expected (false positives),
    FN = expected - observed (misses). A metric is None when its
    denominator is zero (e.g. nothing was observed, so precision is
    undefined).
    """
    tp = len(expected & observed)
    fp = len(observed - expected)
    fn = len(expected - observed)
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision is None and recall is None:
        f1 = None
    elif precision is None or recall is None:
        f1 = 0.0
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "missing": sorted(expected - observed),
        "false_positives": sorted(observed - expected),
    }


def fmt_pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def evaluate_all(speed: str = "fast", out_file: str | None = None) -> int:
    pcaps = discover_pcaps()
    if not pcaps:
        msg = "No PCAP files found in data/ or pcaps/."
        if out_file:
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(msg + "\n")
        else:
            print(msg)
        return 1

    results = []
    errors = []
    labels = load_labels()
    with tempfile.TemporaryDirectory(prefix="hsc-pcap-eval-") as temp_root:
        for index, pcap in enumerate(pcaps):
            work_dir = Path(temp_root) / str(index)
            work_dir.mkdir()
            command = [sys.executable, str(Path(__file__).resolve()), "--worker", str(pcap), "--speed", speed]
            completed = subprocess.run(
                command,
                cwd=work_dir,
                capture_output=True,
                text=True,
                timeout=150,
                check=False,
            )
            result_line = next(
                (line[len(RESULT_PREFIX):] for line in completed.stdout.splitlines()
                 if line.startswith(RESULT_PREFIX)),
                None,
            )
            if completed.returncode or result_line is None:
                errors.append((pcap.name, completed.stderr.strip() or completed.stdout.strip()))
                continue
            results.append(json.loads(result_line))

    # Build report string
    header = ("Offline PCAP evaluation — observed output only; captures are not "
              "ground-truth labels.\n"
              "Temporary NIDS databases and generated PCAP artifacts were discarded after evaluation.\n")
    lines = [header]
    lines.append(f"{'PCAP':<38} {'PACKETS':>8} {'ALERTS':>8} {'INCIDENTS':>10} {'MAPPED':>9}")
    lines.append("-" * 78)
    for result in results:
        mapped = f"{result['mitre_mapped']}/{result['mitre_total']}"
        lines.append(f"{result['pcap']:<38} {result['packets']:>8} {result['alerts']:>8} "
              f"{result['unique_incidents']:>10} {mapped:>9}")
        if result["by_type"]:
            breakdown = ", ".join(
                f"{name}={count}" for name, count in sorted(result["by_type"].items())
            )
            lines.append(f"  Alert types: {breakdown}")
        else:
            lines.append("  Alert types: none")
        lines.append(f"  Severity counts: {json.dumps(result['by_severity'], sort_keys=True)}; "
              f"rolling risk score: {result['risk_score']}/100")

    # F5 labeled evaluation (only when labels.json is present and has entries)
    if labels:
        lines.append("")
        lines.append("Labeled metrics (unique alert types per capture; see pcaps/labels.json):")
        lines.append("Labels are provenance-based justifications (engine capture-export names / "
                     "generator scenario + code thresholds), NOT ground truth; all traffic is "
                     "synthetic. Files with expected=null are excluded from P/R/F1.")
        lines.append("")
        lines.append(f"{'PCAP':<38} {'P':>5} {'R':>5} {'F1':>5}  EXPECTED / OBSERVED")
        lines.append("-" * 96)

        # Micro aggregates across all labeled files.
        tot = {"tp": 0, "fp": 0, "fn": 0}
        miss_fp_rows = []
        for result in results:
            name = result["pcap"]
            observed = set(result["by_type"].keys())
            expected = labels.get(name)
            if expected is None:
                lines.append(f"{name:<38} {'n/a':>5} {'n/a':>5} {'n/a':>5}  UNLABELED - excluded from metrics")
                continue
            m = compute_label_metrics(expected, observed)
            for key in ("tp", "fp", "fn"):
                tot[key] += m[key]
            exp_str = ", ".join(sorted(expected)) or "(none)"
            obs_str = ", ".join(sorted(observed)) or "(none)"
            lines.append(f"{name:<38} {fmt_pct(m['precision']):>5} {fmt_pct(m['recall']):>5} "
                         f"{fmt_pct(m['f1']):>5}  expected: {exp_str} | observed: {obs_str}")
            if m["missing"] or m["false_positives"]:
                miss_fp_rows.append((name, m["missing"], m["false_positives"]))

        if tot["tp"] + tot["fp"]:
            micro_p = tot["tp"] / (tot["tp"] + tot["fp"])
        else:
            micro_p = None
        micro_r = tot["tp"] / (tot["tp"] + tot["fn"]) if tot["tp"] + tot["fn"] else None
        if micro_p is None or micro_r is None:
            micro_f1 = 0.0 if (micro_p is not None or micro_r is not None) else None
        elif micro_p + micro_r == 0:
            micro_f1 = 0.0
        else:
            micro_f1 = 2 * micro_p * micro_r / (micro_p + micro_r)
        labeled_count = sum(
            1 for r in results if labels.get(r["pcap"]) is not None
        )
        lines.append("-" * 96)
        lines.append(f"Micro-averaged over {labeled_count} labeled captures: "
                     f"P={fmt_pct(micro_p)} R={fmt_pct(micro_r)} F1={fmt_pct(micro_f1)} "
                     f"(TP={tot['tp']} FP={tot['fp']} FN={tot['fn']})")

        if miss_fp_rows:
            lines.append("")
            lines.append("Miss / false-positive detail (labeled files only):")
            lines.append(f"{'PCAP':<38}  MISSING (expected, not observed)")
            for name, missing, fp in miss_fp_rows:
                if missing:
                    lines.append(f"{name:<38}  {', '.join(missing)}")
            lines.append("")
            lines.append(f"{'PCAP':<38}  UNEXPECTED (observed, not expected)")
            for name, missing, fp in miss_fp_rows:
                if fp:
                    lines.append(f"{name:<38}  {', '.join(fp)}")
        else:
            lines.append("")
            lines.append("No misses or unexpected alert types against the labels.")

    if errors:
        lines.append("\nEvaluation errors:")
        for filename, error in errors:
            lines.append(f"- {filename}: {error or 'worker failed without details'}")

    report = "\n".join(lines)
    if out_file:
        with open(out_file, "w", encoding="utf-8") as f:
            f.write(report)
    else:
        print(report)

    return 0 if not errors else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--speed", choices=["fast", "realtime"], default="fast",
                        help="Replay speed option: 'fast' (back-to-back, delay only) or "
                             "'realtime' (throttled to recorded packet gaps). Both produce "
                             "identical detection results for v2 pcaps with recorded timestamps.")
    parser.add_argument("--out", metavar="FILE", default=None,
                        help="Write results to FILE (UTF-8) instead of stdout.")
    parser.add_argument("--worker", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        try:
            result = run_worker(Path(args.worker).resolve(), args.speed)
        except Exception as error:
            print(f"PCAP worker failed: {error}", file=sys.stderr)
            return 1
        output = json.dumps(result, sort_keys=True)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(output + "\n")
        else:
            # Parent process (evaluate_all) scans stdout for the prefixed
            # line; a bare JSON line is never recognised, so prefix it when
            # printing. The --out path stays bare JSON for direct use.
            print(RESULT_PREFIX + output)
        return 0
    return evaluate_all(args.speed, args.out)


if __name__ == "__main__":
    sys.exit(main())
