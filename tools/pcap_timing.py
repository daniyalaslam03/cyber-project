"""Read-only PCAP timing investigation (task 4.1, step 1).

For each PCAP file it reports:
  - packet count
  - first / last recorded timestamp (``pkt.time``)
  - duration in seconds
  - average packets/second over the whole capture
  - maximum packets observed in any 1-second sliding window
  - smallest inter-packet gap

This shows whether the recorded timestamps are realistic or were
compressed when the capture was generated in a tight loop.

The script is read-only: it never modifies any PCAP file.

Usage:
    python tools/pcap_timing.py               # every data/*.pcap + pcaps/*.pcap
    python tools/pcap_timing.py file1.pcap ... # specific files
    python tools/pcap_timing.py --out PATH    # save the table (default reports/pcap_timing.txt)
"""

import argparse
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def analyze(pcap_path: str) -> dict:
    """Return timing statistics for one PCAP file (read-only)."""
    from scapy.all import rdpcap

    packets = rdpcap(str(pcap_path))
    n = len(packets)
    if n == 0:
        return {"packets": 0}

    times = sorted(float(p.time) for p in packets)
    first, last = times[0], times[-1]
    duration = last - first

    # Max packets inside any 1-second sliding window (two pointers, O(n)).
    max_window = 0
    j = 0
    for i in range(n):
        if j < i:
            j = i
        while j < n and times[j] - times[i] < 1.0:
            j += 1
        if j - i > max_window:
            max_window = j - i

    gaps = [times[i + 1] - times[i] for i in range(n - 1)]
    return {
        "packets": n,
        "first_time": first,
        "last_time": last,
        "duration_s": duration,
        "avg_pps": (n / duration) if duration > 0 else float(n),
        "max_pps_1s_window": max_window,
        "min_gap_s": min(gaps) if gaps else 0.0,
    }


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Report PCAP timing statistics (read-only)."
    )
    ap.add_argument("files", nargs="*", help="PCAP files; default: data/*.pcap + pcaps/*.pcap")
    ap.add_argument("--out", default=None,
                    help="write the table to this path (default: reports/pcap_timing.txt)")
    args = ap.parse_args()

    if args.files:
        paths = [Path(f) for f in args.files]
    else:
        paths = (sorted(Path(ROOT, "data").glob("*.pcap"))
                 + sorted(Path(ROOT, "pcaps").glob("*.pcap")))
    if not paths:
        print("No PCAP files found.")
        raise SystemExit(1)

    header = (f"{'FILE':<34} {'PKTS':>7} {'DURATION_S':>11} {'AVG_PPS':>9} "
              f"{'MAX_1S_WINDOW':>13} {'MIN_GAP_S':>10}")
    lines = [
        f"PCAP timing investigation - {datetime.now().isoformat(timespec='seconds')}",
        "Timestamps are the recorded pkt.time values (not wall-clock time).",
        "A capture whose duration is far shorter than its name implies was",
        "generated in a tight loop, so its packet-time 'rates' are an artifact.",
        "",
        header,
        "-" * len(header),
    ]
    for p in paths:
        if not Path(p).is_file():
            lines.append(f"{Path(p).name:<34} FILE NOT FOUND")
            continue
        try:
            st = analyze(str(p))
        except Exception as e:  # keep going; report the failure
            lines.append(f"{Path(p).name:<34} ERROR: {e}")
            continue
        if st.get("packets", 0) == 0:
            lines.append(f"{Path(p).name:<34} 0 packets (empty)")
            continue
        lines.append(
            f"{Path(p).name:<34} {st['packets']:>7} {st['duration_s']:>11.3f} "
            f"{st['avg_pps']:>9.1f} {st['max_pps_1s_window']:>13} {st['min_gap_s']:>10.6f}"
        )

    report = "\n".join(lines)
    print(report)

    out = Path(args.out) if args.out else Path(ROOT, "reports", "pcap_timing.txt")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report + "\n", encoding="utf-8")
    print(f"\nSaved report to: {out}")


if __name__ == "__main__":
    main()
