"""
Sample PCAP Generator
=====================
Generates a pre-recorded PCAP file containing synthetic network traffic that
exercises the NIDS detection rules (port scan, SYN flood, ICMP flood, DNS
flood, suspicious payload, etc.). Used for offline demo replay.

Writes two files:
  - data/sample_attacks.pcap    (original; kept as-is for comparison)
  - data/sample_attacks_v2.pcap (regenerated with explicit, realistic packet
                                timestamps)

WHY TWO FILES
-------------
The original generator created packets in a tight Python loop and never set
``pkt.time``, so Scapy stamped every packet with the wall-clock creation
time: all 120 packets of sample_attacks.pcap land within ~0.1 s. When such
a capture is replayed by packet time, every rate-based rule (DDOS, SYN
flood, ...) sees ~1500 pps and fires - an artifact of the compressed
timestamps, not of the traffic.

sample_attacks_v2.pcap sets an explicit, realistic ``pkt.time`` for every
packet, so packet-time replay reflects the intended scenario: a slow port
scan, a short SYN burst, a slow ICMP flood, etc. Rate rules fire only
when the *recorded* rate exceeds the threshold.
"""
import os
from scapy.all import IP, TCP, UDP, ICMP, Raw, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "sample_attacks.pcap")
OUT = os.path.abspath(OUT)
OUT_V2 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_attacks_v2.pcap"))
os.makedirs(os.path.dirname(OUT), exist_ok=True)

ATTACKER = "192.168.56.10"
VICTIM = "192.168.18.138"

packets = []

# 1. PORT SCAN: many SYN packets to different ports from same source
print("[*] Generating port scan packets...")
for dport in range(1, 20):
    pkt = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000 + dport, dport=dport, flags="S")
    packets.append(pkt)

# 2. SYN FLOOD: rapid SYNs to a single port
print("[*] Generating SYN flood packets...")
for i in range(30):
    pkt = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50000 + i, dport=80, flags="S")
    packets.append(pkt)

# 3. ICMP FLOOD
print("[*] Generating ICMP flood packets...")
for i in range(35):
    pkt = IP(src=ATTACKER, dst=VICTIM) / ICMP() / Raw(load=b"A" * 100)
    packets.append(pkt)

# 4. DNS FLOOD
print("[*] Generating DNS flood packets...")
for i in range(25):
    pkt = IP(src=ATTACKER, dst=VICTIM) / UDP(sport=40000 + i, dport=53) / \
          Raw(load=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"example.com\x00\x00\x01\x00\x01")
    packets.append(pkt)

# 5. Suspicious payload (SQL injection pattern)
print("[*] Generating suspicious payload packets...")
pkt = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=12345, dport=80, flags="A") / \
      Raw(load=b"GET /search?q=' UNION SELECT * FROM users -- HTTP/1.1\r\nHost: victim\r\n\r\n")
packets.append(pkt)

# 6. Normal traffic (should NOT trigger alerts)
print("[*] Generating normal traffic...")
for i in range(10):
    pkt = IP(src="192.168.18.50", dst=VICTIM) / TCP(sport=40000 + i, dport=443, flags="PA") / \
          Raw(load=b"GET /index.html HTTP/1.1\r\nHost: victim\r\n\r\n")
    packets.append(pkt)

# Never overwrite an existing original capture (constraint 4.1.5 / hard
# constraint 3): only create it when missing, so a fresh checkout still
# works but the checked-in file is preserved.
if os.path.exists(OUT):
    print(f"[*] Keeping existing {OUT} (not overwriting).")
else:
    wrpcap(OUT, packets)
    print(f"\n[+] Wrote {len(packets)} packets to {OUT}")
print("[*] Use this PCAP for offline NIDS demo replay.")

# -------------------------
# v2: same packet shapes, explicit realistic timestamps
# -------------------------
# Reference clock: a fixed epoch offset so the file is reproducible.
# Only the *spacing* between packets matters for the NIDS rules.
T0 = 1_750_000_000.0

print("[*] Building sample_attacks_v2 with explicit timestamps...")

def make_pkt(proto_block, i):
    """Rebuild the same packet shapes as above, indexed by scenario."""
    if proto_block == "port_scan":      # 19 SYNs to ports 1..19
        dport = i + 1
        return IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000 + dport, dport=dport, flags="S")
    if proto_block == "syn_flood":      # 30 SYNs to port 80
        return IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50000 + i, dport=80, flags="S")
    if proto_block == "icmp":           # 35 ICMP echo
        return IP(src=ATTACKER, dst=VICTIM) / ICMP() / Raw(load=b"A" * 100)
    if proto_block == "dns":            # 25 DNS queries
        return IP(src=ATTACKER, dst=VICTIM) / UDP(sport=40000 + i, dport=53) / \
               Raw(load=b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"example.com\x00\x00\x01\x00\x01")
    if proto_block == "payload":        # 1 SQL-injection payload
        return IP(src=ATTACKER, dst=VICTIM) / TCP(sport=12345, dport=80, flags="A") / \
               Raw(load=b"GET /search?q=' UNION SELECT * FROM users -- HTTP/1.1\r\nHost: victim\r\n\r\n")
    if proto_block == "normal":         # 10 benign HTTPS-like packets
        return IP(src="192.168.18.50", dst=VICTIM) / TCP(sport=40000 + i, dport=443, flags="PA") / \
               Raw(load=b"GET /index.html HTTP/1.1\r\nHost: victim\r\n\r\n")
    raise ValueError(proto_block)

# Realistic TIMELINE (seconds from T0):
#   0..54s   normal background traffic (10 packets spread over ~60 s)
#   60..67s  port scan: 19 ports over ~8 s  (~2.4 pps, far below the 50 pps DDOS rate)
#   70..72s  SYN burst: 30 SYNs over ~2 s   (~15 pps, below the 20 pps SYN threshold)
#   75..81s  ICMP flood: 35 packets over ~6 s (> 30 in 60 s, ICMP_FLOOD still fires)
#   85..87s  DNS queries: 25 packets        (below the 40/60 s DNS-flood threshold)
#   90s      single suspicious SQLi payload
TIMELINE = [
    ("normal",    10,  0.0,   54.0),
    ("port_scan", 19, 60.0,   67.2),
    ("syn_flood", 30, 70.0,   72.0),
    ("icmp",      35, 75.0,   81.0),
    ("dns",       25, 85.0,   87.4),
    ("payload",    1, 90.0,   90.0),
]

v2_packets = []
for block, count, t_start, t_end in TIMELINE:
    for i in range(count):
        frac = i / (count - 1) if count > 1 else 0.0
        t = T0 + t_start + frac * (t_end - t_start)
        pkt = make_pkt(block, i)
        pkt.time = t  # explicit recorded timestamp
        v2_packets.append(pkt)

wrpcap(OUT_V2, v2_packets)
print(f"[+] Wrote {len(v2_packets)} packets to {OUT_V2} (explicit timestamps, ~90 s scenario)")
