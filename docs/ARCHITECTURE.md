# 🧩 HSC Architecture & Algorithms

## 1. High-Level Data Flow

```
┌─────────────────────┐      ┌──────────────────────┐      ┌─────────────────────┐
│   Network Sensor    │      │   Central Engine     │      │   Host Sensors      │
│   (NIDS PCAP)       │─────▶│   (security_center)  │◀─────│   (Guardian +      │
│                     │      │                      │      │    Infostealer)     │
└─────────────────────┘      └──────────────────────┘      └─────────────────────┘
                                 │       │       │
                                 ▼       ▼       ▼
                    ┌─────────────────────────────────────┐
                    │         WEB DASHBOARD (Flask)       │
                    │  • Live Alerts • Risk Score • MITRE  │
                    │  • One-Click Block • PDF Export     │
                    └─────────────────────────────────────┘
```

---

## 2. NIDS Engine (Network Layer)

### Step-by-Step Algorithm

```
Input: PCAP file (sample_data/demo_traffic.pcap)
     ↓
1. PCAP PARSING
   Read each packet using scapy/rdpcap.
   Extract: src_ip, dst_ip, src_port, dst_port, protocol, flags, payload, timestamp.
     ↓
2. SIGNATURE RULES (Your existing NIDS rules)
   For each packet, check against:
     • PORT_SCAN:    10+ unique TCP ports in 60s  → MEDIUM
     • SYN_FLOOD:    15+ half-open SYN in 5s      → HIGH
     • ICMP_FLOOD:   20+ pings in 10s             → MEDIUM
     • TCP_ANOMALY:  Christmas Tree / Null flags   → MEDIUM
     • PAYLOAD_SUS:  Clear-text SQLi/XSS/Cmd      → HIGH
     • ARP_SPOOF:    IP changes MAC address        → CRITICAL
     ↓
3. ML ANOMALY DETECTOR
   The NIDS calls an embedded Isolation Forest after each IP packet. Online
   training is disabled by default. Setting HSC_ML_ONLINE_TRAINING=1 buffers
   the first 100 feature vectors and trains without labels; attack traffic can
   contaminate that baseline. The separate app/nids/ml_detector.py module is not
   used by this pipeline. Treat ML alerts as experimental.
     ↓
4. ALERT OBJECT
   { "source": "NIDS", "type": "PORT_SCAN", "severity": "MEDIUM",
     "src_ip": "192.168.56.10", "dst_ip": "...", "mitre_id": "T1046",
     "confidence": 0.92, "timestamp": "..." }
     ↓
5. SEND to Dashboard via internal queue / SocketIO.
```

---

## 3. Crypto-Guardian (Host Layer – Ransomware)

### Algorithm

```
Input: Protected folder path (e.g., C:\Users\You\Documents\SecureVault)
     ↓
1. FILE SYSTEM OBSERVER (watchdog)
   Listen for: file_created, file_modified, file_deleted, file_moved.
   Record: filesystem event path and event type. Watchdog does not provide the writer PID here.
     ↓
2. HEURISTIC SCORING
   score = 0
   If >5 files modified in <10 seconds → score += 40
   If file extension changes to .encrypted/.locked/.crypt → score += 30
   If a burst of file events or a suspicious extension is seen → TRIGGER ALERT
     ↓
3. ACTIVE RESPONSE
   a) Process identification and termination are not implemented.
   b) Restore from the first-known-good copy under backups/ when available
   c) Send alert to Dashboard: type="RANSOMWARE", severity="CRITICAL", mitre_id="T1486"
```

---

## 4. Infostealer Guard (Host Layer – Credential Theft)

### Algorithm

```
Input: List of sensitive credential directories:
   • Chrome:   %LOCALAPPDATA%\Google\Chrome\User Data\Default\Cookies
   • Firefox:  %APPDATA%\Mozilla\Firefox\Profiles\*\cookies.sqlite
   • Crypto:   %APPDATA%\Exodus\exodus.wallet, etc.
     ↓
1. ACCESS MONITORING
   Not implemented. The current watcher sees changes only inside the selected
   protected folder; it cannot observe reads of browser credential stores.
     ↓
2. LEGITIMACY CHECK
   Allowed processes: chrome.exe, firefox.exe, explorer.exe.
   If accessing process is NOT in allowlist → SUSPICIOUS.
     ↓
3. DEMONSTRATION ALERT
   The dashboard can inject a synthetic INFOSTEALER alert. It does not detect or
   block real credential access.
```

---

## 5. Risk Score Calculator (0–100)

```
Formula:
  base_score = 0
  For each alert observed during the previous 15 minutes:
    CRITICAL  → +25 points
    HIGH      → +15 points
    MEDIUM    → +8 points
    LOW       → +3 points
  Cap at 100.

Display:
  0–30   → SAFE (Green)
  31–60  → CAUTION (Yellow)
  61–85  → DANGER (Orange)
  86–100 → CRITICAL (Red + Auto-block suggestion)
```

---

## 6. MITRE ATT&CK Mapping Table

| Alert Type | MITRE ID | Technique Name |
|------------|----------|----------------|
| PORT_SCAN | T1046 | Network Service Scanning |
| SYN_FLOOD | T1498 | Network Denial of Service |
| ICMP_FLOOD | T1498 | Network Denial of Service |
| TCP_ANOMALY | T1043 | Commonly Used Port |
| PAYLOAD_SUSPICIOUS | T1190 | Exploit Public-Facing Application |
| ARP_SPOOF | T1557 | Adversary-in-the-Middle |
| RANSOMWARE | T1486 | Data Encrypted for Impact |
| INFOSTEALER | T1555 | Credentials from Password Stores |
| C2_BEACON | T1071 | Application Layer Protocol |

---

## 7. Active Response (One-Click Block)

From the Dashboard, clicking **"Block Source IP"** can request a host firewall rule when `HSC_ENABLE_FIREWALL=1` is set. The option is disabled by default and requires administrator privileges. It invokes:

* **Windows:** `netsh advfirewall firewall add rule name="HSC_BLOCK_<IP>" dir=in remoteip=<IP> action=block`
* **Kali:** `iptables -A INPUT -s <IP> -j DROP`

This is an optional host firewall action, not a full inline IPS; it does not inspect or stop packets before they reach the host.

---

## 8. PDF Executive Report

Generated on demand (`reports/executive_summary.pdf`):

* Header: HSC Security Assessment – Date, Team, Course
* Risk Score Gauge (0–100)
* Alert Timeline Table (Time, Source, Type, Severity, MITRE ID, Action Taken)
* Host Protections Log (Ransomware blocked, Infostealer stopped)
* Conclusion & Recommendations

---

## 9. File Placement for NIDS Integration

When your NIDS code arrives, place it here:

```
app/nids/core.py  ← Paste your PCAP analysis code here
```

Expected interface (adapt your code to this):

```python
def run_nids_analysis(pcap_path: str) -> list[dict]:
    """
    Returns list of alert dicts.
    Each dict keys: type, severity, src_ip, dst_ip, mitre_id, confidence, timestamp
    """
```

The orchestrator uses the NIDS wrapper, which runs signature rules and the experimental online ML path. The separate one-off analysis helper returns an empty list.

---

**Next:** UI specification in `docs/UI_SPEC.md`.
