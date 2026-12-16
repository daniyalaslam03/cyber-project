# 🛡️ Hybrid Security Center (HSC)
**Intro to Cybersecurity – First Semester Final Project**

> A cybersecurity learning demo that combines **network alerts**, **protected-folder monitoring**, and **synthetic credential alerts** in a dark SOC-style dashboard.

## 🎯 Project Mission
Build the "best-of-the-best" semester project that makes anyone who sees it say: *"How did you come up with that?"*

HSC brings three demonstration areas into one command center:
1. **NIDS Engine** (Network Perimeter) – Signature detections plus an experimental Isolation Forest. Online training is disabled by default because the model has no labels to distinguish normal packets from attacks. Set `HSC_ML_ONLINE_TRAINING=1` only for a controlled experiment; this mode can learn attack traffic.
2. **Crypto-Guardian** (Endpoint Protection) – File-change heuristics and a first-known-good backup/restore demonstration in a selected folder. Process identification and automatic process termination are not implemented.
3. **Credential Protection Demo** – Synthetic infostealer alerts for dashboard demonstrations. The current file watcher does not monitor reads of real browser credential stores, so it does not block credential theft.

All alerts flow into a **Unified Dashboard** with MITRE ATT&CK mapping, live risk scoring (0–100), and PDF executive reports.

---

## 🗓️ 3-Day Game Plan

| Day | Milestone | Deliverable |
|-----|-----------|-------------|
| **Day 1** | Core Infrastructure | Folder structure, Flask dashboard skeleton, NIDS & Guardian base classes, MITRE mapping, Risk Score engine. |
| **Day 2** | Dashboard Integration | Wire NIDS and protected-folder alerts to the dashboard, add synthetic credential alerts, and stream updates with Flask-SocketIO. |
| **Day 3** | Demo Package & Presentation | PDF report generator, demo script (`run_demo.py`), slide deck, final testing on Kali + Windows. |

---

## 📂 Folder Structure

```
hsc-security-center/
├── README.md                      # This file
├── run_demo.py                    # Single-click launcher for demo day
├── requirements.txt               # Python dependencies
├── data/                          # Sample PCAPs, demo malware scripts, normal baseline
│   ├── normal_traffic.pcap
│   ├── attack_traffic.pcap
│   ├── ransomware_demo.py
│   └── infostealer_demo.py
├── backups/                       # Auto-created hidden backups for Guardian restore
├── reports/                       # Generated PDF executive summaries
├── logs/                          # Runtime logs
├── model/                         # Trained ML anomaly model (joblib/pickle)
│   └── isolation_forest.joblib
└── app/
    ├── security_center.py         # Main orchestrator (starts NIDS + Guardian + Dashboard)
    ├── nids/
    │   ├── __init__.py
    │   ├── core.py                # PCAP parsing + signature rules (plug in your NIDS code here)
    │   ├── ml_detector.py         # Isolation Forest anomaly detector
    │   └── attacks.py             # Attack scenario definitions
    ├── guardian/
    │   ├── __init__.py
    │   ├── monitor.py             # Watchdog file-system observer
    │   ├── ransomware_engine.py   # Heuristic detection + process kill + restore
    │   └── infostealer_detector.py# Credential store monitor (browser cookies, wallets)
    ├── dashboard/
    │   ├── app.py                 # Flask web server + SocketIO
    │   ├── templates/
    │   │   └── index.html         # Dark-theme SOC UI
    │   └── static/
    │       ├── css/style.css
    │       └── js/dashboard.js    # Live alert charts & risk gauge
    └── utils/
        ├── __init__.py
        ├── mitre_map.py           # MITRE ATT&CK mapping table (T1046, T1486, etc.)
        ├── risk_calculator.py     # 0–100 risk score algorithm
        └── report_gen.py          # PDF report generator (ReportLab)
```

---

## 🔌 How to Plug In Your NIDS Files

When your NIDS Python files arrive:

1. Copy them into `app/nids/core.py` (or import them there).
2. Ensure they export a function like:
   ```python
   def analyze_pcap(pcap_path) -> list[dict]:
       # Returns alerts: [{"type":..., "severity":..., "src_ip":..., ...}]
   ```
3. The `security_center.py` orchestrator will call this function and push alerts to the dashboard.

No rewriting required — we wrap your existing logic inside HSC.

---

## 🚀 Quick Start & How to Run

### 1. Requirements & Setup
Ensure dependencies are installed:
```cmd
pip install -r requirements.txt
```

> **Safe demo behavior:** The ransomware and infostealer demo scripts now submit synthetic alerts to the local dashboard. They do not modify protected files or access browser credential stores. The dashboard starts on `127.0.0.1` by default.

### 2. Launch the Hybrid Security Center
Run the main single-click launcher:
```cmd
python run_demo.py
```

### 3. Access the SOC Dashboard
Open your browser to:
`http://localhost:5000`

- **PCAP Replay Mode:** Traffic from `data/sample_attacks.pcap` is replayed once through the NIDS engine.
- **Interactive SOC Demo Buttons:** Click **Simulate Ransomware**, **Simulate Infostealer**, or **Replay NIDS** in the top header to trigger live threat events across host and network vectors.
- **Executive PDF Export:** Click **Export PDF Report** to instantly generate an executive summary report saved to `reports/executive_summary.pdf`.
- **Firewall response:** Click **Block IP** next to an alert to request a host firewall rule. This requires administrator privileges and can affect connectivity; only use it in your isolated lab.

To open the dashboard from another VM, set `HSC_HOST=0.0.0.0` before starting HSC, then allow port 5000 only on the isolated lab network. Do not expose this demo dashboard to the public internet.

---

## 📂 Folder Structure
