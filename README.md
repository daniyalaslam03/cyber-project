# Hybrid Security Center (HSC)


> **Recommended academic VM lab:** This project now includes a Windows-host deployment for a Kali VirtualBox attacker using a VirtualBox **Host-only** network. Follow [`docs/HOST_ONLY_LAB_SETUP.md`](docs/HOST_ONLY_LAB_SETUP.md) and start HSC with `host\start_lab.bat`. The older victim-VM workflow remains documented separately in `docs/VM_LAB_SETUP.md`.

**Intro to Cybersecurity – First Semester Final Project**

A cybersecurity learning project that combines **live network packet monitoring**
(on a selected lab interface), **protected-folder monitoring**, and **simulated
credential-access alerts** in one SOC-style dashboard.

> Honesty note: live NIDS alerts are derived from packets observed on the
> selected interface. Dashboard-injected and endpoint demonstration alerts
> are simulated and labelled as such. Detection is heuristic and does not
> constitute a complete intrusion prevention system.

## Three demonstration layers

1. **NIDS engine (network perimeter)** – `app/nids/Network_Intrusion_Detection_System.py`
   signature rules (SYN flood, port scan, ICMP/UDP/DNS floods, DDoS rate,
   suspicious payloads, ARP spoof / MITM, beaconing, data exfiltration,
   TCP anomalies) plus an *experimental* offline Isolation-Forest anomaly
   detector. Online ML training stays **off by default**
   (`HSC_ML_ONLINE_TRAINING`); see `docs/DETECTION_RULES.md`.
2. **Guardian (endpoint layer)** – `app/guardian/` watches a protected
   folder with watchdog: ransomware-style bulk-rename heuristics with
   backup/restore, and an infostealer **honeytoken** demo that plants a
   decoy credential file. Access monitoring depends on operating-system
   watcher capabilities; Windows does not report ordinary file reads here.
   Process identification/kill is a documented placeholder, not a
   feature.
3. **Unified dashboard** – `app/dashboard/` (Flask + Flask-SocketIO), a
   responsive dark/light SOC console: animated 0–100 incident-grouped risk
   gauge, 30-minute alert timeline, alerts-by-type donut, top sources, a
   filterable/searchable threat feed with pause, a click-through alert
   drawer (what it means, suggested response, raw event), toasts, MITRE
   ATT&CK mapping (approximate, educational), PDF executive report, and an
   opt-in firewall rule API disabled unless `HSC_ENABLE_FIREWALL=1`
   (never run outside an isolated lab). Connection state is real:
   LIVE (socket.io push) / POLLING (3 s) / OFFLINE (auto-retry banner).
   Chart.js and the socket.io client are bundled in `static/vendor`, so the
   console works fully offline. Keyboard: `/` search, `P` pause, `T` theme,
   `Esc` close.

## Quick start

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
python run_demo.py
```

Then open `http://localhost:5000` in a browser.

- **PCAP replay mode** (default): `data/sample_attacks.pcap` is replayed
  through the NIDS engine – no packets are ever sent or sniffed. The burst
  of CRITICAL alerts and a risk score of 100 at start-up is **expected**:
  the sample capture is a synthetic attack recording, and the console shows
  a "Demo mode" notice saying so. Use `HSC_PCAP_REPLAY=0` for live capture.
- **Simulate buttons** in the header inject synthetic alerts
  (labeled `DEMO_INJECT` / `simulated: true`).
- **Export PDF** writes `runtime/reports/executive_summary.pdf`
  (generated on demand; runtime output is not included in the source archive).
- **Block IP** returns 403 unless `HSC_ENABLE_FIREWALL=1` – firewall actions are disabled by default and should remain disabled for the
  standard presentation.

### Run the test suite

```cmd
python -m pytest -q        # full suite (~20 s)
```

### Run the offline PCAP evaluation

```cmd
python eval_pcap.py --speed fast      # all 11 labeled captures
```

The synthetic PCAP evaluation methodology and results are documented in `docs/LIMITATIONS_AND_FUTURE_WORK.md`.

## Key environment variables

| Variable | Default | Meaning |
|---|---|---|
| `HSC_HOME_IP` | `127.0.0.1` (neutral fallback) | monitored host IP; set automatically by the Host-only launcher |
| `HSC_HOST` / `HSC_PORT` | `127.0.0.1` / `5000` | dashboard bind address |
| `HSC_API_TOKEN` | *(unset = open API)* | if set, `/api/*` and the live socket require the token; open the console as `http://localhost:5000/?token=...` |
| `HSC_ENABLE_FIREWALL` | `0` | must be `1` (isolated lab, admin) for `/api/block_ip` |
| `HSC_ML_ONLINE_TRAINING` | `0` | keep off; online training can learn attack traffic |
| `HSC_PCAP_REPLAY` / `HSC_PCAP_PATH` | `1` / `data/sample_attacks.pcap` | offline replay source |
| `HSC_PROTECTED_FOLDER` | `runtime/protected` | Guardian watch target |
| `HSC_RUNTIME_DIR` | `runtime` | writable runtime database, captures and reports |

## Dashboard API

| Endpoint | Purpose |
|---|---|
| `GET /api/alerts` | newest alerts (each has a stable `id`) + current risk score |
| `GET /api/stats` | timeline, per-severity/type counts, top sources, **current** score and level |
| `GET /api/status` | sensor mode (replay/live), packet counter, guardian state, firewall/auth switches |
| `POST /api/inject_alert` | labelled synthetic alert (rate-limited) |
| `GET /api/export_report` | executive PDF |
| `POST /api/block_ip` | opt-in firewall rule (`HSC_ENABLE_FIREWALL=1` only) |

## Documentation

| File | Contents |
|---|---|
| `docs/DETECTION_RULES.md` | every NIDS rule, threshold, severity, and MITRE mapping |
| `docs/DEMO_RUNBOOK.md` | step-by-step demo script with timings |
| `docs/DEFENSE_QA.md` | ~25 viva questions with answer pointers |
| `docs/LIMITATIONS_AND_FUTURE_WORK.md` | honest limitations, evaluation caveats and next steps |
| `docs/ARCHITECTURE.md` | component diagrams and data flow |

## Repository layout (abridged)

```
hsc-security-center/
├── run_demo.py            # single-click demo launcher (safe, offline)
├── eval_pcap.py           # offline PCAP evaluation with labels + P/R/F1
├── app/
│   ├── security_center.py # orchestrator (NIDS + Guardian + dashboard)
│   ├── config.py          # centralized config (F8)
│   ├── nids/              # signature engine, PCAP replay bridge, ML (off)
│   ├── guardian/          # watchdog monitor, ransomware + honeytoken detectors
│   ├── dashboard/         # Flask + SocketIO UI (offline-first, F4)
│   └── utils/             # MITRE map, incident-grouped risk score, PDF
├── data/                  # generated sample PCAPs + demo scripts
├── pcaps/                 # engine capture exports + labels.json (F5)
├── tests/                 # 143-test suite (offline, temp dirs only)
└── runtime/               # generated local data (ignored by source control)
```

`attacker/` contains bounded lab tooling for authorized tests. `victim/`
contains the legacy victim-VM launcher. For the recommended setup, run HSC
on the Windows host and use Kali only on the isolated Host-only network.
