# Hybrid Security Center (HSC)

**A SOC-style cybersecurity monitoring and demonstration platform**

Hybrid Security Center is an academic cybersecurity project that brings together network traffic monitoring, endpoint-folder monitoring demonstrations, and a unified dashboard. It is designed for controlled lab use and for demonstrating how different security telemetry sources can be presented in one place.

> **Lab setup:** The recommended demonstration uses a Windows host and a Kali Linux VirtualBox attacker VM connected through an isolated **Host-only** network. See [Host-only lab setup](docs/HOST_ONLY_LAB_SETUP.md) and launch with `host\start_lab.bat`. The legacy victim-VM workflow is documented in [VM lab setup](docs/VM_LAB_SETUP.md).

## Project scope and transparency

HSC is an educational monitoring project, not a production SIEM, EDR, or complete intrusion-prevention system.

- Network alerts are generated from packets observed by the selected interface or from the documented offline PCAP replay mode.
- Dashboard-injected alerts and endpoint demonstration events are synthetic and labelled as simulated.
- Detection uses signatures and heuristics; results require analyst validation.
- Some operating-system events, such as ordinary file reads on Windows, are not exposed by the current watcher implementation.
- Process identification/termination is documented as a placeholder, not a working feature.
- Firewall actions are opt-in and disabled by default.

## Main components

### 1. Network Intrusion Detection System

Location: `app/nids/`

The NIDS engine monitors selected network traffic and applies detection rules for patterns including:

- SYN, ICMP, UDP, and DNS flood-like traffic
- Port scanning and suspicious connection patterns
- ARP spoofing / potential man-in-the-middle activity
- Beaconing-like behaviour and possible data-exfiltration indicators
- TCP anomalies and suspicious payload patterns

An offline Isolation Forest anomaly detector is included as an experimental component. Online training is disabled by default because continuously training on observed traffic can contaminate the model.

See [Detection rules](docs/DETECTION_RULES.md).

### 2. Guardian endpoint demonstrations

Location: `app/guardian/`

Guardian watches a configured protected folder and demonstrates:

- Bulk-rename heuristics associated with ransomware-like activity
- Backup and restore workflow for the protected-folder demonstration
- A honeytoken demonstration using a decoy credential file

These are controlled demonstrations, not a full endpoint detection and response product.

### 3. Unified SOC dashboard

Location: `app/dashboard/`

The Flask and Flask-SocketIO dashboard brings the project telemetry into a single interface, including:

- Incident-grouped risk score and severity indicators
- Alert timeline, alert-type summaries, and top sources
- Searchable and filterable threat feed
- Alert details with event context and suggested response
- Approximate educational MITRE ATT&CK mappings
- On-demand PDF executive report
- Live socket updates, polling fallback, and connection-state feedback

Chart.js and the Socket.IO client are bundled locally for offline dashboard use.

## Quick start

### 1. Create and activate a virtual environment

```cmd
python -m venv .venv
.venv\Scripts\activate
```

### 2. Install dependencies

```cmd
pip install -r requirements.txt -r requirements-dev.txt
```

### 3. Start the demonstration

```cmd
python run_demo.py
```

Open [http://localhost:5000](http://localhost:5000) in your browser.

## Demonstration modes

- **Offline PCAP replay:** enabled by default. The sample capture is replayed through the NIDS engine; no packets are sent or sniffed in this mode. Initial critical alerts are expected because the bundled capture is a synthetic attack recording.
- **Live capture:** set `HSC_PCAP_REPLAY=0` and select the intended lab interface. Live capture may require appropriate packet-capture permissions and drivers.
- **Simulated dashboard events:** use the dashboard controls to inject labelled synthetic events.
- **PDF report:** use the dashboard export function to generate `runtime/reports/executive_summary.pdf`.
- **Firewall integration:** disabled unless `HSC_ENABLE_FIREWALL=1`. Keep it disabled for ordinary demonstrations and only test in an isolated lab with the required privileges.

## Testing and evaluation

Run the automated test suite:

```cmd
python -m pytest -q
```

Run the offline PCAP evaluation:

```cmd
python eval_pcap.py --speed fast
```

The repository includes a test suite and labelled PCAP evaluation workflow. Synthetic PCAP results are useful for repeatable project evaluation but do not establish real-world detection performance. See [Limitations and future work](docs/LIMITATIONS_AND_FUTURE_WORK.md) and the [source audit summary](AUDIT_SUMMARY.md) for the recorded verification scope and limitations.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `HSC_HOME_IP` | `127.0.0.1` | Monitored host IP; the Host-only launcher sets this for the lab |
| `HSC_HOST` | `127.0.0.1` | Dashboard bind address |
| `HSC_PORT` | `5000` | Dashboard port |
| `HSC_API_TOKEN` | Unset | Optional token protection for API and live socket |
| `HSC_ENABLE_FIREWALL` | `0` | Explicitly enables the optional firewall API |
| `HSC_ML_ONLINE_TRAINING` | `0` | Experimental online model training; leave disabled by default |
| `HSC_PCAP_REPLAY` | `1` | Enables offline PCAP replay |
| `HSC_PCAP_PATH` | `data/sample_attacks.pcap` | PCAP replay source |
| `HSC_PROTECTED_FOLDER` | `runtime/protected` | Guardian watch directory |
| `HSC_RUNTIME_DIR` | `runtime` | Runtime database, captures, and reports |

## API overview

| Endpoint | Purpose |
|---|---|
| `GET /api/alerts` | Retrieve recent alerts and current risk score |
| `GET /api/stats` | Retrieve dashboard statistics |
| `GET /api/status` | Retrieve sensor and application status |
| `POST /api/inject_alert` | Inject a labelled synthetic alert |
| `GET /api/export_report` | Generate/download the executive PDF |
| `POST /api/block_ip` | Optional firewall action; requires explicit enablement |

## Documentation

| Document | Description |
|---|---|
| [Host-only lab setup](docs/HOST_ONLY_LAB_SETUP.md) | Recommended Windows-host and Kali VM lab |
| [VM lab setup](docs/VM_LAB_SETUP.md) | Legacy victim-VM workflow |
| [Detection rules](docs/DETECTION_RULES.md) | NIDS rules, thresholds, severities, and mappings |
| [Demo runbook](docs/DEMO_RUNBOOK.md) | Guided demonstration sequence |
| [Defense Q&A](docs/DEFENSE_QA.md) | Project presentation and viva preparation |
| [Limitations and future work](docs/LIMITATIONS_AND_FUTURE_WORK.md) | Evaluation caveats and planned improvements |
| [Architecture](docs/ARCHITECTURE.md) | Components and data flow |
| [Source audit summary](AUDIT_SUMMARY.md) | Sanitization, checks performed, and verification gaps |

## Repository layout

```text
.
├── app/
│   ├── nids/          # Network monitoring and detection
│   ├── guardian/      # Protected-folder and honeytoken demonstrations
│   ├── dashboard/     # Flask + Socket.IO dashboard
│   └── utils/         # Shared utilities, risk scoring, reports
├── data/              # Sample PCAPs and demonstration data
├── pcaps/             # Capture exports and evaluation labels
├── tests/             # Automated tests
├── docs/              # Setup, architecture, rules, and runbooks
├── host/              # Recommended host-side lab launcher
├── attacker/          # Bounded authorized lab tooling
├── victim/             # Legacy victim-VM workflow
└── runtime/            # Generated local runtime data (not source)
```

## Safety

Use HSC only on systems and networks you own or are explicitly authorized to test. Keep demonstrations isolated, review the target interface before live capture, and leave firewall actions disabled unless you understand and intentionally enable them.

---

**Project maintainer:** [Daniyal Aslam](https://github.com/daniyalaslam03)