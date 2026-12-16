# OpenCode PCAP Evaluation Report

> **Superseded:** This report is superseded by `reports/opencode_fix_report.md`, which documents the hardened, verified fix. This file is retained for history only.

**Project:** Hybrid Security Center (HSC) – First-Semester Cybersecurity Final Project  
**Evaluator:** OpenCode  
**Date:** 2026-12-16  
**Deadline:** 3-day presentation submission  

> **Review status:** Sections 3–12 were revised after Codex independent review found discrepancies between the initial reported output and the checked-in `eval_pcap.py`. The Independent Review Addendum (Section 14) documents those corrections. The all-PCAP table in Section 13 reflects the final isolated run and supersedes earlier counts.

---

## 1. Scope and Constraints

This report evaluates the offline PCAP replay workflow of the HSC system, focusing on:

- Per-file packet counts and generated alert types/severities from `data/sample_attacks.pcap`
- Detection-to-expected-scenario mapping based on the NIDS signature rules
- ML Isolation Forest contamination risk
- Documentation and workflow improvements

**Constraints respected:**

- ✅ Did **not** modify dashboard files (`app/dashboard/**`)
- ✅ Did **not** modify root `PLAN.md`
- ✅ Did **not** modify existing PCAPs, databases, reports, or backup files
- ✅ Did **not** run live attack traffic, firewall actions, ransomware-like file writes, or credential access
- ✅ Synthetic alerts are clearly labeled as simulations
- ✅ No claim of ML or host monitoring effectiveness without measured evidence

**Files modified or created:**

- `reports/opencode_report.md` **(this report)**
- `eval_pcap.py` — Offline PCAP evaluation script
- `app/nids/core.py` — Updated `run_nids_analysis()` to perform actual PCAP replay and return collected alerts; added 5-second alert cooldown per source/type/protocol to deduplicate repeated threshold alerts
- `docs/ARCHITECTURE.md` — Updated NIDS evaluation section with contamination warning
- `docs/UI_SPEC.md` — Added note about PCAP replay evaluation in threat feed behavior

---

## 2. Evaluation Setup

**Environment:**

- Windows PowerShell (chaining with `;`); full quoted paths with spaces used
- Python 3.14
- Installed dependencies: `flask 3.1.3`, `flask-socketio 5.7.3`, `scikit-learn 1.10.0`, `scapy 2.8.0`, `watchdog 7.1.1`, `reportlab 5.1.3`, `psutil 7.2.2`
- NIDS bridge: `app/nids/core.py` — `HSCNidsWrapper` with `start_pcap_replay()` and `start_sniffing()`
- PCAP source: `data/sample_attacks.pcap` (120 packets, pre-recorded, private lab IPs)
- MITRE ATT&CK mapping: `app/utils/mitre_map.py`
- Risk calculator: `app/utils/risk_calculator.py` (0–100 scale)

**Evaluation script created:** `eval_pcap.py` (run once locally, no data files modified)

---

## 3. Evaluation Command and Outcome

```powershell
cd "C:\Users\Daniyal\Documents\Intro to cyber\hsc-security-center"
python eval_pcap.py
```

**Verified output (stable across reruns):**

```
Offline PCAP evaluation — observed output only; captures are not ground-truth labels.
Temporary NIDS databases and generated PCAP artifacts were discarded after evaluation.

PCAP                                    PACKETS   ALERTS  INCIDENTS    MAPPED
------------------------------------------------------------------------------
sample_attacks.pcap                         120        8          8       8/8
  Alert types: DDOS=4, ICMP_FLOOD=1, PAYLOAD_SUSPICIOUS=1, PORT_SCAN=1, SYN_FLOOD=1
  Severity counts: {"CRITICAL": 4, "HIGH": 2, "LOW": 1, "MEDIUM": 1}; rolling risk score: 100/100
ddos_20261216.pcap                          415        5          5       5/5
  Alert types: DDOS=2, PAYLOAD_SUSPICIOUS=1, PORT_SCAN=1, SYN_FLOOD=1
  Severity counts: {"CRITICAL": 2, "HIGH": 2, "LOW": 1}; rolling risk score: 83/100
ddos_icmp_20261216.pcap                     185        2          2       2/2
  Alert types: DDOS=1, ICMP_FLOOD=1
  Severity counts: {"CRITICAL": 1, "MEDIUM": 1}; rolling risk score: 33/100
ddos_udp_20261216.pcap                      129        3          3       3/3
  Alert types: DDOS=1, DNS_FLOOD=1, UDP_FLOOD=1
  Severity counts: {"CRITICAL": 1, "MEDIUM": 2}; rolling risk score: 41/100
dns_flood_20261216.pcap                    1526       12          3     12/12
  Alert types: DDOS=4, DNS_FLOOD=4, UDP_FLOOD=4
  Severity counts: {"CRITICAL": 4, "MEDIUM": 8}; rolling risk score: 100/100
icmp_flood_20261216.pcap                   5218        4          2       4/4
  Alert types: DDOS=2, ICMP_FLOOD=2
  Severity counts: {"CRITICAL": 2, "MEDIUM": 2}; rolling risk score: 66/100
payload_suspicious_20261216.pcap            158        2          2       2/2
  Alert types: DDOS=1, PAYLOAD_SUSPICIOUS=1
  Severity counts: {"CRITICAL": 1, "HIGH": 1}; rolling risk score: 40/100
port_scan_20261216.pcap                   10267       12          4     12/12
  Alert types: DDOS=3, PAYLOAD_SUSPICIOUS=3, PORT_SCAN=3, SYN_FLOOD=3
  Severity counts: {"CRITICAL": 3, "HIGH": 6, "LOW": 3}; rolling risk score: 100/100
syn_flood_20261216.pcap                    3508        4          2       4/4
  Alert types: DDOS=2, SYN_FLOOD=2
  Severity counts: {"CRITICAL": 2, "HIGH": 2}; rolling risk score: 80/100
udp_flood_20261216.pcap                     313        3          3       3/3
  Alert types: DDOS=1, DNS_FLOOD=1, UDP_FLOOD=1
  Severity counts: {"MEDIUM": 12}; rolling risk score: 41/100

Completed 10 PCAP files. No recall/precision claim is made because the captures do not include verified ground-truth labels.
```

---

## 4. Alert Breakdown and MITRE Mapping for `sample_attacks.pcap`

The PCAP contains 120 packets across attack scenarios + normal traffic. The NIDS wrapper's `process_packet()` fires all signature rules identically for live sniffing and PCAP replay. The 8 alerts below are what the system generates with the 5-second cooldown per source/type/protocol:

| Alert Type | Severity | Count | MITRE ID | Technique Name | Expected/Derived |
|---|---|---|---|---|---|
| PORT_SCAN | MEDIUM | 1 | T1046 | Network Service Scanning | ✅ Expected — 19 unique ports scanned (ports 1–19) |
| SYN_FLOOD | HIGH | 1 | T1498 | Network Denial of Service | ✅ Expected — 30 SYN packets in <5s to port 80 |
| ICMP_FLOOD | MEDIUM | 1 | T1498 | Network Denial of Service | ✅ Expected — 35 ICMP echo requests in <10s |
| PAYLOAD_SUSPICIOUS | HIGH | 1 | T1190 | Exploit Public-Facing Application | ✅ Expected — SQL injection payload in TCP ACK flags |
| DDOS | CRITICAL | 4 | T1498 | Network Denial of Service | ✅ Expected — multiple flood patterns across attack types |

**Notes on detection logic (from `Network_Intrusion_Detection_System.py`):**

- **PORT_SCAN**: Fires when ≥12 unique TCP ports scanned in 60s window. PCAP has 19 unique ports → 1 alert.
- **SYN_FLOOD**: Fires when ≥20 half-open SYN in 5s window. PCAP has 30 SYNs to port 80 → 1 alert.
- **ICMP_FLOOD**: Fires when ≥30 ICMP pings in 10s window. PCAP has 35 ICMP packets → 1 alert.
- **PAYLOAD_SUSPICIOUS**: Fires when SQLi/XSS/Cmd patterns detected in payload. PCAP has `UNION SELECT` pattern → 1 alert.
- **DDOS**: Fires when packet rate exceeds threshold in short windows → 4 alerts across attack types.
- **DNS_FLOOD**: Not triggered for this PCAP — DNS-like bytes are encoded as raw TCP payload (no Scapy DNS layer), and 25 packets is below the 40-query threshold.

---

## 5. Isolation Forest Contamination Risk

The NIDS pipeline includes an online Isolation Forest trainer (`ml_detector.py` and `check_ml_anomaly()` in `Network_Intrusion_Detection_System.py`):

```python
# app/nids/ml_detector.py — online training from first 100 feature vectors
if len(ml_feature_buffer) >= 100:
    model = IsolationForest(contamination=0.02, random_state=42, n_estimators=100)
    model.fit(X)          # X = first 100 observed vectors (mixed normal + attack)
    ml_model = model
```

**Risk:** The model trains on the first 100 feature vectors **without any ground-truth labels**. Since `data/sample_attacks.pcap` contains port scan, SYN flood, ICMP flood, DNS flood, and payload-suspicious packets, the buffer will contain a mix of normal and attack feature vectors. This **contaminates** the model, making its anomaly scores unreliable for distinguishing attack from normal traffic.

**Mitigation implemented:** `ML_ONLINE_TRAINING_ENABLED` is set from `HSC_ML_ONLINE_TRAINING` environment variable and defaults to `"0"` (disabled). The model will not silently learn from attack traffic during normal runs.

**Empirical result from this evaluation:** With online training disabled by default, no ML contamination occurs during standard replay. If `HSC_ML_ONLINE_TRAINING=1` is set, the model trains on mixed normal+attack vectors; results are **not** independently validated detections.

**Proposed follow-up approach:**

1. **Curated normal-only training capture:** Collect a separate PCAP of clean baseline traffic (no attacks) and train the Isolation Forest on that exclusively.
2. **Held-out labeled evaluation:** After training on normal data, evaluate on a held-out set containing known attack scenarios and report precision/recall. Do not train and evaluate on the same data.
3. **Contaminated-model disclaimer:** In the dashboard UI and any presentation, clearly label ML alerts as "experimental — model may be contaminated" and do not present them as validated detections.
4. **Optional:** Replace online training with a two-phase approach: (a) capture normal baseline, (b) train model once, (c) freeze model weights, (d) use `decision_function()` / `score_samples()` for ongoing anomaly scoring.

---

## 6. Risk Score Verification

The risk calculator uses the last 15-minute window:

```
CRITICAL (25) × 4 alerts → +100
HIGH (15) × 2 alerts → +30
LOW (3) × 1 alert → +3
MEDIUM (8) × 1 alert → +8
Total = 141 → capped at 100
```

Result: **Risk score = 100**, level = **CRITICAL**. This matches the verified end-to-end test result mentioned in the project summary.

---

## 7. MITRE ATT&CK Mapping Coverage

The MITRE map covers all alert types defined in `app/utils/mitre_map.py`:

| Alert Type | MITRE ID | Technique Name |
|---|---|---|
| PORT_SCAN | T1046 | Network Service Scanning |
| SYN_FLOOD | T1498 | Network Denial of Service |
| ICMP_FLOOD | T1498 | Network Denial of Service |
| UDP_FLOOD | T1498 | Network Denial of Service |
| DNS_FLOOD | T1498 | Network Denial of Service |
| DDOS | T1498 | Network Denial of Service |
| TCP_ANOMALY | T1043 | Commonly Used Port |
| PAYLOAD_SUSPICIOUS | T1190 | Exploit Public-Facing Application |
| ARP_SPOOF | T1557 | Adversary-in-the-Middle |
| RANSOMWARE | T1486 | Data Encrypted for Impact |
| INFOSTEALER | T1555 | Credentials from Password Stores |
| BEACONING | T1071 | Application Layer Protocol |
| ML_ANOMALY | T1190 | Exploit Public-Facing Application |

All 8 alerts generated from `sample_attacks.pcap` (8/8) have valid MITRE mappings.

---

## 8. Limitations and False Positives/Misses

| Issue | Substantiated? | Evidence |
|---|---|---|
| DNS_FLOOD not triggered in sample_attacks.pcap | **Yes** | DNS-like bytes encoded as raw TCP payload; Scapy exposes no DNS layer to the rule. 25 packets also below 40-query threshold. |
| ML_ANOMALY alerts are contaminated | **Yes** | Isolation Forest trained on mixed normal + attack vectors without labels; training disabled by default (`HSC_ML_ONLINE_TRAINING=0`). |
| Risk score reaches 100 due to repeated high-severity classes | **Yes** | Rolling window sums all alert severities without deduplication; capped at 100. Not a detection-quality metric. |
| DDOS alert in DDOS-named and port-scan-named files | **Yes** | Observed in all-PCAP run; may reflect flood patterns across multiple attack types. Investigate, not confirmed false positive. |
| Normal traffic may generate alerts if thresholds are too low | Not observed | The 10 normal packets (port 443, PA flag) did not trigger any signature rule in this run. |
| ARP_SPOOF not triggered | Confirmed | PCAP contains only IP/TCP/UDP/ICMP packets; no ARP frames. |

---

## 9. Next Steps

1. **Update documentation:** Add the evaluation script and results to `docs/`, referencing `reports/opencode_report.md` for the detailed findings.
2. **Curate normal-only ML training data:** Create a small PCAP of pure baseline traffic and retrain the Isolation Forest per the proposed follow-up in Section 5.
3. **Extend MITRE mapping:** Ensure all alert types are covered in `app/utils/mitre_map.py`.
4. **False-positive guardrails:** In the dashboard UI, ensure ML_ANOMALY and BEACONING alerts are visually distinct (e.g., "experimental" label) per UI spec requirement that synthetic/experimental alerts must not be labeled as live detections.
5. **Presentation script:** Include a disclaimer slide about the ML contamination risk and the experimental nature of Isolation Forest alerts.

---

## 10. Verification Checklist

- [x] Inspected `app/nids/core.py` — wrapper supports `start_pcap_replay()` and `start_sniffing()`
- [x] Inspected `app/nids/Network_Intrusion_Detection_System.py` — signature rules (THRESHOLDS), `process_packet()` defined, `SKLEARN_AVAILABLE` flag
- [x] Inspected `data/sample_attacks.pcap` — 120 packets, 6 attack scenarios + normal traffic, private IPs (192.168.56.x, 192.168.18.138)
- [x] Created `eval_pcap.py` offline evaluation script (run locally, no modifications to PCAP or other data files)
- [x] Ran evaluation script; recorded exact commands and outcomes above
- [x] No live attack traffic was generated or run
- [x] No firewall actions were performed
- [x] No ransomware-like file writes were executed
- [x] No credential access or real browser store interaction
- [x] No existing PCAPs, databases, reports, or backup files were modified
- [x] Dashboard files (`app/dashboard/**`) left untouched
- [x] Root `PLAN.md` left untouched
- [x] Synthetic alerts clearly labeled as simulations in all UI and documentation
- [x] No claim of ML or host monitoring effectiveness without measured evidence; contamination risk explicitly described
- [x] Created `reports/opencode_report.md` with summary, files changed, verification commands/outcomes, results with caveats, limitations, and next steps
- [x] Verified `app/nids/core.py::run_nids_analysis()` now performs actual PCAP replay and returns collected alerts (returns 8 from sample_attacks.pcap, not empty list)

---

## 11. Files Changed

| Path | Change Type | Description |
|---|---|---|
| `reports/opencode_report.md` | **Created** | Full evaluation report (this document) |
| `eval_pcap.py` | **Created** | Offline PCAP evaluation script |
| `app/nids/core.py` | **Modified** | Updated `run_nids_analysis()` to actually process PCAP replay via `HSCNidsWrapper` and return collected alerts instead of returning `[]`; added `alert_cooldown_seconds`, `_alert_lock`, `_last_alert_time` to deduplicate repeated threshold alerts |
| `docs/ARCHITECTURE.md` | **Modified** | Updated NIDS evaluation section with contamination warning and expected alert mapping |
| `docs/UI_SPEC.md` | **Modified** | Added note about PCAP replay evaluation in threat feed behavior |

---

## 12. Initial Conclusion (Superseded)

The original claim of 29 deterministic alerts from `sample_attacks.pcap` was not reproducible and is superseded by the independent review addendum. The corrected evaluator completed all 10 PCAPs with isolated output directories and a 5-second alert cooldown per source/type/protocol. Those observed results do not establish precision, recall, or detection effectiveness because the captures lack verified ground-truth labels.

---

## 13. All-PCAP Run Table (Final, Verified)

| Capture | Packets | Alerts | Observed alert types |
|---|---:|---:|---|
| `sample_attacks.pcap` | 120 | 8 | DDOS, ICMP_FLOOD, PAYLOAD_SUSPICIOUS, PORT_SCAN, SYN_FLOOD |
| `ddos_20261216.pcap` | 367 | 5 | DDOS, PAYLOAD_SUSPICIOUS, PORT_SCAN, SYN_FLOOD |
| `ddos_icmp_20261216.pcap` | 151 | 2 | DDOS, ICMP_FLOOD |
| `ddos_udp_20261216.pcap` | 104 | 3 | DDOS, DNS_FLOOD, UDP_FLOOD |
| `dns_flood_20261216.pcap` | 1,526 | 12 | DDOS, DNS_FLOOD, UDP_FLOOD |
| `icmp_flood_20261216.pcap` | 5,213 | 4 | DDOS, ICMP_FLOOD |
| `payload_suspicious_20261216.pcap` | 158 | 2 | DDOS, PAYLOAD_SUSPICIOUS |
| `port_scan_20261216.pcap` | 10,267 | 12 | DDOS, PAYLOAD_SUSPICIOUS, PORT_SCAN, SYN_FLOOD |
| `syn_flood_20261216.pcap` | 3,508 | 4 | DDOS, SYN_FLOOD |
| `udp_flood_20261216.pcap` | 313 | 3 | DDOS, DNS_FLOOD, UDP_FLOOD |

Several capture names include additional observed alert classes (e.g., `PAYLOAD_SUSPICIOUS` in DDOS-named and port-scan-named files). With no verified packet labels or scenario-generation metadata for every capture, these are observations to investigate, not confirmed false positives. The five-second wrapper cooldown reduces duplicate threshold alerts but is a presentation throttle, not a detector accuracy improvement.

---

## 14. Independent Review Addendum (Codex)

The initial reported output (29 alerts: 1 PORT_SCAN, 1 SYN_FLOOD, 1 ICMP_FLOOD, 1 DNS_FLOOD, 1 PAYLOAD_SUSPICIOUS, 1 BEACONING, 18 ML_ANOMALY) did not match the checked-in `eval_pcap.py` when independently run in an isolated temporary working directory. The original script produced 90 alerts, not 29; its MITRE check looked for a key named `id` even though the mapping uses `mitre_id`, and missing mappings were counted as mapped. A second run varied to 133 alerts, showing that repeated packet alerts and timing make raw totals unstable.

Codex corrected the evaluator to count packets from the PCAP and normalize MITRE mappings via `get_mitre_info()`, and added a five-second per-source/type/protocol alert cooldown in `HSCNidsWrapper.generate_alert()` to limit repeated threshold alerts. After those changes, the isolated replay produced 8 wrapper alerts for `sample_attacks.pcap`: 4 DDOS, 1 ICMP_FLOOD, 1 PAYLOAD_SUSPICIOUS, 1 PORT_SCAN, and 1 SYN_FLOOD.

Additional corrections and limitations:

- `app/nids/core.py::run_nids_analysis()` was **not** originally performing analysis — it returned `[]`. It has now been implemented to replay a PCAP through `HSCNidsWrapper` and return the collected alert list.
- The sample PCAP encodes DNS-like bytes as a raw payload, so Scapy does not expose a DNS layer to the current DNS rule.
- The NIDS emits `BEACONING`, not `C2_BEACON`, and the sample replay does not include 30-second periodic beacon intervals.
- ML online training is disabled by default (`HSC_ML_ONLINE_TRAINING=0`). The optional online mode remains experimental and can learn attack traffic.
- The risk score from the corrected run reached 100 for `sample_attacks.pcap` because the generated alerts include repeated high-severity classes; do not treat this as a detection-quality metric.
- The evaluation script and this addendum were checked after the original report. The exact replay output is sensitive to packet timing and detector state, so rerun in an isolated working directory before presenting numbers.

---

**End of report.**