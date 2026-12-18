# Detection Rules — NIDS Signature Engine

Where to read the code: `app/nids/Network_Intrusion_Detection_System.py`
(rules + `THRESHOLDS`), `app/nids/core.py` (bridge/replay),
`app/utils/mitre_map.py` (F6 mappings), `app/utils/risk_calculator.py`
(F7 scoring).

All thresholds below are from `THRESHOLDS` in the engine (defaults; the
original GUI's `IntVar`s are mocked by the bridge). **Every alert type is
deterministic given the packet stream** — replay results are reproducible
at any speed because the clock model uses recorded packet time on replay
(wall clock in live mode).

## Network rules

| Rule | Condition (defaults) | Alert type | Severity | MITRE (F6) |
|---|---|---|---|---|
| DDoS rate | > `ddos_rate` (50) packets/s in a `ddos_window` (1 s) per source, any protocol | `DDOS` | CRITICAL | T1498 |
| SYN flood | > `syn_rate` (20) SYN/s from a source, no SYN-ACK seen | `SYN_FLOOD` | HIGH | T1498.001 |
| Port scan | > `port_scan_ports` (12) distinct destination ports in the sliding window | `PORT_SCAN` | LOW | T1046 |
| ICMP flood | > `icmp_rate` (30) ICMP/60 s | `ICMP_FLOOD` | MEDIUM | T1498.001 |
| UDP flood | > `udp_rate` (50) UDP/60 s | `UDP_FLOOD` | MEDIUM | T1498.001 |
| DNS flood | > `dns_rate` (40) DNS queries/60 s | `DNS_FLOOD` | MEDIUM | T1498.001 |
| Suspicious payload | TCP payload matches signature strings (SQLi, XSS, cmd-injection markers) **or** exceeds `payload_size` (1500) | `PAYLOAD_SUSPICIOUS` | HIGH | T1190 |
| TCP anomaly | malformed TCP flags / impossible states | `TCP_ANOMALY` | MEDIUM | T0000 (unmapped, experimental) |
| Beaconing | inter-arrival interval within `beaconing_tolerance` (2 s) of `beaconing_interval` (30 s) | `BEACONING` | CRITICAL | T1071 |
| Data exfiltration | ICMP payload > `exfil_icmp_size` (1000) or DNS > `exfil_dns_size` (512) | `DATA_EXFILTRATION` | CRITICAL | T0000 |
| ARP spoof / MITM | ARP with conflicting MAC-to-IP mapping | `MITM` / `ARP_SPOOF` | CRITICAL | T1557 / T1557.002 |
| ML anomaly | offline Isolation-Forest score < `ml_score_thresh` (-0.2); **disabled unless a trained model exists** | `ML_ANOMALY` | HIGH | T0000 (unmapped, experimental) |

## Guardian (host layer)

| Detector | Condition | Alert type | Severity | MITRE (F6) |
|---|---|---|---|---|
| Ransomware heuristic | bulk file create/**rename**/modify inside the protected folder inside a short window (a rename to a ransom extension such as `.locked` also fires; the original file is restored from the first-known-good backup); restore is suppressed for `RESTORE_SUPPRESSION_SECONDS` (30 s) after a restore | `RANSOMWARE` | CRITICAL | T1486 |
| Infostealer honeytoken (F3) | any modify/create/delete/rename of the seeded `passwords_honeytoken.txt` decoy, **plus reads where the OS watcher reports them (Linux/inotify only; Windows cannot see reads)** | `INFOSTEALER` | CRITICAL | T1555.003 |

Guardian specifics: distinct-file heuristic (`MAX_FILES_PER_WINDOW = 5`)
prevents a single-file editor from tripping the bulk heuristic; alert
repeats are rate-limited by `ALERT_COOLDOWN_SECONDS` (60 s). Process kill
is an honest placeholder (`_guess_offending_pid` returns `None`),
documented in `docs/LIMITATIONS_AND_FUTURE_WORK.md`.

## Alert cooldown (bridge)

`app/nids/core.py` deduplicates: one alert per
`(type, src, dst, proto)` key per `alert_cooldown_seconds` (5 s) — in
replay mode the cooldown follows the *recorded* packet clock, so results
are speed-independent. The state dict is bounded (F8, 512 keys,
move-to-end eviction).

## Risk score (F7)

0–100, rolling 15-minute window, severity weights CRITICAL 25 / HIGH 15 /
MEDIUM 8 / LOW 3. Alerts are **incident-grouped** on
`(type, src_ip, dst_ip, proto)`: the first alert of an incident scores
full weight, each repeat scores 20 %, repeats capped at 10 per incident,
total capped at 100. Levels: SAFE ≤30, CAUTION ≤60, DANGER ≤85, CRITICAL
>85.

## MITRE mapping (F6) — read this in the viva

Mappings are **approximate educational justifications, not official
equivalences** — verify anything you cite at attack.mitre.org. The four
flood sub-rules map to T1498.001 (Network DoS) while the generic DDoS
rate rule maps to the parent T1498; INFOSTEALER maps to T1555.003 but
only as a demonstration (the alert comes from a honeytoken file, not a
real password store); experimental types (ML/ANOMALY/TCP_ANOMALY) are
deliberately left at T0000 "Unmapped (experimental)" rather than forcing
a guess. Deprecated T1043 was removed.

## What is NOT detected

- Encrypted C2 channels, protocol-fingerprint evasion, slow scans under
  the port threshold — signature rules are threshold-based.
- Read-only credential theft (no credential-store monitoring); the
  infostealer demo only proves *access to a known decoy* is caught.
- ML: no trained model ships; `ML_ANOMALY` only fires if a model file
  exists and scoring is below threshold — and the tests never claim
  detection quality.
