# Limitations and Future Work

Honest statement of what this project does **not** claim. The included PCAP
metrics are historical offline results. The Windows-host/Kali lab supports live
packet observation, but live detection quality and latency still require
measurement on the target Windows/Npcap setup.

## Known limitations

1. **Live-traffic validation remains environment-dependent.** The host-only
   launcher configures live capture, but this package has not been validated
   on the target Windows/Npcap/Kali installation. Real latency-to-alert and
   live detection rates must be measured there. Firewall blocking remains
   disabled by default.
2. **Threshold-based signatures.** Detections fire when a *rate or count*
   crosses a threshold; slow scans under the port threshold, encrypted C2
   channels, and protocol-fingerprint evasion are not detected.
3. **Co-firing false positives.** Engine-export PCAPs contain a burst's
   packets, so on replay multiple rules can trip on the same traffic
   (e.g. a DNS-flood capture also co-fires `udp_flood`/`ddos`). These are
   reported as honest FPs in `reports/evaluation_results.md`, not
   relabeled. Precision 53 % micro-average reflects this.
4. **Non-monotonic timestamps.** Some recorded PCAPs have backward-moving
   `pkt.time`, which can make the replay cooldown's `last_packet_time`
   suppress an alert. Deterministic and documented
   and should be considered when interpreting replay results.
5. **Ransomware process kill is a placeholder.** `_guess_offending_pid`
   returns `None`; the engine backs up and restores, but does not
   identify or terminate the offending process.
6. **Infostealer = honeytoken only.** The detector catches filesystem events on
   a known decoy file on every platform, and *reads* of it only where the
   OS file watcher reports opens (Linux/inotify). On Windows a read-only
   theft of the decoy is invisible to the watcher. It does not monitor
   real browser credential stores and cannot block anything.
7. **ML is off by default and unvalidated.** No trained model or labelled
   dataset ships. The 6.4 tests prove wiring/defaults only;
   `ML_ANOMALY`/`ANOMALY`/`TCP_ANOMALY` map to T0000 "Unmapped
   (experimental)".
8. **MITRE mappings are approximate.** Educational justifications; verify
   at attack.mitre.org before citing.

## Future work

1. **Trained offline model.** Build a labelled baseline, train the
   Isolation Forest offline, and add recall/precision claims — only then
   present ML detection quality.
2. **Real credential-store monitoring.** Observe (not just simulate)
   browser/wallet access, with a process allowlist, and report PID.
3. **Process identification for Guardian.** Capture the writer PID and
   implement a real (opt-in, admin-only) kill instead of the placeholder.
4. **Ground-truth labels.** Generate labeled PCAPs with a known-correct
   alert set so P/R/F1 is a true measurement rather than a provenance
   justification.
5. **Inline response.** Move from a one-click host firewall rule to an
   inline block in an isolated lab, and measure real block behaviour.
6. **Live-latency measurement.** Time-to-alert on a controlled live
   capture (in a safe lab), reported as milliseconds, not a demo.

## Runtime data and safety

- Generated database files, packet-capture exports and PDF reports are written under `runtime/`; do not commit this directory.
- Use only the isolated VirtualBox Host-only lab for active network testing.
- High-rate flooding and ARP-poisoning demonstrations are not required for the academic presentation.
- Endpoint ransomware and infostealer examples are simulations; they do not provide full endpoint protection.
