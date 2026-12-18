# Demo Runbook

Safe demo only: **no live traffic is sniffed or sent.** All network
evidence is PCAP replay; all host evidence is synthetic file events in
temp folders. Never run `attacker/attacker_toolkit.py` or
`run_full_demo.py`.

## Before the demo (5 min)

```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q            # sanity: full suite green (~35 s)
```

- Confirm `pcaps/` and `data/sample_attacks*.pcap` are untouched
  (they are; the test suite only writes to temp dirs).
- Close other terminal windows on the demo machine.

## Live demo (10 min)

1. **Start HSC**
   ```cmd
   python run_demo.py
   ```
   Opens `http://localhost:5000`. PCAP replay of `data/sample_attacks.pcap`
   starts automatically; the header pill reads **LIVE** (Socket.IO
   stream) or **POLLING** (3 s fetch of `/api/alerts` if the socket
   library is absent) — F4 offline-first design, no CDN.

2. **Point 1 — network detections.** Replay alerts fill the feed
   (`DDOS`, `SYN_FLOOD`, `PORT_SCAN`, `ICMP_FLOOD`,
   `PAYLOAD_SUSPICIOUS`). Explain each with its threshold
   (`docs/DETECTION_RULES.md`) and its MITRE row. Note the risk score
   moving — incident-grouped scoring (F7): repeats of the same incident
   are discounted, not double-counted.

3. **Point 2 — inject a simulated alert.** Use the header's
   **Simulate Ransomware** / **Simulate Infostealer** buttons, or:
   ```cmd
   curl -X POST http://localhost:5000/api/inject_alert ^
        -H "Content-Type: application/json" ^
        -d "{\"type\":\"INFOSTEALER\",\"severity\":\"CRITICAL\",\"src_ip\":\"10.0.0.9\"}"
   ```
   The alert arrives with `"simulated": true` and `source: DEMO_INJECT` —
   the dashboard shows it in the feed but the PDF marks it
   "(simulated)". Rate limit is 20/10 s per app instance (429 beyond).

4. **Point 3 — export the PDF.** Click **Export PDF Report** → a fresh
   `runtime/reports/executive_summary.pdf` (generated on demand).
   Walk through the threats table (capped at 25 rows, F7) and the
   Limitations box that states the data is synthetic.

5. **Point 4 — firewall guardrail.** Click **Block IP** on any alert:
   with `HSC_ENABLE_FIREWALL` unset you get a 403 explaining it is
   disabled by design. Tests exercise the command construction with a
   *mocked* `subprocess` only — no `netsh`/`iptables` has ever been
   executed.

6. **Point 5 — stop cleanly.** Ctrl-C in the launcher; the NIDS wrapper
   and the watchdog observer both stop and log their processing summary
   ("processed N packets, M rule errors" — F8).

## Optional: offline evaluation on the same machine

```cmd
python eval_pcap.py --speed fast
```

All 11 labeled captures replay in isolated temp workers; P/R/F1 over
unique alert types is printed per file and micro-averaged
(see `reports/evaluation_results.md`). Nothing in `pcaps/` or the
project DB is modified.

## If something looks wrong

| Symptom | Likely cause / fix |
|---|---|
| Port 5000 busy | another HSC instance running; `netstat -ano \| findstr :5000` |
| Feed stuck on OFFLINE | JS polling failing; check the dashboard server log |
| Replay "timed out" on a large PCAP | the engine's DNS-logging batch commit was added in F5; update if on an old checkout |
| `INFOSTEALER` alert before demo start | the honeytoken was just seeded/re-read; explain it's the decoy (F3) |
| Windows `PermissionError` on temp DB at test exit | known harmless cleanup noise on Windows (open SQLite handle); suite still green |
