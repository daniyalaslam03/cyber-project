# Defense QA — ~25 viva questions for the HSC owner

Answer every one from memory; point at the exact code file/line and the
test that proves it. All answers assume the synthetic/demo-only stance:
**nothing here has ever been tested against live attack traffic.**

## Alerts, validation & rate limiting (F1)
1. What does an injected alert look like, and how do we know it's not a real detection?
   - `{"simulated": true}` in `api/inject_alert` (`app/dashboard/app.py`, F1); every injected alert carries it, and the PDF marks such rows "(simulated)" (`report_gen.py`, F7).
2. What severity values are allowed, and what happens to numbers/`None`/lists?
   - Only `LOW/MEDIUM/HIGH/CRITICAL`; anything else → HTTP 400 (`app/dashboard/app.py`, F1). Also covers `src_ip`/`dst_ip`/… being strings only.
3. Rate limit: shape, window, and what happens past it?
   - Sliding window, 20 requests / 10 s per app instance, checked *before* validation → 429 (`app/dashboard/app.py`, F1).
4. What does `/api/health` return?
   - `{"status":"ok","alerts":N}` — cheap liveness probe (F1).
5. Where do broadcaster failures get logged?
   - `logger.exception(...)` inside `alert_broadcaster`, `hsc.dashboard` logger (F1); no silent `pass`.

## Honeytoken / infostealer (F3)
6. How is the honeytoken planted, and why before the observer starts?
   - `InfostealerDetector(alert_callback, protected_folder)` seeds `passwords_honeytoken.txt` before scheduling; the seeding write is never an observed event (`monitor.py`, F3).
7. What does an access to the honeytoken produce?
   - `INFOSTEALER` CRITICAL, `reason: "honeytoken_access"`, `confidence: 0.99` (`infostealer_detector.py`, F3).
8. Is this a real credential-store monitor?
   - No — it only watches the decoy file in the protected folder; read-only browser-credential theft is explicitly out of scope (`docs/DETECTION_RULES.md`).

## Offline dashboard (F4)
9. How does the UI decide LIVE vs POLLING vs OFFLINE?
   - `LIVE` if the browser defines a global `io`; otherwise 3 s polling of `/api/alerts`; pill colored by `is-polling` (amber) (F4, `dashboard.js`).
10. Any remote assets in `index.html`?
   - None; local CSS/JS only and no `http://`/`https://`/`cdnjs` anywhere in comments (F4, asserted by `TestOfflineDashboard`).

## Labeled evaluation (F5)
11. How many pcaps are labeled, and are the labels ground truth?
   - 11, provenance-based justifications (`pcaps/labels.json`), NOT ground truth — they name the rule that exported each capture.
12. What does `sample_attacks_v2.pcap` expect, and why wasn't v3 generated?
   - PORT_SCAN + ICMP_FLOOD + PAYLOAD_SUSPICIOUS, 100 % P/R/F1; v3 duplicates v2 with no new signal.
13. What are the micro-averages over the 11 labeled captures?
   - P 53 %, R 100 %, F1 69 %; recall 100 % because co-fires are honest FPs, never relabeled.
14. Why did `dns_flood` time out before, and how was it fixed?
   - `conn.commit()` per DNS-query packet (~120 s); fixed by batched commits every `DB_COMMIT_INTERVAL = 100` inserts inside `db_lock` (`DB_COMMIT_INTERVAL` constant + `_dns_inserts_since_commit`, reset by `reset_engine_state()`), ~17 s now.

## MITRE mapping (F6)
15. Exact mapping table? (the full list: PORT_SCAN T1046, SYN/ICMP/UDP/DNS_FLOOD T1498.001, DDOS T1498, RANSOMWARE T1486, INFOSTEALER T1555.003, ARP_SPOOF T1557.002, BEACONING/C2_BEACON T1071, PAYLOAD_SUSPICIOUS T1190, experimental T0000)
16. Why was T1043 removed?
   - Deprecated upstream; its former user (`TCP_ANOMALY`) now lands in the unmapped bucket; unknown types never raise (fall back to T0000).

## Incident scoring & report (F7)
17. How does incident grouping change scoring?
   - Key `(type, src_ip, dst_ip, proto)`: first alert full weight, repeats 20 %, cap 10 repeats/incident, total ≤100 (`risk_calculator.py`, F7).
18. What does the PDF do at >25 alerts, and what's in the Limitations box?
   - Last 25 rows only (cap, F7); limitations states synthetic-only data, simulated markers, offline ML default, approximate MITRE mappings.
19. What does `expected: null` mean in labels.json?
   - Entry excluded from P/R/F1 metrics (code supports it; none used currently).

## Config & hardening (F8)
20. Where does `HOME_IP` live now, and how is it overridden?
   - `app/config.py` (`HOME_IP`, F8); `HSC_HOME_IP` env var overrides; engine imports from config; the fallback is loopback until the lab launcher sets the monitored IP.
21. What's wrong with bare `except: pass` in `core.py`, and what replaced it?
   - Failures were swallowed silently; now counted in `wrapper.rule_errors` and logged, plus `packets_processed` (F8); `stop()` logs "processed N packets, M rule errors".
22. What grows unbounded without the fix, and how is it bounded?
   - `_last_alert_time` dict (one entry per incident key); capped at 512, move-to-end + oldest-eviction (F8).
23. How does the orchestrator stop Guardian cleanly?
   - `start_guardian()` registers watchdog observers; `stop_guardian()` stops+joins them, idempotent, flips a loop flag (F8, `monitor.py`); called from `security_center.stop()`.

## API token (F9, optional)
24. When is `/api/*` protected?
   - Only when `HSC_API_TOKEN` is set; header `X-HSC-Token` or `?token=` query; constant-time compare via `secrets.compare_digest`; `/` stays open (F9).

## Operations & safety
25. Where does HSC store generated data?
   - Under `runtime/` by default (database, generated captures and PDF reports); this directory is local runtime state and should not be committed.
26. Which network traffic should be used for the academic demonstration?
   - Only traffic between the Windows host and the user-controlled Kali VM on the isolated VirtualBox Host-only network. Keep firewall actions disabled unless explicitly testing in a disposable lab.
