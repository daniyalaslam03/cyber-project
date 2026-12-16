# OpenCode Fix Report — Hybrid Security Center (HSC)

**Project:** Hybrid Security Center (HSC) – First-Semester Cybersecurity Final Project
**Executor:** OpenCode
**Date:** 2026-12-16
**Status:** All phases 4.1 → 8.5 complete. 51/51 tests passing. Protected files verified unchanged (SHA-256 vs safety backup).

This report is the final deliverable of the "Fix, Harden, and Polish" master task. It supersedes the findings and recommendations in `reports/opencode_report.md` (that file now carries a one-line superseded note only).

---

## 0. Safety rules honored (and how they were verified)

| Constraint | Status | Verification |
|---|---|---|
| No live attack traffic, no packet sniffing, no sent packets | Held | All network tests use synthetic/scapy-constructed packets or PCAP replay from disk; no socket is bound except none — the dashboard test client binds no port (`create_dashboard_app(hsc, run=False)`). |
| `attacker/attacker_toolkit.py` and `run_full_demo.py` never executed | Held | Neither file was run; they are untouched and remain in `attacker/` and project root as found. |
| Firewall paths tested with `unittest.mock` only | Held | `test_dashboard_api.py` monkeypatches `subprocess.run`; no `netsh`/`iptables` command is ever executed. The route is disabled by default (`HSC_ENABLE_FIREWALL` unset) and a test asserts the disabled path makes **zero** subprocess calls. |
| `pcaps/` untouched | Verified | All 9 `pcaps/*.pcap` files SHA-256-identical to the safety backup `..\hsc-backup-before-opencode\pcaps\`. No new files in `pcaps/`. |
| `data/sample_attacks.pcap` (v1) untouched | Verified | SHA-256-identical to backup; the v2 generator has an explicit guard that refuses to overwrite an existing v1 file. |
| `nids_alerts_enhanced.db` (project) untouched | Verified | SHA-256-identical to backup. Tests that import the engine `chdir` into a `tempfile.TemporaryDirectory` **before** import, so the engine's CWD-relative DB lands in a temp dir, and the engine connection is closed at exit so cleanup succeeds. |
| `backups/` untouched | Verified | All 18 files in `backups/` and `backups/protected/` SHA-256-identical to backup; no new files. File-monitor tests monkeypatch `ransomware_engine.BACKUP_ROOT` to a temp dir and assert nothing leaked into the project `backups/`. |
| Existing `reports/` files unmodified | Verified | All 5 pre-existing report files SHA-256-identical to backup. Exceptions, both explicitly authorized by the task: one-line superseded note added to `opencode_report.md`, and this new file `opencode_fix_report.md` (plus the earlier `pcap_timing.txt` deliverable from phase 4.4). |
| Cleanup = move to `_archive/`, never delete | Held | Two stray-artifact sets created earlier by engine import-time side effects (a `pcaps/` folder and a `nids_alerts_enhanced.db` in `C:\Users\Daniyal\Documents`) were moved to `_archive\stray_Documents_pcaps_20261216\` and `_archive\stray_Documents_nids_alerts_enhanced.db_20261216`. Nothing was deleted. |
| Synthetic/demo alerts labeled as simulations | Held | Injected/demo alert payloads carry labels such as `"persistence smoke (simulation)"`; dashboard inject alerts are sourced `DEMO_INJECT`; the ML anomaly tests use explicit mock models and no trained data. |
| Online ML off by default; ML not presented as validated | Held | See §7. The default env value disables online training, and no recall/precision/detection-quality claims are made anywhere. |
| Safety backup exists before edits | Held | Full project mirror at `C:\Users\Daniyal\Documents\Intro to cyber\hsc-backup-before-opencode` (created 19:22, before any code edit). |

---

## 1. Phase 4.1 — Deterministic clock model (`get_now(pkt, app)`)

**Problem:** PCAP replay produced wall-clock-dependent behavior — rates, sliding windows, and alert cooldowns used `time.time()`, so replaying a capture gave different results each run and fast replay legitimately (but misleadingly) tripped rate-based rules.

**Fix (`app/nids/Network_Intrusion_Detection_System.py` + `app/nids/core.py`):**
- `get_now(pkt, app)`: returns `float(pkt.time)` when `app.use_packet_time` is True (replay mode), else `time.time()` (live mode). `now` is threaded into every rule check, window, and cleanup call.
- `HSCNidsWrapper` cooldown follows the same clock: replay uses the wrapper's `last_packet_time`; live mode uses `time.monotonic()`.
- `reset_engine_state()` added so replay tests can start from clean state (per-source counters, windows, cooldowns, ML buffers).

**Verified by** `tests/test_nids_rules.py` → `TestClockAbstraction` (3 tests) and `TestPCAPReplayWithSpeed` (fast vs realtime replays produce **identical** alert sets; both produce alerts; the same-assertion test guarantees determinism).

**Known edge (documented honestly):** if a PCAP has *non-monotonic* packet timestamps, `last_packet_time` can move backwards during replay, which suppresses alerts inside the cooldown window for that capture. This is deterministic but may mask an alert in such captures; it was not observed with the v1 or v2 sample captures (both are monotonic).

---

## 2. Phase 4.2 — New v2 sample PCAP with explicit timestamps

- `data/make_sample_pcap.py` regenerated as a **v2 generator**: `data/sample_attacks_v2.pcap` — 120 packets over 90.0 s with explicit per-packet timestamps (attacks paced to look realistic at 1× replay speed).
- The generator is idempotent and **refuses to overwrite v1** (`data/sample_attacks.pcap`); `TestMakeSamplePCAPIdempotent` asserts v1 survives a re-run.
- `eval_pcap.py` evaluates **both** files; v1 remains processable (`TestOriginalPCAPCompressedTimestamps`).

## 3. Phase 4.3 — `eval_pcap.py` hardening

- New `--speed` flag (`realtime` default) and `--out` flag (timing report path).
- Each PCAP evaluation runs in an isolated worker **subprocess** that sets `CWD` to a fresh temp directory and sets `nids_module.PCAP_SAVE_ENABLED = False`, so evaluation never writes new pcaps into the project `pcaps/` directory and never touches the project DB.
- Result on v2: **no false flood alerts** — the pacing fix eliminates the artificial 1502 pps artifact (see §4).

## 4. Phase 4.4 — Timing analysis (`reports/pcap_timing.txt`)

Recorded from the actual PCAP files (pkt.time-based, not wall-clock):

```
FILE                                  PKTS  DURATION_S   AVG_PPS  MAX_1S_WINDOW  MIN_GAP_S
sample_attacks.pcap                    120       0.080    1502.7            120   0.000126
sample_attacks_v2.pcap                 120      90.000       1.3             15   0.068965
```

Conclusion: v1's capture duration (0.08 s) is an artifact of a tight generation loop, so its "rates" are meaningless; v2 is paced so the worst 1-second window holds 15 packets (below every rate threshold), so a 1× replay of v2 does not trip flood rules.

---

## 5. Phase 5 — Dashboard API tests (`tests/test_dashboard_api.py`, 20 tests)

All five public routes tested with Flask's test client against the **real** app (no server, no port bound):

- `GET /` — serves dashboard HTML.
- `GET /api/alerts` — empty feed initially; reflects injected alerts.
- `POST /api/inject_alert` — valid injection lands in pipeline with correct defaults; 5 malformed-body variants all return 400; injected alerts are sourced `DEMO_INJECT`.
- `POST /api/block_ip` — **disabled by default** (asserts zero subprocess calls); when enabled via `HSC_ENABLE_FIREWALL=1` with a mocked `subprocess.run`, issues a list-style command with no shell, correct backend per platform; non-zero exit reported as error; invalid/missing IP rejected.
- `GET /api/export_report` — `generate_report` monkeypatched to write a temp PDF; the response serves it, and the test asserts the protected `reports/executive_summary.pdf` is byte-identical in size **and** mtime (never touched).
- Pipeline clock behaviour: injected alerts get a wall-clock `_risk_observed_at`; the risk window receives an explicit `now` (deterministic `risk_calculator.calculate(alerts, now=time.time())`).

---

## 6. Phase 6 — Hardening: logging, persistence, file monitor, ML

### 6.1 NIDS logging + replay gate
- `app/nids/core.py`: bare prints replaced with a `logging` logger (`hsc.nids`); `nids_module` now imported so the wrapper can gate the engine.
- **PCAP-save gate:** `start_pcap_replay` sets `nids_module.PCAP_SAVE_ENABLED = False` in-process, so a replay never writes new capture files into `pcaps/`. Double protection: the `eval_pcap.py` worker also sets it.

### 6.2 Alert persistence (`app/security_center.py`)
- `HybridSecurityCenter._persist_alert_db(alert)` lazily imports `save_alert_db` from the NIDS engine (ImportError-safe no-op when scapy/NIDS unavailable), maps the alert fields, and logs (not raises) failures.
- Called from `emit_alert` after the queue `put`, so **every** alert path (NIDS, Guardian, injected) persists exactly once.
- Verified by `tests/test_persistence.py` (3 tests) against a temp DB: full alert persists with all fields; missing ports persist as NULL; `inject_alert()` reaches the DB via the shared `emit_alert` path. Assertions go through the engine's own connection with a unique `PERSISTENCE_SMOKE` marker (the engine module is a process-wide singleton; the first `chdir` wins, so file-path assertions would be unreliable across test files).

### 6.3 File monitor tests (`tests/test_guardian_file_monitor.py`, 7 tests)
- Drives the **real** `GuardianEventHandler` with fake watchdog events:
  - 5 file changes inside the 10 s window (≥ `MAX_FILES_PER_WINDOW=5`) → one `RANSOMWARE` CRITICAL alert, `reason="rapid_file_changes"`; 4 changes → no alert.
  - A `.encrypted` file → `reason="suspicious_extension"` alert.
  - Directory events ignored.
  - Infostealer: detector's `sensitive_paths` pointed at a temp credential dir (real browser paths are not controllable in a fixture); a `Cookies` file inside it → `INFOSTEALER` CRITICAL; unrelated files → no alert.
- `RansomwareEngine.BACKUP_ROOT` is monkeypatched to a temp dir in every test, and one test explicitly asserts no backup file leaked into the project `backups/`.
- One test drives a **real** `watchdog.Observer` on a temp folder (single `.encrypted` file → deterministic suspicious-extension alert; no timing-sensitive 5-in-10 s assertion). Observed behaviour: the engine's auto-response restores the backed-up file, whose restore re-fires the event, so the alert count for that file is ≥ 1 — the test asserts the count is ≥ 1 and that every alert carries the suspicious-extension reason (the re-fire is engine behaviour, not a test artifact).
- No test uses `start_guardian` (it blocks forever); all folders are `tmp_path`/`TemporaryDirectory`.

### 6.4 Online ML off by default (`tests/test_ml_offline_default.py`, 6 tests)
- `ML_ONLINE_TRAINING_ENABLED` reads `HSC_ML_ONLINE_TRAINING` at import time, default **"0" (off)**; with the variable unset the module flag is `False`.
- With training disabled and no model, `ml_predict()` is a **no-op returning 0.0** and buffers no features; it never trains.
- Plumbing proof with a **mock model** (`Mock()` with `decision_function`): when the gates are monkeypatched on, `ml_predict` returns the model's decision score, and `check_ml_anomaly` fires the `ML_ANOMALY` HIGH alert below the −0.2 threshold and stays silent above it; with the sklearn gate closed it is a no-op even if a model object exists.
- **Honesty:** these tests verify *wiring only*. No model is trained, no labelled data exists, and **no detection-quality (recall/precision) claim is made anywhere** in this project. The offline/evaluation pipeline never touches ML by default.

---

## 7. Phase 7 — Test suite summary

`python -m pytest tests/ -q` → **51 passed** (≈ 22 s on this machine):

| File | Tests | Coverage |
|---|---|---|
| `tests/test_nids_rules.py` | 16 | clock abstraction (3), fast/realtime PCAP replay determinism (3), v1 compressive timestamps still processable (1), v2 generator idempotency + v1 guard (1), synthetic threshold boundary tests (5), alert cooldown clock semantics (3) |
| `tests/test_dashboard_api.py` | 20 | all 5 public routes; firewall mocked; export PDF protected; pipeline clock behaviour (2) |
| `tests/test_persistence.py` | 3 | `emit_alert` → NIDS SQLite DB, full/NULL fields, inject path |
| `tests/test_guardian_file_monitor.py` | 7 | ransomware heuristics (4), infostealer detector (2), real watchdog observer (1) |
| `tests/test_ml_offline_default.py` | 6 | default-off (1), no-op without model (1), mock-model plumbing (4) |

Quick-iteration subset (skips the two ~10 s realtime replays):
`python -m pytest tests/ -q -k "Synthetic or Idempotent or OriginalPCAP or ClockAbstraction or Cooldown"`

CWD isolation: every test file that imports the NIDS engine (directly or transitively) `chdir`s into a `tempfile.TemporaryDirectory()` **before** import, because the engine's import-time side effects (`os.makedirs(pcaps/, reports/)`, SQLite connect) are CWD-relative. Each such file also closes the engine's DB connection at exit (LIFO before temp-dir cleanup) so Windows temp-dir removal never reports a lock error.

---

## 8. Phase 8.1 — Protected-file verification (this report's §0 table)

Method: SHA-256 comparison of each protected live file against `..\hsc-backup-before-opencode`, plus directory listings to detect *new* files.

- `pcaps/*.pcap` (9 files): **identical**
- `nids_alerts_enhanced.db`: **identical**
- `backups/` + `backups/protected/` (18 files): **identical**, no new files
- `data/sample_attacks.pcap` (v1): **identical**
- pre-existing `reports/` files (5): **identical**
- new/authorized additions only: `data/sample_attacks_v2.pcap`, `reports/pcap_timing.txt`, `reports/opencode_fix_report.md` (this file), the one-line note in `reports/opencode_report.md`, the new `tests/` files, `_archive/` moves
- no stray files remain at `C:\Users\Daniyal\Documents` (both earlier strays archived under `hsc-security-center\_archive\`)

---

## 9. Changed / added files (complete list)

**Changed (project code):**
- `app/nids/core.py` — logging, engine module import, `PCAP_SAVE_ENABLED=False` gate in `start_pcap_replay`
- `app/nids/Network_Intrusion_Detection_System.py` — `get_now(pkt, app)` clock model, `reset_engine_state()`, cooldown clock-aware
- `app/security_center.py` — module logger, `_persist_alert_db(alert)` + call in `emit_alert`
- `app/dashboard/app.py` — `create_dashboard_app(hsc, run=True)` (port binding opt-in)
- `eval_pcap.py` — `--speed`/`--out`, temp-dir isolated workers, pcap-save gate
- `data/make_sample_pcap.py` — v2 generator (idempotent, v1 overwrite guard)

**Added:**
- `data/sample_attacks_v2.pcap` (120 pkts / 90 s, explicit timestamps)
- `reports/pcap_timing.txt`, `reports/opencode_fix_report.md` (this file)
- `tests/test_nids_rules.py` (extended: cooldown tests + CWD isolation), `tests/test_dashboard_api.py`, `tests/test_persistence.py`, `tests/test_guardian_file_monitor.py`, `tests/test_ml_offline_default.py`
- `_archive/stray_Documents_pcaps_20261216/`, `_archive/stray_Documents_nids_alerts_enhanced.db_20261216`

**Notes (history):**
- `reports/opencode_report.md` — one-line superseded note only (no other edits)

---

## 10. What could NOT be measured (stated honestly)

1. **Detection quality of any ML component** — no trained model and no labelled dataset exist; the 6.4 tests prove wiring/defaults only.
2. **Real-time (wall-clock) latency of alert emission** — the suite measures determinism and correctness, not milliseconds-to-alert on a live capture; no live capture was run.
3. **Effect of the non-monotonic-timestamp cooldown edge** — reasoned (§1) and deterministic, but no capture exhibits it, so no measurement.
4. **Firewall effectiveness** — the route is verified to *construct* correct commands with mocked execution; no `netsh`/`iptables` was ever run, so actual block behaviour on this machine is untested by design.
5. **Watchdog throughput at scale** — one real-observer event was exercised; large-burst filesystem behaviour was not benchmarked.

## 11. How to reproduce

```powershell
cd "C:\Users\Daniyal\Documents\Intro to cyber\hsc-security-center"
python -m pytest tests/ -q            # full suite (≈22 s)
python eval_pcap.py                   # evaluate both sample PCAPs (safe: temp workers, no pcap writes)
python -m pytest tests/ -q -k "Synthetic or Idempotent or OriginalPCAP or ClockAbstraction or Cooldown"   # fast subset
```

All demo/alert content produced by these paths is synthetic and labeled as such.
