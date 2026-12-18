# Release Sanitization and Source Audit

## Scope

This release was reviewed for first-party Python, JavaScript, HTML, CSS, batch, JSON, documentation, test fixtures, and packaged runtime artifacts. The static inventory covered 57 first-party text/source files (approximately 9,024 lines) and 37 Python files.

## Sanitization

- Removed developer-session archives, internal coding-agent notes, local test caches, local logs, the committed SQLite runtime database, stale PDF snapshots, and sample protected-folder/back-up contents.
- Removed personal workstation path and name references from retained files.
- Replaced the previous machine-specific HOME_IP default with loopback; the Host-only launcher sets the actual monitored adapter address at runtime.
- Moved generated database, PCAP exports, reports, and ransomware backups under `runtime/`.
- Added `.gitignore` rules for runtime state, databases, Python caches, virtual environments, and logs.
- Confirmed the retained archive has no matches for the scanned personal-name, user-profile-path, prior host-IP, email, or common private-key markers.

## Code corrections

- Added a stoppable dashboard alert-broadcaster event.
- Improved HSC shutdown to stop and join sensor worker threads.
- Changed Guardian backup storage to `HSC_RUNTIME_DIR/backups`.
- Changed report export to `HSC_RUNTIME_DIR/reports` and made report generation robust when given a filename without a parent directory.
- Made the host launcher warn before capturing on an adapter that does not resemble a VirtualBox Host-only interface.
- Updated the README and lab documentation to distinguish live network capture from simulated endpoint/demo events and to describe Windows honeytoken read-monitoring limitations.

## Verification

- Python AST parsing: 37 files, 0 syntax errors.
- Python compileall: passed.
- Dashboard JavaScript `node --check`: passed.
- JSON parsing: passed for all packaged JSON files.
- HTML parser smoke check: passed.
- Focused tests: 32 passed (`test_mitre_map.py`, `test_risk_and_report_f7.py`, `test_eval_pcap_metrics.py`).
- Full pytest suite: not verified. Collection is blocked in this environment because project dependencies are absent (`watchdog`, `scapy`, and `flask`).
- Windows/Npcap live capture and Kali-to-Windows detection: not verified here; these require the target Windows/VirtualBox lab.

## Important limitation

This is a source-level cleanup and static/partial-test audit, not a mathematical guarantee that every possible bug has been removed. Run the full test suite after installing the pinned requirements, then validate packet capture on the Windows Host-only adapter before presenting the project as operational.
