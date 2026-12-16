# Shared Work Plan: HSC Improvements

## Ownership

| Owner | Work | Expected result | Estimate |
|---|---|---|---:|
| Codex | Redesign the dashboard UI and responsive behavior; preserve existing API and demo actions. | A cleaner SOC console that accurately labels synthetic events and presents the existing controls clearly. | Completed |
| Codex | Make unlabeled online ML training opt-in and change risk scoring to a rolling 15-minute window. | Prevent silent learning from unknown traffic and make the risk gauge reflect recent activity. | Completed |
| OpenCode | Inspect and improve the repeatable PCAP evaluation workflow. Record scenario inputs, detection output, misses/limitations, and run instructions. Do not generate attack traffic or modify captured/source PCAPs. | Report submitted; Codex review found discrepancies and corrected the evaluation and addendum. | Completed |
| Codex | Review OpenCode's changes, resolve integration issues, and update shared docs/plan. | One coherent project state and final report. | Completed |
| Codex | Preview the dashboard in a browser and correct any visual issues. | Narrow viewport preview completed and mobile metric card spacing adjusted. | Completed |

## Shared Constraints

- Do not overwrite or delete user data, existing PCAPs, databases, reports, or backup files.
- Do not run live attack traffic, firewall actions, malware-like file operations, or access real credential stores.
- Keep synthetic alerts clearly labeled as simulations.
- Do not claim ML or host monitoring effectiveness without measured evidence.
- Keep changes limited to the assigned scope. If a change is needed outside it, describe it in the report instead of editing the other owner's files.
- Run only safe, local verification. Record the exact commands and outcome in the completion report.

## Handoff and Reports

- OpenCode: save a detailed report at `reports/opencode_report.md` when finished. Include files changed, behavior changes, verification performed, results, limitations, and follow-up needs. Send Codex a completion message when the report is written.
- Codex: save the UI and integration work report at `reports/codex_report.md` when finished.
- Update the root `PLAN.md` to reflect actual completion after both reports are reviewed.
