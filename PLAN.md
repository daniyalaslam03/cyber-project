# HSC Project Improvement Plan

This plan upgrades the Hybrid Security Center into a clearer, safer, and more defensible semester-project demonstration. Estimates are focused working time and depend on the quality and labels available for the PCAP files.

## Completed

| Change | Effect |
|---|---|
| Default dashboard binding changed to localhost; firewall action is disabled unless deliberately enabled. | Avoids exposing a control panel and host firewall action by default. |
| Firewall IP input validated and shell interpolation removed. | Prevents malformed input from being passed as a shell command. |
| Alert strings escaped in the dashboard; alert storage is locked and capped. | Avoids unsafe rendering, race issues, and unbounded alert growth. |
| Protected-folder backups retain the first-known-good file; replay runs once. | Reduces the chance of replacing recovery copies with changed files and repeating the PCAP forever. |
| Ransomware and infostealer demo scripts now inject synthetic alerts only. | Stops demo scripts from changing protected documents or touching real browser-profile paths. |
| Full-demo launcher no longer runs host file simulations on the attacker's machine; high-impact scenarios require opt-in. | Makes the target of demo activity clearer and safer. |
| PDF report downloads from the dashboard; nonfunctional controls removed. | Makes the demonstrated report action work as expected. |
| README and architecture/lab guides corrected to match implemented capabilities. | Keeps project claims honest and supports a better presentation. |
| Rebuilt the dashboard as a responsive console and updated its UI specification. | Gives the project a clearer, more polished presentation. |
| Disabled unlabeled online ML training by default; made opt-in through `HSC_ML_ONLINE_TRAINING=1`. | Prevents the detector from silently learning an attack baseline during normal runs. |
| Risk score now uses alerts observed in the last 15 minutes. | Lets risk fall as old events age out. |
| Added a five-second NIDS alert cooldown for repeated source/target/type/protocol conditions. | Prevents one sustained packet pattern from flooding the dashboard as separate alerts. |
| Added isolated offline evaluation for all current PCAPs and recorded observed outputs with ground-truth limitations. | Makes results repeatable across the available capture set without changing original capture files. |
| Previewed the redesigned dashboard at a narrow viewport and adjusted its single metric card. | Confirms the mobile layout stays balanced at a small width. |

## Remaining Work

| Change | Estimate | Effect |
|---|---:|---|
| Add curated labels for each capture and assess precision/recall only when the labels support it. | 2–4 hours | Turns observed alert output into defensible detection-quality measurements. |
| Build a curated, normal-only training path and evaluate ML with held-out PCAPs. | 3–5 hours | Could produce meaningful anomaly results; requires suitable baseline data. |
| Review backup/restore behavior with safe temporary fixtures and document host-monitor limits. | 2–4 hours | Improves confidence in the folder-protection demonstration without claiming process-level protection. |
| Finish run instructions, architecture notes, and presentation-ready findings. | 1–2 hours | Makes setup and explanation easier to follow and defend. |
| Verify the integrated flow and resolve issues discovered. | 2–4 hours | Lowers demo failure risk; exact time depends on environment and packet data. |

## Overall Estimate

**About 1½–3 focused days** for the remaining work above. A real host monitor that attributes file reads to processes or blocks credential theft is outside this estimate and should be scoped separately.

## Working Order

1. Collect verified expected labels for each PCAP and calculate detection-quality metrics.
2. Decide whether a curated normal-only ML training set can be created from available data.
3. Update presentation materials and verify the end-to-end demo in its target environment.

## Parallel Ownership

- **Codex:** dashboard redesign and review/integration; see `agents/PLAN.md` and `agents/OPENCODE_PROMPT.md` for the handoff.
- **OpenCode:** offline PCAP evaluation workflow and its evidence report. Avoid dashboard files and report completion to `reports/opencode_report.md`.
