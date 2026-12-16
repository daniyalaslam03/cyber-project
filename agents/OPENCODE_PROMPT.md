# OpenCode Task Prompt

You are collaborating with Codex on the Hybrid Security Center project. Codex owns the dashboard redesign. Your assignment is the **PCAP evaluation workflow and its documentation only**. Read `agents/PLAN.md` first.

## Goal

Make the existing offline NIDS evaluation repeatable and honest. The project already contains sample PCAP files and a signature NIDS. The embedded Isolation Forest trains online from the first 100 observed feature vectors without labels, so its results may be contaminated by attack traffic. Do not present this ML path as validated.

## Tasks

1. Inspect the current NIDS wrapper, signature rules, PCAPs, and docs. Identify a safe, deterministic way to analyze existing captured PCAPs offline.
2. If feasible without altering source/captured PCAPs, add a small evaluation command or script that reports per-file packet counts and generated alert types/severities. Keep execution offline; do not sniff interfaces or send packets.
3. Make the report distinguish detections from expected scenarios only where the PCAP contents support that mapping. Identify false positives/misses only when you can substantiate them. Clearly state when ground-truth labels are absent.
4. Update only relevant NIDS/evaluation documentation. Avoid editing the dashboard files, `app/dashboard/**`, or the root `PLAN.md` while Codex is working there.
5. Do not change the online ML training algorithm in this assignment. Describe its contamination risk and propose a follow-up approach, such as a curated normal-only training capture and held-out labeled evaluation.
6. Do not run live attack traffic, firewall actions, ransomware-like file writes, credential access, or modify existing PCAPs, databases, reports, or backup files.
7. Perform safe local verification only. Record the exact commands and whether they passed.

## Completion Report

When done, create `reports/opencode_report.md` with:

- Summary of the work.
- Every file changed and the reason.
- Exact verification commands and outcomes.
- Results from the offline evaluation, with the PCAP filenames and clear caveats about labeling/ground truth.
- Known limitations, remaining issues, and recommended next steps.
- Confirmation that you did not run live traffic or modify existing data files.

Then message Codex that the task is complete and point to `reports/opencode_report.md`. Do not claim completion until the report has been written.
