# PEAK live run — baseline

Baseline (EDA) hunt on process_creation telemetry, week of 2016-08-10.

| | |
|---|---|
| run_id | `75a92acbbd2b` |
| stopped | `complete` |
| complete | True |
| turns | 34 |
| LLM calls | 35 |
| tokens | 195,770 |
| artifacts | 16 |
| steps without an artifact | — |
| deliverables | hunt_document, detections, backlog, gaps, escalation |

## Detections

- **Sparse event_id=1 WmiPrvSE.exe execution burst** (`T1047 - Windows Management Instrumentation`)
- **Windows Script Host interpreter execution from Windows TEMP** (`T1059 - Command and Scripting Interpreter`)
- **Rundll32 execution referencing user-writable or temp paths** (`T1218.011 - Signed Binary Proxy Execution: Rundll32`)
- **Cmd.exe spawned by WmiPrvSE or referencing TEMP/AppData** (`T1059.003 - Windows Command Shell`)

## Gaps

- event_id=1 is too sparse for a reliable baseline: only 4 rows in the week, so the WmiPrvSE burst on we1149srv must be triaged individually rather than compared to a stable frequency baseline.
- Surfaced observations are truncated and do not include full command lines or parent process context, so process lineage and intent cannot be confirmed from the current artifacts.
- The dataset is limited to native_type='process_creation'; there is no network, file, registry, authentication, or endpoint-security telemetry to show execution outcome, lateral movement, persistence, or payload behavior.
- Splunk forwarder binaries dominate image counts, which can mask or distort host-level process baselines unless excluded; the baseline is skewed by monitoring agents.
- Host distribution is concentrated and truncated at 50 groups, leaving a long tail of low-volume hosts that may be under-characterized.
- The baseline covers only 2016-08-10 through 2016-08-17, with no prior or later comparison period, so recurring administrative activity cannot be cleanly separated from true anomalies.
- There are no ground-truth labels, threat-intel matches, hashes, signatures, or user/asset criticality context in the artifacts, so the outliers remain statistical triage candidates rather than confirmed incidents.
- The sparse event_id=1 rows and low-frequency LOLBin activity lack enough surrounding context to determine whether they are benign admin/tooling behavior or malicious execution.
