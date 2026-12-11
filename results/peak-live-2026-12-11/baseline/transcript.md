# PEAK hunt

- **Question:** baseline process_creation telemetry for the week of 2016-08-10 and surface the outliers worth a hunt
- **Hunt type:** `baseline`
- **Model:** `DeepSeek-V4.1-Flash-cyberops-2`
- **Stopped:** `complete`
- **Turns:** 34

## prepare / `select_data_source`
```json
{
  "source": "Splunk process_creation telemetry for 2016-08-10 through 2016-08-17, prioritized on splunk-02 and ws01",
  "why": "The hunt question explicitly targets process_creation telemetry; this source provides endpoint process execution context needed to baseline the week and identify outliers, and it can be correlated with the prior web attack window on splunk-02 and DNS/exfil concerns on ws01."
}
```

## prepare / `research_data_source`
```json
{
  "summary": "Local CDB SQLite `events` table provides process_creation telemetry with columns timestamp, native_type, event_id, host, user, pid, ppid, image, cmdline, ip, port, domain, file_path, action, status. Process_creation overall covers 2016-08-01T00:00:00Z through 2016-08-28T23:59:00Z with 3,642,895 rows; the target week 2016-08-10 through 2016-08-17 contains 1,041,861 rows. Event IDs are almost entirely 4688 (1,041,857 rows), with only 4 rows of event_id 1. Top images are Splunk forwarder binaries (splunk-powershell.exe 287,916; splunk-netmon.exe 144,602; splunk-winprintmon.exe 144,346; splunk-MonitorNoHandle.exe 143,848; splunk-admon.exe 143,667; splunk-regmon.exe 143,334), followed by WmiPrvSE.exe 13,192, dllhost.exe 2,902, conhost.exe 2,727, and ngen.exe 2,484. Host distribution is broad and truncated at 50 groups; top hosts include we9748srv (10,936), we1864srv (4,761), and we5364srv (4,632). Known gaps: event_id=1 process_creation is very sparse (4 rows in the week), host grouping was truncated, and DNS telemetry only covers 2016-08-24T10:25:02Z–2016-08-24T16:34:35Z, outside the target week.",
  "fields": [
    "timestamp",
    "native_type",
    "event_id",
    "host",
    "user",
    "pid",
    "ppid",
    "image",
    "cmdline",
    "ip",
    "port",
    "domain",
    "file_path",
    "action",
    "status"
  ]
}
```

## prepare / `scope_hunt`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "systems": [
    "All CDB-reporting Windows hosts with native_type='process_creation'",
    "we9748srv",
    "we1864srv",
    "we5364srv",
    "we4999srv",
    "we4781srv",
    "we4915srv",
    "we5185srv",
    "we7128srv",
    "we7002srv",
    "we4661srv"
  ],
  "data_sources": [
    "CDB SQLite events table",
    "native_type='process_creation'",
    "event_id=4688 (primary)",
    "event_id=1 (sparse: 4 rows in week)"
  ],
  "earliest": "2016-08-10T00:00:00Z",
  "latest": "2016-08-17T23:59:59Z",
  "able": "ABLE: yes. 1,041,861 process_creation rows in the window; 4688=1,041,857 and event_id=1=4. Caveats: event_id=1 is too sparse for a reliable baseline, host grouping is truncated, and DNS telemetry does not cover this week (dns starts 2016-08-24T10:25:02Z). Impossible if process_creation had no rows/timestamp overlap or lacked image/cmdline fields."
}
```

## prepare / `plan`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "queries": [
    {
      "name": "daily_host_volume_baseline",
      "purpose": "Establish expected process_creation volume by day and host; flag host/day spikes or drops.",
      "sql": "SELECT date(timestamp) AS day, host, count(*) AS n FROM events WHERE native_type='process_creation' AND event_id=4688 AND timestamp >= '2016-08-10T00:00:00Z' AND timestamp < '2016-08-18T00:00:00Z' GROUP BY day, host ORDER BY day, n DESC;"
    },
    {
      "name": "image_frequency_baseline",
      "purpose": "Build the week image baseline with host spread and first/last seen.",
      "sql": "SELECT image, count(*) AS n, count(DISTINCT host) AS hosts, min(timestamp) AS first_seen, max(timestamp) AS last_seen FROM events WHERE native_type='process_creation' AND event_id=4688 AND timestamp >= '2016-08-10T00:00:00Z' AND timestamp < '2016-08-18T00:00:00Z' GROUP BY image ORDER BY n DESC;"
    },
    {
      "name": "rare_image_cmdline_candidates",
      "purpose": "Surface low-frequency image/cmdline/host/user combinations worth triage.",
      "sql": "SELECT image, cmdline, host, user, count(*) AS n, min(timestamp) AS first_seen, max(timestamp) AS last_seen FROM events WHERE native_type='process_creation' AND event_id=4688 AND timestamp >= '2016-08-10T00:00:00Z' AND timestamp < '2016-08-18T00:00:00Z' GROUP BY image, cmdline, host, user HAVING count(*) <= 5 ORDER BY n ASC, last_seen DESC LIMIT 200;"
    },
    {
      "name": "rare_cmdline_patterns",
      "purpose": "Find command lines that are globally rare in the week, independent of image.",
      "sql": "SELECT cmdline, count(*) AS n, count(DISTINCT host) AS hosts, group_concat(DISTINCT host) AS host_list FROM events WHERE native_type='process_creation' AND event_id=4688 AND timestamp >= '2016-08-10T00:00:00Z' AND timestamp < '2016-08-18T00:00:00Z' AND cmdline IS NOT NULL AND cmdline <> '' GROUP BY cmdline HAVING count(*) <= 3 ORDER BY n ASC, length(cmdline) DESC LIMIT 200;"
    },
    {
      "name": "first_seen_this_week",
  
```

## execute / `gather_data`
```json
{
  "summary": "Baseline established for process_creation event_id=4688 over 2016-08-10..2016-08-17: 1,041,857 rows, flat daily volume 129,695–131,311. Splunk forwarder binaries dominate image counts; non-Splunk top images are WmiPrvSE.exe 13,188, dllhost.exe 2,902, conhost.exe 2,727, ngen.exe 2,484. Host volume is concentrated on we9748srv 10,936, we1864srv 4,761, we5364srv 4,632. Outliers worth a hunt: sparse event_id=1 WmiPrvSE burst on we1149srv around 2016-08-10T21:15–21:25 (4 rows total for event_id=1), low-frequency LOLBins rundll32.exe 376 / cmd.exe 39 / cscript.exe 3, and WmiPrvSE concentration on we9748srv 133, we1864srv 61, we5364srv 48.",
  "row_count": 1041857
}
```

## execute / `create_data_dictionary`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "table": "events",
  "source": "CDB SQLite events table",
  "scope": {
    "native_type": "process_creation",
    "event_id_primary": 4688,
    "event_id_sparse": 1,
    "time_window": "2016-08-10T00:00:00Z to 2016-08-17T23:59:59Z",
    "baseline_rows": 1041857
  },
  "columns": [
    {
      "name": "timestamp",
      "type": "TEXT (ISO-8601 UTC)",
      "meaning": "Event time for the process creation record.",
      "hunting_notes": "Use for daily volume baselines, first/last seen, and burst detection; filter the target week with >= 2016-08-10T00:00:00Z and < 2016-08-18T00:00:00Z."
    },
    {
      "name": "native_type",
      "type": "TEXT",
      "meaning": "Telemetry category; for this hunt it should be `process_creation`.",
      "hunting_notes": "Always filter `native_type='process_creation'` to avoid mixing event classes."
    },
    {
      "name": "event_id",
      "type": "INTEGER",
      "meaning": "Windows event ID. `4688` is the primary process-creation event; `1` is a sparse process_creation variant in this dataset.",
      "hunting_notes": "Baseline is 1,041,857 rows of 4688 and only 4 rows of event_id=1 in the week; treat event_id=1 as too sparse for a reliable baseline and triage individually."
    },
    {
      "name": "host",
      "type": "TEXT",
      "meaning": "Endpoint or server that generated the process-creation event.",
      "hunting_notes": "Use for host/day volume baselines and concentration checks; known high-volume hosts include we9748srv, we1864srv, and we5364srv."
    },
    {
      "name": "user",
      "type": "TEXT",
      "meaning": "Account context associated with the process creation.",
      "hunting_notes": "Compare rare image/cmdline combinations against expected service or user accounts; unusual user-image pairings are hunt candidates."
    },
    {
      "name": "pid",
      "type": "INTEGER",
      "meaning": "Process ID of the created process.",
      "hunting_notes": "Use with ppid and timestamp to reconstruct 
```

## execute / `review_distributions`
```json
{
  "findings": [
    {
      "finding": "Total process_creation volume in the target week is 1,041,861 rows.",
      "evidence": "s1_c1",
      "implication": "Baseline volume is large enough for frequency analysis but includes both event_id 4688 and sparse event_id 1."
    },
    {
      "finding": "event_id cardinality is 2: 4688 has 1,041,857 rows and event_id 1 has only 4 rows.",
      "evidence": "s1_c2",
      "implication": "event_id=1 is too sparse for a reliable baseline and should be triaged individually."
    },
    {
      "finding": "Host distribution is concentrated and truncated at 50 groups; top hosts are we9748srv 10,936, we1864srv 4,761, and we5364srv 4,632.",
      "evidence": "s1_c3",
      "implication": "Host-level baselines must account for a long tail and concentration on a few servers."
    },
    {
      "finding": "Image distribution is dominated by Splunk forwarder binaries: splunk-powershell.exe 287,916, splunk-netmon.exe 144,602, splunk-winprintmon.exe 144,346, splunk-MonitorNoHandle.exe 143,848, splunk-admon.exe 143,667, splunk-regmon.exe 143,334.",
      "evidence": "s1_c4",
      "implication": "The process baseline is heavily skewed by monitoring agents; non-Splunk images are the more useful hunt surface."
    },
    {
      "finding": "Non-Splunk top images include WmiPrvSE.exe 13,192, dllhost.exe 2,902, conhost.exe 2,727, and ngen.exe 2,484.",
      "evidence": "s1_c4",
      "implication": "WmiPrvSE.exe is the leading non-agent image and warrants host-level review."
    },
    {
      "finding": "User distribution mirrors host machine accounts; top user is we9748srv$ with 10,931 rows.",
      "evidence": "s2_c1",
      "implication": "User grouping is dominated by machine accounts, limiting user-based anomaly detection."
    },
    {
      "finding": "action is null for all 1,041,861 rows.",
      "evidence": "s2_c2",
      "implication": "action cannot support baseline or outlier logic in this dataset."
    },
    {
      "find
```

## execute / `investigate_outliers`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "verdict": "suspicious",
  "summary": "Baseline process_creation telemetry for 2016-08-10..2016-08-17 is 1,041,857 event_id=4688 rows with flat daily volume (129,695–131,311). The hunt surfaced several outliers worth triage: a sparse event_id=1 WmiPrvSE.exe burst on we1149srv around 2016-08-10T21:15–21:25 (only 4 event_id=1 rows exist in the week), low-frequency LOLBin activity including cscript.exe from C:\\Windows\\TEMP\\ on we8105desk and 39 cmd.exe rows, 376 rundll32.exe rows spread across hosts, and WmiPrvSE.exe concentration on we9748srv/we1864srv/we5364srv. The observations are truncated and do not include full command lines or parent process context, so maliciousness is not confirmed; these are suspicious triage candidates rather than proven compromises.",
  "outliers": [
    {
      "type": "sparse_event_id_wmi_burst",
      "host": "we1149srv",
      "image": "WmiPrvSE.exe",
      "event_id": "1",
      "window": "2016-08-10T21:15:49Z–2016-08-10T21:25Z",
      "user": "NT AUTHORITY\\NETWORK SERVICE",
      "pid": 3192,
      "ppid": 512,
      "cmdline": "C:\\Windows\\system32\\wb... (truncated)",
      "why": "event_id=1 is extremely sparse in the week (4 rows total) and this is a WmiPrvSE burst on one host; full cmdline and parent context are not available in the observations.",
      "evidence": [
        "s1_c1",
        "s2_c1",
        "s4_c1"
      ]
    },
    {
      "type": "lolbin_temp_script",
      "host": "we8105desk",
      "image": "cscript.exe",
      "timestamp": "2016-08-10T14:54:29Z",
      "user": "WE8105DESK$",
      "pid": 1448,
      "ppid": 2044,
      "cmdline": "cscript.exe /nologo C:\\Windows\\TEMP\\... (truncated)",
      "why": "cscript.exe is rare in the week (3 rows) and executes a script from the Windows TEMP directory under the computer account; worth checking script contents and parent process.",
      "evidence": [
        "s1_c4",
        "s3_c1",
        "s4_c3"
      ]
    },
    {
      "type": "lolbin_cmd_chain"
```

## execute / `gap_analysis`
```json
{
  "gaps": [
    "event_id=1 is too sparse for a reliable baseline: only 4 rows in the week, so the WmiPrvSE burst on we1149srv must be triaged individually rather than compared to a stable frequency baseline.",
    "Surfaced observations are truncated and do not include full command lines or parent process context, so process lineage and intent cannot be confirmed from the current artifacts.",
    "The dataset is limited to native_type='process_creation'; there is no network, file, registry, authentication, or endpoint-security telemetry to show execution outcome, lateral movement, persistence, or payload behavior.",
    "Splunk forwarder binaries dominate image counts, which can mask or distort host-level process baselines unless excluded; the baseline is skewed by monitoring agents.",
    "Host distribution is concentrated and truncated at 50 groups, leaving a long tail of low-volume hosts that may be under-characterized.",
    "The baseline covers only 2016-08-10 through 2016-08-17, with no prior or later comparison period, so recurring administrative activity cannot be cleanly separated from true anomalies.",
    "There are no ground-truth labels, threat-intel matches, hashes, signatures, or user/asset criticality context in the artifacts, so the outliers remain statistical triage candidates rather than confirmed incidents.",
    "The sparse event_id=1 rows and low-frequency LOLBin activity lack enough surrounding context to determine whether they are benign admin/tooling behavior or malicious execution."
  ]
}
```

## execute / `identify_relationships`
```json
{
  "relations": [
    {
      "relation_type": "host_to_account",
      "host": "we1149srv",
      "account": "NT AUTHORITY\\NETWORK SERVICE",
      "process": "WmiPrvSE.exe",
      "pid": 3192,
      "ppid": 512,
      "event_id": 1,
      "window": "2016-08-10T21:15:49Z–2016-08-10T21:25Z",
      "why_follow_up": "Sparse event_id=1 WmiPrvSE burst on one host; triage full command line, parent process 512, WMI consumer/remote-caller context, and any network connections."
    },
    {
      "relation_type": "host_to_process",
      "host": "we8105desk",
      "process": "cscript.exe",
      "path": "C:\\Windows\\TEMP\\",
      "why_follow_up": "Low-frequency LOLBin executing from a temp directory; retrieve script path/hash, parent process, user context, and child processes."
    },
    {
      "relation_type": "host_to_process_concentration",
      "hosts": [
        "we9748srv",
        "we1864srv",
        "we5364srv"
      ],
      "process": "WmiPrvSE.exe",
      "counts": {
        "we9748srv": 133,
        "we1864srv": 61,
        "we5364srv": 48
      },
      "why_follow_up": "WmiPrvSE concentration may reflect legitimate WMI administration or remote execution; compare accounts, parent processes, and WMI activity."
    },
    {
      "relation_type": "process_to_hosts",
      "process": "rundll32.exe",
      "row_count": 376,
      "why_follow_up": "Rundll32 is a common LOLBin; hunt command lines, DLL paths, parent processes, and signer/hash context across hosts."
    },
    {
      "relation_type": "process_to_hosts",
      "process": "cmd.exe",
      "row_count": 39,
      "why_follow_up": "Low-volume cmd.exe activity is a useful triage surface; inspect command lines and parent lineage for scripting or interactive use."
    },
    {
      "relation_type": "baseline_skew",
      "processes": [
        "splunk-powershell.exe",
        "splunk-netmon.exe",
        "splunk-winprintmon.exe",
        "splunk-MonitorNoHandle.exe",
        "splunk-admon.exe",
     
```

## execute / `escalate`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "escalate": true,
  "severity": "medium",
  "reason": "Suspicious but unconfirmed: verify the only 4 event_id=1 rows in the week, especially WmiPrvSE.exe on we1149srv at 2016-08-10T21:15:49Z–21:25Z (PID 3192, PPID 512, NT AUTHORITY\\NETWORK SERVICE), and cscript.exe from C:\\Windows\\TEMP\\ on we8105desk; pull full command lines, parent/child processes, WMI consumer/remote-caller context, and network connections for those hosts."
}
```

## act / `preserve_hunt`
```json
{
  "summary": "Hunt preserved from the CDB SQLite events table for native_type='process_creation' over 2016-08-10T00:00:00Z..2016-08-17T23:59:59Z. What was run: baseline volume/cardinality, host and image distributions, relationship mapping, gap analysis, and outlier triage. Evidence: 1,041,861 total rows (1,041,857 event_id=4688; 4 event_id=1); sparse WmiPrvSE.exe burst on we1149srv at 2016-08-10T21:15:49Z–21:25Z (PID 3192, PPID 512, NT AUTHORITY\\NETWORK SERVICE); cscript.exe from C:\\Windows\\TEMP\\ on we8105desk; 376 rundll32.exe rows; 39 cmd.exe rows; WmiPrvSE.exe concentration on we9748srv (133), we1864srv (61), and we5364srv (48). Verdict: suspicious but unconfirmed, medium severity. Where stored: source evidence remains in the CDB SQLite events table, and the hunt record is preserved in the PEAK artifacts create_data_dictionary, review_distributions, identify_relationships, gap_analysis, investigate_outliers, and escalate."
}
```

## act / `document_findings`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "markdown": "# Hunt Document: Baseline process_creation telemetry, week of 2016-08-10\n\n## Question\nWhat does baseline process_creation telemetry for 2016-08-10 through 2016-08-17 look like, and which outliers are worth a hunt?\n\n## Hypothesis / data source\nHypothesis: if process creation is broadly baseline, then low-frequency LOLBin execution, sparse event_id=1 WMI activity, and host-specific WmiPrvSE concentration are candidate outliers worth triage. Data source: CDB SQLite events table, native_type='process_creation', window 2016-08-10T00:00:00Z..2016-08-17T23:59:59Z. Scope includes event_id 4688 and the sparse event_id 1 rows.\n\n## What was run\n- Baseline volume and event_id cardinality.\n- Host and image distributions.\n- Relationship mapping across host, account, and process.\n- Gap analysis.\n- Outlier triage and escalation decision.\n- Preserved artifacts: preserve_hunt, review_distributions, identify_relationships, gap_analysis, investigate_outliers, escalate.\n\n## What was seen\n- Total volume: 1,041,861 rows; 1,041,857 event_id=4688 and 4 event_id=1.\n- Daily volume is flat at 129,695–131,311 rows.\n- Sparse event_id=1 WmiPrvSE.exe burst on we1149srv at 2016-08-10T21:15:49Z–21:25Z, PID 3192, PPID 512, user NT AUTHORITY\\NETWORK SERVICE.\n- cscript.exe executed from C:\\Windows\\TEMP\\ on we8105desk.\n- 376 rundll32.exe rows and 39 cmd.exe rows.\n- WmiPrvSE.exe concentration: we9748srv 133, we1864srv 61, we5364srv 48.\n- Top hosts: we9748srv 10,936; we1864srv 4,761; we5364srv 4,632.\n- Image distribution is dominated by Splunk forwarder binaries: splunk-powershell.exe 287,916; splunk-netmon.exe 144,602; splunk-winprintmon.exe 144,346; splunk-MonitorNoHandle.exe 143,848; splunk-admon.exe 143,667.\n\n## Verdict\nSuspicious but unconfirmed. Medium severity. Escalate for targeted follow-up. The highest-priority item is the WmiPrvSE.exe event_id=1 burst on we1149srv because only 4 event_id=1 rows exist in the entire week. The cscript.exe execution f
```

## act / `create_detections`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "detections": [
    {
      "title": "Sparse event_id=1 WmiPrvSE.exe execution burst",
      "search": "index=* sourcetype=* native_type=process_creation event_id=1 Image=\"*WmiPrvSE.exe\" | bin _time span=5m | stats count values(host) as hosts values(user) as users values(ProcessId) as pids values(ParentProcessId) as ppids by _time | where count >= 2 | table _time hosts users pids ppids count",
      "technique": "T1047 - Windows Management Instrumentation",
      "description": "Alerts when the rare event_id=1 WmiPrvSE.exe telemetry appears more than once in a 5-minute bucket, targeting the we1149srv burst at 2016-08-10T21:15:49Z-21:25Z.",
      "false_positives": "Legitimate WMI administration or monitoring can produce event_id=1 WmiPrvSE rows; verify parent PID 512, NETWORK SERVICE context, WMI consumer, and remote caller."
    },
    {
      "title": "Windows Script Host interpreter execution from Windows TEMP",
      "search": "index=* sourcetype=* native_type=process_creation (Image=\"*cscr*.exe\" OR Image=\"*wscr*.exe\") Image=\"*TEMP*\" | stats count min(_time) as first_seen max(_time) as last_seen values(CommandLine) as command_lines values(ParentImage) as parent_images by host user Image | sort - count",
      "technique": "T1059 - Command and Scripting Interpreter",
      "description": "Surfaces cscript/wscript execution from C:\\Windows\\TEMP\\, matching the low-frequency LOLBin outlier on we8105desk.",
      "false_positives": "Legitimate login scripts, software deployment, or admin automation may run from TEMP; review command line, parent process, and file hash."
    },
    {
      "title": "Rundll32 execution referencing user-writable or temp paths",
      "search": "index=* sourcetype=* native_type=process_creation Image=\"*rundll32.exe\" (CommandLine=\"*TEMP*\" OR CommandLine=\"*AppData*\" OR CommandLine=\"*ProgramData*\") | stats count min(_time) as first_seen max(_time) as last_seen values(CommandLine) as command_lines values(ParentImage) as
```

## act / `re_add_to_backlog`
```json
{
  "topics": [
    "WmiPrvSE.exe event_id=1 burst on we1149srv: retrieve full command lines, PPID 512 lineage, WMI consumer/remote-caller context, and network connections.",
    "cscript.exe execution from C:\\Windows\\TEMP\\ on we8105desk: identify script path/hash, parent process, user context, and child processes.",
    "WmiPrvSE.exe concentration on we9748srv, we1864srv, and we5364srv: compare accounts, parent processes, and remote-caller patterns to distinguish administration from abuse.",
    "rundll32.exe prevalence: analyze 376 rows for command-line and parent-process distribution to separate normal LOLBin use from suspicious execution.",
    "Splunk forwarder skew: rebuild image and host baselines excluding monitoring agents so rare process activity is not masked.",
    "Low-volume host tail: characterize hosts beyond the top 50 groups to find under-baselined systems with unusual process creation.",
    "Cross-telemetry validation for escalated hosts: pull network, file, registry, authentication, and endpoint-security data to confirm execution outcome and lateral movement.",
    "Event_id=1 sparsity: establish a longer-window WmiPrvSE baseline because four rows in one week are insufficient for frequency-based detection."
  ]
}
```

## act / `communicate_findings`
```json
{
  "audience": "SOC Tier 2 analyst and Detection Engineering lead",
  "message": "PEAK hunt update — process_creation baseline, week of 2016-08-10\n\nScope: CDB SQLite events, native_type='process_creation', 2016-08-10T00:00:00Z–2016-08-17T23:59:59Z.\n\nWhat stood out:\n- 1,041,861 rows total; 1,041,857 event_id=4688 and only 4 event_id=1.\n- Sparse event_id=1 WmiPrvSE.exe burst on we1149srv, 2016-08-10T21:15:49Z–21:25Z, PID 3192, PPID 512, NT AUTHORITY\\NETWORK SERVICE.\n- cscript.exe executed from C:\\Windows\\TEMP\\ on we8105desk.\n- WmiPrvSE.exe concentration on we9748srv (133), we1864srv (61), and we5364srv (48).\n- rundll32.exe appears 376 times; cmd.exe 39 times.\n\nAssessment: suspicious but unconfirmed, medium severity. Please triage the sparse WmiPrvSE burst and the TEMP-directory cscript execution first; pull full command lines, parent/child lineage, WMI consumer/remote-caller context, and network connections for those hosts. Compare accounts and parent processes on the three WmiPrvSE-concentrated hosts to separate administration from abuse. Detections were drafted for sparse WmiPrvSE bursts and script-host execution from Windows TEMP."
}
```

## Deliverables (Act)
- `hunt_document`
- `detections`
- `backlog`
- `gaps`
- `escalation`

> Every artifact above is advisory until a person accepts it; the process is PEAK-shaped.
