# Hunt Document: Baseline process_creation telemetry, week of 2016-08-10

## Question
What does baseline process_creation telemetry for 2016-08-10 through 2016-08-17 look like, and which outliers are worth a hunt?

## Hypothesis / data source
Hypothesis: if process creation is broadly baseline, then low-frequency LOLBin execution, sparse event_id=1 WMI activity, and host-specific WmiPrvSE concentration are candidate outliers worth triage. Data source: CDB SQLite events table, native_type='process_creation', window 2016-08-10T00:00:00Z..2016-08-17T23:59:59Z. Scope includes event_id 4688 and the sparse event_id 1 rows.

## What was run
- Baseline volume and event_id cardinality.
- Host and image distributions.
- Relationship mapping across host, account, and process.
- Gap analysis.
- Outlier triage and escalation decision.
- Preserved artifacts: preserve_hunt, review_distributions, identify_relationships, gap_analysis, investigate_outliers, escalate.

## What was seen
- Total volume: 1,041,861 rows; 1,041,857 event_id=4688 and 4 event_id=1.
- Daily volume is flat at 129,695–131,311 rows.
- Sparse event_id=1 WmiPrvSE.exe burst on we1149srv at 2016-08-10T21:15:49Z–21:25Z, PID 3192, PPID 512, user NT AUTHORITY\NETWORK SERVICE.
- cscript.exe executed from C:\Windows\TEMP\ on we8105desk.
- 376 rundll32.exe rows and 39 cmd.exe rows.
- WmiPrvSE.exe concentration: we9748srv 133, we1864srv 61, we5364srv 48.
- Top hosts: we9748srv 10,936; we1864srv 4,761; we5364srv 4,632.
- Image distribution is dominated by Splunk forwarder binaries: splunk-powershell.exe 287,916; splunk-netmon.exe 144,602; splunk-winprintmon.exe 144,346; splunk-MonitorNoHandle.exe 143,848; splunk-admon.exe 143,667.

## Verdict
Suspicious but unconfirmed. Medium severity. Escalate for targeted follow-up. The highest-priority item is the WmiPrvSE.exe event_id=1 burst on we1149srv because only 4 event_id=1 rows exist in the entire week. The cscript.exe execution from C:\Windows\TEMP\ on we8105desk is the second priority. WmiPrvSE.exe concentrations on we9748srv, we1864srv, and we5364srv may reflect legitimate WMI administration or remote execution and need account, parent-process, and WMI context. Rundll32.exe and cmd.exe counts are low-frequency but not inherently malicious without command-line and lineage context.

## Limits of the evidence
- Observations are truncated and do not include full command lines or complete parent/child process context.
- The dataset is limited to native_type='process_creation'; there is no network, file, registry, authentication, or endpoint-security telemetry.
- The baseline covers only one week, with no prior or later comparison period.
- Splunk forwarder binaries dominate image counts and can distort host-level process baselines unless excluded.
- Host distribution is truncated at 50 groups, leaving a long tail of low-volume hosts under-characterized.
- There are no hashes, signatures, threat-intel matches, or ground-truth labels in the current evidence.
- event_id=1 is too sparse for a reliable frequency baseline; it must be triaged individually.

## Next steps
1. Pull full command lines, parent/child processes, user context, WMI consumer/remote-caller context, and network connections for we1149srv WmiPrvSE.exe PID 3192 / PPID 512.
2. Retrieve script path, hash, parent process, user context, and child processes for cscript.exe on we8105desk.
3. Compare WmiPrvSE.exe concentrations on we9748srv, we1864srv, and we5364srv by account, parent process, and WMI activity.
4. Exclude Splunk forwarder binaries from image baselines and re-run distributions.
5. Extend the comparison window before and after 2016-08-10..2016-08-17 to separate recurring administrative activity from true anomalies.

## Reviewer checklist
- Re-run the filter native_type='process_creation' over 2016-08-10T00:00:00Z..2016-08-17T23:59:59Z and confirm 1,041,861 total rows.
- Confirm the event_id split: 1,041,857 event_id=4688 and 4 event_id=1.
- Confirm the WmiPrvSE.exe burst host, time window, PID 3192, PPID 512, and NT AUTHORITY\NETWORK SERVICE account.
- Confirm cscript.exe path C:\Windows\TEMP\ and host we8105desk.
- Confirm 376 rundll32.exe rows, 39 cmd.exe rows, and WmiPrvSE.exe counts 133 / 61 / 48 on we9748srv / we1864srv / we5364srv.
- Check whether the source table contains full command lines and network telemetry not present in the truncated observations.