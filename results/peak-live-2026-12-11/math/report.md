# PEAK live run — math

M-ATH hunt on daily web-request volume per host, August 2016. The first invocation hit the 20-minute deadline after 14 of 18 artifacts; `--resume` finished the Act phase (4 calls, 25.312 token).

| | |
|---|---|
| run_id | `f89133ae2809` |
| stopped | `complete` |
| complete | True |
| turns | 38 |
| LLM calls | 39 (35 + 4 on resume) |
| tokens | 212,666 (187,354 + 25,312) |
| artifacts | 18 |
| steps without an artifact | — |
| deliverables | hunt_document, detections, backlog, gaps, escalation |

## Verdict

`suspicious` — Only splunk-02 emitted web_request rows in August 2016 (39,010 total). Its Aug 10 volume of 23,646 requests is the dominant outlier, about 43x the 543 baseline median, and is explained by client IP 40.80.148.42 (21,029 requests) targeting imreallynotbatman.com (22,150 requests). Sampled URIs include /acunetix-wvs-test-for-some-inexistent-file, consistent with an Acunetix web vulnerability scan. The secondary Aug 24 spike (1,362 requests) is smaller and mixed, with internal clients and ssw.live.com uploads; it is not the same scanner pattern. Because only one host emits web_request and no pre-August baseline exists, cross-host ranking and historical normal baselines are not supportable.

## Detections

- **Anomalous daily web request volume per host vs same-weekday baseline** (`T1595 - Active Scanning`)
- **Acunetix WVS scanner signature in web requests** (`T1595.002 - Active Scanning: Vulnerability Scanning`)

## Gaps

- Only splunk-02 emits native_type='web_request' in the observed data, so cross-host anomaly ranking is impossible.
- No pre-August web_request baseline exists; the August-only baseline may be contaminated by the anomaly itself.
- August coverage ends at 2016-08-28T23:54:58Z, so Aug 29-31 are missing and edge days may be partial.
- status and action fields are null for the reviewed web_request rows, limiting HTTP response/outcome analysis.
- The Aug 24 explanation is based on top domain/IP counts and a small sample, not a full per-URI decomposition.
