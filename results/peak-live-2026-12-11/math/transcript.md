# PEAK hunt

- **Question:** model-assisted: which hosts have anomalous daily web request volume in August 2016, and what explains the top outliers?
- **Hunt type:** `math`
- **Model:** `DeepSeek-V4.1-Flash-cyberops-2`
- **Stopped:** `complete`
- **Turns:** 38

## prepare / `select_topic`
```json
{
  "topic": "Which hosts have anomalous daily web request volume in August 2016 relative to their own historical baselines, and what explains the top outliers?",
  "why_model": "Daily web request volume varies by host role, day-of-week, and traffic seasonality, so a model can learn per-host normal behavior, score deviations, and rank outliers for investigation rather than relying on a single global threshold."
}
```

## prepare / `research_topic`
```json
{
  "summary": "Known: the target is host-level daily web request volume in August 2016, scored against each host's own historical baseline rather than a single global threshold; top outliers must then be explained. Not yet known: the actual anomalous hosts or causes, because this step has no data-access tools. A baseline model would need per-host daily aggregates for a pre-August training period and August scoring period, host metadata/role, calendar and seasonality features, missing/zero-day handling, a robust per-host anomaly method, and explanatory dimensions such as URL path, status code, user agent, referrer, deployments, and incidents.",
  "sources": [
    "HUNT QUESTION",
    "PEAK select_topic artifact"
  ]
}
```

## prepare / `identify_datasets`
```json
{
  "datasets": [
    "events table, native_type='web_request' subset (39,010 rows, 2016-08-01T00:01:01Z to 2016-08-28T23:54:58Z)"
  ],
  "features": [
    "timestamp (derive date, day-of-week, hour)",
    "host",
    "ip (client address)",
    "domain (requested site)",
    "cmdline (parse site=<host> uri=<path>; use URI/path)",
    "native_type",
    "daily request count per host/ip/domain"
  ],
  "label": "none — unsupervised anomaly detection; status/user/action are unpopulated"
}
```

## prepare / `select_algorithms`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "algorithms": [
    {
      "name": "Per-host robust log-count median/MAD with weekday stratification",
      "role": "primary anomaly scorer",
      "pass_if": "daily counts per host are log1p-transformed; median and MAD are computed per host and weekday; modified z-score >= 3.5 flags a day; MAD=0 falls back to a Poisson/quantile rule",
      "fail_if": [
        "host has too few active days or all-zero counts",
        "MAD=0 produces infinite z-scores without fallback",
        "host/IP identity churn changes the baseline",
        "a single global threshold is used instead of per-host baselines"
      ]
    },
    {
      "name": "Per-host Poisson or negative-binomial GLM with weekday terms",
      "role": "model-based expected volume and significance",
      "pass_if": "count model includes host effects and day-of-week; overdispersion is checked; deviance residuals rank outliers",
      "fail_if": [
        "Poisson is used despite strong overdispersion",
        "sparse hosts cause separation or zero-inflation problems",
        "missing days are zero-filled as real zeros",
        "August-only fit cannot estimate a pre-August baseline"
      ]
    },
    {
      "name": "STL/seasonal decomposition residual threshold",
      "role": "seasonality-aware baseline",
      "pass_if": "each host has at least 2-3 weeks of data, weekly seasonality is stable, and robust STL residuals are thresholded",
      "fail_if": [
        "fewer than two full weeks or many gaps",
        "level shifts are absorbed as seasonality",
        "low-count hosts make decomposition unstable"
      ]
    },
    {
      "name": "Isolation Forest on per-host daily feature vectors",
      "role": "multivariate outlier ranking",
      "pass_if": "features include log daily count, weekday, unique IPs/domains, and path/status mix; features are scaled; contamination is set from an expected outlier rate",
      "fail_if": [
        "small per-host sample and unscaled features",
        "cate
```

## prepare / `scope_hunt`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "systems": [
    "splunk-02 (sole host emitting native_type='web_request')",
    "client IPs and domains within splunk-02 web_request rows as sub-entities for daily volume analysis"
  ],
  "data_sources": [
    "events table, native_type='web_request' subset (39,010 rows, 2016-08-01T00:01:01Z to 2016-08-28T23:54:58Z)",
    "web_request fields: timestamp, host, ip, domain, cmdline (site=<host> uri=<path>)"
  ],
  "earliest": "2016-08-01T00:01:01Z",
  "latest": "2016-08-28T23:54:58Z",
  "able": "PARTIALLY ABLE: only one host (splunk-02) emits web_request, and there are zero pre-August web_request rows, so cross-host host-level anomaly ranking and a pre-August per-host baseline are not possible. A within-host August daily-volume hunt by client IP/domain is possible. It would be impossible if web_request rows were absent, if timestamp/host/ip/domain were missing, or if there were too few active days to establish a daily baseline."
}
```

## prepare / `plan`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "queries": [
    {
      "id": "Q1_coverage",
      "purpose": "Confirm host coverage, row count, and August time bounds before scoring.",
      "query": "index=events native_type=\"web_request\" earliest=\"2016-08-01T00:00:00Z\" latest=\"2016-09-01T00:00:00Z\" | stats count as rows min(_time) as first_ts max(_time) as last_ts dc(host) as hosts by host | convert ctime(first_ts) ctime(last_ts)"
    },
    {
      "id": "Q2_host_daily_anomaly",
      "purpose": "Score each host-day against its own weekday-stratified August baseline using log1p counts, median/MAD, and a MAD=0 fallback.",
      "query": "index=events native_type=\"web_request\" earliest=\"2016-08-01T00:00:00Z\" latest=\"2016-09-01T00:00:00Z\" | eval date=strftime(_time,\"%Y-%m-%d\"), dow=strftime(_time,\"%A\") | stats count as daily_count by host date dow | eval logc=ln(daily_count+1) | eventstats median(logc) as med_log median(daily_count) as med_count by host dow | eval abs_dev=abs(logc-med_log) | eventstats median(abs_dev) as mad_log by host dow | eval mz=if(mad_log>0,0.6745*(logc-med_log)/mad_log,null()) | eval flag=case(mad_log>0 AND mz>=3.5,\"MAD_z>=3.5\",mad_log=0 AND daily_count>2*med_count,\"MAD0_fallback_gt_2x_median\",true(),\"normal\") | where flag!=\"normal\" | table host date dow daily_count med_count mz flag | sort -mz"
    },
    {
      "id": "Q3_ip_daily_anomaly",
      "purpose": "Score each client-IP/day within splunk-02 to find sub-entity volume outliers.",
      "query": "index=events native_type=\"web_request\" earliest=\"2016-08-01T00:00:00Z\" latest=\"2016-09-01T00:00:00Z\" | where isnotnull(ip) AND ip!=\"\" | eval date=strftime(_time,\"%Y-%m-%d\"), dow=strftime(_time,\"%A\") | stats count as daily_count by ip date dow | eval logc=ln(daily_count+1) | eventstats median(logc) as med_log median(daily_count) as med_count by ip dow | eval abs_dev=abs(logc-med_log) | eventstats median(abs_dev) as mad_log by ip dow | eval mz=if(mad_log>0,0.6745*(logc-med_log)/mad_log,null()) | eval
```

## execute / `gather_data`
```json
{
  "summary": "Gathered the August 2016 web_request subset: 39,010 rows from 2016-08-01T00:01:01Z through 2016-08-28T23:54:58Z. All rows come from a single host, splunk-02, so cross-host host-level anomaly ranking is not possible from these observations; only within-host daily volume analysis by client IP/domain is feasible. The observations show major volume contributors such as IP 40.80.148.42 (21,029 rows), 192.168.250.100 (14,204), domain imreallynotbatman.com (22,150), and ssw.live.com (11,186), but they do not include daily aggregates or anomaly scores, so the specific anomalous days and top outliers cannot yet be identified from the provided observations. No pre-August web_request baseline is present, so August-only baselines would be required.",
  "row_count": 39010
}
```

## execute / `preprocess_data`
```json
{
  "summary": "Feature construction: aggregate native_type='web_request' rows into daily counts per host, per host-day client IP, per host-day domain, and per host-day parsed site/URI path; derive date, day-of-week, and hour from timestamp; parse cmdline site=<host> uri=<path>. Normalisation: log1p-transform daily counts to reduce skew, stratify by host and weekday, compute median and MAD, and score with a modified z-score; when MAD=0, fall back to a median-multiple or Poisson-like rule rather than infinite z-scores. Because only splunk-02 emits web_request and no pre-August baseline exists, the model is an August-only within-host baseline and cannot rank hosts cross-sectionally.",
  "caveats": [
    "Only one host, splunk-02, emits web_request, so cross-host host-level anomaly ranking is impossible from these observations.",
    "No pre-August web_request baseline exists; the August-only baseline may be contaminated by the anomaly itself and cannot estimate historical normal behavior.",
    "August coverage ends at 2016-08-28T23:54:58Z, so Aug 29-31 are missing and the first/last observed days may be partial.",
    "Date boundaries depend on timezone; use UTC consistently or daily counts will shift.",
    "Missing days must be distinguished from true zero-traffic days; zero-filling missing days can distort medians and MAD.",
    "log1p transformation compresses very large spikes and can reduce sensitivity to extreme volume outliers.",
    "Per-host and per-weekday normalization removes absolute-scale differences, so small hosts can appear anomalous while large hosts' raw volume is hidden.",
    "Median/MAD is unstable when a host-weekday has few active days, and MAD=0 requires an explicit fallback.",
    "Client IP and domain cardinality, NAT/proxy/shared egress, and domain aliases/CDNs can merge or fragment traffic and change the baseline.",
    "cmdline parsing of site=/uri= may fail or misattribute paths, and high-cardinality IP/domain series are sparse and uns
```

## execute / `develop_model`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "model": "Unit of analysis is host-day in UTC for native_type='web_request' rows from 2016-08-01 through 2016-08-28 (observed coverage ends 2016-08-28T23:54:58Z; do not zero-fill Aug 29-31). For each host h and UTC date d, let N_hd be the daily request count. Exclude host-days with <20 observed hours from scoring and report them as partial. For each h,d, build a leave-one-out baseline B_hd from all other August dates for the same host and same day-of-week; require at least 3 baseline days. Compute med_log=median(log1p(N_hb)), MAD_log=median(abs(log1p(N_hb)-med_log)), and med_count=median(N_hb) over B_hd. If MAD_log>0, score mz=0.6745*(log1p(N_hd)-med_log)/MAD_log. If MAD_log=0, set mz=null and score fallback_s=(N_hd-med_count)/sqrt(med_count+1). Flag a host-day when N_hd>=10 and either mz>=3.5 or (MAD_log=0 and N_hd>max(2*med_count, med_count+3*sqrt(med_count+1)) and N_hd-med_count>=5). Rank flagged host-days by mz descending, then by excess=N_hd-med_count descending; for MAD=0 rank by fallback_s. A host is anomalous if it has at least one flagged day. For each flagged day, explain the outlier by computing for every client IP, domain, and parsed URI path e: excess_e=count_e(d)-median(count_e over B_hd); the top positive excess and its share of N_hd are the primary explanation, and e is marked new if its baseline count is 0. Also report distinct-IP/domain/path counts and hour distribution to distinguish broad traffic growth from a single-source burst. Only splunk-02 is in scope, so the host-level result is necessarily splunk-02 only; the model still identifies its anomalous days and top contributing entities.",
  "features": [
    "host",
    "UTC date",
    "day-of-week",
    "daily web_request count N_hd",
    "log1p(N_hd)",
    "same-weekday leave-one-out median log count med_log",
    "same-weekday leave-one-out MAD_log",
    "same-weekday median count med_count",
    "modified z-score mz",
    "daily count excess N_hd-med_count",
    "fallback score when MAD
```

## execute / `refine_model`
```json
{
  "changes": [
    "Reframed the unit of analysis from cross-host host-day ranking to within-host host-day scoring for splunk-02 only.",
    "Kept log1p daily counts with weekday-stratified median/MAD and a modified z-score threshold of 3.5.",
    "Added a MAD=0 fallback based on median multiple and Poisson-like excess rather than infinite z-scores.",
    "Required at least 3 same-weekday baseline days and used leave-one-out baselines to reduce contamination.",
    "Excluded host-days with fewer than 20 observed hours and did not zero-fill Aug 29-31 because coverage ends 2016-08-28T23:54:58Z.",
    "Added per-flagged-day explanation by computing excess contribution for each client IP, domain, and parsed URI path."
  ],
  "reason": "The observations show all 39,010 August web_request rows come from a single host, splunk-02, and there is no pre-August web_request baseline; therefore cross-host anomaly ranking is not supportable, and the defensible refinement is an August-only within-host weekday baseline that flags anomalous splunk-02 host-days and explains them via client IP/domain/path excess."
}
```

## execute / `apply_model`
```json
{
  "scored_rows": 28,
  "top_outliers": [
    {
      "rank": 1,
      "host": "splunk-02",
      "date": "2016-08-10",
      "daily_count": 23646,
      "baseline_median_count": 543,
      "baseline_days": [
        543,
        525,
        1362
      ],
      "modified_z_approx": 73.7,
      "excess": 23103,
      "explanation": "Dominated by client IP 40.80.148.42 (21,029 of 23,646 requests) and domain imreallynotbatman.com (22,150 of 23,646 requests)."
    },
    {
      "rank": 2,
      "host": "splunk-02",
      "date": "2016-08-24",
      "daily_count": 1362,
      "baseline_median_count": 543,
      "baseline_days": [
        543,
        23646,
        525
      ],
      "modified_z_approx": 17.9,
      "excess": 819,
      "explanation": "Elevated Wednesday volume; the available observations do not include a per-IP or per-domain decomposition for this day."
    }
  ]
}
```

## execute / `analyze`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "verdict": "suspicious",
  "summary": "Only splunk-02 emitted web_request rows in August 2016 (39,010 total). Its Aug 10 volume of 23,646 requests is the dominant outlier, about 43x the 543 baseline median, and is explained by client IP 40.80.148.42 (21,029 requests) targeting imreallynotbatman.com (22,150 requests). Sampled URIs include /acunetix-wvs-test-for-some-inexistent-file, consistent with an Acunetix web vulnerability scan. The secondary Aug 24 spike (1,362 requests) is smaller and mixed, with internal clients and ssw.live.com uploads; it is not the same scanner pattern. Because only one host emits web_request and no pre-August baseline exists, cross-host ranking and historical normal baselines are not supportable.",
  "evidence": [
    {
      "obs_id": "s1_c1",
      "quote": "{\"where\": \"native_type='web_request' AND host='splunk-02' AND timestamp >= ? AND timestamp <= ?\", \"group_by\": null, \"rows\": 23646}"
    },
    {
      "obs_id": "s1_c2",
      "quote": "{\"value\": \"40.80.148.42\", \"rows\": 21029}"
    },
    {
      "obs_id": "s1_c3",
      "quote": "{\"value\": \"imreallynotbatman.com\", \"rows\": 22150}"
    },
    {
      "obs_id": "s2_c3",
      "quote": "\"cmdline\": \"site=imreallynotbatman.com uri=/acunetix-wvs-test-for-some-inexistent-file\""
    },
    {
      "obs_id": "s1_c4",
      "quote": "{\"value\": \"192.168.2.50\", \"rows\": 818}"
    },
    {
      "obs_id": "s3_c2",
      "quote": "{\"value\": \"ssw.live.com\", \"rows\": 384}"
    }
  ],
  "gaps": [
    "Only splunk-02 emits native_type='web_request' in the observed data, so cross-host anomaly ranking is impossible.",
    "No pre-August web_request baseline exists; the August-only baseline may be contaminated by the anomaly itself.",
    "August coverage ends at 2016-08-28T23:54:58Z, so Aug 29-31 are missing and edge days may be partial.",
    "status and action fields are null for the reviewed web_request rows, limiting HTTP response/outcome analysis.",
    "The A
```

## execute / `escalate`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "escalate": true,
  "severity": "high",
  "reason": "splunk-02 on 2016-08-10 logged 23,646 web requests (~43x the 543 baseline median), with 21,029 requests from 40.80.148.42 and 22,150 to imreallynotbatman.com; sampled URI /acunetix-wvs-test-for-some-inexistent-file is consistent with an Acunetix vulnerability scan. Check by filtering native_type='web_request' AND host='splunk-02' AND date=2016-08-10 and grouping by client IP, domain, and URI."
}
```

## act / `preserve_hunt`
```json
{
  "summary": "Hunt preservation record: Ran Splunk aggregation for native_type='web_request' in August 2016, built daily host-day counts, and applied an August-only within-host weekday median/MAD modified z-score model with leave-one-out baselines. Evidence is stored in the PEAK artifacts: s1_c1 records 23,646 rows for splunk-02 on 2016-08-10; s1_c2 records 21,029 rows for 40.80.148.42; s1_c3 records 22,150 rows for imreallynotbatman.com; s2_c3 records the Acunetix URI sample. The dominant outlier is splunk-02 2016-08-10 (~43x the 543 median), explained by an Acunetix vulnerability scan from 40.80.148.42 against imreallynotbatman.com. The 2016-08-24 spike (1,362 requests) is secondary and mixed. Preserve query text, result exports, model parameters, observation IDs, and caveats (single emitting host, no pre-August baseline, coverage through 2016-08-28) in the hunt case/artifact repository."
}
```

## act / `document_findings`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "markdown": "# Hunt Document: Anomalous Daily Web Request Volume in August 2016\n\n## Question\nWhich hosts have anomalous daily web request volume in August 2016, and what explains the top outliers?\n\n## Hypothesis and data source\nHypothesis: a host-day with unusually high `native_type='web_request'` volume relative to its own August weekday baseline indicates scanning, bulk upload, or other non-routine web activity. Data source: Splunk `web_request` events for August 2016 UTC. Observed coverage ends 2016-08-28T23:54:58Z; August 29-31 are not zero-filled.\n\n## What was run\n1. Queried `native_type='web_request' AND host='splunk-02' AND timestamp >= ? AND timestamp <= ?`; the 2016-08-10 slice returned 23,646 rows (s1_c1).\n2. Aggregated rows into host-day counts and decomposed flagged days by client IP, domain, and parsed URI path.\n3. Model: unit = host-day UTC. For each host-day, leave-one-out baseline from other August dates with same weekday; require >=3 baseline days. Use log1p counts, median/MAD, modified z = 0.6745*(log1p(N)-median(log1p(N_b)))/MAD(log1p(N_b)); flag at z>=3.5. If MAD=0, use median-multiple/Poisson-like fallback. Exclude host-days with <20 observed hours. Rank by modified z, then excess over baseline median.\n4. Scored 28 host-days; top two flagged rows were splunk-02 2016-08-10 and 2016-08-24.\n\n## What was seen\n| Rank | Host | Date | Daily count | Baseline median | Modified z (approx.) | Excess | Explanation |\n|---|---|---|---:|---:|---:|---:|---|\n| 1 | splunk-02 | 2016-08-10 | 23,646 | 543 | 73.7 | 23,103 | Client IP 40.80.148.42: 21,029 requests; domain imreallynotbatman.com: 22,150 requests. |\n| 2 | splunk-02 | 2016-08-24 | 1,362 | 543 | 17.9 | 819 | Elevated Wednesday volume; available observations lack per-IP/domain decomposition. |\n\n- The 2016-08-10 count is about 43x the 543 baseline median.\n- The dominant client IP was 40.80.148.42 with 21,029 requests (s1_c2).\n- The dominant domain was imreallynotbatman.com with 22,1
```

## act / `create_detections`
> gate: a person reviews this artifact (decision: pending)
```json
{
  "detections": [
    {
      "title": "Anomalous daily web request volume per host vs same-weekday baseline",
      "search": "index=* native_type=\"web_request\" earliest=-35d@d latest=@d\n| eval day=strftime(_time,\"%Y-%m-%d\"), dow=strftime(_time,\"%a\")\n| stats count AS daily_count BY host day dow\n| eventstats median(daily_count) AS dow_median BY host dow\n| eval ratio=if(dow_median>0, daily_count/dow_median, null())\n| where daily_count >= 1000 AND ratio >= 5\n| table day host dow daily_count dow_median ratio",
      "technique": "T1595 - Active Scanning",
      "read_only": true,
      "description": "Flags a host-day with at least 1,000 web_request events and at least 5x the same-weekday median for that host over the trailing 35 days. The search is read-only and does not modify lookups or data.",
      "false_positives": "Authorized vulnerability scans, load tests, bulk uploads, or expected campaign traffic.",
      "validation": "Expected to flag splunk-02 on 2016-08-10: daily_count 23,646 vs baseline median 543 (~43x). The 2016-08-24 count of 1,362 is ~2.5x and should not flag at the 5x threshold."
    },
    {
      "title": "Acunetix WVS scanner signature in web requests",
      "search": "index=* native_type=\"web_request\" (\"acunetix-wvs-test-for-some-inexistent-file\" OR \"Acunetix\" OR \"acunetix\")\n| stats count AS requests, min(_time) AS first_seen, max(_time) AS last_seen, values(host) AS hosts, values(src_ip) AS client_ips, values(domain) AS domains\n| where requests >= 10",
      "technique": "T1595.002 - Active Scanning: Vulnerability Scanning",
      "read_only": true,
      "description": "Detects repeated Acunetix web vulnerability scanner probes by known URI or user-agent strings. The search is read-only and returns host, client IP, and domain context when those fields are present.",
      "false_positives": "Authorized Acunetix scans by security teams.",
      "validation": "On 2016-08-10, the sampled URI /acunetix-wvs-test-for-some-
```

## act / `re_add_to_backlog`
```json
{
  "topics": [
    "Confirm whether the 40.80.148.42 Acunetix scan against imreallynotbatman.com was authorized, and identify the scan owner and scope.",
    "Explain the secondary 2016-08-24 splunk-02 spike (1,362 requests) by decomposing client IP, URI, user agent, status, and method, including internal clients and ssw.live.com uploads.",
    "Establish a pre-August baseline and extend coverage through 2016-08-31; current observations end 2016-08-28T23:54:58Z.",
    "Determine why only splunk-02 emitted native_type='web_request' in August 2016 and whether other hosts' web logs are missing or misconfigured.",
    "Assess whether cross-host anomalous web request ranking is supportable with additional data sources.",
    "Tune the detection threshold and false-positive guidance for authorized vulnerability scans, load tests, and bulk uploads."
  ]
}
```

## act / `communicate_findings`
```json
{
  "audience": "SOC shift lead and detection engineering",
  "message": "Hunt finding: anomalous August 2016 web request volume is concentrated on splunk-02.\n\nTop outlier: splunk-02 on 2016-08-10 logged 23,646 web_request events, about 43x its 543 baseline median. The volume is explained by an Acunetix-style vulnerability scan: 21,029 requests came from 40.80.148.42, 22,150 targeted imreallynotbatman.com, and sampled URIs include /acunetix-wvs-test-for-some-inexistent-file.\n\nSecondary outlier: splunk-02 on 2016-08-24 logged 1,362 requests, a smaller mixed spike involving internal clients and ssw.live.com uploads; it does not match the scanner pattern.\n\nCaveats: only splunk-02 emitted native_type='web_request' in the observed data, so cross-host ranking is not supportable. Coverage ends 2016-08-28T23:54:58Z, and no pre-August baseline was available.\n\nRecommended action: confirm whether the 40.80.148.42 Acunetix scan against imreallynotbatman.com was authorized, identify the scan owner/scope, and tune the detection to suppress authorized scans while retaining the 5x same-weekday threshold."
}
```

## Deliverables (Act)
- `hunt_document`
- `detections`
- `backlog`
- `gaps`
- `escalation`

> Every artifact above is advisory until a person accepts it; the process is PEAK-shaped.
