# Hunt Document: Anomalous Daily Web Request Volume in August 2016

## Question
Which hosts have anomalous daily web request volume in August 2016, and what explains the top outliers?

## Hypothesis and data source
Hypothesis: a host-day with unusually high `native_type='web_request'` volume relative to its own August weekday baseline indicates scanning, bulk upload, or other non-routine web activity. Data source: Splunk `web_request` events for August 2016 UTC. Observed coverage ends 2016-08-28T23:54:58Z; August 29-31 are not zero-filled.

## What was run
1. Queried `native_type='web_request' AND host='splunk-02' AND timestamp >= ? AND timestamp <= ?`; the 2016-08-10 slice returned 23,646 rows (s1_c1).
2. Aggregated rows into host-day counts and decomposed flagged days by client IP, domain, and parsed URI path.
3. Model: unit = host-day UTC. For each host-day, leave-one-out baseline from other August dates with same weekday; require >=3 baseline days. Use log1p counts, median/MAD, modified z = 0.6745*(log1p(N)-median(log1p(N_b)))/MAD(log1p(N_b)); flag at z>=3.5. If MAD=0, use median-multiple/Poisson-like fallback. Exclude host-days with <20 observed hours. Rank by modified z, then excess over baseline median.
4. Scored 28 host-days; top two flagged rows were splunk-02 2016-08-10 and 2016-08-24.

## What was seen
| Rank | Host | Date | Daily count | Baseline median | Modified z (approx.) | Excess | Explanation |
|---|---|---|---:|---:|---:|---:|---|
| 1 | splunk-02 | 2016-08-10 | 23,646 | 543 | 73.7 | 23,103 | Client IP 40.80.148.42: 21,029 requests; domain imreallynotbatman.com: 22,150 requests. |
| 2 | splunk-02 | 2016-08-24 | 1,362 | 543 | 17.9 | 819 | Elevated Wednesday volume; available observations lack per-IP/domain decomposition. |

- The 2016-08-10 count is about 43x the 543 baseline median.
- The dominant client IP was 40.80.148.42 with 21,029 requests (s1_c2).
- The dominant domain was imreallynotbatman.com with 22,150 requests (s1_c3).
- A sampled command line/URI includes `site=imreallynotbatman.com uri=/acunetix-wvs-test-for-so...`, consistent with an Acunetix web vulnerability scan (s2_c3).
- Total August web_request rows were 39,010, all emitted by splunk-02.

## Verdict
Suspicious / high severity. The top outlier is best explained by an Acunetix vulnerability scan from 40.80.148.42 against imreallynotbatman.com. The 2016-08-24 spike is smaller and mixed; it is not the same scanner pattern.

## Limits of evidence
- Only splunk-02 emitted `web_request` rows in August 2016, so cross-host anomaly ranking is not supportable.
- No pre-August `web_request` baseline exists; the model is August-only and within-host.
- Coverage ends 2016-08-28T23:54:58Z; Aug 29-31 are not scored.
- The 2016-08-24 spike lacks per-IP/domain decomposition in the available observations.
- Modified z-scores are approximate and depend on the stated baseline and threshold choices.

## Checkable references
- s1_c1: 23,646 rows for splunk-02 on 2016-08-10.
- s1_c2: 21,029 rows for 40.80.148.42.
- s1_c3: 22,150 rows for imreallynotbatman.com.
- s2_c3: Acunetix URI sample.