# Hunt Report: imreallynotbatman.com probing/attack on 2016-08-10

## Question
Was imreallynotbatman.com probed and attacked on 2016-08-10, and what should we detect?

## Hypothesis & Data Source
Hypothesis: the site (hosted on splunk-02) was the target of automated web scanning/attack activity. Data source: web_request logs on splunk-02, time-scoped to 2016-08-10; DNS logs were excluded (coverage begins 2016-08-24 only).

## What Was Run
- Time-scope web_request rows to 2016-08-10 and filter `url LIKE '%imreallynotbatman%'` → 22,151 rows retained.
- Sub-filter on attack-URI patterns (admin, wp-login, phpmyadmin, .env, /etc/passwd, cmd=) → 1,418 rows (attack subset).
- Hourly bucketing and grouping by src_ip / user_agent.

## What Was Seen
- 22,151 web_request events from two external source IPs:
  - 40.80.148.42 — 20,915 requests, including explicit Acunetix WVS probe (`/acunetix-wvs-test-for-some-inexistent-file`) and random scan paths.
  - 23.22.63.114 — 1,236 requests, including repeated `/joomla/administrator/index.php` at 21:45:08Z, `/CFIDE/administrator/index.cfm`, `/etc/passwd`, `/admin/elmah.axd`, wp-login/phpmyadmin probes.
- 1,418 rows matched attack-URI patterns (a floor, not exhaustive).

## Verdict
**Malicious — confirmed.** The site was probed and attacked on 2016-08-10 by automated scanners from the two IPs above. Escalated at **high** severity (compromise unconfirmed; no evidence of 200 responses to attack URIs was verified).

## Recommended Detections
1. Signature alerting on scanner/attack URI patterns (Acunetix probe, admin/wp-login/phpmyadmin/.env//etc/passwd/cmd= URIs).
2. Per-source volume anomaly detection (e.g., >1k requests/hour to a single site from one src_ip).
3. Watchlist for source IPs 40.80.148.42 and 23.22.63.114.
4. DNS-then-HTTP correlation for the domain (GAP: DNS logs only cover 2016-08-24; cannot verify sequencing for 2016-08-10).
5. Any HTTP 200 responses to attack URIs on splunk-02 — triage immediately as possible compromise.

## Limits of the Evidence
- Domain-string filter misses traffic to the domain's IP without the hostname in the URL, referrer-only mentions, and DNS queries → possible undercount.
- Attack-URI pattern list misses novel, encoded, or obfuscated payloads → 1,418 is a floor; patterns may double-count overlapping URIs.
- No deduplication or UA normalization → retries/retransmissions may inflate per-source counts.
- Time-scoped to 2016-08-10 only; adjacent-day build-up/reconnaissance not examined.
- DNS-then-HTTP sequencing unverifiable for the hunt window.
- Compromise not ruled out: 200-response check on attack URIs is a required follow-up.

**Review:** Required before continuing (escalation and analysis steps were gated; reviewer sign-off pending).