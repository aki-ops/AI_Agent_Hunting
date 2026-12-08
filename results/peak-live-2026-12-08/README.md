# PEAK hunt, live — 2026-12-08

First complete PEAK hunt driven by a real model (earlier PEAK tests used a scripted LLM). Model
`glm-5.3-flash`, CDB `data/botsv1_eval.sqlite`, hunt type `hypothesis`, no token cap, 240s per step.

Question: *Was imreallynotbatman.com probed and attacked on 2016-08-10, and what should we detect?*

| | |
|---|---|
| Stopped | `complete` (no step is missing an artifact) |
| Artifacts | **15** (all steps of the hypothesis plan) |
| Turns | 25 |
| LLM calls | 35 |
| Tokens | 119,486 |
| Deliverables | hypothesis, hunt document, detections, backlog, escalation |

`result.json` holds every artifact; `transcript.md` is the readable record; `act/` is what the Act phase wrote
(`hunt_document.md`, `detections.json`, `backlog.json`, `escalation.json`).

## What the hunt found

Scoping put the web logs on `splunk-02`; the query found 22,151 `web_request` rows for the domain on
2016-08-10 from two sources: 40.80.148.42 (20,915 requests, including the Acunetix WVS probe strings) and
23.22.63.114 (1,236 requests against `/joomla/administrator/index.php`). Analysis marked the activity
malicious; escalation is high; the document names the sources, the attack URIs and the data gap (no DNS
coverage for that date). The six proposed detections are advisory and were **not** run.

## Three defects this run exposed (all fixed before the recorded run)

1. `scope_hunt` was rejected twice because the model wrote `systems` as a sentence. The step prompt listed the
   field names but not their types, so a list requirement was invisible. The prompt now prints each field's
   type (`"systems" (non-empty list)`), and the validators' hints are in one place.
2. A step that exhausted its repair attempts raised `HarnessError`, which escaped `_run_step` and killed the
   whole hunt with a traceback. A hole was supposed to be recorded and the hunt allowed to continue. It is now
   caught, recorded in `errors`, and `complete` is false.
3. The "knowledge so far" text was a single JSON string cut at 6,000 characters from the front. By the
   `escalate` step the cut kept the plan and dropped `gather_data`/`analyze`, so escalation said "no attack
   evidence yet" right after an analysis that said "malicious". The prompt now keeps the newest artifacts,
   caps each one, and says how many earlier steps were omitted.

An earlier attempt with `--token-budget 20000` scored 3 artifacts: the budget covers the whole hunt, and seven
steps failed immediately once it was spent. With no cap the hunt completes in ~119k tokens. Use 0 (unlimited)
or a budget that covers all twelve-plus steps when running PEAK.

## Limits

- One hunt type (`hypothesis`), one question, one model. `baseline` and `math` have not been run live.
- Gates are post-hoc on the CLI: no `approve` callback is passed, so the transcript marks every gated artifact
  "decision: pending". `complete` means every step left a valid artifact, **not** that a person approved it.
- The hunt document is model-written prose. It says the query filtered `url`, while the CDB column is `domain`
  + `cmdline`; the numbers and URIs match the data, but the wording is not machine-checked. Everything here is
  advisory until a hunter signs it.
