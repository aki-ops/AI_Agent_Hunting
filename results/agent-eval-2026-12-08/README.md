# Agent evaluation — 2026-12-08

Model `glm-5.3-flash`, local CDB `data/botsv1_eval.sqlite` (4.4M rows), `--max-steps 4`,
`--token-budget 20000` per task, grounding required, completion cache disabled so this is a fresh sample.

| | |
|---|---|
| Tasks | **11** |
| Passed | **11 (100%)** |
| Ended with a final answer | 100% |
| Mean steps | 2.18 |
| Mean tokens / task | 2,524 |
| Total tokens | 27,765 |

Reproduce (the script turns the completion cache off by default; `--cache` opts back in):

```bash
python scripts/eval_agent.py
python scripts/eval_agent.py --limit 3          # smoke test
```

## Three fresh samples, not one

The 11/11 above is the third fresh run on the same day. The first two are part of the record, because they
show what changed:

| Run | Score | What failed | Cause |
|---|---|---|---|
| 1 | 8/11 | `web-host`, `absent-domain` | The tasks demanded `query_events` even though a grouped count is the correct way to answer; the agent used `count_events` and was right. Scoring defect, not an agent failure. |
| 1 | 8/11 | `attack-domain` | The agent filtered `timestamp >= '2016-08-10 21:36'`; stored values are `2016-08-10T21:36:45Z`, so string comparison matched zero rows and it answered "no traffic". The window really holds 12,012 rows (six Acunetix probes, `/administrator.cgi`, Joomla paths). The tool description did not show the exact timestamp shape. |
| 2 | 10/11 | `uri-patterns` | The question asked for "at least two kinds"; the answer named root, Acunetix and random paths, but the check required CMS/admin discovery. The question did not ask for it. |

Each fix is in the repository: the two tasks no longer require the row tool when a count answers the
question, the question now asks for the CMS/admin paths that the check scores, and both `describe_data` and
`query_events` state the ISO-8601 `T`/`Z` timestamp shape. The eval script now refuses cached completions
by default, because replaying yesterday's answer is not evidence about today's configuration.

The per-task table is `report.md`; the raw rows (answer text, failures) are in `results.json`. The task file
is a copy of `eval/agent-tasks.jsonl` at this run.

## What this does and does not prove

- **Does**: on the run recorded here, the agent finds the right counts and the right attack evidence, ends with
  a grounded final answer inside the step and token limits, and answers the negative control correctly.
- **Does not**: 11 tasks on one public data set is a small sample, and the same-day runs show the score moves
  with model variance (10/11 twice, with different failures). The checks accept several phrasings, so they test
  facts, not wording. Nothing here measures whether an analyst finds the answer *useful*.
