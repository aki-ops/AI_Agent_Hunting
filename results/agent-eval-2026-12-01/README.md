# Agent evaluation — 2026-12-01

Model `hinoki-offensive` (served as `Hinoki-Offensive-Beta-2`), local CDB `data/botsv1_eval.sqlite` (4.4M rows),
`--max-steps 4`, `--token-budget 20000` per task, `--redact` off (all data is public BOTS v1).

| | |
|---|---|
| Tasks | **11** |
| Passed | **11 (100%)** |
| Ended with a final answer | 100% |
| Mean steps | 3.09 |
| Mean tokens / task | 4,982 |
| Total tokens | 54,806 |

Reproduce:

```bash
python scripts/eval_agent.py --max-steps 4
python scripts/eval_agent.py --limit 3          # smoke test
```

The task set is `tasks.jsonl` here (a copy of `eval/agent-tasks.jsonl`); the full table with per-task steps and
tokens is `report.md`.

## What this does and does not prove

- **Does**: the agent finds the right numbers and the right attack evidence in a real data set, ends with an answer
  inside the step and token limits, and answers a negative-control question correctly ("example.invalid" → no rows).
- **Does not**: 11 tasks on one public data set is a small sample; the checks accept several phrasings, so they test
  the facts, not the wording. A different model or a different data set may score differently — rerun rather than
  assume. Nothing here measures whether an analyst finds the answer *useful*; that needs people (see the report,
  section 7.5).
