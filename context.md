# AI Agent Hunting — Project Context (v7)

Read `docs/LUONG-HOAT-DONG.md` for the pipeline and where each piece lives, `docs/BAO-CAO-TONG-HOP.md` for the recommendation rules, evidence and known limits, and `docs/HUONG-DAN-SU-DUNG.md` to run it.

## Three workflows

1. **Prepare-only (current direction)**: `main.py plan --cve ...` -> `src/hunting/intel/` (NVD, GitHub) -> `src/hunting/plan/` (`build.py` LLM + `safety.py` checks -> `HuntPlan`) -> another team executes -> `main.py verify` (`plan/verify.py`) decides accept / pivot round. See `docs/LUONG-HOAT-DONG.md`.
2. **Lab harness** on public BOTS v1 data (below).
3. **Agent harness**: `main.py agent` lets an LLM drive read-only CDB tools in a bounded loop, with evidence
   grounding and human review (`src/hunting/harness/`, `agent_cli.py`, `tools.py`, `redact.py`).

## Flow (lab harness)

`PoC JSON → PEAK Assistant (ABLE + hunt plan) → deterministic Execute → rules + judge + advisor → recommendation`

## Flow (agent)

`question → Harness loop (LLM picks a read-only tool call) → observation (untrusted, compacted) → final + evidence → human review`

## Where things are

1. `src/hunting/llm.py` — `.env` → PEAK `model_config.json`; one LLM path for PEAK agents and our judge/advisor.
2. `src/hunting/prepare.py` — PEAK bridge with offline fallback.
3. `src/hunting/poc/` + `src/hunting/adapters/` — PoC model/loader, executor and the CDB adapter (the live Splunk adapter was removed after commit `4dace56`; see git history).
4. `src/hunting/recommend.py` — dispositions and confidence rules.
5. `pocs/` — BOTS v1 PoCs; `data/botsv1_eval.sqlite` (git-ignored, rebuild via `scripts/`).
6. `src/hunting/harness/` + `agent_cli.py` + `tools.py` + `redact.py` — the base agent harness behind
   `main.py agent`: bounded loop, read-only CDB tools, evidence grounding, redaction; `eval/agent_eval.py`
   scores it and `scripts/eval_agent.py` runs the task set.

## Core invariants

1. The LLM never creates evidence; observations come only from adapters.
2. Matching is literal and reproducible: same PoC + same data = same rows.
3. Missing telemetry or an unproven outcome lowers confidence; it never turns into "benign".
4. The hunter decides; every recommendation is `decision_required`.
5. Every LLM call, including PEAK's agents, is metered by `llm.UsageMeter` (SDK hook); `--token-budget` caps it.
