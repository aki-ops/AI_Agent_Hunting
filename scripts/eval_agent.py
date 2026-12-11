"""Run the agent evaluation set: ``python scripts/eval_agent.py``.

Needs the CDB (`data/botsv1_eval.sqlite`) and a working `.env`; neither is in git, so this is not part of `pytest`.
The scorer itself is unit-tested, which is what CI runs.

    python scripts/eval_agent.py --limit 3          # smoke test
    python scripts/eval_agent.py --out artifacts/eval
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from hunting.adapters.cdb_adapter import CdbAdapter  # noqa: E402
from hunting.console import force_utf8_console  # noqa: E402
from hunting.eval import load_tasks, render_md, run_tasks, summarise  # noqa: E402
from hunting.harness import Harness, PeakHarness  # noqa: E402
from hunting.llm import METER, LlmUnavailable, TokenBudgetExceeded, build_llm  # noqa: E402
from hunting.tools import telemetry_tools  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    force_utf8_console()
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--tasks", default="eval/agent-tasks.jsonl")
    p.add_argument("--db", default="data/botsv1_eval.sqlite")
    p.add_argument("--limit", type=int, default=0, help="only the first N tasks [default: all]")
    p.add_argument("--max-steps", type=int, default=4)
    p.add_argument("--token-budget", type=int, default=20000, help="per task [default: 20000]")
    p.add_argument("--tool-timeout", type=float, default=120.0)
    p.add_argument("--deadline", type=float, default=180.0, help="seconds for the whole task [default: 180]")
    p.add_argument("--no-grounding", dest="require_grounding", action="store_false", default=True,
                   help="do not require citations in general; tasks with require_grounding still fail (not recommended)")
    p.add_argument("--cache", action="store_true",
                   help="reuse completions cached by an earlier run; the default is a fresh sample, because a replay "
                        "of an old answer is not evidence about the model as it is configured today")
    p.add_argument("--peak", action="store_true", help="score the PEAK process instead of one free-form loop")
    p.add_argument("--hunt-type", default="hypothesis", choices=("hypothesis", "baseline", "math"))
    p.add_argument("--env", default=".env")
    p.add_argument("--model", help="override LLM_MODEL")
    p.add_argument("--out", default="artifacts/eval")
    args = p.parse_args(argv)
    if not args.cache:  # a scored run must be an independent sample, not a replay of the last one
        os.environ["LLM_CACHE"] = "0"

    tasks = load_tasks(args.tasks)
    if args.limit:
        tasks = tasks[: args.limit]
    db = Path(args.db)
    if not db.exists():
        print(f"[-] CDB not found: {db} (build it with scripts/ingest_botsv1_eval.py)", file=sys.stderr)
        return 2
    adapter = CdbAdapter(str(db), read_only=True)
    try:
        llm = build_llm(args.env, work_dir=Path(args.out) / ".peak", model=args.model)
    except LlmUnavailable as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 3

    def factory(task):
        METER.begin(args.token_budget or None)  # the budget is per task, not per run
        if args.peak:
            return PeakHarness(
                llm, telemetry_tools(adapter), hunt_type=args.hunt_type, max_steps_per_step=args.max_steps,
                tool_timeout_s=args.tool_timeout, budget_error=TokenBudgetExceeded,
                require_grounding=args.require_grounding, deadline_s=args.deadline or None,
            )
        return Harness(
            llm, telemetry_tools(adapter), max_steps=args.max_steps,
            tool_timeout_s=args.tool_timeout, budget_error=TokenBudgetExceeded,
            require_grounding=args.require_grounding, deadline_s=args.deadline or None,
        )

    print(f"[+] {len(tasks)} task(s), model={llm.settings.model}, budget/task={args.token_budget:,}")
    rows = run_tasks(tasks, factory, usage=lambda: llm.total_tokens)
    summary = summarise(rows)

    out = Path(args.out) / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    report = render_md(rows, summary)
    (out / "report.md").write_text(report, encoding="utf-8")
    (out / "results.json").write_text(json.dumps({"summary": summary, "rows": [r.to_dict() for r in rows]},
                                                 indent=2, ensure_ascii=False), encoding="utf-8")
    print(report)
    print(f"[+] report: {out / 'report.md'}")
    # 0 when every task passed, 1 otherwise: usable as a gate.
    return 0 if summary["pass_rate"] == 1.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
