"""``main.py agent``: the harness driven by a question, with the local telemetry tools attached.

This is the piece that turns the harness library into something the project actually uses: one task in, a bounded
tool-using run out, plus a transcript a person can read. It does not replace the Prepare-only workflow; the plan is
still built by code. Here the model chooses what to look at.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from hunting.adapters.cdb_adapter import CdbAdapter
from hunting.console import force_utf8_console
from hunting.harness import Harness, HarnessError
from hunting.llm import METER, LlmUnavailable, TokenBudgetExceeded, build_llm
from hunting.redact import Redactor
from hunting.tools import telemetry_tools


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py agent",
        description="Answer one hunting question by letting the model choose read-only queries over the local CDB.",
    )
    p.add_argument("--task", required=True, help="the question to answer, e.g. 'was imreallynotbatman.com exploited?'")
    p.add_argument("--db", default="data/botsv1_eval.sqlite", help="SQLite CDB path [default: data/botsv1_eval.sqlite]")
    p.add_argument("--max-steps", type=int, default=6, help="tool/final steps allowed [default: 6]")
    p.add_argument("--token-budget", type=int, default=0, help="max LLM tokens for the whole run; 0 = unlimited")
    p.add_argument("--tool-timeout", type=float, default=60.0, help="seconds allowed per tool call [default: 60]")
    p.add_argument("--sample-rows", type=int, default=10, help="rows of a long tool result shown to the model [default: 10]")
    p.add_argument("--env", default=".env", help="env file with LLM_ENDPOINT, LLM_API_KEY, LLM_MODEL")
    p.add_argument("--model", help="override LLM_MODEL from the env file")
    p.add_argument("--redact", action="store_true", help="mask host/user/IP before they leave for the model")
    p.add_argument("--trace", default="artifacts/traces/agent.jsonl", help="trace file for steps and tool calls")
    p.add_argument("--out", help="output directory [default: artifacts/agent/<UTC time>]")
    p.add_argument("--reviewer", help="the person who reviewed the answer; writes decision.json")
    p.add_argument("--decision", choices=("accepted", "rejected", "needs_more"), help="that person's decision")
    p.add_argument("--decision-note", default="", help="why, in the reviewer's words")
    return p


def _transcript(task: str, result, model: str) -> str:
    lines = [
        "# Agent run", "",
        f"- **Task:** {task}",
        f"- **Model:** `{model}`",
        f"- **Stopped:** `{result.stopped}`",
        "", "## Answer", "", result.answer or "_(none)_", "",
        "## Steps", "",
    ]
    if not result.steps:
        lines.append("_(no step was produced)_")
    for step in result.steps:
        lines.append(f"### Step {step.n}" + (" — final" if step.tool is None else f" — tool `{step.tool}`"))
        if step.thought:
            lines.append(f"- Thought: {step.thought}")
        if step.tool:
            lines.append(f"- Arguments: `{json.dumps(step.args, ensure_ascii=False)}`")
            lines.append(f"- Observation: ```{step.observation[:800]}```")
        lines.append("")
    lines += ["> The model chose what to query; every query is read-only and bounded. A person reads the answer.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    force_utf8_console()
    args = _parser().parse_args(argv)
    db = Path(args.db)
    if not db.exists():
        print(f"[-] CDB database not found: {db} (build it with scripts/ingest_botsv1_eval.py)", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else Path("artifacts") / "agent" / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)

    adapter = CdbAdapter(str(db))
    redactor = Redactor() if args.redact else None
    try:
        llm = build_llm(args.env, work_dir=out / ".peak", model=args.model, redactor=redactor)
    except LlmUnavailable as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 3

    METER.begin(args.token_budget or None)
    harness = Harness(
        llm, telemetry_tools(adapter), max_steps=args.max_steps, trace_file=args.trace,
        tool_timeout_s=args.tool_timeout, sample_rows=args.sample_rows, budget_error=TokenBudgetExceeded,
    )
    try:
        result = harness.run(args.task)
    except HarnessError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 4

    usage = {
        "model": llm.settings.model, "calls": getattr(llm, "calls", 0), "tokens": getattr(llm, "total_tokens", 0),
        "prompt_tokens": getattr(llm, "prompt_tokens", 0), "completion_tokens": getattr(llm, "completion_tokens", 0),
        "cache_hits": getattr(llm, "cache_hits", 0), "budget": args.token_budget or None, "meter": METER.snapshot(),
    }
    review = {
        "advisory": True,
        "reviewer": (args.reviewer or "").strip(),
        "decision": args.decision or "",
        "note": args.decision_note,
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if args.reviewer else "",
    }
    payload = {**result.to_dict(), "llm": usage, "human_review": review}
    (out / "transcript.md").write_text(_transcript(args.task, result, llm.settings.model), encoding="utf-8")
    (out / "result.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    budget = f" / budget {args.token_budget:,}" if args.token_budget else ""
    print(f"[+] {result.stopped}: {len(result.steps)} step(s), {usage['calls']} LLM call(s), "
          f"{usage['tokens']:,} tokens{budget}, {usage['cache_hits']} cache hit(s)")
    print(f"[+] answer: {result.answer or '(none)'}")
    print(f"[+] transcript: {out / 'transcript.md'}")
    print(f"[+] trace: {args.trace}")
    if review["reviewer"]:
        print(f"[+] reviewed by {review['reviewer']}: {review['decision'] or '(no decision recorded)'}")
    else:
        print("[i] advisory: the model chose what to query, a person decides. Record it with "
              "--reviewer NAME --decision accepted|rejected|needs_more")
    # 0 = answered; 6 = ran out of steps or budget (a transcript exists but no conclusion); 3/4 = could not start.
    return 0 if result.stopped == "final" else 6
