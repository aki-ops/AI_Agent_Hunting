"""``main.py agent``: the harness driven by a question, with the local telemetry tools attached.

This is the piece that turns the harness library into something the project actually uses: a question in, a bounded
tool-using run out, plus a transcript a person can read. It does not replace the Prepare-only workflow; the plan is
still built by code. Here the model chooses what to look at.

``--tasks-file`` runs a batch: one sub-directory per task plus a `summary.md`, so a handful of hypotheses can be
worked through in one command instead of one invocation each.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from hunting.adapters.cdb_adapter import CdbAdapter
from hunting.console import force_utf8_console
from hunting.harness import Decision, Harness, HarnessError, HarnessResult, PeakHarness, PeakResult
from hunting.knowledge import KnowledgeStore
from hunting.llm import METER, LlmUnavailable, TokenBudgetExceeded, build_llm
from hunting.redact import RedactingAdapter, Redactor
from hunting.tools import telemetry_tools


class BatchError(ValueError):
    """The tasks file is malformed."""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py agent",
        description="Answer hunting questions by letting the model choose read-only queries over the local CDB.",
    )
    p.add_argument("--task", help="one question, e.g. 'was imreallynotbatman.com exploited?'")
    p.add_argument("--tasks-file", help="JSONL batch: one {\"id\", \"question\"} per line (instead of --task)")
    p.add_argument("--db", default="data/botsv1_eval.sqlite", help="SQLite CDB path [default: data/botsv1_eval.sqlite]")
    p.add_argument("--max-steps", type=int, default=6, help="tool/final steps allowed per task [default: 6]")
    p.add_argument("--token-budget", type=int, default=0, help="max LLM tokens per task; 0 = unlimited")
    p.add_argument("--tool-timeout", type=float, default=60.0, help="seconds allowed per tool call [default: 60]")
    p.add_argument("--sample-rows", type=int, default=10, help="rows of a long tool result shown to the model [default: 10]")
    p.add_argument("--max-tools-per-step", type=int, default=4, help="tool calls allowed in one step [default: 4]")
    p.add_argument("--env", default=".env", help="env file with LLM_ENDPOINT, LLM_API_KEY, LLM_MODEL")
    p.add_argument("--model", help="override LLM_MODEL from the env file")
    p.add_argument("--redact", action="store_true", help="mask host/user/IP/email/MAC before they leave for the model")
    p.add_argument("--redact-domains", action="store_true",
                   help="also mask domain names (implies --redact); use when the domain itself is sensitive")
    p.add_argument("--redact-strict", action="store_true",
                   help="also mask command lines and file paths learned from rows (implies --redact); loses text "
                        "the model may need, so prefer a local model when you can")
    p.add_argument("--trace", default="artifacts/traces/agent.jsonl", help="trace file for steps and tool calls")
    p.add_argument("--out", help="output directory [default: artifacts/agent/<UTC time>]")
    p.add_argument("--resume", action="store_true",
                   help="continue the run in --out where it stopped; finished batch tasks are skipped")
    p.add_argument("--reviewer", help="the person who reviewed the answers; recorded in result.json")
    p.add_argument("--decision", choices=("accepted", "rejected", "needs_more"), help="that person's decision")
    p.add_argument("--decision-note", default="", help="why, in the reviewer's words")
    p.add_argument("--no-grounding", dest="require_grounding", action="store_false", default=True,
                   help="do not require the final answer to cite observations (not recommended)")
    p.add_argument("--deadline", type=float, default=0.0,
                   help="max seconds for the whole task; 0 = no limit [default: 0]")
    p.add_argument("--peak", action="store_true",
                   help="walk the PEAK process (Prepare/Execute/Act) instead of one free-form loop")
    p.add_argument("--hunt-type", default="hypothesis", choices=("hypothesis", "baseline", "math"),
                   help="which PEAK hunt type to walk [default: hypothesis]")
    p.add_argument("--stop-after", action="append", default=[], metavar="PHASE|STEP",
                   help="pause before this phase (prepare/execute/act) or step name; --resume continues")
    p.add_argument("--skip", action="append", default=[], metavar="STEP",
                   help="skip an optional PEAK step (repeatable)")
    p.add_argument("--approve", metavar="FILE",
                   help="JSON decisions per step ({step: {decision, reviewer, note}}); a gated step with no "
                        "decision pauses the hunt until the file says approved/edited/rejected")
    p.add_argument("--knowledge", default="artifacts/knowledge", metavar="DIR",
                   help="huntbook/backlog/detections kept between hunts [default: artifacts/knowledge]")
    return p


def _learn_identity_scope(adapter: Any, redactor: Redactor, *, include_domains: bool = False) -> None:
    """Mask host/user names that appear in the task before the first tool row is read."""
    getter = getattr(adapter, "identity_values", None)
    if getter is None:
        return
    try:  # best-effort: masking extra values must never stop a run
        scope = getter(include_domains=True) if include_domains else getter()
        for field, items in (scope or {}).items():
            redactor.learn_values(field, items)
    except Exception:
        return


def load_batch(path: str | Path) -> list[tuple[str, str]]:
    """Read ``{\"id\", \"question\"}`` lines; refuse a malformed file instead of running a partial batch."""
    tasks: list[tuple[str, str]] = []
    seen: set[str] = set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            raw = json.loads(line)
        except ValueError as exc:
            raise BatchError(f"{path}:{number}: not JSON ({exc})") from exc
        if not isinstance(raw, dict):
            raise BatchError(f"{path}:{number}: each line must be an object")
        task_id = str(raw.get("id") or "").strip()
        question = str(raw.get("question") or raw.get("task") or "").strip()
        if not task_id or not question:
            raise BatchError(f"{path}:{number}: needs id and question")
        if task_id in seen:
            raise BatchError(f"{path}:{number}: duplicate id {task_id!r}")
        if "/" in task_id or "\\" in task_id:
            raise BatchError(f"{path}:{number}: id may not contain a path separator")
        seen.add(task_id)
        tasks.append((task_id, question))
    if not tasks:
        raise BatchError(f"{path}: no tasks")
    return tasks


def _transcript(task: str, result, model: str, error: str = "") -> str:
    lines = [
        "# Agent run", "",
        f"- **Task:** {task}",
        f"- **Model:** `{model}`",
        f"- **Run:** `{result.run_id}`",
        f"- **Stopped:** `{result.stopped}`",
    ]
    if error:
        lines.append(f"- **Error:** {error}")
    if result.grounding:
        lines.append(f"- **Grounding:** grounded={result.grounding.get('grounded')} "
                     f"citations={result.grounding.get('citations', 0)}")
        unverified = result.grounding.get("numbers_unverified") or []
        if unverified:
            lines.append(f"- **Numbers not found in observations:** {', '.join(unverified)} "
                         "(verify manually; this does not block the answer)")
    heading = "## Answer" if result.stopped == "final" else (
        "## Last thought (not a conclusion: the run stopped before `final`)")
    lines += ["", heading, "", result.answer or "_(none)_", "", "## Steps", ""]
    if not result.steps:
        lines.append("_(no step was produced)_")
    for step in result.steps:
        lines.append(f"### Step {step.n}" + (" — final" if step.tool is None else f" — tool `{step.tool}`"))
        if step.thought:
            lines.append(f"- Thought: {step.thought}")
        for call in step.calls:
            label = f" (`{call.obs_id}`)" if call.obs_id else ""
            lines.append(f"- Call `{call.tool}`{label} with `{json.dumps(call.args, ensure_ascii=False)}`")
            observation = f"```{call.observation[:800]}```"
            if call.error_code:
                observation += f" (`{call.error_code}`)"
            lines.append(f"- Observation: {observation}")
        for item in step.evidence:
            lines.append(f"- Evidence: `{item.get('obs_id')}` — {item.get('quote')}")
        lines.append("")
    if result.evidence:
        lines += ["## Evidence", ""]
        for item in result.evidence:
            lines.append(f"- `{item.get('obs_id')}`: {item.get('quote')}")
        lines.append("")
    lines += ["> The model chose what to query; every query is read-only and bounded. A person reads the answer.", ""]
    return "\n".join(lines)


def _usage(args: argparse.Namespace, llm: Any) -> dict[str, Any]:
    return {
        "model": llm.settings.model, "calls": getattr(llm, "calls", 0), "tokens": getattr(llm, "total_tokens", 0),
        "prompt_tokens": getattr(llm, "prompt_tokens", 0), "completion_tokens": getattr(llm, "completion_tokens", 0),
        "cache_hits": getattr(llm, "cache_hits", 0), "budget": args.token_budget or None, "meter": METER.snapshot(),
    }


def _review(args: argparse.Namespace) -> dict[str, Any]:
    reviewer = (args.reviewer or "").strip()
    return {
        "advisory": True,
        "reviewer": reviewer,
        "decision": args.decision or "",
        "note": args.decision_note,
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if reviewer else "",
    }


def _write_run(
    directory: Path, task: str, result, usage: dict[str, Any], review: dict[str, Any], error: str = "",
) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    payload = {**result.to_dict(), "llm": usage, "human_review": review}
    if error:
        payload["error"] = error
    (directory / "transcript.md").write_text(_transcript(task, result, usage["model"], error), encoding="utf-8")
    (directory / "result.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def _finished_row(directory: Path, task_id: str, done: str = "final") -> dict[str, Any] | None:
    """A batch task that already ended, read back from its result.json.

    ``done`` is ``final`` for one free-form run and ``complete`` for a PEAK hunt, so ``--resume`` skips
    finished work in both modes instead of walking a finished hunt again.
    """
    try:
        payload = json.loads((directory / "result.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if payload.get("stopped") != done:
        return None
    if done == "complete" and not payload.get("complete", False):
        return None  # a hunt with a hole is worth running again, not skipping
    steps = len(payload.get("steps") or []) if done == "final" else int(payload.get("turns") or 0)
    answer = payload.get("answer") if done == "final" else ", ".join(payload.get("deliverables") or {})
    return {"id": task_id, "stopped": done, "steps": steps,
            "tokens": (payload.get("llm") or {}).get("tokens", 0), "answer": answer or ""}


def _summary(rows: list[dict[str, Any]], model: str) -> str:
    answered = [row for row in rows if row["stopped"] == "final"]
    lines = [
        "# Agent batch", "",
        f"- Model: `{model}`",
        f"- Tasks: **{len(rows)}** · ended with a final answer: **{len(answered)}**",
        f"- Tokens: {sum(row['tokens'] for row in rows):,}",
        "", "| Task | Stopped | Steps | Tokens | Answer (first 120 chars) |", "|---|---|---|---|---|",
    ]
    for row in rows:
        answer = (row["answer"] or "_(none)_").replace("|", "/").replace("\n", " ")
        lines.append(f"| `{row['id']}` | {row['stopped']} | {row['steps']} | {row['tokens']:,} | {answer[:120]} |")
    lines += ["", "> Every run is advisory: each `result.json` carries an empty `human_review` until a person fills it.", ""]
    return "\n".join(lines)


def _peak_transcript(question: str, result: Any, model: str) -> str:
    lines = [
        "# PEAK hunt", "",
        f"- **Question:** {question}", f"- **Hunt type:** `{result.hunt_type}`",
        f"- **Model:** `{model}`", f"- **Stopped:** `{result.stopped}`", f"- **Turns:** {result.turns}",
    ]
    if result.errors:
        lines += ["", "## Steps without an artifact"]
        lines += [f"- `{step}`: {'; '.join(problems)}" for step, problems in result.errors.items()]
    for step, artifact in result.artifacts.items():
        meta = artifact.get("_meta") or {}
        body = {key: value for key, value in artifact.items() if key != "_meta"}
        review = meta.get("review") or {}
        lines += ["", f"## {meta.get('phase', '?')} / `{step}`"]
        if review.get("required"):
            lines.append(f"> gate: a person reviews this artifact (decision: {review.get('decision') or 'pending'})")
        lines += ["```json", json.dumps(body, ensure_ascii=False, indent=2)[:2000], "```"]
    deliverables = result.deliverables()
    if deliverables:
        lines += ["", "## Deliverables (Act)", *[f"- `{name}`" for name in deliverables]]
    lines += ["", "> Every artifact above is advisory until a person accepts it; the process is PEAK-shaped.", ""]
    return "\n".join(lines)


def _write_peak(directory: Path, question: str, result: Any, usage: dict[str, Any],
                review: dict[str, Any]) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    payload = {**result.to_dict(), "llm": usage, "human_review": review}
    (directory / "transcript.md").write_text(_peak_transcript(question, result, usage["model"]), encoding="utf-8")
    (directory / "result.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    deliverables = result.deliverables()
    if deliverables:
        act = directory / "act"
        act.mkdir(exist_ok=True)
        if "hunt_document" in deliverables:
            (act / "hunt_document.md").write_text(deliverables["hunt_document"], encoding="utf-8")
        for name in ("detections", "backlog", "gaps", "escalation"):
            if name in deliverables:
                (act / f"{name}.json").write_text(
                    json.dumps(deliverables[name], indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def _approvals(path: str | None, fallback_reviewer: str) -> Any:
    """Build the gate callback from a decisions file; a step with no entry is ``pending`` (the hunt pauses)."""
    if not path:
        return None
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected an object keyed by step name")

    def approve(spec: Any, artifact: dict[str, Any]) -> Decision:
        entry = data.get(spec.step.value) or {}
        if not isinstance(entry, dict):
            entry = {}
        return Decision(
            decision=str(entry.get("decision") or "pending").lower(),
            artifact=entry.get("artifact") if isinstance(entry.get("artifact"), dict) else None,
            note=str(entry.get("note") or ""),
            reviewer=str(entry.get("reviewer") or fallback_reviewer),
        )

    return approve


def main(argv: list[str] | None = None) -> int:
    force_utf8_console()
    args = _parser().parse_args(argv)
    if not args.task and not args.tasks_file:
        print("[-] give --task or --tasks-file", file=sys.stderr)
        return 2
    db = Path(args.db)
    if not db.exists():
        print(f"[-] CDB database not found: {db} (build it with scripts/ingest_botsv1_eval.py)", file=sys.stderr)
        return 2
    try:
        batch = load_batch(args.tasks_file) if args.tasks_file else []
    except (OSError, BatchError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else Path("artifacts") / "agent" / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)

    try:
        adapter: Any = CdbAdapter(str(db), read_only=True)
    except TypeError:  # tests may monkeypatch CdbAdapter with a 1-arg factory
        adapter = CdbAdapter(str(db))
    redactor = (Redactor(mask_domains=args.redact_domains, mask_text=args.redact_strict)
                if (args.redact or args.redact_domains or args.redact_strict) else None)
    if redactor is not None:
        adapter = RedactingAdapter(adapter, redactor)
        _learn_identity_scope(adapter, redactor, include_domains=args.redact_domains)
    try:
        llm = build_llm(args.env, work_dir=out / ".peak", model=args.model, redactor=redactor)
    except LlmUnavailable as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 3
    if redactor is not None and not getattr(getattr(llm, "settings", None), "is_local", False):
        domains = "domains, " if args.redact_domains else ""
        strict = "command lines and file paths, " if args.redact_strict else ""
        print(f"[!] --redact masks host/user/IP/email/MAC {domains}{strict}learned from tool rows; arbitrary text "
              "not seen in a row is still sent. Use a local model or --offline for data that must not leave.",
              file=sys.stderr)

    review = _review(args)
    try:
        approve = _approvals(args.approve, review["reviewer"])
    except (OSError, ValueError) as exc:
        print(f"[-] --approve: {exc}", file=sys.stderr)
        return 2
    tools = telemetry_tools(adapter)

    def run_one(directory: Path | None, question: str) -> tuple[Any, dict[str, Any]]:
        METER.begin(args.token_budget or None)  # the budget is per task
        state = (directory / "state.json") if directory is not None else None
        if state is not None and not args.resume and state.exists():
            state.unlink()  # a fresh run must not silently continue an older one
        harness = Harness(
            llm, tools, max_steps=args.max_steps, trace_file=args.trace,
            tool_timeout_s=args.tool_timeout, sample_rows=args.sample_rows, budget_error=TokenBudgetExceeded,
            state_file=state, max_tools_per_step=args.max_tools_per_step,
            require_grounding=args.require_grounding, deadline_s=args.deadline or None,
        )
        try:
            result = harness.run(question)
        except HarnessError as exc:
            # Keep a record of a run that could not produce an acceptable final answer.
            result = HarnessResult(answer="", stopped="no_step", steps=[], run_id=harness.run_id)
            usage = _usage(args, llm)
            if directory is not None:
                _write_run(directory, question, result, usage, review, error=str(exc))
            raise
        usage = _usage(args, llm)
        if directory is not None:
            _write_run(directory, question, result, usage, review)
        return result, usage

    def run_peak_one(directory: Path, question: str) -> tuple[PeakResult, dict[str, Any]]:
        METER.begin(args.token_budget or None)
        state = directory / "peak_state.json"
        if not args.resume and state.exists():
            state.unlink()
        peak = PeakHarness(
            llm, tools, hunt_type=args.hunt_type, max_steps_per_step=args.max_steps,
            state_file=state, trace_file=args.trace, skipped=args.skip,
            stop_before=args.stop_after, tool_timeout_s=args.tool_timeout,
            budget_error=TokenBudgetExceeded, sample_rows=args.sample_rows,
            max_tools_per_step=args.max_tools_per_step, require_grounding=args.require_grounding,
            deadline_s=args.deadline or None, approve=approve,
            knowledge=KnowledgeStore(args.knowledge),
        )
        result = peak.run(question)
        usage = _usage(args, llm)
        _write_peak(directory, question, result, usage, review)
        return result, usage

    # --- one task: the original behaviour, unchanged ---------------------------------------
    if args.peak and not batch:
        result, usage = run_peak_one(out, args.task)
        label = result.stopped if result.complete else f"{result.stopped} but incomplete"
        print(f"[+] {label}: {result.turns} turn(s), {len(result.artifacts)} artifact(s), "
              f"{usage['calls']} LLM call(s), {usage['tokens']:,} tokens")
        if result.errors:
            print(f"[!] steps without an artifact: {', '.join(result.errors)}")
        print(f"[+] deliverables: {', '.join(result.deliverables()) or '(none yet)'}")
        print(f"[+] transcript: {out / 'transcript.md'}")
        if review["reviewer"]:
            print(f"[+] reviewed by {review['reviewer']}: {review['decision'] or '(no decision recorded)'}")
        else:
            print("[i] advisory: each gated artifact needs a person. Record it with "
                  "--reviewer NAME --decision accepted|rejected|needs_more")
        return 0 if result.complete else 6

    if not batch:
        try:
            result, usage = run_one(out, args.task)
        except HarnessError as exc:
            print(f"[-] {exc}", file=sys.stderr)
            return 4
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
        return 0 if result.stopped == "final" else 6

    # --- batch ----------------------------------------------------------------------------
    rows: list[dict[str, Any]] = []
    for task_id, question in batch:
        directory = out / task_id
        if args.resume:
            done = _finished_row(directory, task_id, "complete" if args.peak else "final")
            if done is not None:
                rows.append(done)
                print(f"[=] {task_id}: already finished ({done['stopped']}), skipped")
                continue
        if args.peak:
            result, usage = run_peak_one(directory, question)
            stopped = result.stopped if result.complete else "incomplete"
            rows.append({"id": task_id, "stopped": stopped, "steps": result.turns,
                         "tokens": usage["tokens"], "answer": ", ".join(result.deliverables())})
            print(f"[+] {task_id}: {stopped}, {len(result.artifacts)} artifact(s), "
                  f"{usage['tokens']:,} tokens")
            continue
        try:
            result, usage = run_one(directory, question)
        except HarnessError as exc:
            print(f"[-] {task_id}: {exc}", file=sys.stderr)
            rows.append({"id": task_id, "stopped": "no_step", "steps": 0, "tokens": 0, "answer": ""})
            continue
        rows.append({"id": task_id, "stopped": result.stopped, "steps": len(result.steps),
                     "tokens": usage["tokens"], "answer": result.answer})
        print(f"[+] {task_id}: {result.stopped}, {len(result.steps)} step(s), {usage['tokens']:,} tokens")

    summary = _summary(rows, llm.settings.model)
    (out / "summary.md").write_text(summary, encoding="utf-8")
    (out / "summary.json").write_text(json.dumps({"model": llm.settings.model, "rows": rows}, indent=2,
                                                 ensure_ascii=False), encoding="utf-8")
    done_marker = "complete" if args.peak else "final"
    answered = sum(1 for row in rows if row["stopped"] == done_marker)
    print(f"[+] batch: {answered}/{len(rows)} ended with {done_marker}, "
          f"{sum(row['tokens'] for row in rows):,} tokens")
    print(f"[+] summary: {out / 'summary.md'}")
    return 0 if answered == len(rows) else 6
