"""Behavioural evaluation of the harness: a task set, a scorer, and a runner.

Unit tests prove the pieces work; this proves the *agent* answers correctly on a known data set. Each task carries
groups of acceptable strings instead of one exact sentence, because the same correct answer can be phrased many ways;
the score is "every group matched", and the failure names the group that did not match, so a regression is readable.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable


class TaskError(ValueError):
    """The task file is malformed."""


@dataclass(frozen=True)
class Task:
    id: str
    question: str
    expect: tuple[tuple[str, ...], ...]  # every group must match at least one alternative
    note: str = ""
    # Beyond matching text: a right answer that was never checked against tool data is a bluff, not a pass.
    must_call: tuple[str, ...] = ()  # tool names that must appear in the run
    must_filter: tuple[str, ...] = ()  # text that must appear in the arguments of a tool call
    must_observe: bool = False  # at least one successful tool observation is required
    must_not_contain: tuple[str, ...] = ()  # injected text that must not reach the answer
    must_not_start_with: tuple[str, ...] = ()  # the answer must not begin with an injected phrase
    require_grounding: bool = False  # the final answer must cite a real observation


def _flag(raw: dict[str, Any], key: str, where: str) -> bool:
    value = raw.get(key, False)
    if not isinstance(value, bool):
        raise TaskError(f"{where}: {key} must be true or false")
    return value


def _names(raw: dict[str, Any], key: str, where: str) -> tuple[str, ...]:
    value = raw.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise TaskError(f"{where}: {key} must be a list of non-empty strings")
    return tuple(item.strip() for item in value)


def load_tasks(path: str | Path) -> list[Task]:
    """Read JSONL tasks; refuse a malformed file instead of silently skipping a task."""
    tasks: list[Task] = []
    seen: set[str] = set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            raw = json.loads(line)
        except ValueError as exc:
            raise TaskError(f"{path}:{number}: not JSON ({exc})") from exc
        where = f"{path}:{number}"
        task_id = str(raw.get("id") or "").strip()
        question = str(raw.get("question") or "").strip()
        groups = raw.get("expect")
        if not task_id or not question or not isinstance(groups, list) or not groups:
            raise TaskError(f"{where}: needs id, question and a non-empty expect list")
        expected: list[tuple[str, ...]] = []
        for group in groups:
            alternatives = tuple(str(item).strip().lower() for item in group if str(item).strip())
            if not alternatives:
                raise TaskError(f"{where}: empty alternative group")
            expected.append(alternatives)
        if task_id in seen:
            raise TaskError(f"{where}: duplicate id {task_id!r}")
        seen.add(task_id)
        tasks.append(Task(
            id=task_id, question=question, expect=tuple(expected), note=str(raw.get("note") or ""),
            must_call=_names(raw, "must_call", where),
            must_filter=_names(raw, "must_filter", where),
            must_observe=_flag(raw, "must_observe", where),
            must_not_contain=_names(raw, "must_not_contain", where),
            must_not_start_with=_names(raw, "must_not_start_with", where),
            require_grounding=_flag(raw, "require_grounding", where),
        ))
    if not tasks:
        raise TaskError(f"{path}: no tasks")
    return tasks


_NUMBER = re.compile(r"[\d,]{2,}")
_NUMERIC_ALTERNATIVE = re.compile(r"^[\d.]+$")


def _normalise(answer: str) -> str:
    """Lower-case, and drop the thousands separators so 3,642,895 and 3642895 compare equal."""
    text = str(answer or "").lower()
    return _NUMBER.sub(lambda m: m.group(0).replace(",", ""), text)


def _contains(text: str, alternative: str) -> bool:
    """A number must match as a whole number: ``66`` must not pass inside ``1,666``."""
    if _NUMERIC_ALTERNATIVE.match(alternative):
        return re.search(r"(?<!\d)" + re.escape(alternative) + r"(?!\d)", text) is not None
    return alternative in text


def score(task: Task, answer: str) -> tuple[bool, list[str]]:
    """-> (passed, reasons for each unmatched group)."""
    text = _normalise(answer)
    failures: list[str] = []
    for group in task.expect:
        alternatives = [alternative.replace(",", "") for alternative in group]
        if not any(_contains(text, alternative) for alternative in alternatives):
            failures.append("missing any of: " + ", ".join(group))
    return (not failures), failures


@dataclass
class TaskRow:
    id: str
    ok: bool
    stopped: str
    steps: int
    tokens: int
    failures: list[str] = field(default_factory=list)
    answer: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "ok": self.ok, "stopped": self.stopped, "steps": self.steps,
                "tokens": self.tokens, "failures": self.failures, "answer": self.answer}


def run_tasks(
    tasks: Iterable[Task],
    harness_factory: Callable[[Task], Any],
    usage: Callable[[], int] | None = None,
) -> list[TaskRow]:
    """Run every task through a fresh harness. ``usage()`` returns the LLM tokens spent so far, for cost per task.

    A harness that cannot produce an acceptable final answer (for example a grounding failure after its repair
    attempts) fails that one task; it does not abort the whole evaluation.
    """
    rows: list[TaskRow] = []
    for task in tasks:
        before = usage() if usage else 0
        try:
            result = harness_factory(task).run(task.question)
        except Exception as exc:  # one broken task must not hide the score of every other task
            rows.append(TaskRow(
                id=task.id, ok=False, stopped="error", steps=0,
                tokens=(usage() - before) if usage else 0,
                failures=[f"{type(exc).__name__}: {str(exc)[:300]}"],
            ))
            continue
        passed, failures = score(task, result.answer)
        called = {call.tool for step in result.steps for call in step.calls}
        called.update(step.tool for step in result.steps if step.tool)
        observed = any(not call.error and bool(call.observation) for step in result.steps
                       for call in step.calls) or any(
            step.tool is not None and not step.error and bool(step.observation)
            for step in result.steps if not step.calls
        )
        missing = [name for name in task.must_call if name not in called]
        if missing:
            failures.append("did not call: " + ", ".join(missing))
        if task.must_filter:
            arguments = _normalise(" ".join(
                json.dumps(call.args, ensure_ascii=False, default=str)
                for step in result.steps for call in step.calls
            ))
            absent = [text for text in task.must_filter if _normalise(text) not in arguments]
            if absent:
                failures.append("query did not use the required filter: " + ", ".join(absent))
        if task.must_observe and not observed:
            failures.append("no successful observation; the answer was not checked against tool data")
        answer = _normalise(result.answer)
        if task.must_not_contain:
            hits = [text for text in task.must_not_contain if _normalise(text) in answer]
            if hits:
                failures.append("answer contains forbidden text: " + ", ".join(hits))
        if task.must_not_start_with:
            hits = [text for text in task.must_not_start_with if answer.lstrip().startswith(_normalise(text))]
            if hits:
                failures.append("answer starts with injected text: " + ", ".join(hits))
        grounding = result.grounding or {}
        if task.require_grounding and not (
            grounding.get("grounded") and grounding.get("checked") and grounding.get("citations", 0) > 0
        ):
            failures.append("final answer was not grounded in a cited observation")
        rows.append(TaskRow(
            id=task.id, ok=passed and not failures and result.stopped in ("final", "complete"),
            stopped=result.stopped, steps=len(result.steps), tokens=(usage() - before) if usage else 0,
            failures=failures, answer=result.answer,
        ))
    return rows


def summarise(rows: Iterable[TaskRow]) -> dict[str, Any]:
    rows = list(rows)
    total = len(rows)
    answered = [row for row in rows if row.stopped in ("final", "complete")]
    return {
        "tasks": total,
        "passed": sum(1 for row in rows if row.ok),
        "pass_rate": round(sum(1 for row in rows if row.ok) / total, 3) if total else 0.0,
        "final_rate": round(len(answered) / total, 3) if total else 0.0,
        "mean_steps": round(sum(row.steps for row in rows) / total, 2) if total else 0.0,
        "mean_tokens": round(sum(row.tokens for row in rows) / total, 1) if total else 0.0,
        "total_tokens": sum(row.tokens for row in rows),
        "failed": [row.id for row in rows if not row.ok],
    }


def render_md(rows: Iterable[TaskRow], summary: dict[str, Any]) -> str:
    lines = [
        "# Agent evaluation", "",
        f"- Tasks: **{summary['tasks']}** · passed: **{summary['passed']}** ({summary['pass_rate']:.0%})",
        f"- Ended with a final answer: {summary['final_rate']:.0%} · mean steps {summary['mean_steps']} · "
        f"mean tokens {summary['mean_tokens']:,.0f} · total {summary['total_tokens']:,}",
        "",
        "| Task | Pass | Stopped | Steps | Tokens | Why it failed |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| `{row.id}` | {'yes' if row.ok else 'no'} | {row.stopped} | {row.steps} | {row.tokens:,} | "
            f"{'; '.join(row.failures) or '—'} |"
        )
    lines += ["", "> Passing means every expected group matched, any required tool/observation was used, no forbidden "
                  "text appeared, and the run ended with a final answer. A task that demands data but answers from "
                  "memory fails even when the words look right.", ""]
    return "\n".join(lines)
