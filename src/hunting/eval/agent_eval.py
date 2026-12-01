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
        task_id = str(raw.get("id") or "").strip()
        question = str(raw.get("question") or "").strip()
        groups = raw.get("expect")
        if not task_id or not question or not isinstance(groups, list) or not groups:
            raise TaskError(f"{path}:{number}: needs id, question and a non-empty expect list")
        expected: list[tuple[str, ...]] = []
        for group in groups:
            alternatives = tuple(str(item).strip().lower() for item in group if str(item).strip())
            if not alternatives:
                raise TaskError(f"{path}:{number}: empty alternative group")
            expected.append(alternatives)
        if task_id in seen:
            raise TaskError(f"{path}:{number}: duplicate id {task_id!r}")
        seen.add(task_id)
        tasks.append(Task(id=task_id, question=question, expect=tuple(expected), note=str(raw.get("note") or "")))
    if not tasks:
        raise TaskError(f"{path}: no tasks")
    return tasks


_NUMBER = re.compile(r"[\d,]{2,}")


def _normalise(answer: str) -> str:
    """Lower-case, and drop the thousands separators so 3,642,895 and 3642895 compare equal."""
    text = str(answer or "").lower()
    return _NUMBER.sub(lambda m: m.group(0).replace(",", ""), text)


def score(task: Task, answer: str) -> tuple[bool, list[str]]:
    """-> (passed, reasons for each unmatched group)."""
    text = _normalise(answer)
    failures: list[str] = []
    for group in task.expect:
        alternatives = [alternative.replace(",", "") for alternative in group]
        if not any(alternative in text for alternative in alternatives):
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
    """Run every task through a fresh harness. ``usage()`` returns the LLM tokens spent so far, for cost per task."""
    rows: list[TaskRow] = []
    for task in tasks:
        before = usage() if usage else 0
        result = harness_factory(task).run(task.question)
        passed, failures = score(task, result.answer)
        rows.append(TaskRow(
            id=task.id, ok=passed and result.stopped == "final", stopped=result.stopped,
            steps=len(result.steps), tokens=(usage() - before) if usage else 0,
            failures=failures, answer=result.answer,
        ))
    return rows


def summarise(rows: Iterable[TaskRow]) -> dict[str, Any]:
    rows = list(rows)
    total = len(rows)
    answered = [row for row in rows if row.stopped == "final"]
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
    lines += ["", "> Passing means every expected group matched and the run ended with a final answer. "
                  "A task the agent got right without calling a tool still passes; the steps column shows which.", ""]
    return "\n".join(lines)
