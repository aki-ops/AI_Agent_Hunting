"""The evaluation set: a malformed file must fail loudly, and the score must be readable."""
from __future__ import annotations

from pathlib import Path

import pytest

from hunting.eval import Task, TaskError, TaskRow, load_tasks, render_md, run_tasks, score, summarise
from hunting.harness import HarnessResult, Step


def _write(tmp_path: Path, *lines: str) -> Path:
    path = tmp_path / "tasks.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _task(**over) -> Task:
    base = {"id": "t1", "question": "how many?", "expect": (("66",),)}
    return Task(**{**base, **over})


# ------------------------------------------------------------------ loading


def test_a_task_file_is_loaded_and_validated(tmp_path: Path):
    path = _write(
        tmp_path,
        '{"id": "a", "question": "q1", "expect": [["66"]]}',
        "",
        '{"id": "b", "question": "q2", "expect": [["x", "y"], ["z"]], "note": "n"}',
    )
    tasks = load_tasks(path)
    assert [t.id for t in tasks] == ["a", "b"] and tasks[1].expect == (("x", "y"), ("z",))


def test_a_malformed_task_file_is_refused(tmp_path: Path):
    with pytest.raises(TaskError, match="not JSON"):
        load_tasks(_write(tmp_path, "{oops}"))
    with pytest.raises(TaskError, match="needs id"):
        load_tasks(_write(tmp_path, '{"id": "a", "expect": [["x"]]}'))
    with pytest.raises(TaskError, match="duplicate"):
        load_tasks(_write(tmp_path, '{"id": "a", "question": "q", "expect": [["x"]]}',
                          '{"id": "a", "question": "q", "expect": [["y"]]}'))
    with pytest.raises(TaskError, match="no tasks"):
        load_tasks(_write(tmp_path, ""))


# ------------------------------------------------------------------ scoring


def test_every_group_must_match_somewhere_in_the_answer():
    task = _task(expect=(("4688",), ("3,642,895", "3642895")))
    assert score(task, "There are 3,642,895 rows of event_id 4688.") == (True, [])
    assert score(task, "There are 3,642,895 rows.")[0] is False
    passed, reasons = score(task, "There are 3,642,895 rows.")
    assert passed is False and "4688" in reasons[0]


def test_thousands_separators_do_not_matter():
    task = _task(expect=(("3642895",),))
    assert score(task, "3,642,895 rows")[0] is True


def test_scoring_is_case_insensitive():
    assert score(_task(expect=(("joomla",),)), "Joomla was hit")[0] is True


# ------------------------------------------------------------------ running and reporting


class _FakeHarness:
    def __init__(self, answer: str, stopped: str = "final", steps: int = 2):
        self.answer, self.stopped, self.steps = answer, stopped, steps

    def run(self, question: str) -> HarnessResult:
        return HarnessResult(answer=self.answer, stopped=self.stopped,
                             steps=[Step(n=i + 1, raw="", tool="query_events") for i in range(self.steps)])


def test_a_task_passes_only_with_the_right_answer_and_a_final_step():
    tasks = [_task(id="good", expect=(("66",),)), _task(id="bad", expect=(("99",),)),
             _task(id="cut", expect=(("66",),))]
    answers = {"good": ("66 rows", "final"), "bad": ("66 rows", "final"), "cut": ("66 rows", "max_steps")}

    rows = run_tasks(tasks, lambda t: _FakeHarness(*answers[t.id]), usage=lambda: 0)
    assert [row.ok for row in rows] == [True, False, False]
    assert rows[1].failures and "99" in rows[1].failures[0]
    assert rows[2].stopped == "max_steps"


def test_the_summary_and_the_report_are_readable():
    rows = [TaskRow(id="a", ok=True, stopped="final", steps=3, tokens=100),
            TaskRow(id="b", ok=False, stopped="final", steps=1, tokens=300, failures=["missing any of: 99"])]
    summary = summarise(rows)
    assert summary == {"tasks": 2, "passed": 1, "pass_rate": 0.5, "final_rate": 1.0, "mean_steps": 2.0,
                       "mean_tokens": 200.0, "total_tokens": 400, "failed": ["b"]}
    report = render_md(rows, summary)
    assert "| `a` | yes |" in report and "| `b` | no |" in report and "missing any of: 99" in report


def test_the_repository_task_set_is_valid_and_has_a_negative_control():
    tasks = load_tasks(Path(__file__).parent.parent.parent / "eval" / "agent-tasks.jsonl")
    assert 10 <= len(tasks) <= 20
    assert len({t.id for t in tasks}) == len(tasks)
    assert any("example.invalid" in t.question for t in tasks)
    assert all(t.expect for t in tasks)


def test_tokens_per_task_are_measured_from_the_usage_hook():
    clock = {"tokens": 0}

    class Harness(_FakeHarness):
        def run(self, question: str) -> HarnessResult:
            clock["tokens"] += 50
            return super().run(question)

    rows = run_tasks([_task(), _task(id="t2")], lambda t: Harness("66", steps=1), usage=lambda: clock["tokens"])
    assert [row.tokens for row in rows] == [50, 50]
