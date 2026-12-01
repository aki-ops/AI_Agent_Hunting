"""The base harness: a bounded model-driven loop. No hunting knowledge here, only tools the caller supplies."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from hunting.harness import Harness, HarnessError, Tool, ToolRegistry, compact


class Scripted:
    """An 'LLM' that returns canned replies in order and records the prompts it saw."""

    def __init__(self, *replies: str) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    def __call__(self, prompt: str, *args, **kwargs) -> str:
        self.prompts.append(prompt)
        if not self.replies:
            raise AssertionError("the harness asked more times than the script allows")
        return self.replies.pop(0)


def _clock() -> Tool:
    return Tool(name="now", description="Current UTC time.", parameters={}, run=lambda args: "2026-11-23T00:00:00Z")


def _echo() -> Tool:
    return Tool(name="echo", description="Repeat a value.", parameters={"value": "text to repeat"},
                run=lambda args: f"echo: {args['value']}")


def test_one_tool_call_then_a_final_answer():
    llm = Scripted(
        '{"thought": "look at the clock", "tool": "now", "args": {}}',
        '{"thought": "done", "final": "It is 2026-11-23T00:00:00Z"}',
    )
    result = Harness(llm, [_clock()]).run("What time is it?")
    assert result.stopped == "final" and result.answer.startswith("It is")
    assert [s.tool for s in result.steps] == ["now", None]
    assert result.steps[0].observation == "2026-11-23T00:00:00Z"
    assert "observation: 2026-11-23T00:00:00Z" in llm.prompts[1]  # the observation went back to the model


def test_a_malformed_reply_is_sent_back_for_repair():
    llm = Scripted("Sure! Here is my answer:", '{"thought": "ok", "final": "42"}')
    result = Harness(llm, [], attempts=2).run("answer everything")
    assert result.answer == "42"
    assert "YOUR LAST REPLY WAS REJECTED" in llm.prompts[1]


def test_a_still_bad_reply_after_the_attempts_raises():
    with pytest.raises(HarnessError, match="no usable step"):
        Harness(Scripted("nope", "still nope"), [], attempts=2).run("task")


def test_an_unknown_tool_is_reported_with_the_known_names():
    llm = Scripted('{"thought": "x", "tool": "sql", "args": {}}', '{"thought": "ok", "final": "done"}')
    result = Harness(llm, [_echo()], attempts=2).run("task")
    assert result.answer == "done"
    assert "unknown tool 'sql'" in llm.prompts[1] and "echo" in llm.prompts[1]


def test_arguments_are_validated_against_the_tool():
    llm = Scripted(
        '{"thought": "x", "tool": "echo", "args": {"wrong": "a"}}',
        '{"thought": "x", "tool": "echo", "args": {"value": "hi"}}',
        '{"thought": "ok", "final": "echo: hi"}',
    )
    result = Harness(llm, [_echo()], attempts=2).run("task")
    assert result.steps[0].args == {"value": "hi"}
    assert result.steps[0].observation == "echo: hi"


def test_a_failing_tool_becomes_an_observation_not_a_crash():
    def boom(args):
        raise TimeoutError("index unreachable")

    llm = Scripted('{"thought": "x", "tool": "q", "args": {}}',
                   '{"thought": "the source is down", "final": "cannot answer"}')
    result = Harness(llm, [Tool("q", "Query.", {}, boom)]).run("task")
    assert result.steps[0].error.startswith("ERROR: TimeoutError")
    assert "index unreachable" in result.steps[0].observation
    assert result.stopped == "final"


def test_the_same_call_twice_in_a_row_is_not_executed_again():
    calls: list[str] = []

    def run(args):
        calls.append(args["value"])
        return "once"

    llm = Scripted(
        '{"thought": "a", "tool": "echo", "args": {"value": "x"}}',
        '{"thought": "b", "tool": "echo", "args": {"value": "x"}}',
        '{"thought": "c", "final": "done"}',
    )
    result = Harness(llm, [Tool("echo", "Repeat.", {"value": "text"}, run)]).run("task")
    assert calls == ["x"]  # executed once
    assert result.steps[1].observation.startswith("NOTE: same tool")


def test_the_step_cap_stops_a_model_that_never_finishes():
    replies = ['{"thought": "again", "tool": "now", "args": {}}'] * 3
    result = Harness(Scripted(*replies), [_clock()], max_steps=3).run("loop forever")
    assert result.stopped == "max_steps" and len(result.steps) == 3


def test_an_llm_error_is_reported_not_raised():
    class Dead:
        def __call__(self, prompt, *a, **k):
            raise RuntimeError("503 upstream")

    result = Harness(Dead(), [], max_steps=2).run("task")
    assert result.stopped == "llm_error" and result.steps == []


def test_every_step_and_tool_call_is_traced(tmp_path: Path):
    trace = tmp_path / "trace.jsonl"
    llm = Scripted('{"thought": "a", "tool": "now", "args": {}}', '{"thought": "b", "final": "ok"}')
    Harness(llm, [_clock()], trace_file=trace).run("task")
    rows = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines() if line.strip()]
    kinds = [r["kind"] for r in rows]
    assert kinds == ["tool", "step", "final"]
    assert rows[0]["tool"] == "now" and rows[0]["ok"] is True and "latency_ms" in rows[0]
    assert all(r["agent"] == "harness" for r in rows)


def test_a_long_list_is_replaced_by_a_count_and_a_sample():
    payload = {"rows": 200, "columns": ["timestamp", "image"],
               "events": [{"timestamp": f"2016-08-10T21:{i:02d}:00Z", "image": "powershell.exe", "cmdline": "x" * 40}
                          for i in range(200)]}
    compacted, omitted = compact(payload, sample_rows=10)
    assert compacted["rows"] == 200 and compacted["columns"] == ["timestamp", "image"]
    assert compacted["events"]["_count"] == 200 and len(compacted["events"]["_sample"]) == 10
    assert omitted == 190


def test_compaction_cuts_the_observation_at_least_thirty_percent():
    rows = [{"timestamp": f"2016-08-10T21:{i:02d}:00Z", "host": "splunk-02", "user": "bob",
             "image": "powershell.exe", "cmdline": "powershell -enc " + "A" * 60} for i in range(200)]
    raw = len(json.dumps({"rows": 200, "columns": list(rows[0]), "events": rows}, ensure_ascii=False))
    compacted, _ = compact({"rows": 200, "columns": list(rows[0]), "events": rows}, sample_rows=10)
    small = len(json.dumps(compacted, ensure_ascii=False))
    assert small < raw * 0.7, f"compaction saved only {(1 - small / raw) * 100:.0f}%"


def test_short_payloads_are_left_alone():
    payload = {"rows": 2, "events": [{"a": 1}, {"a": 2}]}
    assert compact(payload, sample_rows=10) == (payload, 0)


def test_a_tool_result_is_compacted_and_says_what_it_hid():
    rows = [{"n": i} for i in range(50)]
    llm = Scripted('{"thought": "a", "tool": "many", "args": {}}', '{"thought": "b", "final": "ok"}')
    result = Harness(llm, [Tool("many", "Many rows.", {}, lambda args: {"rows": 50, "events": rows})],
                     sample_rows=5).run("task")
    obs = result.steps[0].observation
    assert '"_count": 50' in obs and "45 item(s) omitted" in obs


def test_a_slow_tool_times_out_and_the_loop_continues():
    import time as _time

    def slow(args):
        _time.sleep(0.4)
        return "too late"

    llm = Scripted('{"thought": "a", "tool": "slow", "args": {}}', '{"thought": "b", "final": "gave up on the tool"}')
    result = Harness(llm, [Tool("slow", "Sleeps.", {}, slow)], tool_timeout_s=0.05).run("task")
    assert result.steps[0].error.startswith("ERROR: timeout")
    assert result.stopped == "final"  # the harness itself did not hang


def test_a_tool_can_set_its_own_limit():
    import time as _time

    llm = Scripted('{"thought": "a", "tool": "slow", "args": {}}', '{"thought": "b", "final": "ok"}')
    tool = Tool("slow", "Sleeps.", {}, lambda args: _time.sleep(0.3) or "late", timeout_s=0.02)
    result = Harness(llm, [tool], tool_timeout_s=30).run("task")
    assert "timeout after 0.02s" in result.steps[0].observation


def test_a_budget_error_stops_as_budget_not_as_llm_error():
    class Spent(RuntimeError):
        pass

    calls = {"n": 0}

    def llm(prompt, *a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            raise Spent("token budget 100 reached")
        return '{"thought": "a", "tool": "now", "args": {}}'

    result = Harness(llm, [_clock()], budget_error=Spent).run("task")
    assert result.stopped == "budget" and len(result.steps) == 1


def test_the_registry_refuses_duplicate_names():
    registry = ToolRegistry([_clock()])
    with pytest.raises(ValueError, match="duplicate"):
        registry.add(_clock())


def test_with_no_tools_the_model_answers_from_the_task():
    result = Harness(Scripted('{"thought": "simple", "final": "just text"}')).run("say hi")
    assert result.answer == "just text" and result.steps[0].tool is None
