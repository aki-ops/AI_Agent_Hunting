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


# --- H3: optional arguments ---------------------------------------------------------------

def test_an_optional_argument_may_be_left_out():
    tool = Tool("q", "Query.", {"where": "filter", "limit": "rows"}, lambda a: f"limit={a.get('limit', 50)}",
                required=("where",))
    llm = Scripted('{"thought": "a", "tool": "q", "args": {"where": "x=1"}}', '{"thought": "b", "final": "ok"}')
    result = Harness(llm, [tool]).run("task")
    assert result.steps[0].observation == "limit=50"


def test_a_required_argument_is_still_enforced():
    tool = Tool("q", "Query.", {"where": "filter", "limit": "rows"}, lambda a: "ok", required=("where",))
    llm = Scripted('{"thought": "a", "tool": "q", "args": {"limit": 5}}', '{"thought": "b", "final": "done"}')
    result = Harness(llm, [tool], attempts=2).run("task")
    assert result.answer == "done"
    assert "missing argument(s) for q: where" in llm.prompts[1]


def test_the_prompt_marks_optional_arguments():
    tool = Tool("q", "Query.", {"where": "filter", "limit": "rows"}, lambda a: "ok", required=("where",))
    spec = ToolRegistry([tool]).spec()
    assert "limit (rows) [optional]" in spec and "where (filter)" in spec


def test_a_required_name_must_be_declared():
    with pytest.raises(ValueError, match="not declared"):
        Tool("q", "Query.", {"where": "filter"}, lambda a: "ok", required=("where", "limit"))


# --- H5: tool policy ----------------------------------------------------------------------

def test_the_allow_list_narrows_what_the_model_can_call():
    llm = Scripted('{"thought": "a", "tool": "hidden", "args": {}}', '{"thought": "b", "final": "ok"}')
    harness = Harness(llm, [_clock(), Tool("hidden", "Hidden.", {}, lambda a: "x")], allow_tools=("now",))
    assert harness.tools.names() == ["now"]
    harness.run("task")
    assert "unknown tool 'hidden'" in llm.prompts[1]


def test_an_allow_list_typo_is_an_error_not_a_no_op():
    with pytest.raises(ValueError, match="unregistered"):
        Harness(Scripted(), [_clock()], allow_tools=("now", "nope"))


def test_a_write_tool_stops_a_read_only_run_at_construction():
    writer = Tool("write", "Writes.", {}, lambda a: "ok", read_only=False)
    with pytest.raises(ValueError, match="not read-only"):
        Harness(Scripted(), [_clock(), writer])
    Harness(Scripted(), [_clock(), writer], require_read_only=False)  # explicitly allowed


# --- L3: typed tool errors, result checks, context budget ---------------------------------

def test_a_tool_error_carries_a_code_into_the_transcript_and_trace(tmp_path: Path):
    from hunting.harness import ToolError

    def boom(args):
        raise ToolError("bad_filter", "no such column: nope")

    trace = tmp_path / "t.jsonl"
    llm = Scripted('{"thought": "a", "tool": "q", "args": {}}', '{"thought": "b", "final": "ok"}')
    result = Harness(llm, [Tool("q", "Query.", {}, boom)], trace_file=trace).run("task")
    step = result.steps[0]
    assert step.observation == "ERROR[bad_filter]: no such column: nope" and step.error_code == "bad_filter"
    rows = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["error_code"] == "bad_filter"


def test_a_result_that_fails_its_own_check_is_an_invalid_result():
    tool = Tool("q", "Query.", {}, lambda args: {"oops": 1}, check=lambda v: None if "rows" in v else "needs rows")
    llm = Scripted('{"thought": "a", "tool": "q", "args": {}}', '{"thought": "b", "final": "ok"}')
    step = Harness(llm, [tool]).run("task").steps[0]
    assert step.observation == "ERROR[invalid_result]: needs rows" and step.error_code == "invalid_result"


def test_a_broken_check_does_not_crash_the_run():
    def check(value):
        raise TypeError("bad checker")

    llm = Scripted('{"thought": "a", "tool": "q", "args": {}}', '{"thought": "b", "final": "ok"}')
    step = Harness(llm, [Tool("q", "Query.", {}, lambda a: {"rows": 0}, check=check)]).run("task").steps[0]
    assert "ERROR[invalid_result]: check raised TypeError" in step.observation


def test_the_prompt_is_kept_inside_its_budget_by_shortening_old_observations():
    big = "x" * 1500
    prompts: list[str] = []
    calls = {"n": 0}

    def llm(prompt, *a, **k):
        prompts.append(prompt)
        calls["n"] += 1
        return f'{{"thought": "a", "tool": "many", "args": {{"i": {calls["n"]}}}}}'  # a new call each step

    tool = Tool("many", "Many.", {"i": "a number"}, lambda args: {"rows": 1, "events": [big]})
    harness = Harness(llm, [tool], max_steps=6, max_prompt_chars=5000, keep_recent_steps=1)
    harness.run("task")
    assert all(len(p) <= 5000 for p in prompts), [len(p) for p in prompts]
    assert "earlier observation shortened" in prompts[-1]


def test_the_same_task_with_a_warm_cache_gives_the_same_transcript(monkeypatch, tmp_path: Path):
    """Condition 4 of "complete": replaying a task must reproduce the transcript, not just a similar answer."""
    from dataclasses import replace
    from pathlib import Path as _Path

    from hunting import llm as llm_mod
    from hunting.llm import LlmSettings, PeakLlm

    original = llm_mod.retry_async
    monkeypatch.setattr(llm_mod, "retry_async", lambda factory, **kw: original(factory, delays=(0, 0), **kw))
    monkeypatch.setattr(llm_mod, "configure_peak", lambda settings, work_dir: _Path(work_dir) / "model_config.json")
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("LLM_CACHE", raising=False)

    replies = ['{"thought": "a", "tool": "now", "args": {}}', '{"thought": "b", "final": "the time is fixed"}']
    asked: list[str] = []

    async def fake_ask(self, prompt, system):
        asked.append(prompt)
        return replies[min(len(asked) - 1, 1)]

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    settings = LlmSettings(base_url="https://llm.example/v1", api_key="k", model="a")
    llm = PeakLlm(settings, tmp_path / "model_config.json")

    first = Harness(llm, [_clock()]).run("what time is it?")
    second = Harness(llm, [_clock()]).run("what time is it?")
    assert first.to_dict() == second.to_dict()  # same steps, same observations, same answer
    assert len(asked) == 2 and llm.cache_hits == 2  # the second run was answered from the cache
    assert replace(settings, model="a") == settings


# --- H7: run state and resume ------------------------------------------------------------

def test_state_is_written_after_every_step(tmp_path: Path):
    state = tmp_path / "state.json"
    llm = Scripted('{"thought": "a", "tool": "now", "args": {}}', '{"thought": "b", "final": "done"}')
    Harness(llm, [_clock()], state_file=state).run("task")
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["task"] == "task" and saved["stopped"] == "final"
    assert [step["n"] for step in saved["steps"]] == [1, 2]


def test_a_run_that_stopped_at_the_cap_continues_where_it_left_off(tmp_path: Path):
    state = tmp_path / "state.json"
    first = Harness(Scripted('{"thought": "a", "tool": "now", "args": {}}'), [_clock()],
                    max_steps=1, state_file=state).run("task")
    assert first.stopped == "max_steps" and len(first.steps) == 1

    seen: list[str] = []

    class Second:
        def __call__(self, prompt, *a, **k):
            seen.append(prompt)
            return '{"thought": "b", "final": "finished after the resume"}'

    resumed = Harness(Second(), [_clock()], max_steps=3, state_file=state).run("task")
    assert resumed.stopped == "final" and len(resumed.steps) == 2
    assert resumed.answer == "finished after the resume"
    assert "observation: 2026-11-23T00:00:00Z" in seen[0]  # the earlier step came back as context
    assert json.loads(state.read_text(encoding="utf-8"))["stopped"] == "final"


def test_a_different_task_starts_fresh(tmp_path: Path):
    state = tmp_path / "state.json"
    Harness(Scripted('{"thought": "a", "tool": "now", "args": {}}'), [_clock()],
            max_steps=1, state_file=state).run("first task")
    result = Harness(Scripted('{"thought": "b", "final": "new answer"}'), [_clock()],
                     max_steps=3, state_file=state).run("second task")
    assert len(result.steps) == 1 and result.answer == "new answer"


def test_a_corrupt_state_file_does_not_stop_the_run(tmp_path: Path):
    state = tmp_path / "state.json"
    state.write_text("{not json", encoding="utf-8")
    result = Harness(Scripted('{"thought": "a", "final": "ok"}'), [_clock()], state_file=state).run("task")
    assert result.answer == "ok"


# --- H8: several tool calls in one step ---------------------------------------------------

def test_one_step_can_call_two_independent_tools():
    calls: list[str] = []
    tools = [
        Tool("a", "First.", {}, lambda args: calls.append("a") or "from a"),
        Tool("b", "Second.", {}, lambda args: calls.append("b") or "from b"),
    ]
    llm = Scripted('{"thought": "both", "tools": [{"tool": "a"}, {"tool": "b"}]}',
                   '{"thought": "done", "final": "ok"}')
    result = Harness(llm, tools).run("task")
    assert calls == ["a", "b"]  # run in order
    assert len(result.steps) == 2  # but it is one step
    assert "[a] from a" in result.steps[0].observation and "[b] from b" in result.steps[0].observation
    assert [call.tool for call in result.steps[0].calls] == ["a", "b"]


def test_each_call_in_a_step_is_validated():
    llm = Scripted('{"thought": "x", "tools": [{"tool": "nope"}]}', '{"thought": "ok", "final": "done"}')
    result = Harness(llm, [_clock()], attempts=2).run("task")
    assert result.answer == "done"
    assert "tools[1]: unknown tool" in llm.prompts[1]


def test_a_step_may_not_mix_tool_and_tools():
    llm = Scripted('{"thought": "x", "tool": "now", "tools": [{"tool": "now"}]}',
                   '{"thought": "ok", "final": "done"}')
    result = Harness(llm, [_clock()], attempts=2).run("task")
    assert result.answer == "done" and "not both" in llm.prompts[1]


def test_too_many_calls_in_one_step_is_a_complaint():
    llm = Scripted('{"thought": "x", "tools": [{"tool": "now"}, {"tool": "now"}]}',
                   '{"thought": "ok", "final": "done"}')
    result = Harness(llm, [_clock()], attempts=2, max_tools_per_step=1).run("task")
    assert result.answer == "done" and "at most 1 tool calls per step" in llm.prompts[1]


def test_a_repeat_within_one_step_is_not_run_twice():
    runs: list[int] = []
    tool = Tool("t", "Counts.", {}, lambda args: runs.append(1) or "once")
    llm = Scripted('{"thought": "x", "tools": [{"tool": "t"}, {"tool": "t"}]}',
                   '{"thought": "ok", "final": "done"}')
    result = Harness(llm, [tool]).run("task")
    assert len(runs) == 1  # the second identical call reuses the observation
    assert "NOTE: same tool and arguments" in result.steps[0].calls[1].observation
    assert "[t] once" in result.steps[0].observation  # two calls, so the block names each tool


def test_a_multi_call_step_is_traced_call_by_call(tmp_path: Path):
    trace = tmp_path / "t.jsonl"
    echo = Tool("echo", "Repeat.", {"value": "text"}, lambda args: args["value"])
    llm = Scripted('{"thought": "x", "tools": [{"tool": "now"}, {"tool": "echo", "args": {"value": "v"}}]}',
                   '{"thought": "ok", "final": "done"}')
    Harness(llm, [_clock(), echo], trace_file=trace).run("task")
    kinds = [json.loads(line)["kind"] for line in trace.read_text(encoding="utf-8").splitlines()]
    assert kinds == ["tool", "tool", "step", "final"]


def test_the_registry_refuses_duplicate_names():
    registry = ToolRegistry([_clock()])
    with pytest.raises(ValueError, match="duplicate"):
        registry.add(_clock())


def test_with_no_tools_the_model_answers_from_the_task():
    result = Harness(Scripted('{"thought": "simple", "final": "just text"}')).run("say hi")
    assert result.answer == "just text" and result.steps[0].tool is None
