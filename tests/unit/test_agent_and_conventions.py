"""One vocabulary, capped values that say they were capped, and the agent command that finally uses the harness."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from hunting.adapters.cdb_adapter import CdbAdapter
from hunting.harness import Tool
from hunting.intel import CveInfo, Indicator, IntelBundle
from hunting.plan import catalog
from hunting.plan.conventions import (
    CORE_STAGE_IDS,
    DATA_SOURCES,
    GATE_QUESTIONS,
    OBSERVABLE_KINDS,
    SIGNIFICANCES,
    vocabulary_problems,
)
from hunting.plan.core import build_core
from hunting.tools import telemetry_tools


def _bundle(indicators=(), description="Apache Log4j2 JNDI features.", affected=("apache:log4j >=2.0.1",)) -> IntelBundle:
    return IntelBundle(
        query="CVE-2099-0001",
        cves=[CveInfo(cve_id="CVE-2099-0001", description=description, affected=list(affected))],
        indicators=list(indicators),
    )


# ------------------------------------------------------------------ 1. one place for the vocabulary


def test_the_vocabularies_are_in_step():
    assert vocabulary_problems() == []
    assert set(GATE_QUESTIONS) == set(SIGNIFICANCES)


def test_the_catalog_covers_exactly_the_contract_sources():
    assert set(catalog.CATALOG) == set(DATA_SOURCES)
    assert catalog.PLACEHOLDERS == {str(v["placeholder"]) for v in catalog.CATALOG.values()}


def test_conformance_reads_the_core_stage_ids_from_the_same_place():
    from hunting.plan import conformance

    source = Path(conformance.__file__).read_text(encoding="utf-8")
    assert "CORE_STAGE_IDS" in source and '"S1", "S2", "S3"' not in source
    assert CORE_STAGE_IDS == ("S1", "S2", "S3")


def test_observable_kinds_and_sources_are_not_re_typed_elsewhere():
    """Adding a source to schema.DataSource must not need a second edit in safety/catalog."""
    from hunting.plan import safety

    assert safety.SUBSTRING_FIELDS == ("uri_query", "uri_path", "url", "http_user_agent", "http_referrer", "process", "_raw")
    assert "app" in DATA_SOURCES and "log_message" in OBSERVABLE_KINDS


# ------------------------------------------------------------------ 2. a cap says that it capped


def test_capping_literals_is_noted():
    uas = [Indicator("user_agent", f"scan-tool-{i}/1.0") for i in range(9)]
    core = build_core(_bundle(indicators=uas), 200)
    assert any("MAX_LITERALS" in n for n in core.notes), "the plan silently dropped user agents"


def test_capping_commands_is_noted():
    cmds = [Indicator("command", cmd) for cmd in
            ("curl -s a", "wget b", "nc -e c", "bash -i d", "python -c e", "perl -e f")]
    core = build_core(_bundle(indicators=cmds), 200)
    assert any("command/process: dùng 4/" in n for n in core.notes)


def test_no_note_when_nothing_was_cut():
    core = build_core(_bundle(indicators=(Indicator("user_agent", "only-one-scanner/2.0"),)), 200)
    assert not any("MAX_LITERALS" in n for n in core.notes)


# ------------------------------------------------------------------ 3. the adapter's read-only path


@pytest.fixture()
def adapter(tmp_path: Path) -> CdbAdapter:
    db = CdbAdapter(str(tmp_path / "cdb.sqlite"))
    db.insert_events([
        {"timestamp": "2016-08-10T21:36:00Z", "native_type": "process", "event_id": "1", "host": "ws01",
         "user": "bob", "image": "powershell.exe", "cmdline": "powershell -enc AAA"},
        {"timestamp": "2016-08-10T21:37:00Z", "native_type": "process", "event_id": "1", "host": "ws01",
         "user": "bob", "image": "cmd.exe", "cmdline": "cmd /c whoami"},
    ])
    return db


def test_select_rows_returns_dicts_and_clamps(adapter: CdbAdapter):
    rows = adapter.select_rows("image = 'powershell.exe'", 1)
    assert len(rows) == 1 and rows[0]["image"] == "powershell.exe"
    assert len(adapter.select_rows("1=1", 999)) == 2  # clamped, and the table only holds two rows


def test_select_rows_refuses_a_second_statement(adapter: CdbAdapter):
    with pytest.raises(ValueError, match="may not contain"):
        adapter.select_rows("1=1; DROP TABLE events", 10)


def test_identity_values_returns_the_hosts_and_users_used_for_redaction(adapter: CdbAdapter):
    assert adapter.identity_values() == {"host": ["ws01"], "user": ["bob"]}


def test_select_rows_reports_a_bad_clause_as_a_value_error(adapter: CdbAdapter):
    with pytest.raises(ValueError, match="query failed"):
        adapter.select_rows("no_such_column = 1", 10)


def test_describe_data_gives_the_timestamp_shape_a_filter_must_use(adapter: CdbAdapter):
    """Timestamps carry a `T` and a `Z`; a space-separated bound silently matches nothing, so say the shape."""
    described = adapter.describe_data()
    assert "2016-08-10T21:36:45Z" in described
    assert "timestamp >= '2016-08-10T21:36:00Z'" in described


def test_describe_data_lists_exactly_the_columns_select_rows_returns(adapter: CdbAdapter):
    """The advertised columns and the returned rows cannot drift apart (the model can filter on what it can see)."""
    described = next(line for line in adapter.describe_data().splitlines() if line.startswith("Columns:"))
    advertised = {name.strip() for name in described.split(":", 1)[1].rstrip(".").split(",")}
    returned = set(adapter.select_rows("1=1", 1)[0])
    assert advertised == returned
    assert advertised == set(CdbAdapter._AGENT_COLUMNS)
    assert {"ip", "port", "pid", "ppid"} <= advertised


# ------------------------------------------------------------------ 4. tools and the wired command


def test_the_tools_describe_before_querying(adapter: CdbAdapter):
    tools = {t.name: t for t in telemetry_tools(adapter)}
    assert list(tools) == ["describe_data", "query_events", "count_events"]
    assert "process" in tools["describe_data"].run({})
    assert "2016-08-10T21:36:00Z" in tools["query_events"].description
    out = tools["query_events"].run({"where": "1=1", "limit": 5,
                                      "earliest": "2016-08-10T00:00:00Z", "latest": "2016-08-11T00:00:00Z"})
    assert out["rows"] == 2 and "empty means no row matched" in out["note"]
    counted = tools["count_events"].run({"where": "1=1", "group_by": "event_id",
                                          "earliest": "2016-08-10T00:00:00Z", "latest": "2016-08-11T00:00:00Z"})
    assert counted["groups"] == [{"value": "1", "rows": 2}]


def test_strict_redaction_masks_command_lines_and_paths():
    from hunting.redact import Redactor

    rows = [{"cmdline": "powershell -enc AAA", "file_path": "C:\\secret\\x.txt"}]
    loose = Redactor()
    loose.learn_rows(rows)
    assert "AAA" in loose.mask("ran powershell -enc AAA on C:\\secret\\x.txt")

    strict = Redactor(mask_text=True)
    strict.learn_rows(rows)
    masked = strict.mask("ran powershell -enc AAA on C:\\secret\\x.txt")
    assert "AAA" not in masked and "secret" not in masked
    assert strict.unmask(masked) == "ran powershell -enc AAA on C:\\secret\\x.txt"


def test_a_query_without_a_time_window_is_refused(adapter: CdbAdapter):
    """A hunt must be bounded in time; the tool says so instead of scanning the whole table."""
    from hunting.harness import ToolError

    tools = {t.name: t for t in telemetry_tools(adapter)}
    with pytest.raises(ToolError, match="bounded in time"):
        tools["query_events"].run({"where": "1=1", "limit": 5})
    with pytest.raises(ToolError, match="bounded in time"):
        tools["count_events"].run({"where": "1=1"})
    # a timestamp filter in where is accepted as the window
    assert tools["query_events"].run({"where": "timestamp >= '2016-08-10T00:00:00Z'", "limit": 5})["rows"] == 2


def test_count_events_counts_exactly_and_groups(adapter: CdbAdapter):
    assert adapter.count_events("1=1")["rows"] == 2
    grouped = adapter.count_events("1=1", group_by="event_id")
    assert grouped == {
        "where": "1=1", "group_by": "event_id",
        "groups": [{"value": "1", "rows": 2}], "truncated": False,
    }
    assert adapter.count_events("image = 'powershell.exe'")["rows"] == 1
    trimmed = adapter.count_events("1=1", group_by="timestamp", limit=1)
    assert trimmed["truncated"] is True and len(trimmed["groups"]) == 1


def test_count_events_uses_the_same_filter_guard_and_a_column_allowlist(adapter: CdbAdapter):
    with pytest.raises(ValueError, match="may not contain"):
        adapter.count_events("1=1; DROP TABLE events")
    with pytest.raises(ValueError, match="may not use a compound SELECT"):
        adapter.count_events("1=0 UNION SELECT 1")
    with pytest.raises(ValueError, match="group_by must be one of"):
        adapter.count_events("1=1", group_by="cmdline")
    with pytest.raises(ValueError, match="group_by must be one of"):
        adapter.count_events("1=1", group_by='event_id" FROM events; DROP TABLE events --')


def test_identity_values_can_include_domains_for_opt_in_redaction():
    db = CdbAdapter(":memory:")
    db.insert_events([{
        "timestamp": "2016-08-10T21:36:00Z", "event_id": "1", "native_type": "process",
        "host": "ws01", "user": "bob", "image": "cmd.exe", "domain": "imreallynotbatman.com",
    }])
    assert db.identity_values() == {"host": ["ws01"], "user": ["bob"]}
    assert db.identity_values(include_domains=True)["domain"] == ["imreallynotbatman.com"]


def test_the_agent_command_runs_the_harness_and_writes_a_transcript(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    replies = [
        '{"thought": "see what is available", "tool": "describe_data", "args": {}}',
        '{"thought": "look for the encoded command", "tool": "query_events", "args": {"where": "image = \'powershell.exe\'", '
        '"limit": 10, "earliest": "2016-08-10T00:00:00Z", "latest": "2016-08-11T00:00:00Z"}}',
        '{"thought": "done", "final": "Yes: one encoded PowerShell run from ws01.", '
        '"evidence": [{"obs_id": "s2_c1", "quote": "powershell.exe"}]}',
    ]

    class Scripted:
        def __init__(self):
            self.calls = 0
            self.total_tokens = 0
            self.settings = type("S", (), {"model": "scripted"})()

        def __call__(self, prompt, *a, **k):
            reply = replies[self.calls]
            self.calls += 1
            return reply

    monkeypatch.setattr(agent_cli, "build_llm", lambda *a, **k: Scripted())
    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")  # the command checks that the file exists before opening it
    out = tmp_path / "run"
    code = agent_cli.main(["--task", "was ws01 hit?", "--db", str(db), "--out", str(out)])
    assert code == 0
    transcript = (out / "transcript.md").read_text(encoding="utf-8")
    assert "Yes: one encoded PowerShell" in transcript
    assert "tool `query_events`" in transcript
    payload = json.loads((out / "result.json").read_text(encoding="utf-8"))
    assert payload["stopped"] == "final" and len(payload["steps"]) == 3
    assert payload["run_id"] and f"`{payload['run_id']}`" in transcript


def _scripted(monkeypatch, agent_cli, replies):
    class Scripted:
        def __init__(self):
            self.calls = 0
            self.total_tokens = 0
            self.prompt_tokens = 0
            self.completion_tokens = 0
            self.cache_hits = 0
            self.settings = type("S", (), {"model": "scripted"})()

        def __call__(self, prompt, *a, **k):
            reply = replies[min(self.calls, len(replies) - 1)]
            self.calls += 1
            self.prompt_tokens += 10
            self.total_tokens += 10
            return reply

    built = Scripted()
    monkeypatch.setattr(agent_cli, "build_llm", lambda *a, **k: built)
    return built


def test_the_agent_command_records_cost_and_budget(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    _scripted(monkeypatch, agent_cli, ['{"thought": "done", "final": "ok"}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    out = tmp_path / "run"
    code = agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out), "--token-budget", "5000"])
    assert code == 0
    usage = json.loads((out / "result.json").read_text(encoding="utf-8"))["llm"]
    assert usage["budget"] == 5000 and usage["calls"] == 1 and usage["tokens"] == 10
    assert usage["cache_hits"] == 0 and "meter" in usage


def test_hitting_the_step_cap_is_reported_with_its_own_exit_code(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    _scripted(monkeypatch, agent_cli, ['{"thought": "again", "tool": "describe_data", "args": {}}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    code = agent_cli.main(["--task", "t", "--db", str(db), "--out", str(tmp_path / "r"), "--max-steps", "2"])
    assert code == 6


def test_a_spent_budget_is_reported_as_budget(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli
    from hunting.llm import TokenBudgetExceeded

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)

    def llm(prompt, *a, **k):
        raise TokenBudgetExceeded("token budget 5 reached")

    monkeypatch.setattr(agent_cli, "build_llm", lambda *a, **k: llm)
    monkeypatch.setattr(llm, "settings", type("S", (), {"model": "m"})(), raising=False)
    monkeypatch.setattr(llm, "calls", 1, raising=False)
    monkeypatch.setattr(llm, "total_tokens", 5, raising=False)
    monkeypatch.setattr(llm, "prompt_tokens", 5, raising=False)
    monkeypatch.setattr(llm, "completion_tokens", 0, raising=False)
    monkeypatch.setattr(llm, "cache_hits", 0, raising=False)
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    out = tmp_path / "r"
    code = agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out), "--token-budget", "5"])
    assert code == 6
    assert json.loads((out / "result.json").read_text(encoding="utf-8"))["stopped"] == "budget"


def test_the_answer_is_advisory_until_a_person_records_a_decision(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    _scripted(monkeypatch, agent_cli, ['{"thought": "done", "final": "ok"}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    out = tmp_path / "run"
    assert agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out)]) == 0
    review = json.loads((out / "result.json").read_text(encoding="utf-8"))["human_review"]
    assert review["advisory"] is True and review["reviewer"] == "" and review["decision"] == ""

    out2 = tmp_path / "run2"
    assert agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out2), "--reviewer", "huy",
                           "--decision", "accepted", "--decision-note", "matches the web log"]) == 0
    review = json.loads((out2 / "result.json").read_text(encoding="utf-8"))["human_review"]
    assert review["reviewer"] == "huy" and review["decision"] == "accepted" and review["at"]
    assert review["note"] == "matches the web log"


def test_a_batch_file_is_loaded_and_validated(tmp_path: Path):
    from hunting.agent_cli import BatchError, load_batch

    path = tmp_path / "tasks.jsonl"
    path.write_text('{"id": "a", "question": "q1"}\n\n{"id": "b", "task": "q2"}\n', encoding="utf-8")
    assert load_batch(path) == [("a", "q1"), ("b", "q2")]

    path.write_text('{"id": "a/b", "question": "q"}\n', encoding="utf-8")
    with pytest.raises(BatchError, match="path separator"):
        load_batch(path)
    path.write_text('{"id": "a", "question": "q"}\n{"id": "a", "question": "r"}\n', encoding="utf-8")
    with pytest.raises(BatchError, match="duplicate"):
        load_batch(path)
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(BatchError, match="not JSON"):
        load_batch(path)
    path.write_text("", encoding="utf-8")
    with pytest.raises(BatchError, match="no tasks"):
        load_batch(path)


def test_a_batch_runs_every_task_into_its_own_directory(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    _scripted(monkeypatch, agent_cli, ['{"thought": "done", "final": "ok"}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text('{"id": "one", "question": "q1"}\n{"id": "two", "question": "q2"}\n', encoding="utf-8")
    out = tmp_path / "batch"
    code = agent_cli.main(["--tasks-file", str(tasks), "--db", str(db), "--out", str(out)])
    assert code == 0
    assert (out / "one" / "result.json").exists() and (out / "two" / "transcript.md").exists()
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert [row["id"] for row in summary["rows"]] == ["one", "two"]
    assert {row["stopped"] for row in summary["rows"]} == {"final"}
    assert "| Task | Stopped |" in (out / "summary.md").read_text(encoding="utf-8")


def test_a_batch_with_an_unfinished_task_exits_six(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    _scripted(monkeypatch, agent_cli, ['{"thought": "again", "tool": "describe_data", "args": {}}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text('{"id": "stuck", "question": "q"}\n', encoding="utf-8")
    out = tmp_path / "batch"
    code = agent_cli.main(["--tasks-file", str(tasks), "--db", str(db), "--out", str(out), "--max-steps", "2"])
    assert code == 6
    assert json.loads((out / "summary.json").read_text(encoding="utf-8"))["rows"][0]["stopped"] == "max_steps"


def test_a_malformed_batch_file_is_refused_before_any_run(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    tasks = tmp_path / "bad.jsonl"
    tasks.write_text('{"id": "a"}\n', encoding="utf-8")
    assert agent_cli.main(["--tasks-file", str(tasks), "--db", str(db), "--out", str(tmp_path / "o")]) == 2


def test_select_rows_blocks_writes_and_sqlite_master(adapter: CdbAdapter, tmp_path: Path):
    with pytest.raises(ValueError, match="query failed"):
        adapter.select_rows("1=1 AND EXISTS (SELECT 1 FROM sqlite_master)", 10)

    db_file = tmp_path / "ro.sqlite"
    seed = CdbAdapter(str(db_file))
    seed.insert_events([
        {"timestamp": "2016-08-10T21:36:00Z", "native_type": "process", "event_id": "1",
         "host": "ws01", "user": "bob", "image": "powershell.exe", "cmdline": "powershell -enc AAA"},
    ])
    ro = CdbAdapter(str(db_file), read_only=True)
    assert len(ro.select_rows("1=1", 10)) == 1
    assert ro.identity_values() == {"host": ["ws01"], "user": ["bob"]}
    import sqlite3
    with pytest.raises(sqlite3.DatabaseError):
        ro._conn.execute("DELETE FROM events")
    with pytest.raises(sqlite3.DatabaseError):
        ro._conn.execute("SELECT name FROM sqlite_master")


def test_select_rows_refuses_a_compound_select_that_could_fabricate_rows(adapter: CdbAdapter):
    # Without this check ``WHERE 1=0 UNION SELECT <constants>`` adds rows that are not in the telemetry.
    with pytest.raises(ValueError, match="compound SELECT"):
        adapter.select_rows("1=0 UNION SELECT 1,2,3,4,5,6,7,8,9,10,11", 10)
    with pytest.raises(ValueError, match="compound SELECT"):
        adapter.select_rows("1=0 union all select 1,2,3,4,5,6,7,8,9,10,11", 10)
    # A keyword inside a quoted literal is data, not SQL: hunting for the word "union" must still work.
    adapter.select_rows("cmdline LIKE '%union%'", 10)
    adapter.select_rows("cmdline LIKE '%;%'", 10)


def test_agent_redact_masks_select_rows_before_llm_and_unmasks_answer(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    seen_prompts: list[str] = []

    class FakeLlm:
        def __init__(self, redactor=None):
            self.redactor = redactor
            self.calls = 0
            self.total_tokens = 0
            self.prompt_tokens = 0
            self.completion_tokens = 0
            self.cache_hits = 0
            self.settings = type("S", (), {"model": "fake"})()

        def __call__(self, prompt: str, *a, **k) -> str:
            outbound = self.redactor.mask(prompt) if self.redactor else prompt
            seen_prompts.append(outbound)
            self.calls += 1
            if self.calls == 1:
                reply = ('{"thought": "query", "tool": "query_events", "args": {"where": "1=1", "limit": 5, '
                         '"earliest": "2016-08-10T00:00:00Z", "latest": "2016-08-11T00:00:00Z"}}')
            else:
                # Model only sees masked <HOST_1> / <USER_1>; it cites those tokens back
                reply = (
                    '{"thought": "done", "final": "Host <HOST_1> user <USER_1> ran powershell.exe.", '
                    '"evidence": [{"obs_id": "s1_c1", "quote": "powershell.exe"}]}'
                )
            return self.redactor.unmask(reply) if self.redactor else reply

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path, **kw: adapter)
    monkeypatch.setattr(agent_cli, "build_llm", lambda *a, **k: FakeLlm(redactor=k.get("redactor")))
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    out = tmp_path / "run_redact"
    code = agent_cli.main(["--task", "check host ws01 and user bob", "--db", str(db), "--out", str(out),
                           "--redact"])
    assert code == 0
    # Scope values are learned before the first prompt, so the task itself is masked too
    assert "ws01" not in seen_prompts[0] and "bob" not in seen_prompts[0]
    assert "<HOST_" in seen_prompts[0] and "<USER_" in seen_prompts[0]
    # Second prompt contains the observation from select_rows: real host/user must be masked as well
    assert "ws01" not in seen_prompts[1] and "bob" not in seen_prompts[1]
    assert "<HOST_" in seen_prompts[1] and "<USER_" in seen_prompts[1]
    # Final answer in result.json is unmasked back to real values
    payload = json.loads((out / "result.json").read_text(encoding="utf-8"))
    assert "ws01" in payload["answer"] and "bob" in payload["answer"]
    assert payload["run_id"]


def test_the_command_needs_a_task_or_a_file(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    assert agent_cli.main(["--db", str(db)]) == 2


def test_the_agent_command_resumes_a_run_that_stopped_at_the_step_cap(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    tool = '{"thought": "look", "tool": "describe_data", "args": {}}'
    final = ('{"thought": "done", "final": "finished after resume", '
             '"evidence": [{"obs_id": "s1_c1", "quote": "process"}]}')
    # the last-step re-ask also answers with a tool, so the run really stops at the cap
    llm = _scripted(monkeypatch, agent_cli, [tool, tool, final])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    out = tmp_path / "run"
    assert agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out), "--max-steps", "1"]) == 6
    assert (out / "state.json").exists()

    assert agent_cli.main(["--task", "t", "--db", str(db), "--out", str(out),
                           "--max-steps", "2", "--resume"]) == 0
    payload = json.loads((out / "result.json").read_text(encoding="utf-8"))
    assert payload["stopped"] == "final" and len(payload["steps"]) == 2
    assert payload["answer"] == "finished after resume"
    assert llm.calls == 3


def test_a_batch_resume_skips_tasks_that_already_finished(adapter, tmp_path: Path, monkeypatch):
    from hunting import agent_cli

    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda path: adapter)
    llm = _scripted(monkeypatch, agent_cli, ['{"thought": "done", "final": "ok"}'])
    db = tmp_path / "x.sqlite"
    db.write_bytes(b"")
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text('{"id": "one", "question": "q1"}\n', encoding="utf-8")
    out = tmp_path / "batch"
    assert agent_cli.main(["--tasks-file", str(tasks), "--db", str(db), "--out", str(out)]) == 0
    calls_after_first = llm.calls

    assert agent_cli.main(["--tasks-file", str(tasks), "--db", str(db), "--out", str(out), "--resume"]) == 0
    assert llm.calls == calls_after_first  # nothing was asked again
    assert json.loads((out / "summary.json").read_text(encoding="utf-8"))["rows"][0]["stopped"] == "final"


def test_the_agent_command_needs_a_database(tmp_path: Path):
    from hunting import agent_cli

    assert agent_cli.main(["--task", "x", "--db", str(tmp_path / "missing.sqlite")]) == 2


def test_a_tool_is_read_only_by_default_and_the_flag_is_kept(adapter: CdbAdapter):
    tools = telemetry_tools(adapter)
    assert all(isinstance(t, Tool) and t.read_only for t in tools)
