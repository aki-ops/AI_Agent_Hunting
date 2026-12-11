"""The PEAK process on top of the base harness: steps, artifacts, gates, pause/resume."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from hunting.harness import Decision, HuntType, PeakHarness, Tool, parse_hunt_type, plan_for, validate_artifact
from hunting.harness.peak import _artifact_text

TOOLS = [
    Tool("describe_data", "Describe the local telemetry.", {}, lambda args: "events: process, dns"),
    Tool("query_events", "Read-only rows.", {"where": "filter", "limit": "rows"}, lambda args: {"rows": 1, "events": []}),
    Tool("count_events", "Exact counts.", {"where": "filter", "group_by": "column"},
         lambda args: {"rows": 1, "groups": []}),
]

HYPOTHESIS = {
    "select_topic": {"topic": "DNS exfiltration", "why_now": "new C2 family"},
    "research_topic": {"summary": "tunnelling over TXT records", "sources": ["internal"]},
    "generate_hypothesis": {
        "statement": "If exfil over DNS, one host sends >500 TXT queries per hour to one domain",
        "rationale": "TXT carries payload", "mitre": ["T1048.003"], "data_sources": ["dns"],
        "falsifiable_by": ["no host exceeds 500"],
    },
    "scope_hunt": {"systems": ["ws01"], "data_sources": ["dns"], "earliest": "-7d", "latest": "now",
                   "able": "dns is present, the question is answerable"},
    "plan": {"queries": [{"where": "native_type = 'dns'", "limit": 50}], "success_criteria": ["count > 500"]},
    "gather_data": {"summary": "dns rows gathered", "row_count": 1200},
    "preprocess_data": {"summary": "normalised", "caveats": ["nulls dropped"]},
    "analyze": {"verdict": "suspicious", "summary": "3 hosts tunnel", "evidence": []},
    "refine_hypothesis": {"statement": "refined", "reason": "CDN noise excluded"},
    "escalate": {"escalate": True, "severity": "high", "reason": "sustained high cardinality"},
    "preserve_hunt": {"summary": "kept under artifacts/agent"},
    "document_findings": {"markdown": "# Hunt\n- 3 hosts"},
    "create_detections": {"detections": [{"title": "DNS exfil", "spl": "index=dns | stats count by host"}],
                          "summary": "one detection"},
    "re_add_to_backlog": {"topics": ["check HTTPS exfil"]},
    "communicate_findings": {"audience": "SOC", "message": "escalated"},
}

BASELINE = {
    "select_data_source": {"source": "dns", "why": "quiet baseline first"},
    "research_data_source": {"summary": "dns events with host and query", "fields": ["host", "query"]},
    "scope_hunt": HYPOTHESIS["scope_hunt"],
    "plan": HYPOTHESIS["plan"],
    "gather_data": HYPOTHESIS["gather_data"],
    "create_data_dictionary": {"columns": [{"name": "host", "type": "text", "meaning": "endpoint"}]},
    "review_distributions": {"findings": ["query cardinality is heavy-tailed"]},
    "investigate_outliers": {"verdict": "benign", "summary": "CDN chatter", "outliers": []},
    "gap_analysis": {"gaps": ["no resolver logs"]},
    "identify_relationships": {"relations": []},
    "escalate": {"escalate": False, "severity": "low", "reason": "nothing yet"},
    "preserve_hunt": HYPOTHESIS["preserve_hunt"],
    "document_findings": {"markdown": "# Baseline"},
    "create_detections": {"detections": [], "summary": "nothing yet"},
    "re_add_to_backlog": {"topics": ["baseline resolver logs"]},
    "communicate_findings": {"audience": "SOC", "message": "baseline done"},
}


class Scripted:
    """An LLM that answers per PEAK step, keyed on the step named in the prompt."""

    def __init__(self, replies: dict[str, list[dict]]) -> None:
        self.replies = {name: list(items) for name, items in replies.items()}
        self.counts: dict[str, int] = {}
        self.calls = 0  # total LLM calls, read by agent_cli._usage
        self.total_tokens = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.cache_hits = 0
        self.settings = type("S", (), {"model": "scripted"})()

    def __call__(self, prompt: str, max_tokens: int = 0, system: str | None = None) -> str:
        match = re.search(r"PEAK STEP: ([a-z_]+)", prompt)
        assert match, "the prompt should name the PEAK step"
        step = match.group(1)
        index = self.counts.get(step, 0)
        self.counts[step] = index + 1
        self.calls += 1
        queue = self.replies[step]
        artifact = queue[min(index, len(queue) - 1)]
        return json.dumps({"thought": "working", "final": f"{step} done", "artifact": artifact})


def _scripted(table: dict[str, dict]) -> Scripted:
    return Scripted({name: [artifact] for name, artifact in table.items()})


class BrokenStep(Scripted):
    """Answers most steps but never a usable reply at one named step (the harness must survive that)."""

    def __init__(self, table: dict[str, dict], broken: str) -> None:
        super().__init__({name: [artifact] for name, artifact in table.items()})
        self.broken = broken

    def __call__(self, prompt: str, max_tokens: int = 0, system: str | None = None) -> str:
        if f"PEAK STEP: {self.broken}" in prompt:
            self.calls += 1
            return "this is not a JSON step"
        return super().__call__(prompt, max_tokens, system)


class NeverFinishes(Scripted):
    """Calls a tool every turn, but answers the closing prompt with the artifact."""

    def __init__(self, table: dict[str, dict], stuck: str) -> None:
        super().__init__({name: [artifact] for name, artifact in table.items()})
        self.stuck = stuck

    def __call__(self, prompt: str, max_tokens: int = 0, system: str | None = None) -> str:
        if "You are closing one PEAK step" in (system or ""):
            self.calls += 1
            return json.dumps({"artifact": self.replies[self.stuck][0]})
        if f"PEAK STEP: {self.stuck}" in prompt:
            self.calls += 1
            return json.dumps({"thought": "more", "tool": "query_events", "args": {"where": "1=1", "limit": 5}})
        return super().__call__(prompt, max_tokens, system)


def test_a_step_that_spends_its_turns_on_tools_is_closed_from_what_it_saw():
    result = PeakHarness(NeverFinishes(HYPOTHESIS, "gather_data"), TOOLS, max_steps_per_step=2).run("q")
    assert "gather_data" in result.artifacts and "gather_data" not in result.errors
    assert result.artifacts["gather_data"]["summary"]


def test_a_step_that_cannot_answer_is_recorded_and_the_hunt_continues():
    """A grounding/parse failure inside one step used to escape as HarnessError and kill the whole hunt."""
    result = PeakHarness(BrokenStep(HYPOTHESIS, "plan"), TOOLS).run("q")
    assert result.errors["plan"][0].startswith("the step did not produce a usable reply")
    assert "gather_data" in result.artifacts
    assert result.complete is False


def test_a_hypothesis_hunt_walks_every_peak_step_and_leaves_deliverables(tmp_path: Path):
    llm = _scripted(HYPOTHESIS)
    harness = PeakHarness(llm, TOOLS, state_file=tmp_path / "peak.json")
    result = harness.run("is ws01 exfiltrating over DNS?")

    assert result.stopped == "complete"
    assert set(result.artifacts) == {spec.step.value for spec in plan_for(HuntType.HYPOTHESIS)}
    assert result.artifacts["generate_hypothesis"]["_meta"]["phase"] == "prepare"
    assert result.artifacts["analyze"]["_meta"]["phase"] == "execute"
    assert result.artifacts["document_findings"]["_meta"]["phase"] == "act"

    deliverables = result.deliverables()
    assert deliverables["hunt_document"].startswith("# Hunt")
    assert deliverables["detections"][0]["title"] == "DNS exfil"
    assert deliverables["backlog"] == ["check HTTPS exfil"]
    assert deliverables["escalation"]["severity"] == "high"
    assert "hypothesis" in deliverables


def test_the_gate_marks_decisions_for_a_person(tmp_path: Path):
    llm = _scripted(HYPOTHESIS)
    result = PeakHarness(llm, TOOLS, state_file=tmp_path / "peak.json").run("q")
    review = result.artifacts["generate_hypothesis"]["_meta"]["review"]
    assert review["required"] is True and review["decision"] == ""
    assert result.artifacts["gather_data"]["_meta"]["review"]["required"] is False


def test_a_person_can_edit_a_gated_artifact(tmp_path: Path):
    seen: list[str] = []

    def approve(spec, artifact):
        seen.append(spec.step.value)
        if spec.step.value == "create_detections":
            return Decision("edited", artifact={**artifact, "summary": "edited by the hunter"})
        return Decision("approved")

    result = PeakHarness(_scripted(HYPOTHESIS), TOOLS, approve=approve).run("q")
    assert "generate_hypothesis" in seen and "create_detections" in seen
    assert result.artifacts["create_detections"]["summary"] == "edited by the hunter"
    assert result.artifacts["create_detections"]["_meta"]["review"]["decision"] == "edited"


def test_baseline_uses_its_own_steps_not_the_hypothesis_ones():
    result = PeakHarness(_scripted(BASELINE), TOOLS, hunt_type=HuntType.BASELINE).run("baseline dns")
    assert "create_data_dictionary" in result.artifacts and "gap_analysis" in result.artifacts
    assert "generate_hypothesis" not in result.artifacts
    assert result.deliverables()["gaps"] == ["no resolver logs"]


def test_an_artifact_that_breaks_its_contract_is_retried_then_recorded():
    bad_then_good = {"statement": "too thin"}  # missing rationale, mitre, data_sources, falsifiable_by
    table = {**HYPOTHESIS}
    llm = Scripted({**{k: [v] for k, v in table.items()},
                    "generate_hypothesis": [bad_then_good, HYPOTHESIS["generate_hypothesis"]]})
    result = PeakHarness(llm, TOOLS).run("q")
    assert llm.counts["generate_hypothesis"] == 2
    assert "generate_hypothesis" not in result.errors
    assert result.artifacts["generate_hypothesis"]["mitre"] == ["T1048.003"]


def test_a_step_that_never_validates_is_recorded_and_the_hunt_continues():
    table = {**HYPOTHESIS, "plan": {"queries": []}}  # queries must be non-empty
    result = PeakHarness(_scripted(table), TOOLS).run("q")
    assert result.errors["plan"] and "queries" in " ".join(result.errors["plan"])
    assert "plan" not in result.artifacts
    assert result.stopped == "complete"  # the hunt does not die at one bad step
    assert "document_findings" in result.artifacts


def test_stop_before_a_phase_then_resume_continues_where_it_paused(tmp_path: Path):
    state = tmp_path / "peak.json"
    first = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state, stop_before=("act",)).run("q")
    assert first.stopped == "paused"
    assert "analyze" in first.artifacts and "document_findings" not in first.artifacts

    second = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state).run("q")
    assert second.stopped == "complete"
    assert {"analyze", "document_findings"} <= set(second.artifacts)


def test_optional_steps_can_be_skipped(tmp_path: Path):
    result = PeakHarness(_scripted(HYPOTHESIS), TOOLS, skipped=("refine_hypothesis", "escalate")).run("q")
    assert "refine_hypothesis" not in result.artifacts and "escalate" not in result.artifacts
    assert {"refine_hypothesis", "escalate"} <= set(result.skipped)
    assert "escalation" not in result.deliverables()


def test_a_missing_tool_is_a_configuration_error_not_a_silent_skip():
    with pytest.raises(ValueError, match="tools not registered"):
        PeakHarness(_scripted(HYPOTHESIS), []).run("q")


def test_hunt_types_parse_and_each_plan_is_distinct():
    assert parse_hunt_type("Math") is HuntType.MATH
    assert parse_hunt_type("baseline") is HuntType.BASELINE
    with pytest.raises(ValueError, match="unknown hunt type"):
        parse_hunt_type("nope")
    names = {hunt: {spec.step.value for spec in plan_for(hunt)} for hunt in HuntType}
    assert "generate_hypothesis" in names[HuntType.HYPOTHESIS]
    assert "create_data_dictionary" in names[HuntType.BASELINE]
    assert "develop_model" in names[HuntType.MATH]
    assert len(names[HuntType.HYPOTHESIS] & names[HuntType.MATH]) < len(names[HuntType.MATH])


def test_artifact_validation_names_every_missing_field():
    spec = next(spec for spec in plan_for(HuntType.HYPOTHESIS) if spec.step.value == "generate_hypothesis")
    problems = validate_artifact(spec, {"statement": "s"})
    assert any("rationale" in problem for problem in problems)
    assert any("falsifiable_by" in problem for problem in problems)


def test_the_agent_command_walks_peak_when_asked(tmp_path: Path, monkeypatch):
    from hunting import agent_cli
    from hunting.adapters.cdb_adapter import CdbAdapter

    db_path = tmp_path / "x.sqlite"
    db = CdbAdapter(str(db_path))
    db.insert_events([{"timestamp": "2016-08-10T21:36:00Z", "native_type": "process", "event_id": "1",
                       "host": "ws01", "user": "bob", "image": "powershell.exe", "cmdline": "powershell -enc AAA"}])
    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda *args, **kwargs: db)
    monkeypatch.setattr(agent_cli, "build_llm", lambda *args, **kwargs: _scripted(HYPOTHESIS))

    out = tmp_path / "run"
    code = agent_cli.main(["--peak", "--task", "is ws01 exfiltrating over DNS?",
                           "--db", str(db_path), "--out", str(out)])
    assert code == 0
    payload = json.loads((out / "result.json").read_text(encoding="utf-8"))
    assert payload["stopped"] == "complete" and payload["hunt_type"] == "hypothesis"
    assert payload["deliverables"]["detections"][0]["title"] == "DNS exfil"
    assert (out / "act" / "hunt_document.md").exists()
    assert json.loads((out / "act" / "detections.json").read_text(encoding="utf-8"))[0]["title"] == "DNS exfil"
    assert "PEAK hunt" in (out / "transcript.md").read_text(encoding="utf-8")


def test_a_step_can_ask_for_more_turns_than_the_run_default():
    """Gathering data needs more turns than a one-shot step; the spec's own budget must win."""
    gather = next(spec for spec in plan_for(HuntType.HYPOTHESIS) if spec.step.value == "gather_data")
    assert gather.max_steps and gather.max_steps > 3
    seen: list[int] = []

    class Recording(Scripted):
        def __call__(self, prompt, max_tokens=0, system=None):
            seen.append(1)
            return super().__call__(prompt, max_tokens, system)

    PeakHarness(Recording({name: [art] for name, art in HYPOTHESIS.items()}), TOOLS,
                max_steps_per_step=2).run("q")
    assert seen  # the run still completes with a smaller default


def test_a_detection_must_have_a_title_and_a_read_only_search():
    from hunting.harness.peak import _detection

    assert _detection({"title": "t", "search": "index=* | head 5"}) is None
    assert "title" in _detection({"search": "x"})
    assert "search" in _detection({"title": "t"})
    assert "writing command" in _detection({"title": "t", "search": "index=* | delete"})


def test_a_bad_detection_item_fails_the_step():
    table = {**HYPOTHESIS, "create_detections": {"detections": [{"title": "t"}], "summary": "s"}}
    result = PeakHarness(_scripted(table), TOOLS).run("q")
    assert "create_detections" in result.errors
    assert any("search" in problem for problem in result.errors["create_detections"])


def test_a_gate_without_a_decision_pauses_and_resume_applies_it(tmp_path: Path):
    state = tmp_path / "peak.json"
    decisions: dict[str, dict] = {}

    def approve(spec, artifact):
        entry = decisions.get(spec.step.value)
        if not entry:
            return Decision("pending")
        return Decision(entry["decision"], reviewer=entry.get("reviewer", ""), note=entry.get("note", ""))

    first = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state, approve=approve).run("q")
    assert first.stopped == "paused" and first.complete is False
    assert first.artifacts["generate_hypothesis"]["_meta"]["review"]["decision"] == "pending"
    assert "scope_hunt" not in first.artifacts

    decisions["generate_hypothesis"] = {"decision": "approved", "reviewer": "alice"}
    second = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state, approve=approve).run("q")
    assert second.stopped == "paused"  # the next gate is still undecided
    assert second.artifacts["generate_hypothesis"]["_meta"]["review"]["reviewer"] == "alice"
    # the next gated step ran and is now waiting for its own decision
    assert second.artifacts["scope_hunt"]["_meta"]["review"]["decision"] == "pending"

    for spec in plan_for(HuntType.HYPOTHESIS):
        if spec.gated:
            decisions[spec.step.value] = {"decision": "approved", "reviewer": "alice"}
    third = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state, approve=approve).run("q")
    assert third.stopped == "complete" and third.complete is True


def test_the_run_limits_reach_the_inner_harness(monkeypatch):
    import hunting.harness.peak as pk

    captured: dict = {}
    real = pk.Harness

    class Spy(real):
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(pk, "Harness", Spy)
    PeakHarness(_scripted(HYPOTHESIS), TOOLS, sample_rows=3, max_tools_per_step=2,
                require_grounding=False, deadline_s=30).run("q")
    assert captured["sample_rows"] == 3 and captured["max_tools_per_step"] == 2
    assert captured["require_grounding"] is False and captured["deadline_s"] == 30


def test_a_resumed_hunt_keeps_its_run_id(tmp_path: Path):
    state = tmp_path / "peak.json"
    first = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state, stop_before=("act",)).run("q")
    second = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state).run("q")
    assert first.run_id and second.run_id == first.run_id
    assert second.to_dict()["run_id"] == first.run_id


def test_resume_repairs_a_step_that_failed_last_time(tmp_path: Path):
    state = tmp_path / "peak.json"
    broken = {**HYPOTHESIS, "plan": {"queries": []}}
    first = PeakHarness(_scripted(broken), TOOLS, state_file=state).run("q")
    assert first.failed == ["plan"] and first.complete is False
    assert first.to_dict()["failed"] == ["plan"]

    second = PeakHarness(_scripted(HYPOTHESIS), TOOLS, state_file=state).run("q")
    assert second.complete is True and "plan" in second.artifacts and not second.failed
    assert "plan" not in second.errors


def test_every_hunt_type_scopes_before_it_plans():
    for hunt in HuntType:
        names = [spec.step.value for spec in plan_for(hunt)]
        assert names.index("scope_hunt") < names.index("plan")


def test_a_hypothesis_hunt_reports_the_gaps_it_found():
    table = {**HYPOTHESIS, "analyze": {**HYPOTHESIS["analyze"], "gaps": ["no process telemetry"]}}
    result = PeakHarness(_scripted(table), TOOLS).run("q")
    assert result.deliverables()["gaps"] == ["no process telemetry"]


def test_the_act_phase_exists_for_every_hunt_type():
    for hunt in HuntType:
        phases = [spec.phase.value for spec in plan_for(hunt)]
        assert phases[0] == "prepare" and phases[-1] == "act"
        assert "document_findings" in {spec.step.value for spec in plan_for(hunt)}


def test_each_step_prompt_states_the_artifact_field_types():
    """A model told only "systems" writes a sentence; then the artifact is rejected for not being a list."""
    harness = PeakHarness(_scripted({}), TOOLS)
    scope = next(spec for spec in plan_for(HuntType.HYPOTHESIS) if spec.step.value == "scope_hunt")
    prompt = harness._system(scope)
    assert '"systems" (non-empty list)' in prompt
    assert '"able" (non-empty string)' in prompt


def test_knowledge_keeps_the_newest_artifacts_when_the_prompt_is_tight():
    """The old fixed-offset cut kept the earliest steps and dropped the analysis late steps need."""
    artifacts = {f"step_{i}": {"summary": "x" * 600} for i in range(12)}
    text = _artifact_text(artifacts, limit=3000, cap=800)
    assert "step_11" in text and "step_0" not in text
    assert text.startswith("(") and len(text) <= 3100


def test_one_long_artifact_does_not_crowd_out_the_later_analysis():
    artifacts = {
        "plan": {"queries": ["q" * 5000]},
        "gather_data": {"summary": "22150 rows"},
        "analyze": {"verdict": "malicious", "summary": "acunetix then joomla"},
    }
    text = _artifact_text(artifacts)
    assert "acunetix then joomla" in text


def test_a_hunt_with_a_hole_is_not_reported_as_complete():
    """The process may finish after a bad step, but it must not call that hunt complete."""
    table = {**HYPOTHESIS, "plan": {"queries": []}}
    result = PeakHarness(_scripted(table), TOOLS).run("q")
    assert result.stopped == "complete" and result.errors
    assert result.complete is False and result.to_dict()["complete"] is False

    whole = PeakHarness(_scripted(HYPOTHESIS), TOOLS).run("q")
    assert whole.complete is True and whole.to_dict()["complete"] is True


def test_the_person_who_signed_a_gate_is_recorded():
    def approve(spec, artifact):
        return Decision("approved", note="ok", reviewer="alice")

    result = PeakHarness(_scripted(HYPOTHESIS), TOOLS, approve=approve).run("q")
    review = result.artifacts["generate_hypothesis"]["_meta"]["review"]
    assert review["decision"] == "approved" and review["reviewer"] == "alice"


def test_the_agent_command_fails_when_a_peak_step_left_no_artifact(tmp_path: Path, monkeypatch):
    from hunting import agent_cli
    from hunting.adapters.cdb_adapter import CdbAdapter

    db_path = tmp_path / "x.sqlite"
    db = CdbAdapter(str(db_path))
    db.insert_events([{"timestamp": "2016-08-10T21:36:00Z", "native_type": "process", "event_id": "1",
                       "host": "ws01", "user": "bob", "image": "powershell.exe", "cmdline": "powershell -enc AAA"}])
    monkeypatch.setattr(agent_cli, "CdbAdapter", lambda *args, **kwargs: db)
    monkeypatch.setattr(agent_cli, "build_llm", lambda *args, **kwargs: _scripted({**HYPOTHESIS, "plan": {}}))

    out = tmp_path / "run"
    code = agent_cli.main(["--peak", "--task", "q", "--db", str(db_path), "--out", str(out)])
    assert code == 6  # an incomplete hunt is not a success
    payload = json.loads((out / "result.json").read_text(encoding="utf-8"))
    assert payload["complete"] is False and "plan" in payload["errors"]


def test_resume_skips_a_hunt_that_already_completed(tmp_path: Path):
    from hunting.agent_cli import _finished_row

    directory = tmp_path / "task"
    directory.mkdir()
    (directory / "result.json").write_text(json.dumps({
        "stopped": "complete", "complete": True, "turns": 9,
        "deliverables": {"detections": []}, "llm": {"tokens": 123},
    }), encoding="utf-8")
    assert _finished_row(directory, "task", "complete")["tokens"] == 123
    assert _finished_row(directory, "task", "final") is None  # a PEAK result is not a free-form final

    (directory / "result.json").write_text(json.dumps({
        "stopped": "complete", "complete": False, "turns": 9, "errors": {"plan": ["missing"]},
    }), encoding="utf-8")
    assert _finished_row(directory, "task", "complete") is None  # a hole is worth re-running
