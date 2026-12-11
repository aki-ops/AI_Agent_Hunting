"""The PEAK process driven on top of the base harness.

``loop.py`` is the engine: one JSON step, one tool call, one observation. This module is the *process*: the three
PEAK phases, the steps each phase is made of, and the artifact every step must produce.

Why a separate layer: PEAK steps are checkpoints, not turns. A step may need several tool calls, and a person may
need to approve it before the next one starts. So each step is one bounded harness run, its artifact is validated
against the step's schema, and a gate can stop the hunt between steps and resume it later.

Knowledge is not a fourth phase: every step reads the artifacts so far (they go into the prompt) and writes one
(they are the hunt record).
"""
from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from hunting.harness.loop import SYSTEM as BASE_SYSTEM
from hunting.harness.loop import Harness, Tool, _extract_json


class Phase(str, Enum):
    PREPARE = "prepare"
    EXECUTE = "execute"
    ACT = "act"


class HuntType(str, Enum):
    HYPOTHESIS = "hypothesis"  # hypothesis-driven
    BASELINE = "baseline"  # data-driven / baseline (EDA)
    MATH = "math"  # model-assisted (M-ATH)


class PeakStep(str, Enum):
    # Prepare
    SELECT_TOPIC = "select_topic"
    RESEARCH_TOPIC = "research_topic"
    GENERATE_HYPOTHESIS = "generate_hypothesis"
    SELECT_DATA_SOURCE = "select_data_source"
    RESEARCH_DATA_SOURCE = "research_data_source"
    IDENTIFY_DATASETS = "identify_datasets"
    SELECT_ALGORITHMS = "select_algorithms"
    SCOPE_HUNT = "scope_hunt"
    PLAN = "plan"
    # Execute
    GATHER_DATA = "gather_data"
    PREPROCESS_DATA = "preprocess_data"
    ANALYZE = "analyze"
    REFINE_HYPOTHESIS = "refine_hypothesis"
    CREATE_DATA_DICTIONARY = "create_data_dictionary"
    REVIEW_DISTRIBUTIONS = "review_distributions"
    INVESTIGATE_OUTLIERS = "investigate_outliers"
    GAP_ANALYSIS = "gap_analysis"
    IDENTIFY_RELATIONSHIPS = "identify_relationships"
    DEVELOP_MODEL = "develop_model"
    REFINE_MODEL = "refine_model"
    APPLY_MODEL = "apply_model"
    ESCALATE = "escalate"
    # Act
    PRESERVE_HUNT = "preserve_hunt"
    DOCUMENT_FINDINGS = "document_findings"
    CREATE_DETECTIONS = "create_detections"
    RE_ADD_TO_BACKLOG = "re_add_to_backlog"
    COMMUNICATE_FINDINGS = "communicate_findings"


# --- field validators ----------------------------------------------------------------------


def _str(value: Any) -> str | None:
    return None if isinstance(value, str) and value.strip() else "must be a non-empty string"


def _text(value: Any) -> str | None:  # long markdown; may be empty
    return None if isinstance(value, str) else "must be a string"


def _list(min_items: int = 0) -> Callable[[Any], str | None]:
    def check(value: Any) -> str | None:
        if not isinstance(value, list):
            return "must be a list"
        return None if len(value) >= min_items else f"must contain at least {min_items} item(s)"

    check.label = "list" if min_items == 0 else "non-empty list"
    return check


def _bool(value: Any) -> str | None:
    return None if isinstance(value, bool) else "must be true or false"


def _one_of(*allowed: str) -> Callable[[Any], str | None]:
    lower = {name.lower() for name in allowed}

    def check(value: Any) -> str | None:
        if not isinstance(value, str) or value.strip().lower() not in lower:
            return "must be one of: " + ", ".join(allowed)
        return None

    check.label = "one of: " + ", ".join(allowed)
    return check


def _count(value: Any) -> str | None:
    return None if isinstance(value, int) and value >= 0 else "must be an integer >= 0"


_str.label = "non-empty string"
_text.label = "string"
_bool.label = "true or false"
_count.label = "integer >= 0"


NON_EMPTY = _list(1)
VERDICTS = ("benign", "suspicious", "malicious", "inconclusive")
_WRITING_COMMANDS = ("delete", "outputlookup", "collect", "sendemail", "script")


def _detection(value: Any) -> str | None:
    """One detection-as-code item: a title and a read-only search."""
    if not isinstance(value, dict):
        return "must be an object with title and search"
    if not str(value.get("title") or "").strip():
        return "needs a non-empty title"
    search = str(value.get("search") or value.get("spl") or "").strip()
    if not search:
        return "needs a non-empty search"
    if bad := [name for name in _WRITING_COMMANDS if name in search.lower()]:
        return "search uses a writing command: " + ", ".join(bad)
    return None


# --- steps ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class StepSpec:
    """One PEAK step: what to produce, with which tools, and whether a person sees it first."""

    step: PeakStep
    phase: Phase
    instruction: str
    fields: dict[str, Callable[[Any], str | None]]
    item_checks: dict[str, Callable[[Any], str | None]] = field(default_factory=dict)
    optional_fields: tuple[str, ...] = ()  # validated when present, but not required
    optional: bool = False
    tools: tuple[str, ...] | None = None  # None = no tool needed for this step
    max_steps: int | None = None  # per-step override of the run's default turn budget
    gated: bool = False  # the artifact is a decision point for a person
    text_field: str | None = None  # a long document field the model may answer in plain text


_DATA_TOOLS = ("describe_data", "query_events", "count_events")
_READ_TOOLS = ("query_events", "count_events")


def _scope() -> StepSpec:
    return StepSpec(
        PeakStep.SCOPE_HUNT, Phase.PREPARE,
        "Decide the scope: which systems and data sources, which absolute time range, and whether the hunt is "
        "possible at all with the data described (ABLE). Say what would make it impossible.",
        {"systems": NON_EMPTY, "data_sources": NON_EMPTY, "earliest": _str, "latest": _str, "able": _str},
        tools=_DATA_TOOLS, gated=True,
    )


def _plan() -> StepSpec:
    return StepSpec(
        PeakStep.PLAN, Phase.PREPARE,
        "Write the hunt plan as concrete read-only queries against the local telemetry, plus the criteria that "
        "would make the hypothesis true or false.",
        {"queries": NON_EMPTY, "success_criteria": NON_EMPTY}, gated=True,
    )


def _gather() -> StepSpec:
    return StepSpec(
        PeakStep.GATHER_DATA, Phase.EXECUTE,
        "Run the planned queries with the tools. Adjust a filter when a result is empty instead of concluding "
        "from the empty result alone.",
        {"summary": _str, "row_count": _count}, optional_fields=("row_count",), tools=_DATA_TOOLS, max_steps=6,
    )


def _analyze() -> StepSpec:
    return StepSpec(
        PeakStep.ANALYZE, Phase.EXECUTE,
        "Decide what the evidence shows. A verdict other than inconclusive must rest on rows you actually saw; "
        "an empty source is a data gap, not a clean result. List the gaps in `gaps`.",
        {"verdict": _one_of(*VERDICTS), "summary": _str, "evidence": _list(), "gaps": _list()},
        optional_fields=("gaps",), tools=_READ_TOOLS, gated=True,
    )


def _escalate() -> StepSpec:
    return StepSpec(
        PeakStep.ESCALATE, Phase.EXECUTE,
        "Say whether this should go to IR now, with severity and a reason a person could check.",
        {"escalate": _bool, "severity": _one_of("low", "medium", "high", "critical"), "reason": _str},
        optional=True, gated=True,
    )


def _act_steps() -> tuple[StepSpec, ...]:
    return (
        StepSpec(PeakStep.PRESERVE_HUNT, Phase.ACT,
                 "Summarise how to preserve this hunt: what was run, what the evidence was, where it is stored.",
                 {"summary": _str}),
        StepSpec(PeakStep.DOCUMENT_FINDINGS, Phase.ACT,
                 "Write the hunt document in markdown: question, hypothesis or data source, what was run, what was "
                 "seen, verdict, and the limits of the evidence.",
                 {"markdown": _text}, gated=True, text_field="markdown"),
        StepSpec(PeakStep.CREATE_DETECTIONS, Phase.ACT,
                 "Turn the validated behaviour into detection-as-code: a title, a read-only search, and the "
                 "technique. An empty list is allowed when nothing is worth detecting yet.",
                 {"detections": _list(), "summary": _str}, gated=True,
                 item_checks={"detections": _detection}),
        StepSpec(PeakStep.RE_ADD_TO_BACKLOG, Phase.ACT,
                 "List topical follow-ups this hunt opened but did not answer, for the next hunt.",
                 {"topics": _list()}, optional=True),
        StepSpec(PeakStep.COMMUNICATE_FINDINGS, Phase.ACT,
                 "Write one short message for the audience a person would send it to.",
                 {"audience": _str, "message": _str}, text_field="message"),
    )


_PLANS: dict[HuntType, tuple[StepSpec, ...]] = {
    HuntType.HYPOTHESIS: (
        StepSpec(PeakStep.SELECT_TOPIC, Phase.PREPARE,
                 "State the hunt question as a topic and why it is worth hunting now.",
                 {"topic": _str, "why_now": _str}),
        StepSpec(PeakStep.RESEARCH_TOPIC, Phase.PREPARE,
                 "Summarise what is known about the topic from the question and the data description (no invention).",
                 {"summary": _str, "sources": _list()}),
        StepSpec(PeakStep.GENERATE_HYPOTHESIS, Phase.PREPARE,
                 "Write one testable, refutable hypothesis: if behaviour X happens, we should see Y in Z. "
                 "Name the evidence that would prove it false.",
                 {"statement": _str, "rationale": _str, "mitre": _list(), "data_sources": NON_EMPTY,
                  "falsifiable_by": NON_EMPTY}, gated=True),
        _scope(), _plan(), _gather(),
        StepSpec(PeakStep.PREPROCESS_DATA, Phase.EXECUTE,
                 "Say what was normalised, dropped or bucketed before analysis, and what that could hide.",
                 {"summary": _str, "caveats": _list()}),
        _analyze(),
        StepSpec(PeakStep.REFINE_HYPOTHESIS, Phase.EXECUTE,
                 "Restate the hypothesis more sharply after the data, and say what changed.",
                 {"statement": _str, "reason": _str}, optional=True),
        _escalate(), *_act_steps(),
    ),
    HuntType.BASELINE: (
        StepSpec(PeakStep.SELECT_DATA_SOURCE, Phase.PREPARE,
                 "Pick the telemetry source to baseline and say why it is the right one.",
                 {"source": _str, "why": _str}),
        StepSpec(PeakStep.RESEARCH_DATA_SOURCE, Phase.PREPARE,
                 "Describe the source from the data description: event types, columns, coverage and known gaps.",
                 {"summary": _str, "fields": _list()}, tools=_DATA_TOOLS),
        _scope(), _plan(), _gather(),
        StepSpec(PeakStep.CREATE_DATA_DICTIONARY, Phase.EXECUTE,
                 "Build a data dictionary: each column, its type, and what it means for hunting.",
                 {"columns": NON_EMPTY}, gated=True),
        StepSpec(PeakStep.REVIEW_DISTRIBUTIONS, Phase.EXECUTE,
                 "Review the distributions: cardinality, top values, time coverage, and what looks implausible.",
                 {"findings": NON_EMPTY}, tools=_READ_TOOLS),
        StepSpec(PeakStep.INVESTIGATE_OUTLIERS, Phase.EXECUTE,
                 "Investigate the outliers with the tools; separate rare-but-explainable from rare-and-odd.",
                 {"verdict": _one_of(*VERDICTS), "summary": _str, "outliers": _list()},
                 tools=_READ_TOOLS, gated=True),
        StepSpec(PeakStep.GAP_ANALYSIS, Phase.EXECUTE,
                 "Name what the data cannot answer: missing fields, absent sources, blind spots.",
                 {"gaps": NON_EMPTY}),
        StepSpec(PeakStep.IDENTIFY_RELATIONSHIPS, Phase.EXECUTE,
                 "Note relationships worth a follow-up hunt (host to account, process to network).",
                 {"relations": _list()}, optional=True),
        _escalate(), *_act_steps(),
    ),
    HuntType.MATH: (
        StepSpec(PeakStep.SELECT_TOPIC, Phase.PREPARE,
                 "State the behavioural question a model could help answer, and why a model fits.",
                 {"topic": _str, "why_model": _str}),
        StepSpec(PeakStep.RESEARCH_TOPIC, Phase.PREPARE,
                 "Summarise what is known and what a baseline model would need.",
                 {"summary": _str, "sources": _list()}),
        StepSpec(PeakStep.IDENTIFY_DATASETS, Phase.PREPARE,
                 "Name the datasets and features to model, and the label or the absence of one.",
                 {"datasets": NON_EMPTY, "features": NON_EMPTY}, tools=_DATA_TOOLS),
        StepSpec(PeakStep.SELECT_ALGORITHMS, Phase.PREPARE,
                 "Choose the candidate algorithms and say what would make each fail here.",
                 {"algorithms": NON_EMPTY, "rationale": _str}, gated=True),
        _scope(), _plan(), _gather(),
        StepSpec(PeakStep.PREPROCESS_DATA, Phase.EXECUTE,
                 "Describe feature construction, normalisation and what it could distort.",
                 {"summary": _str, "caveats": _list()}),
        StepSpec(PeakStep.DEVELOP_MODEL, Phase.EXECUTE,
                 "Define the model concretely (features, threshold, how it is scored), without training libraries.",
                 {"model": _str, "features": NON_EMPTY, "threshold": _str}, gated=True),
        StepSpec(PeakStep.REFINE_MODEL, Phase.EXECUTE,
                 "Adjust the model after seeing results and say what changed and why.",
                 {"changes": NON_EMPTY, "reason": _str}, optional=True),
        StepSpec(PeakStep.APPLY_MODEL, Phase.EXECUTE,
                 "Apply the model with the tools and report the top outliers with the rows that support them.",
                 {"scored_rows": _count, "top_outliers": _list()}, tools=_READ_TOOLS, max_steps=6),
        _analyze(), _escalate(), *_act_steps(),
    ),
}


def plan_for(hunt_type: HuntType) -> tuple[StepSpec, ...]:
    return _PLANS[hunt_type]


def parse_hunt_type(text: str) -> HuntType:
    for member in HuntType:
        if member.value == (text or "").strip().lower():
            return member
    raise ValueError(f"unknown hunt type {text!r}; known: {', '.join(t.value for t in HuntType)}")


def validate_artifact(spec: StepSpec, payload: Any) -> list[str]:
    """-> problems; an empty list means the artifact satisfies the step's contract."""
    if not isinstance(payload, dict):
        return ["artifact must be a JSON object"]
    problems: list[str] = []
    for name, check in spec.fields.items():
        if name not in payload:
            if name not in spec.optional_fields:
                problems.append(f"missing field {name!r}")
            continue
        problem = check(payload[name])
        if problem:
            problems.append(f"field {name!r} {problem}")
            continue
        if (item_check := spec.item_checks.get(name)) and isinstance(payload[name], list):
            for index, item in enumerate(payload[name], 1):
                if item_problem := item_check(item):
                    problems.append(f"{name}[{index}] {item_problem}")
    return problems


# --- running the process -------------------------------------------------------------------


@dataclass
class Decision:
    """A person's answer to a gated artifact."""

    decision: str = "approved"  # approved | edited | rejected
    artifact: dict[str, Any] | None = None
    note: str = ""
    reviewer: str = ""


@dataclass
class PeakResult:
    hunt_type: str
    stopped: str  # complete | paused | max_steps | llm_error
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)
    reviews: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: dict[str, list[str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    turns: int = 0
    run_id: str = ""
    steps: list[Any] = field(default_factory=list)  # inner harness steps, for the evaluator
    grounding: dict[str, Any] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        """A hunt that lost a step is not complete, even when the process walked to the end."""
        return self.stopped == "complete" and not self.errors

    @property
    def answer(self) -> str:
        """What the evaluator scores: the hunt document, or the analysis summary when there is no document yet."""
        return self.deliverables().get("hunt_document") or self.artifacts.get("analyze", {}).get("summary", "")

    def deliverables(self) -> dict[str, Any]:
        """The four things PEAK says a hunt must leave behind, plus the escalation when there is one."""
        out: dict[str, Any] = {}
        if "generate_hypothesis" in self.artifacts:
            out["hypothesis"] = self.artifacts["generate_hypothesis"]
        if "document_findings" in self.artifacts:
            out["hunt_document"] = self.artifacts["document_findings"].get("markdown", "")
        if "create_detections" in self.artifacts:
            out["detections"] = self.artifacts["create_detections"].get("detections", [])
        if "re_add_to_backlog" in self.artifacts:
            out["backlog"] = self.artifacts["re_add_to_backlog"].get("topics", [])
        if gaps := (self.artifacts.get("gap_analysis", {}).get("gaps")
                    or self.artifacts.get("analyze", {}).get("gaps")):
            out["gaps"] = gaps
        if (escalation := self.artifacts.get("escalate")) and escalation.get("escalate"):
            out["escalation"] = escalation
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "hunt_type": self.hunt_type, "run_id": self.run_id, "stopped": self.stopped, "complete": self.complete,
            "turns": self.turns, "skipped": self.skipped, "failed": self.failed,
            "artifacts": self.artifacts, "reviews": self.reviews, "errors": self.errors,
            "deliverables": self.deliverables(),
        }


_FENCE = re.compile(r"^\s*```[a-zA-Z]*\s*|\s*```\s*$")


def _artifact_text(artifacts: dict[str, Any], *, limit: int = 6000, cap: int = 1200) -> str:
    """Flatten artifacts for the prompt, newest first, each capped, so a long early artifact cannot crowd out the
    analysis a late step needs."""
    if not artifacts:
        return "(none yet)"
    chunks = []
    for name, artifact in reversed(list(artifacts.items())):
        body = {key: value for key, value in artifact.items() if key != "_meta"}
        chunks.append(f"({name}) {json.dumps(body, ensure_ascii=False, default=str)}"[:cap])
    return "\n".join(chunks)[:limit]


def _artifact_from(spec: StepSpec, raw: str) -> dict[str, Any] | None:
    """The artifact of a final reply: the ``artifact`` key, or the reply itself for a long-text step."""
    data = _extract_json(raw)
    if isinstance(data, dict):
        if isinstance(data.get("artifact"), dict):
            return data["artifact"]
        if spec.text_field and isinstance(data.get("final"), str):
            return {spec.text_field: data["final"]}
    if spec.text_field:  # the model answered with the document itself, not with JSON
        return {spec.text_field: _FENCE.sub("", raw).strip()}
    return None


class PeakHarness:
    """Run a hunting question through the PEAK steps, one bounded harness run per step."""

    def __init__(
        self,
        llm: Callable[..., str],
        tools: list[Tool] | tuple[Tool, ...] = (),
        *,
        hunt_type: HuntType | str = HuntType.HYPOTHESIS,
        max_steps_per_step: int = 3,
        approve: Callable[[StepSpec, dict[str, Any]], Decision] | None = None,
        state_file: str | Path | None = None,
        trace_file: str | Path | None = None,
        skipped: tuple[str, ...] | list[str] = (),
        stop_before: tuple[str, ...] | list[str] = (),
        tool_timeout_s: float = 60.0,
        budget_error: type[BaseException] | None = None,
        sample_rows: int = 10,
        max_tools_per_step: int = 4,
        require_grounding: bool | None = None,
        deadline_s: float | None = None,
        knowledge: Any = None,
    ) -> None:
        self.llm = llm
        self.tools = list(tools)
        self.hunt_type = hunt_type if isinstance(hunt_type, HuntType) else parse_hunt_type(str(hunt_type))
        self.max_steps_per_step = max(1, max_steps_per_step)
        self.approve = approve
        self.state_file = Path(state_file) if state_file else None
        self.trace_file = trace_file
        self.skipped = list(skipped)
        self.stop_before = {str(item).lower() for item in stop_before}
        self.tool_timeout_s = tool_timeout_s
        self.budget_error = budget_error
        self.sample_rows = sample_rows
        self.max_tools_per_step = max_tools_per_step
        self.require_grounding = require_grounding  # None = require it exactly on steps that have tools
        self.deadline_s = deadline_s if deadline_s and deadline_s > 0 else None
        self.knowledge = knowledge  # KnowledgeStore or None; duck-typed to keep the harness layer independent
        self._steps: list[Any] = []
        self._grounding: dict[str, Any] = {"checked": False, "grounded": True, "citations": 0}
        self.run_id = uuid.uuid4().hex[:12]

    # -- state: a paused hunt continues, it is not restarted ---------------------------------
    def _load(self) -> dict[str, Any]:
        if self.state_file is None:
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) and data.get("hunt_type") == self.hunt_type.value else {}

    def _save(self, result: PeakResult, cursor: int) -> None:
        if self.state_file is None:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps({
                "hunt_type": self.hunt_type.value, "run_id": self.run_id, "cursor": cursor, "stopped": result.stopped,
                "skipped": result.skipped, "failed": result.failed, "turns": result.turns,
                "artifacts": result.artifacts, "reviews": result.reviews, "errors": result.errors,
            }, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass

    # -- prompt -----------------------------------------------------------------------------
    def _system(self, spec: StepSpec) -> str:
        fields = ", ".join(f'"{name}" ({check.label})' for name, check in spec.fields.items())
        tools = ", ".join(spec.tools) if spec.tools else "none"
        gate = (" A person reviews this artifact before the hunt continues; make it checkable."
                if spec.gated else "")
        text = (f" Field {spec.text_field!r} is a long document: keep it one JSON string with \\n escapes, "
                "or answer with the document alone." if spec.text_field else "")
        cite = (" Also add a top-level \"evidence\" list citing what you saw: "
                '[{"obs_id": "sN_cM", "quote": "exact text from that observation"}].'
                if spec.tools else "")
        return (
            f"{BASE_SYSTEM}\n\nPEAK PROCESS\n"
            f"This hunt is {self.hunt_type.value}-driven, following Splunk PEAK. You are at one step of it. "
            f"Finish THIS step and reply with a final answer that also carries the artifact.\n"
            f"Current step: {spec.step.value} (phase: {spec.phase.value}).\n"
            f"What this step needs: {spec.instruction}{gate}\n"
            f"Artifact fields: {fields}. Tools available at this step: {tools}.{text}{cite}\n"
            'Put the artifact in the same reply as a fourth key: {"thought": "...", "final": "...", '
            '"artifact": {...}}. The artifact is the result of the step, not free text.'
        )

    def _task(self, spec: StepSpec, question: str, artifacts: dict[str, Any]) -> str:
        known = self.knowledge.retrieve(spec.step.value, self.hunt_type.value) if self.knowledge else ""
        return (
            f"HUNT QUESTION\n{question.strip()}\n\n"
            + (f"KNOWLEDGE FROM EARLIER HUNTS\n{known}\n\n" if known else "")
            + f"PEAK ARTIFACTS SO FAR (knowledge from earlier steps)\n{_artifact_text(artifacts)}\n\n"
            f"PEAK STEP: {spec.step.value}\nProduce the artifact for this step."
        )

    def _tools_for(self, spec: StepSpec) -> list[Tool]:
        if spec.tools is None:
            return []
        chosen = [tool for tool in self.tools if tool.name in set(spec.tools)]
        if missing := set(spec.tools) - {tool.name for tool in chosen}:
            raise ValueError(f"step {spec.step.value}: tools not registered: {', '.join(sorted(missing))}")
        return chosen

    # -- one step ---------------------------------------------------------------------------
    def _conclude(self, spec: StepSpec, question: str, result: Any) -> dict[str, Any] | None:
        """A step that spent its turns on tools still owes an artifact: ask once, with no tools, from what was seen."""
        seen = [
            f"[{call.obs_id or 'obs'}] {call.observation[:400]}"
            for step in result.steps for call in step.calls if not call.error and call.observation
        ]
        if not seen:
            return None
        fields = ", ".join(f'"{name}" ({check.label})' for name, check in spec.fields.items())
        system = (
            "You are closing one PEAK step that ran out of turns. Do NOT call tools. "
            f"Reply with ONE JSON object only: {{\"artifact\": {{...}}}} with fields {fields}. "
            "Use only the observations below; say so when they do not answer something."
        )
        prompt = f"HUNT QUESTION\n{question.strip()}\n\nOBSERVATIONS\n" + "\n".join(seen)[:6000]
        try:
            return _artifact_from(spec, self.llm(prompt, system=system))
        except Exception:
            return None
    def _run_step(self, spec: StepSpec, question: str, artifacts: dict[str, Any]) -> tuple[dict | None, list[str], int]:
        """Run the step until its artifact validates (at most twice); -> (artifact, problems, turns)."""
        task = self._task(spec, question, artifacts)
        problems: list[str] = []
        turns = 0
        for _attempt in (1, 2):
            harness = Harness(
                self.llm, self._tools_for(spec), system=self._system(spec),
                max_steps=spec.max_steps or self.max_steps_per_step,
                trace_file=self.trace_file, tool_timeout_s=self.tool_timeout_s,
                run_id=f"{self.run_id}-{spec.step.value}",
                require_grounding=(self.require_grounding if self.require_grounding is not None
                                   else bool(spec.tools)),
                budget_error=self.budget_error, sample_rows=self.sample_rows,
                max_tools_per_step=self.max_tools_per_step, deadline_s=self.deadline_s,
            )
            try:
                result = harness.run(task + (f"\n\nYOUR LAST ATTEMPT WAS REJECTED: {'; '.join(problems)}"
                                             if problems else ""))
            except Exception as exc:  # a step that cannot produce one JSON object is a recorded failure
                problems, turns = [f"the step did not produce a usable reply: {type(exc).__name__}: {exc}"], turns + 1
                continue
            turns += len(result.steps)
            self._steps.extend(result.steps)
            if ground := getattr(result, "grounding", None):
                self._grounding["checked"] = self._grounding["checked"] or bool(ground.get("checked"))
                self._grounding["citations"] += int(ground.get("citations") or 0)
                self._grounding["grounded"] = self._grounding["grounded"] and bool(ground.get("grounded", True))
            if result.stopped != "final":
                if (payload := self._conclude(spec, task, result)) is not None and not validate_artifact(spec, payload):
                    return payload, [], turns + 1
                problems = [f"the step did not end with a final answer ({result.stopped})"]
                continue
            payload = _artifact_from(spec, result.steps[-1].raw)
            problems = validate_artifact(spec, payload)
            if not problems:
                return payload, [], turns
        return None, problems, turns

    def _gate(self, spec: StepSpec, artifact: dict, question: str, artifacts: dict) -> tuple[dict | None, dict, list[str], int]:
        """Apply the person's decision; -> (artifact, review, problems, extra turns)."""
        review = {"required": spec.gated, "decision": "", "reviewer": "", "note": ""}
        if not (spec.gated and self.approve is not None):
            return artifact, review, [], 0
        decision = self.approve(spec, artifact)
        review.update({"decision": decision.decision, "note": decision.note, "reviewer": decision.reviewer})
        if decision.decision == "pending":  # a person has not decided yet: keep the artifact and stop here
            return artifact, review, [], 0
        if decision.decision == "edited" and decision.artifact is not None:
            return decision.artifact, review, [], 0
        if decision.decision == "rejected":
            retried, problems, turns = self._run_step(
                spec, f"{question}\n\nA reviewer rejected the previous artifact: {decision.note}", artifacts)
            return retried, review, problems, turns
        return artifact, review, [], 0

    # -- the process ------------------------------------------------------------------------
    def _record(self, result: PeakResult, spec: StepSpec, question: str, artifacts: dict[str, Any]) -> bool:
        """Run one step and fold the outcome into the result. -> True when a gate is still waiting for a person."""
        existing = result.artifacts.get(spec.step.value)
        meta = (existing or {}).get("_meta") or {}
        review = meta.get("review") or {}
        if existing and review.get("decision") == "pending" and self.approve is not None:
            decision = self.approve(spec, {key: value for key, value in existing.items() if key != "_meta"})
            if decision.decision == "pending":
                return True
            review.update({"decision": decision.decision, "reviewer": decision.reviewer, "note": decision.note})
            result.reviews[spec.step.value] = review
            if decision.decision == "edited" and decision.artifact is not None:
                result.artifacts[spec.step.value] = {**decision.artifact, "_meta": meta}
                return False
            if decision.decision != "rejected":
                return False
            question = f"{question}\n\nA reviewer rejected the previous artifact: {decision.note}"
            result.artifacts.pop(spec.step.value, None)

        artifact, problems, turns = self._run_step(spec, question, artifacts)
        result.turns += turns
        review = {"required": spec.gated, "decision": "", "reviewer": "", "note": ""}
        if artifact is not None:
            artifact, review, problems, extra = self._gate(spec, artifact, question, artifacts)
            result.turns += extra
            result.reviews[spec.step.value] = review

        if artifact is None:
            result.errors[spec.step.value] = problems
            if spec.step.value not in result.failed:
                result.failed.append(spec.step.value)
            return False
        result.errors.pop(spec.step.value, None)
        if spec.step.value in result.failed:
            result.failed.remove(spec.step.value)
        artifact["_meta"] = {"phase": spec.phase.value, "gated": spec.gated, "review": review}
        result.artifacts[spec.step.value] = artifact
        return review["decision"] == "pending"

    def run(self, question: str) -> PeakResult:
        plan = [spec for spec in plan_for(self.hunt_type) if spec.step.value not in self.skipped]
        state = self._load()
        self.run_id = str(state.get("run_id") or self.run_id)  # a resumed hunt keeps its identity
        result = PeakResult(
            hunt_type=self.hunt_type.value, stopped="complete", run_id=self.run_id,
            artifacts=dict(state.get("artifacts") or {}), reviews=dict(state.get("reviews") or {}),
            errors=dict(state.get("errors") or {}), skipped=list(state.get("skipped") or self.skipped),
            failed=list(state.get("failed") or []), turns=int(state.get("turns") or 0),
        )
        cursor = int(state.get("cursor") or 0)
        started = time.monotonic()
        result.steps = self._steps
        result.grounding = self._grounding

        while cursor < len(plan):
            spec = plan[cursor]
            if self.stop_before and (spec.phase.value in self.stop_before or spec.step.value in self.stop_before):
                result.stopped = "paused"
                self._save(result, cursor)
                return result
            if self.deadline_s is not None and time.monotonic() - started > self.deadline_s:
                result.stopped = "deadline"
                self._save(result, cursor)
                return result

            paused = self._record(result, spec, question, result.artifacts)
            if paused:
                result.stopped = "paused"
                self._save(result, cursor)
                return result
            cursor += 1
            self._save(result, cursor)

        # a resumed hunt repairs the steps that failed last time instead of skipping them
        if state and result.failed:
            for name in list(result.failed):
                spec = next((item for item in plan if item.step.value == name), None)
                if spec is not None:
                    self._record(result, spec, question, result.artifacts)
            result.stopped = "complete"
            self._save(result, cursor)

        if self.knowledge is not None and result.stopped == "complete":
            self.knowledge.record(result, question)
        return result


__all__ = [
    "Decision", "HuntType", "PeakHarness", "PeakResult", "PeakStep", "Phase", "StepSpec",
    "parse_hunt_type", "plan_for", "validate_artifact",
]
