"""The PEAK process driven on top of the base harness.

The base loop in ``loop.py`` knows nothing about hunting: it parses one JSON step, runs a tool, feeds the
observation back. This module adds the *process*: the three phases of PEAK (Prepare, Execute, Act with
Knowledge), the steps each phase is made of, and the artifact every step must produce.

Why a separate layer instead of another loop: PEAK steps are checkpoints, not turns. A step may need several
tool calls to finish, and a person may need to approve it before the next one starts. So each PEAK step is one
bounded harness run (a few turns), its artifact is validated against the step's schema, and a gate can stop the
run between steps and resume it later.

Knowledge is treated the way PEAK describes it: not a fourth phase, but something every step both reads
(the artifacts so far are pasted into the prompt) and writes (the artifacts are the hunt record).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from hunting.harness.loop import SYSTEM as BASE_SYSTEM
from hunting.harness.loop import Harness, HarnessError, Tool, _extract_json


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


# --- artifact field validators -------------------------------------------------------------


def _str(value: Any) -> str | None:
    return None if isinstance(value, str) and value.strip() else "must be a non-empty string"


def _text(value: Any) -> str | None:  # markdown may be long but still a string
    return None if isinstance(value, str) else "must be a string"


def _list(value: Any) -> str | None:
    return None if isinstance(value, list) else "must be a list"


def _nonempty_list(value: Any) -> str | None:
    if not isinstance(value, list):
        return "must be a list"
    return None if value else "must not be empty"


def _bool(value: Any) -> str | None:
    return None if isinstance(value, bool) else "must be true or false"


def _nonneg_int(value: Any) -> str | None:
    return None if isinstance(value, int) and value >= 0 else "must be an integer >= 0"


# The step prompt must say what shape a field takes. A model told only "systems" writes a sentence, and the
# artifact is then rejected for not being a list even though nothing told it to send one.
_FIELD_HINTS: dict[Callable[[Any], str | None], str] = {
    _str: "non-empty string",
    _text: "string",
    _list: "list",
    _nonempty_list: "non-empty list",
    _bool: "true or false",
    _nonneg_int: "integer >= 0",
}


def _field_hint(check: Callable[[Any], str | None]) -> str:
    return _FIELD_HINTS.get(check) or getattr(check, "hint", "required")


def _one_of(*allowed: str) -> Callable[[Any], str | None]:
    allowed_lower = {name.lower() for name in allowed}

    def check(value: Any) -> str | None:
        if not isinstance(value, str) or value.strip().lower() not in allowed_lower:
            return "must be one of: " + ", ".join(allowed)
        return None

    check.hint = "one of: " + ", ".join(allowed)  # type: ignore[attr-defined]
    return check


VERDICTS = ("benign", "suspicious", "malicious", "inconclusive")


# --- steps ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class StepSpec:
    """One PEAK step: what the model must produce, with which tools, and whether a person sees it first."""

    step: PeakStep
    phase: Phase
    instruction: str
    fields: dict[str, Callable[[Any], str | None]]
    optional: bool = False
    tools: tuple[str, ...] | None = None  # None = no tool needed for this step
    max_steps: int = 3
    gated: bool = False  # the artifact is a decision point for a person


_DATA_TOOLS = ("describe_data", "query_events", "count_events")
_READ_TOOLS = ("query_events", "count_events")


def _scope() -> StepSpec:
    return StepSpec(
        PeakStep.SCOPE_HUNT, Phase.PREPARE,
        "Decide the scope: which systems and data sources, which absolute time range, and whether the hunt is "
        "possible at all with the data described (ABLE). Say what would make it impossible.",
        {"systems": _nonempty_list, "data_sources": _nonempty_list, "earliest": _str, "latest": _str, "able": _str},
        tools=_DATA_TOOLS, gated=True,
    )


def _plan() -> StepSpec:
    return StepSpec(
        PeakStep.PLAN, Phase.PREPARE,
        "Write the hunt plan as concrete read-only queries against the local telemetry, plus the criteria that "
        "would make the hypothesis true or false.",
        {"queries": _nonempty_list, "success_criteria": _nonempty_list}, gated=True,
    )


def _gather() -> StepSpec:
    return StepSpec(
        PeakStep.GATHER_DATA, Phase.EXECUTE,
        "Run the planned queries with the tools. Adjust a filter when a result is empty instead of concluding "
        "from the empty result alone.",
        {"summary": _str, "row_count": _nonneg_int},
        tools=_DATA_TOOLS, max_steps=4,
    )


def _analyze() -> StepSpec:
    return StepSpec(
        PeakStep.ANALYZE, Phase.EXECUTE,
        "Decide what the evidence shows. A verdict other than inconclusive must rest on rows you actually saw; "
        "an empty source is a data gap, not a clean result.",
        {"verdict": _one_of(*VERDICTS), "summary": _str, "evidence": _list}, tools=_READ_TOOLS, gated=True,
    )


def _escalate() -> StepSpec:
    return StepSpec(
        PeakStep.ESCALATE, Phase.EXECUTE,
        "Say whether this should go to IR now, with severity and the reason a person could check.",
        {"escalate": _bool, "severity": _one_of("low", "medium", "high", "critical"), "reason": _str},
        optional=True, gated=True,
    )


def _act_steps() -> tuple[StepSpec, ...]:
    return (
        StepSpec(
            PeakStep.PRESERVE_HUNT, Phase.ACT,
            "Summarise how to preserve this hunt: what was run, what the evidence was, where it is stored.",
            {"summary": _str},
        ),
        StepSpec(
            PeakStep.DOCUMENT_FINDINGS, Phase.ACT,
            "Write the hunt document in markdown: question, hypothesis or data source, what was run, what was "
            "seen, verdict, and the limits of the evidence.",
            {"markdown": _text}, gated=True,
        ),
        StepSpec(
            PeakStep.CREATE_DETECTIONS, Phase.ACT,
            "Turn the validated behaviour into detection-as-code: a title, a read-only search, and the technique. "
            "An empty list is allowed when nothing is worth detecting yet.",
            {"detections": _list, "summary": _str}, gated=True,
        ),
        StepSpec(
            PeakStep.RE_ADD_TO_BACKLOG, Phase.ACT,
            "List topical follow-ups this hunt opened but did not answer, for the next hunt.",
            {"topics": _list}, optional=True,
        ),
        StepSpec(
            PeakStep.COMMUNICATE_FINDINGS, Phase.ACT,
            "Write one short message for the audience a person would send it to.",
            {"audience": _str, "message": _str},
        ),
    )


_PLANS: dict[HuntType, tuple[StepSpec, ...]] = {
    HuntType.HYPOTHESIS: (
        StepSpec(PeakStep.SELECT_TOPIC, Phase.PREPARE,
                 "State the hunt question as a topic and why it is worth hunting now.",
                 {"topic": _str, "why_now": _str}),
        StepSpec(PeakStep.RESEARCH_TOPIC, Phase.PREPARE,
                 "Summarise what is known about the topic from the question and the data description (no invention).",
                 {"summary": _str, "sources": _list}),
        StepSpec(PeakStep.GENERATE_HYPOTHESIS, Phase.PREPARE,
                 "Write one testable, refutable hypothesis: if behaviour X happens, we should see Y in Z. "
                 "Name the evidence that would prove it false.",
                 {"statement": _str, "rationale": _str, "mitre": _list, "data_sources": _nonempty_list,
                  "falsifiable_by": _nonempty_list}, gated=True),
        _scope(), _plan(), _gather(),
        StepSpec(PeakStep.PREPROCESS_DATA, Phase.EXECUTE,
                 "Say what was normalised, dropped or bucketed before analysis, and what that could hide.",
                 {"summary": _str, "caveats": _list}),
        _analyze(),
        StepSpec(PeakStep.REFINE_HYPOTHESIS, Phase.EXECUTE,
                 "Restate the hypothesis more sharply after the data, and say what changed.",
                 {"statement": _str, "reason": _str}, optional=True),
        _escalate(),
        *_act_steps(),
    ),
    HuntType.BASELINE: (
        StepSpec(PeakStep.SELECT_DATA_SOURCE, Phase.PREPARE,
                 "Pick the telemetry source to baseline and say why it is the right one.",
                 {"source": _str, "why": _str}),
        StepSpec(PeakStep.RESEARCH_DATA_SOURCE, Phase.PREPARE,
                 "Describe the source from the data description: event types, columns, coverage and known gaps.",
                 {"summary": _str, "fields": _list}, tools=_DATA_TOOLS),
        _scope(), _plan(), _gather(),
        StepSpec(PeakStep.CREATE_DATA_DICTIONARY, Phase.EXECUTE,
                 "Build a data dictionary: each column, its type, and what it means for hunting.",
                 {"columns": _nonempty_list}, gated=True),
        StepSpec(PeakStep.REVIEW_DISTRIBUTIONS, Phase.EXECUTE,
                 "Review the distributions: cardinality, top values, time coverage, and what looks implausible.",
                 {"findings": _nonempty_list}, tools=_READ_TOOLS),
        StepSpec(PeakStep.INVESTIGATE_OUTLIERS, Phase.EXECUTE,
                 "Investigate the outliers with the tools; separate rare-but-explainable from rare-and-odd.",
                 {"verdict": _one_of(*VERDICTS), "summary": _str, "outliers": _list},
                 tools=_READ_TOOLS, gated=True),
        StepSpec(PeakStep.GAP_ANALYSIS, Phase.EXECUTE,
                 "Name what the data cannot answer: missing fields, absent sources, blind spots.",
                 {"gaps": _nonempty_list}),
        StepSpec(PeakStep.IDENTIFY_RELATIONSHIPS, Phase.EXECUTE,
                 "Note relationships worth a follow-up hunt (host to account, process to network).",
                 {"relations": _list}, optional=True),
        _escalate(),
        *_act_steps(),
    ),
    HuntType.MATH: (
        StepSpec(PeakStep.SELECT_TOPIC, Phase.PREPARE,
                 "State the behavioural question a model could help answer, and why a model fits.",
                 {"topic": _str, "why_model": _str}),
        StepSpec(PeakStep.RESEARCH_TOPIC, Phase.PREPARE,
                 "Summarise what is known and what a baseline model would need.",
                 {"summary": _str, "sources": _list}),
        StepSpec(PeakStep.IDENTIFY_DATASETS, Phase.PREPARE,
                 "Name the datasets and features to model, and the label or the absence of one.",
                 {"datasets": _nonempty_list, "features": _nonempty_list}, tools=_DATA_TOOLS),
        StepSpec(PeakStep.SELECT_ALGORITHMS, Phase.PREPARE,
                 "Choose the candidate algorithms and say what would make each fail here.",
                 {"algorithms": _nonempty_list, "rationale": _str}, gated=True),
        _plan(), _gather(),
        StepSpec(PeakStep.PREPROCESS_DATA, Phase.EXECUTE,
                 "Describe feature construction, normalisation and what it could distort.",
                 {"summary": _str, "caveats": _list}),
        StepSpec(PeakStep.DEVELOP_MODEL, Phase.EXECUTE,
                 "Define the model concretely (features, threshold, how it is scored), without training libraries.",
                 {"model": _str, "features": _nonempty_list, "threshold": _str}, gated=True),
        StepSpec(PeakStep.REFINE_MODEL, Phase.EXECUTE,
                 "Adjust the model after seeing results and say what changed and why.",
                 {"changes": _nonempty_list, "reason": _str}, optional=True),
        StepSpec(PeakStep.APPLY_MODEL, Phase.EXECUTE,
                 "Apply the model with the tools and report the top outliers with the rows that support them.",
                 {"scored_rows": _nonneg_int,
                  "top_outliers": _list}, tools=_READ_TOOLS, max_steps=4),
        _analyze(),
        _escalate(),
        *_act_steps(),
    ),
}


def plan_for(hunt_type: HuntType) -> tuple[StepSpec, ...]:
    return _PLANS[hunt_type]


def parse_hunt_type(text: str) -> HuntType:
    value = (text or "").strip().lower()
    for member in HuntType:
        if member.value == value:
            return member
    raise ValueError(f"unknown hunt type {text!r}; known: {', '.join(t.value for t in HuntType)}")


def validate_artifact(spec: StepSpec, payload: Any) -> list[str]:
    """-> problems; an empty list means the artifact satisfies the step's contract."""
    if not isinstance(payload, dict):
        return ["artifact must be a JSON object"]
    problems: list[str] = []
    for name, check in spec.fields.items():
        if name not in payload:
            problems.append(f"missing field {name!r}")
            continue
        problem = check(payload[name])
        if problem:
            problems.append(f"field {name!r} {problem}")
    return problems


# --- running the process -------------------------------------------------------------------


@dataclass
class Decision:
    """A person's answer to a gated artifact."""

    decision: str = "approved"  # approved | edited | rejected
    artifact: dict[str, Any] | None = None
    note: str = ""
    reviewer: str = ""  # who made the decision; a gate nobody signed is not a gate


@dataclass
class PeakResult:
    hunt_type: str
    stopped: str  # complete | paused; a step that failed is listed in errors, and complete is then False
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)
    reviews: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: dict[str, list[str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    turns: int = 0

    @property
    def complete(self) -> bool:
        """A hunt is only complete when every step left an artifact.

        A step that never validated is a hole in the record (a missing plan is not a clean plan), so the
        process is allowed to finish, but it must not report itself as a finished hunt.
        """
        return self.stopped == "complete" and not self.errors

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
        gaps = self.artifacts.get("gap_analysis", {}).get("gaps")
        if gaps:
            out["gaps"] = gaps
        escalation = self.artifacts.get("escalate")
        if escalation and escalation.get("escalate"):
            out["escalation"] = escalation
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "hunt_type": self.hunt_type, "stopped": self.stopped, "complete": self.complete, "turns": self.turns,
            "skipped": self.skipped, "artifacts": self.artifacts, "reviews": self.reviews,
            "errors": self.errors, "deliverables": self.deliverables(),
        }


def _artifact_text(artifacts: dict[str, Any], limit: int = 6000, cap: int = 2000) -> str:
    """Render the knowledge so far, keeping the newest steps when the prompt budget is tight.

    Cutting the JSON at a fixed offset kept the oldest artifacts and dropped the analysis, so a late step
    (escalate, document) reasoned without the evidence and contradicted it. Newest wins; each artifact is
    capped so one long plan cannot crowd out every later step.
    """
    if not artifacts:
        return "(none yet)"
    parts: list[str] = []
    for name, value in artifacts.items():
        body = json.dumps(value, ensure_ascii=False, default=str)
        if len(body) > cap:
            body = body[:cap] + " ...(truncated)"
        parts.append(f"## {name}\n{body}")
    kept: list[str] = []
    used = 0
    for part in reversed(parts):
        if used + len(part) + 2 > limit:
            break
        kept.append(part)
        used += len(part) + 2
    omitted = len(parts) - len(kept)
    head = f"({omitted} earlier step(s) omitted to fit this prompt)\n\n" if omitted else ""
    return head + "\n\n".join(reversed(kept))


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

    # -- state: a paused hunt continues, it is not restarted ---------------------------------
    def _load(self) -> dict[str, Any]:
        if self.state_file is None:
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict) or data.get("hunt_type") != self.hunt_type.value:
            return {}
        return data

    def _save(self, result: PeakResult, cursor: int) -> None:
        if self.state_file is None:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(json.dumps({
                "hunt_type": self.hunt_type.value, "cursor": cursor, "stopped": result.stopped,
                "skipped": result.skipped, "turns": result.turns,
                "artifacts": result.artifacts, "reviews": result.reviews, "errors": result.errors,
            }, ensure_ascii=False, indent=1), encoding="utf-8")
        except OSError:
            pass

    # -- prompt -----------------------------------------------------------------------------
    def _system(self, spec: StepSpec) -> str:
        fields = ", ".join(f'"{name}" ({_field_hint(check)})' for name, check in spec.fields.items())
        tools = ", ".join(spec.tools) if spec.tools else "none"
        gate = (" A person reviews this artifact before the hunt continues; make it checkable."
                if spec.gated else "")
        return (
            f"{BASE_SYSTEM}\n\nPEAK PROCESS\n"
            f"This hunt is {self.hunt_type.value}-driven, following Splunk PEAK. You are at one step of it. "
            f"Finish THIS step and reply with a final answer that also carries the artifact.\n"
            f"Current step: {spec.step.value} (phase: {spec.phase.value}).\n"
            f"What this step needs: {spec.instruction}{gate}\n"
            f"Artifact fields: {fields}. Tools available at this step: {tools}.\n"
            'Put the artifact in the same reply as a fourth key: {"thought": "...", "final": "...", '
            '"artifact": {...}}. The artifact is the result of the step, not free text.'
        )

    def _task(self, spec: StepSpec, question: str, artifacts: dict[str, Any]) -> str:
        prior = _artifact_text(artifacts)
        return (
            f"HUNT QUESTION\n{question.strip()}\n\n"
            f"PEAK ARTIFACTS SO FAR (knowledge from earlier steps)\n{prior}\n\n"
            f"PEAK STEP: {spec.step.value}\nProduce the artifact for this step."
        )

    # -- one step ---------------------------------------------------------------------------
    def _tools_for(self, spec: StepSpec) -> list[Tool]:
        if spec.tools is None:
            return []
        allowed = set(spec.tools)
        chosen = [tool for tool in self.tools if tool.name in allowed]
        missing = allowed - {tool.name for tool in chosen}
        if missing:
            raise ValueError(f"step {spec.step.value}: tools not registered: {', '.join(sorted(missing))}")
        return chosen

    def _run_step(self, spec: StepSpec, question: str, artifacts: dict[str, Any]) -> tuple[dict | None, list[str], int]:
        """Run the step until its artifact validates (at most twice); -> (artifact, problems, turns)."""
        task = self._task(spec, question, artifacts)
        tools = self._tools_for(spec)
        problems: list[str] = []
        turns = 0
        for _attempt in (1, 2):
            harness = Harness(
                self.llm, tools, system=self._system(spec), max_steps=self.max_steps_per_step,
                trace_file=self.trace_file, tool_timeout_s=self.tool_timeout_s,
                require_grounding=bool(spec.tools), budget_error=self.budget_error,
            )
            try:
                result = harness.run(task + (f"\n\nYOUR LAST ATTEMPT WAS REJECTED: {'; '.join(problems)}"
                                             if problems else ""))
            except HarnessError as exc:  # one step that cannot answer must not kill the hunt
                problems = [f"the step did not produce a usable reply: {exc}"]
                continue
            turns += len(result.steps)
            if result.stopped != "final":
                problems = [f"the step did not end with a final answer ({result.stopped})"]
                continue
            raw = _extract_json(result.steps[-1].raw) or {}
            payload = raw.get("artifact")
            problems = validate_artifact(spec, payload)
            if not problems:
                return payload, [], turns
        return None, problems, turns

    # -- the process ------------------------------------------------------------------------
    def run(self, question: str) -> PeakResult:
        plan = [spec for spec in plan_for(self.hunt_type) if spec.step.value not in self.skipped]
        state = self._load()
        result = PeakResult(
            hunt_type=self.hunt_type.value, stopped="complete",
            artifacts=dict(state.get("artifacts") or {}), reviews=dict(state.get("reviews") or {}),
            errors=dict(state.get("errors") or {}), skipped=list(state.get("skipped") or self.skipped),
            turns=int(state.get("turns") or 0),
        )
        cursor = int(state.get("cursor") or 0)

        while cursor < len(plan):
            spec = plan[cursor]
            if self.stop_before and (spec.phase.value in self.stop_before or spec.step.value in self.stop_before):
                result.stopped = "paused"
                self._save(result, cursor)
                return result

            artifact, problems, turns = self._run_step(spec, question, result.artifacts)
            result.turns += turns
            review = {"required": spec.gated, "decision": "", "reviewer": "", "note": ""}

            if artifact is not None and spec.gated and self.approve is not None:
                decision = self.approve(spec, artifact)
                review.update({"decision": decision.decision, "note": decision.note,
                               "reviewer": decision.reviewer})
                if decision.decision == "rejected":
                    # one more attempt with the reason a person gave, then record what we have
                    artifact, problems, turns = self._run_step(
                        spec, question + f"\n\nA reviewer rejected the previous artifact: {decision.note}",
                        result.artifacts)
                    result.turns += turns
                elif decision.decision == "edited" and decision.artifact is not None:
                    artifact = decision.artifact

            if artifact is None:
                result.errors[spec.step.value] = problems
            else:
                result.errors.pop(spec.step.value, None)
                artifact["_meta"] = {"phase": spec.phase.value, "gated": spec.gated, "review": review}
                result.artifacts[spec.step.value] = artifact

            cursor += 1
            result.stopped = "complete"
            self._save(result, cursor)

        return result


__all__ = [
    "Decision", "HuntType", "PeakHarness", "PeakResult", "PeakStep", "Phase", "StepSpec",
    "parse_hunt_type", "plan_for", "validate_artifact",
]
