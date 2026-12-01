"""The base harness: a bounded loop that lets an LLM drive, and tools someone else supplies.

This is deliberately *not* a hunting agent yet. It knows nothing about SPL, indexes or PoCs; it knows how to

* hand the model a small, explicit tool contract (one JSON object per step),
* validate the call, run it, and feed the observation back,
* run each tool under a time limit, so one slow tool cannot hold the run,
* stop on a final answer, on a step cap, on a spent budget, or when the model repeats itself,
* keep every step in a transcript and append a trace line per tool call.

The tools are the caller's job, so the same loop serves M-LTH (the model leads the hunt) and any later
function; nothing in this package imports the rest of the project.
"""
from __future__ import annotations

import concurrent.futures
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

MAX_OBSERVATION_CHARS = 2000
MAX_SAMPLE_ROWS = 10  # long lists are shown by count + a sample, not by dumping every element


@dataclass(frozen=True)
class Tool:
    """One callable the model may use. ``parameters`` maps an argument name to its meaning (kept simple on purpose)."""

    name: str
    description: str
    parameters: dict[str, str]
    run: Callable[[dict[str, Any]], Any]
    required: tuple[str, ...] | None = None  # None = every declared argument is required (backwards compatible)
    read_only: bool = True  # enforced by Harness(require_read_only=...) before the first call
    timeout_s: float | None = None  # per-tool override of the harness limit

    def __post_init__(self) -> None:
        if self.required is None:
            return
        unknown = sorted(set(self.required) - set(self.parameters))
        if unknown:
            raise ValueError(f"tool {self.name!r}: required names not declared in parameters: {', '.join(unknown)}")

    @property
    def required_names(self) -> tuple[str, ...]:
        return tuple(self.required) if self.required is not None else tuple(self.parameters)


class ToolRegistry:
    def __init__(self, tools: tuple[Tool, ...] | list[Tool] = ()) -> None:
        self._tools: dict[str, Tool] = {}
        for tool in tools:
            self.add(tool)

    def add(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool {tool.name!r}")
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)

    def tools(self) -> list[Tool]:
        return [self._tools[name] for name in self.names()]

    def __len__(self) -> int:
        return len(self._tools)

    def spec(self) -> str:
        """The block pasted into the prompt. Plain text, so any model can read it."""
        lines: list[str] = []
        for name in self.names():
            tool = self._tools[name]
            required = set(tool.required_names)
            args = ", ".join(
                f"{k} ({v})" + ("" if k in required else " [optional]") for k, v in tool.parameters.items()
            ) or "no arguments"
            lines.append(f"- {name}: {tool.description} Arguments: {args}.")
        return "\n".join(lines) or "- (no tools; answer from the task text)"


SYSTEM = """You are a careful analyst that works in steps and may use the tools listed below.

Reply with EXACTLY ONE JSON object and nothing else, in one of these two shapes:
  {"thought": "why, in one sentence", "tool": "<tool name>", "args": {<arguments>}}
  {"thought": "why, in one sentence", "final": "<the answer>"}

Rules
- One tool per step. Arguments must be a JSON object whose keys are in the tool's argument list.
- Use the observation from the previous step; do not call the same tool with the same arguments twice in a row.
- If a tool answers ERROR, adapt: change the arguments or explain the limit in your final answer.
- Stop with "final" as soon as you can answer. Never invent values a tool did not return.
"""


def compact(value: Any, *, sample_rows: int = MAX_SAMPLE_ROWS, depth: int = 0) -> tuple[Any, int]:
    """Shrink a tool result by structure, not by cutting the text.

    A list longer than ``sample_rows`` becomes ``{"_count": n, "_sample": [...first sample_rows]}`` and the dropped
    count is returned, so the model is told how much it is not seeing (and can narrow the filter) instead of reading a
    truncated JSON blob that looks complete. Scalars and short lists are kept as they are.
    """
    if depth > 3:  # a self-referential structure cannot eat the prompt
        return str(value)[:200], 0
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        dropped = 0
        for key, item in value.items():
            compacted, gone = compact(item, sample_rows=sample_rows, depth=depth + 1)
            out[key] = compacted
            dropped += gone
        return out, dropped
    if isinstance(value, (list, tuple)):
        if len(value) > sample_rows:
            kept = [compact(item, sample_rows=sample_rows, depth=depth + 1)[0] for item in value[:sample_rows]]
            return {"_count": len(value), "_sample": kept}, len(value) - sample_rows
        items = [compact(item, sample_rows=sample_rows, depth=depth + 1)[0] for item in value]
        return items, 0
    return value, 0


class HarnessError(ValueError):
    """The model could not produce a usable step after the allowed attempts."""


@dataclass
class Step:
    n: int
    raw: str
    thought: str = ""
    tool: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    observation: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"n": self.n, "thought": self.thought, "tool": self.tool, "args": self.args,
                "observation": self.observation, "error": self.error}


@dataclass
class HarnessResult:
    answer: str
    stopped: str  # final | max_steps | llm_error
    steps: list[Step] = field(default_factory=list)
    trace_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"answer": self.answer, "stopped": self.stopped, "steps": [s.to_dict() for s in self.steps]}


def _extract_json(text: str) -> dict[str, Any] | None:
    text = (text or "").strip()
    if text.startswith("```"):
        lines = [line for line in text.splitlines() if not line.strip().startswith("```")]
        text = "\n".join(lines).strip()
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except ValueError:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start:end + 1])
        return data if isinstance(data, dict) else None
    except ValueError:
        return None


class Harness:
    """Drive ``llm(prompt) -> str`` in a bounded loop over a tool registry."""

    def __init__(
        self,
        llm: Callable[..., str],
        tools: ToolRegistry | list[Tool] | tuple[Tool, ...] = (),
        *,
        max_steps: int = 6,
        attempts: int = 2,
        system: str = SYSTEM,
        trace_file: str | Path | None = None,
        max_observation_chars: int = MAX_OBSERVATION_CHARS,
        tool_timeout_s: float = 60.0,
        sample_rows: int = MAX_SAMPLE_ROWS,
        budget_error: type[BaseException] | None = None,
        allow_tools: tuple[str, ...] | None = None,
        require_read_only: bool = True,
    ) -> None:
        self.llm = llm
        registry = tools if isinstance(tools, ToolRegistry) else ToolRegistry(tools)
        self.tools = self._apply_policy(registry, allow_tools, require_read_only)
        self.max_steps = max(1, max_steps)
        self.attempts = max(1, attempts)
        self.system = system
        self.trace_file = Path(trace_file) if trace_file else None
        self.max_observation_chars = max_observation_chars
        self.tool_timeout_s = tool_timeout_s
        self.sample_rows = max(1, sample_rows)
        # The harness does not import the LLM layer, so the caller names the exception that means "spent budget";
        # it then stops as "budget" instead of the generic "llm_error".
        self.budget_error = budget_error

    # -- policy: decided once, before the model can call anything ------------------------------
    @staticmethod
    def _apply_policy(
        registry: ToolRegistry, allow_tools: tuple[str, ...] | None, require_read_only: bool,
    ) -> ToolRegistry:
        """Narrow the registry the model sees, and refuse a tool that breaks the policy.

        ``allow_tools`` is an explicit permit list (a typo in it is an error, not a silent no-op).
        ``require_read_only`` enforces what ``Tool.read_only`` claims: a write tool in a read-only run stops the run
        at construction instead of surprising a reviewer afterwards.
        """
        exposed = registry
        if allow_tools is not None:
            missing = [name for name in allow_tools if registry.get(name) is None]
            if missing:
                raise ValueError(f"allow_tools names unregistered tool(s): {', '.join(missing)}")
            exposed = ToolRegistry([registry.get(name) for name in allow_tools])  # type: ignore[list-item]
        if require_read_only:
            writers = [tool.name for tool in exposed.tools() if not tool.read_only]
            if writers:
                raise ValueError(f"policy: not read-only in a read-only run: {', '.join(writers)}")
        return exposed

    # -- prompt -------------------------------------------------------------------------
    def _prompt(self, task: str, steps: list[Step], complaint: str = "") -> str:
        parts = [self.system, "", "TOOLS", self.tools.spec(), "", "TASK", task.strip()]
        if steps:
            parts += ["", "WORK SO FAR"]
            for step in steps:
                parts.append(f"step {step.n}: thought: {step.thought}")
                if step.tool:
                    parts.append(f"  called {step.tool} with {json.dumps(step.args, ensure_ascii=False)}")
                    parts.append(f"  observation: {step.observation}")
        if complaint:
            parts += ["", f"YOUR LAST REPLY WAS REJECTED: {complaint}. Reply again with one JSON object."]
        parts += ["", f"NEXT STEP (this is step {len(steps) + 1} of {self.max_steps}; the last step must be a final answer)"]
        return "\n".join(parts)

    # -- one step -----------------------------------------------------------------------
    def _parse(self, raw: str) -> tuple[Step | None, str]:
        data = _extract_json(raw)
        if data is None:
            return None, "the reply was not one JSON object"
        thought = str(data.get("thought") or "").strip()
        if "final" in data:
            return Step(n=0, raw=raw, thought=thought, observation=str(data.get("final") or "")), ""
        tool = str(data.get("tool") or "").strip()
        if not tool:
            return None, 'neither "tool" nor "final" was given'
        registered = self.tools.get(tool)
        if registered is None:
            return None, f'unknown tool {tool!r}; known tools: {", ".join(self.tools.names())}'
        args = data.get("args", {})
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return None, '"args" must be a JSON object'
        known = set(registered.parameters)
        missing = sorted(set(registered.required_names) - set(args))
        extra = sorted(set(args) - known)
        if missing:
            return None, f"missing argument(s) for {tool}: {', '.join(missing)}"
        if extra:
            return None, f"unexpected argument(s) for {tool}: {', '.join(extra)}"
        return Step(n=0, raw=raw, thought=thought, tool=tool, args=args), ""

    def _call_tool(self, tool: Tool, args: dict[str, Any]) -> tuple[Any, str]:
        """Run one tool under a time limit. -> (value, error_text).

        The limit cannot kill a running function (a blocking SQLite query keeps going), but the loop is not held
        hostage by it, which is what a harness must guarantee.
        """
        limit = tool.timeout_s if tool.timeout_s is not None else self.tool_timeout_s
        if not limit or limit <= 0:
            try:
                return tool.run(args), ""
            except Exception as exc:
                return None, f"ERROR: {type(exc).__name__}: {exc}"
        def invoke() -> tuple[str, Any]:
            """Catch inside the worker, so a tool raising TimeoutError is not mistaken for our own limit."""
            try:
                return "ok", tool.run(args)
            except Exception as exc:
                return "error", exc

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            future = pool.submit(invoke)
            try:
                kind, payload = future.result(timeout=limit)
            except concurrent.futures.TimeoutError:
                return None, f"ERROR: timeout after {limit:g}s (the tool may still be running)"
        finally:
            pool.shutdown(wait=False)  # do not block on a tool that overran its limit
        if kind == "error":
            return None, f"ERROR: {type(payload).__name__}: {payload}"
        return payload, ""

    def _run_tool(self, step: Step) -> None:
        tool = self.tools.get(step.tool or "")
        if tool is None:  # pragma: no cover - _parse already checked
            step.observation = "ERROR: unknown tool"
            return
        started = time.monotonic()
        value, error = self._call_tool(tool, step.args)
        omitted = 0
        if error:
            step.observation = error
            step.error = error
        elif isinstance(value, str):
            step.observation = value
        else:
            compacted, omitted = compact(value, sample_rows=self.sample_rows)
            step.observation = json.dumps(compacted, ensure_ascii=False, default=str)
            if omitted:
                step.observation += f"\n…({omitted} item(s) omitted; narrow the filter to see them)"
        if len(step.observation) > self.max_observation_chars:
            step.observation = step.observation[: self.max_observation_chars] + " …(truncated)"
        self._trace({"kind": "tool", "tool": step.tool, "args": step.args, "ok": not step.error,
                     "latency_ms": round((time.monotonic() - started) * 1000, 1),
                     "observation_chars": len(step.observation), "items_omitted": omitted, "error": step.error})

    def _trace(self, record: dict[str, Any]) -> None:
        if self.trace_file is None:
            return
        try:
            self.trace_file.parent.mkdir(parents=True, exist_ok=True)
            with self.trace_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"ts": round(time.time(), 3), "agent": "harness", **record},
                                        ensure_ascii=False) + "\n")
        except OSError:
            pass

    # -- the loop -----------------------------------------------------------------------
    def run(self, task: str) -> HarnessResult:
        """Bounded loop: ask -> parse (repair at most ``attempts``) -> call -> observe -> repeat."""
        steps: list[Step] = []
        for n in range(1, self.max_steps + 1):
            step: Step | None = None
            complaint = ""
            for _ in range(self.attempts):
                try:
                    raw = self.llm(self._prompt(task, steps, complaint))
                except Exception as exc:  # the LLM layer already retried and switched models
                    spent = self.budget_error is not None and isinstance(exc, self.budget_error)
                    self._trace({"kind": "budget" if spent else "llm_error", "step": n,
                                 "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
                    return HarnessResult(answer="", stopped="budget" if spent else "llm_error", steps=steps)
                step, complaint = self._parse(raw)
                if step is not None:
                    break
            if step is None:
                raise HarnessError(f"no usable step after {self.attempts} attempts: {complaint}")

            step.n = n
            if step.tool is None:  # a final answer
                steps.append(step)
                self._trace({"kind": "final", "step": n, "thought": step.thought, "answer_chars": len(step.observation)})
                return HarnessResult(answer=step.observation, stopped="final", steps=steps,
                                     trace_path=str(self.trace_file or ""))

            previous = steps[-1] if steps else None
            if previous is not None and previous.tool == step.tool and previous.args == step.args:
                step.observation = "NOTE: same tool and arguments as the previous step; use its observation."
            else:
                self._run_tool(step)
            steps.append(step)
            self._trace({"kind": "step", "step": n, "thought": step.thought, "tool": step.tool})

        return HarnessResult(answer=steps[-1].thought if steps else "", stopped="max_steps", steps=steps,
                             trace_path=str(self.trace_file or ""))
