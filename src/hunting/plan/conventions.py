"""One place for the closed vocabularies a plan may use.

``plan/schema.py`` keeps the ``Literal`` types because they are the hand-off contract. The tuples here are derived
from those types with ``get_args``, so a value added to a ``Literal`` reaches every consumer instead of being
re-typed in six modules (catalog, safety, runbook, verify, conformance, core). Anything that must stay in step with
the vocabulary is asserted by ``tests/unit/test_conventions.py``.
"""
from __future__ import annotations

from typing import get_args

from hunting.plan.schema import DataSource, ObservableKind, Significance, StopAction, StopWhen

DATA_SOURCES: tuple[str, ...] = get_args(DataSource)
OBSERVABLE_KINDS: tuple[str, ...] = get_args(ObservableKind)
SIGNIFICANCES: tuple[str, ...] = get_args(Significance)
STOP_ACTIONS: tuple[str, ...] = get_args(StopAction)
STOP_WHENS: tuple[str, ...] = get_args(StopWhen)

#: The core is built from these three roles, in this order; ``verify`` and conformance read the ids from here.
CORE_STAGE_IDS: tuple[str, ...] = ("S1", "S2", "S3")

#: Fields where a payload fragment can hide, so an exact match must be widened to a substring match.
SUBSTRING_FIELDS: tuple[str, ...] = (
    "uri_query", "uri_path", "url", "http_user_agent", "http_referrer", "process", "_raw",
)

#: Child processes a PoC usually spawns; the fallback list when the PoC text names none.
SHELL_PROCESSES: tuple[str, ...] = (
    "cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "dash", "zsh", "curl", "wget", "whoami", "nc", "ncat",
    "certutil.exe", "mshta.exe",
)

#: The question a person answers at the end of a stage, by significance. Every significance needs one.
GATE_QUESTIONS: dict[str, str] = {
    "impact": "Giai đoạn này là dấu hiệu thành công / hậu khai thác. Nếu có kết quả: có chuyển sự cố sang IR không? (công cụ chỉ gợi ý, người quyết định)",
    "indicator": "Giai đoạn này chỉ chứng minh có nỗ lực khai thác. Có ghi nhận và chạy vòng pivot (REFINE) để tìm hậu quả không?",
    "context": "Giai đoạn này là nhiễu nền mong đợi. Ghi nhận, không coi là xâm nhập. Có sang giai đoạn kế tiếp không?",
}


def vocabulary_problems() -> list[str]:
    """Cross-checks between the vocabularies; empty list means they are in step."""
    problems: list[str] = []
    missing = sorted(set(SIGNIFICANCES) - set(GATE_QUESTIONS))
    if missing:
        problems.append(f"no gate question for significance: {', '.join(missing)}")
    extra = sorted(set(GATE_QUESTIONS) - set(SIGNIFICANCES))
    if extra:
        problems.append(f"gate question for unknown significance: {', '.join(extra)}")
    if not CORE_STAGE_IDS:
        problems.append("CORE_STAGE_IDS is empty")
    return problems


__all__ = [
    "CORE_STAGE_IDS", "DATA_SOURCES", "GATE_QUESTIONS", "OBSERVABLE_KINDS", "SHELL_PROCESSES", "SIGNIFICANCES",
    "STOP_ACTIONS", "STOP_WHENS", "SUBSTRING_FIELDS", "vocabulary_problems",
]
