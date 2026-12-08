"""The two harness layers: a completion cache (so a rerun is reproducible and free) and a per-call trace."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from hunting import llm as llm_mod
from hunting.llm import METER, LlmSettings, PeakLlm, TokenBudgetExceeded
from hunting.redact import Redactor


def _settings(**over) -> LlmSettings:
    base = {"base_url": "https://llm.example/v1", "api_key": "k", "model": "a"}
    return LlmSettings(**{**base, **over})


def _fast_retry(monkeypatch):
    original = llm_mod.retry_async
    monkeypatch.setattr(llm_mod, "retry_async", lambda factory, **kw: original(factory, delays=(0, 0), **kw))
    monkeypatch.setattr(llm_mod, "configure_peak", lambda settings, work_dir: Path(work_dir) / "model_config.json")


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path: Path):
    METER.begin(None)
    for name in ("LLM_CACHE", "LLM_CACHE_DIR", "LLM_TRACE", "LLM_TRACE_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))  # never the repo's cache
    yield
    METER.begin(None)


def _llm(monkeypatch, tmp_path: Path, **over) -> PeakLlm:
    _fast_retry(monkeypatch)
    return PeakLlm(_settings(**over), tmp_path / "model_config.json")


# ------------------------------------------------------------------------------- completion cache


def test_a_repeated_request_is_answered_from_the_cache(monkeypatch, tmp_path: Path):
    seen: list[str] = []

    async def fake_ask(self, prompt, system):
        seen.append(prompt)
        self.calls += 1  # what the real _ask does
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    assert llm("hello") == "ok"
    assert llm("hello") == "ok"
    assert seen == ["hello"]  # the model was asked once
    assert llm.cache_hits == 1 and llm.calls == 2


def test_the_cache_key_covers_the_model_so_a_switch_is_a_miss(monkeypatch, tmp_path: Path):
    seen: list[str] = []

    async def fake_ask(self, prompt, system):
        seen.append(self.settings.model)
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    llm("hello")
    llm.settings = replace(llm.settings, model="b")
    llm("hello")
    assert seen == ["a", "b"] and llm.cache_hits == 0


def test_the_system_prompt_and_token_cap_are_part_of_the_key(monkeypatch, tmp_path: Path):
    seen: list[str] = []

    async def fake_ask(self, prompt, system):
        seen.append(f"{system}")
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    llm("p", system="s1")
    llm("p", system="s2")
    llm("p", system="s1", max_tokens=99)
    assert seen == ["s1", "s2", "s1"]


def test_the_cache_can_be_switched_off(monkeypatch, tmp_path: Path):
    seen: list[str] = []

    async def fake_ask(self, prompt, system):
        seen.append(prompt)
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_CACHE", "0")
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    llm("hello")
    llm("hello")
    assert seen == ["hello", "hello"] and llm.cache_hits == 0 and not (tmp_path / "cache").exists()


def test_redaction_does_not_let_one_task_reuse_another_hosts_answer(monkeypatch, tmp_path: Path):
    """Two hosts mask to the same <IP_1>, so a cache keyed on the masked prompt would cross the wires."""
    seen: list[str] = []

    async def fake_ask(self, prompt, system):
        seen.append(prompt)
        return '{"thought": "ok"}'

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    first = PeakLlm(_settings(), tmp_path / "model_config.json", redactor=Redactor())
    first("was 10.0.0.1 attacked?")
    second = PeakLlm(_settings(), tmp_path / "model_config.json", redactor=Redactor())
    second("was 10.0.0.2 attacked?")

    assert seen == ["was <IP_1> attacked?", "was <IP_1> attacked?"]  # the provider sees the same text
    assert second.cache_hits == 0  # and the second host is still asked about

    again = PeakLlm(_settings(), tmp_path / "model_config.json", redactor=first.redactor)
    again("was 10.0.0.1 attacked?")
    assert again.cache_hits == 1  # the same mapping may reuse its own answer


def test_a_cache_hit_still_counts_tokens_for_the_budget(monkeypatch, tmp_path: Path):
    async def fake_ask(self, prompt, system):
        self.prompt_tokens += 10  # what _ask does for a real response
        self.completion_tokens += 5
        METER.observe(SimpleNamespace(model=self.settings.model, usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5)))
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    llm("hello")
    llm("hello")
    assert llm.total_tokens == 30 and METER.total_tokens == 30
    METER.begin(5)  # a new accounting period with a tiny budget
    llm("hello")  # the hit is charged (15 tokens), so the next one is over budget
    with pytest.raises(TokenBudgetExceeded):
        llm("hello")  # repeating a prompt must not dodge the budget


# ------------------------------------------------------------------------------- trace


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_every_call_writes_one_trace_line(monkeypatch, tmp_path: Path):
    async def fake_ask(self, prompt, system):
        self.prompt_tokens += 7
        self.completion_tokens += 3
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    trace = tmp_path / "traces" / "llm.jsonl"
    monkeypatch.setenv("LLM_TRACE_FILE", str(trace))
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    llm = _llm(monkeypatch, tmp_path)
    llm("p1")
    llm("p1")  # cache hit
    rows = _lines(trace)
    assert len(rows) == 2
    assert rows[0]["ok"] is True and rows[0]["cached"] is False and rows[0]["attempts"] == 1
    assert rows[0]["prompt_tokens"] == 7 and rows[0]["completion_tokens"] == 3
    assert rows[1]["cached"] is True and rows[1]["attempts"] == 0
    assert rows[0]["prompt_sha"] == rows[1]["prompt_sha"]  # same request, so the same key
    assert {"ts", "agent", "model", "key_index", "latency_ms", "max_tokens"} <= set(rows[0])


def test_a_failed_call_is_traced_and_still_raises(monkeypatch, tmp_path: Path):
    async def fake_ask(self, prompt, system):
        raise RuntimeError("404 model_not_found")

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    trace = tmp_path / "trace.jsonl"
    monkeypatch.setenv("LLM_TRACE_FILE", str(trace))
    llm = _llm(monkeypatch, tmp_path)
    with pytest.raises(RuntimeError, match="404"):
        llm("p")
    (row,) = _lines(trace)
    assert row["ok"] is False and row["cached"] is False
    assert "404" in row["error"] and row["attempts"] == 3  # retried before giving up


def test_the_trace_can_be_switched_off(monkeypatch, tmp_path: Path):
    async def fake_ask(self, prompt, system):
        return "ok"

    monkeypatch.setattr(PeakLlm, "_ask", fake_ask)
    monkeypatch.setenv("LLM_TRACE", "off")
    monkeypatch.setenv("LLM_TRACE_FILE", str(tmp_path / "trace.jsonl"))
    _llm(monkeypatch, tmp_path)("p")
    assert not (tmp_path / "trace.jsonl").exists()
