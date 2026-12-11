"""The knowledge store that lets one hunt inform the next (PEAK's K)."""
from __future__ import annotations

import json
from pathlib import Path

from hunting.harness import HuntType, PeakHarness, Tool
from hunting.knowledge import KnowledgeStore

TOOLS = [
    Tool("describe_data", "Describe.", {}, lambda args: "events"),
    Tool("query_events", "Rows.", {"where": "f", "limit": "n", "earliest": "e", "latest": "l"},
         lambda args: {"rows": 0, "events": []}),
    Tool("count_events", "Counts.", {"where": "f", "group_by": "g", "earliest": "e", "latest": "l"},
         lambda args: {"rows": 0, "groups": []}),
]

HYPOTHESIS = {
    "select_topic": {"topic": "DNS exfil", "why_now": "x"},
    "research_topic": {"summary": "s", "sources": []},
    "generate_hypothesis": {"statement": "s", "rationale": "r", "mitre": [], "data_sources": ["dns"],
                            "falsifiable_by": ["f"]},
    "scope_hunt": {"systems": ["ws01"], "data_sources": ["dns"], "earliest": "-7d", "latest": "now", "able": "yes"},
    "plan": {"queries": [{"where": "1=1"}], "success_criteria": ["c"]},
    "gather_data": {"summary": "g", "row_count": 1},
    "preprocess_data": {"summary": "p", "caveats": []},
    "analyze": {"verdict": "suspicious", "summary": "a", "evidence": [], "gaps": ["no process data"]},
    "refine_hypothesis": {"statement": "s2", "reason": "r"},
    "escalate": {"escalate": True, "severity": "high", "reason": "r"},
    "preserve_hunt": {"summary": "p"},
    "document_findings": {"markdown": "# doc"},
    "create_detections": {"detections": [{"title": "DNS exfil", "search": "index=dns | head 5"}], "summary": "s"},
    "re_add_to_backlog": {"topics": ["check HTTPS exfil"]},
    "communicate_findings": {"audience": "SOC", "message": "m"},
}

BASELINE = {
    "select_data_source": {"source": "dns", "why": "w"},
    "research_data_source": {"summary": "s", "fields": ["host"]},
    "scope_hunt": HYPOTHESIS["scope_hunt"],
    "plan": HYPOTHESIS["plan"],
    "gather_data": HYPOTHESIS["gather_data"],
    "create_data_dictionary": {"columns": [{"name": "host", "type": "text", "meaning": "endpoint"}]},
    "review_distributions": {"findings": ["f"]},
    "investigate_outliers": {"verdict": "benign", "summary": "s", "outliers": []},
    "gap_analysis": {"gaps": ["g"]},
    "identify_relationships": {"relations": []},
    "escalate": HYPOTHESIS["escalate"],
    "preserve_hunt": HYPOTHESIS["preserve_hunt"],
    "document_findings": HYPOTHESIS["document_findings"],
    "create_detections": HYPOTHESIS["create_detections"],
    "re_add_to_backlog": HYPOTHESIS["re_add_to_backlog"],
    "communicate_findings": HYPOTHESIS["communicate_findings"],
}


class Scripted:
    def __init__(self, table: dict[str, dict] | None = None) -> None:
        self.table = table or HYPOTHESIS
        self.prompts: list[str] = []
        self.settings = type("S", (), {"model": "scripted"})()
        self.calls = self.total_tokens = self.prompt_tokens = self.completion_tokens = self.cache_hits = 0

    def __call__(self, prompt: str, max_tokens: int = 0, system: str | None = None) -> str:
        self.prompts.append(prompt)
        self.calls += 1
        step = prompt.split("PEAK STEP: ", 1)[1].split("\n", 1)[0].strip()
        return json.dumps({"thought": "x", "final": "done", "artifact": self.table[step]})


def test_a_finished_hunt_is_written_to_the_store(tmp_path: Path):
    store = KnowledgeStore(tmp_path / "kb")
    PeakHarness(Scripted(), TOOLS, knowledge=store).run("is ws01 exfiltrating?")
    book = (tmp_path / "kb" / "huntbook.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(book) == 1 and json.loads(book[0])["verdict"] == "suspicious"
    assert json.loads((tmp_path / "kb" / "backlog.jsonl").read_text(encoding="utf-8").splitlines()[0])["topic"] == (
        "check HTTPS exfil")
    assert json.loads((tmp_path / "kb" / "detections.jsonl").read_text(encoding="utf-8").splitlines()[0])["title"] == (
        "DNS exfil")


def test_the_next_hunt_reads_the_backlog_and_the_existing_detections(tmp_path: Path):
    store = KnowledgeStore(tmp_path / "kb")
    PeakHarness(Scripted(), TOOLS, knowledge=store).run("first hunt")
    llm = Scripted()
    PeakHarness(llm, TOOLS, knowledge=store).run("second hunt")
    topic_prompt = next(p for p in llm.prompts if "PEAK STEP: select_topic" in p)
    detection_prompt = next(p for p in llm.prompts if "PEAK STEP: create_detections" in p)
    assert "check HTTPS exfil" in topic_prompt
    assert "EXISTING DETECTIONS" in detection_prompt and "DNS exfil" in detection_prompt


def test_a_baseline_writes_a_data_dictionary_that_a_later_hunt_can_read(tmp_path: Path):
    store = KnowledgeStore(tmp_path / "kb")
    PeakHarness(Scripted(BASELINE), TOOLS, hunt_type=HuntType.BASELINE, knowledge=store).run("baseline dns")
    text = store.retrieve("research_data_source", "baseline")
    assert "host" in text and "endpoint" in text


def test_a_corrupt_line_does_not_break_the_store(tmp_path: Path):
    root = tmp_path / "kb"
    root.mkdir()
    (root / "backlog.jsonl").write_text('not json\n{"topic": "real"}\n', encoding="utf-8")
    assert "real" in KnowledgeStore(root).retrieve("select_topic")
