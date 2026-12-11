"""Knowledge that outlives one hunt — the K of PEAK.

A hunt is not only a run: it leaves a record (huntbook), follow-up topics (backlog), detections worth keeping and,
for a baseline, a data dictionary. This store keeps those in JSONL files under one directory and hands the relevant
slice back to the step that should read it, so the next hunt starts from what the last one learned instead of zero.

It is deliberately plain: append-only JSONL, no database, no schema migration. A corrupt line is skipped, not fatal.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class KnowledgeStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        return self.root / f"{name}.jsonl"

    def _read(self, name: str, limit: int) -> list[dict[str, Any]]:
        path = self._path(name)
        if not path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                rows.append(item)
        return rows[-limit:]

    def _append(self, name: str, item: dict[str, Any]) -> None:
        with self._path(name).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(item, ensure_ascii=False, default=str) + "\n")

    # -- read: what a step should know before it starts -------------------------------------
    def retrieve(self, step: str, hunt_type: str = "hypothesis") -> str:
        """The slice of knowledge that belongs to this step, as prompt text (empty when there is none)."""
        parts: list[str] = []
        if step in ("select_topic", "select_data_source"):
            if backlog := self._read("backlog", 10):
                parts.append("OPEN BACKLOG (topics an earlier hunt left)\n"
                             + "\n".join(f"- {row.get('topic')}" for row in backlog))
            if book := self._read("huntbook", 5):
                parts.append("RECENT HUNTS\n"
                             + "\n".join(f"- {row.get('question')} -> {row.get('verdict') or 'no verdict'}"
                                         for row in book))
        if step == "generate_hypothesis" and (book := self._read("huntbook", 5)):
            parts.append("RECENT HUNTS (do not repeat a settled question)\n"
                         + "\n".join(f"- {row.get('question')} -> {row.get('verdict') or 'no verdict'}"
                                     for row in book))
        if step == "research_data_source" and (dictionary := self._read("data_dictionary", 1)):
            parts.append("KNOWN DATA DICTIONARY\n"
                         + json.dumps(dictionary[-1].get("columns"), ensure_ascii=False)[:1500])
        if step == "create_detections" and (detections := self._read("detections", 20)):
            parts.append("EXISTING DETECTIONS (do not duplicate)\n"
                         + "\n".join(f"- {row.get('title')}" for row in detections))
        return "\n\n".join(parts)

    # -- write: what a finished hunt leaves behind ------------------------------------------
    def record(self, result: Any, question: str) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        artifacts = getattr(result, "artifacts", {}) or {}
        self._append("huntbook", {
            "at": now, "question": question[:300], "hunt_type": getattr(result, "hunt_type", ""),
            "verdict": artifacts.get("analyze", {}).get("verdict"),
            "escalated": bool(artifacts.get("escalate", {}).get("escalate")),
            "complete": bool(getattr(result, "complete", False)),
        })
        for topic in artifacts.get("re_add_to_backlog", {}).get("topics", []) or []:
            self._append("backlog", {"at": now, "topic": str(topic), "from": question[:120]})
        for detection in artifacts.get("create_detections", {}).get("detections", []) or []:
            if isinstance(detection, dict):
                self._append("detections", {
                    "at": now, "title": detection.get("title"),
                    "search": detection.get("search") or detection.get("spl"),
                    "technique": detection.get("technique"),
                })
        if columns := artifacts.get("create_data_dictionary", {}).get("columns"):
            self._append("data_dictionary", {"at": now, "columns": columns, "from": question[:120]})


__all__ = ["KnowledgeStore"]
