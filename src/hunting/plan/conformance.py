"""Conformance checks: what "a plan that follows the procedure" means, as code.

``check_plan`` audits one ``HuntPlan`` (static properties). ``fuzz_verify`` throws random executed results at ``verify`` and checks
the invariants that must hold in EVERY case. Both are deterministic given the same inputs (the fuzzer takes a seed) and use no LLM.

Severity: FAIL = the procedure is broken; WARN = quality note a reviewer should read.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from hunting.plan.conventions import CORE_STAGE_IDS
from hunting.plan.digest import core_digest, plan_digest
from hunting.plan.language import foreign_words, vocabulary
from hunting.plan.render import BindError, bind_plan
from hunting.plan.safety import check_spl, lint_bound, parent_process_problem
from hunting.plan.schema import MAX_LOOKBACK_DAYS, HuntPlan, QueryResult, ResultBundle, lookback_delta
from hunting.plan.verify import verify

STANDARD: list[tuple[str, str]] = [
    ("P1", "Mọi truy vấn qua lại `check_spl` cho ra đúng chính nó (đã chuẩn hoá) và truy vấn endpoint lọc theo tiến trình cha."),
    ("P2", "Không truy vấn nào có `index=*` hay chỉ mục chữ; không mốc thời gian chèn sẵn; có `head {{MAX_ROWS}}`; độ phủ có `head` nhỏ."),
    ("P3", "Giai đoạn lõi theo đúng thứ tự S1 ngữ cảnh → S2 nỗ lực → S3 hậu khai thác; chỉ S3 có điểm dừng `escalate`."),
    ("P4", "Mọi giai đoạn có điểm dừng no_data, truncated, error, budget_exceeded."),
    ("P5", "Gợi ý của LLM: ≤ 2 giai đoạn × 2 truy vấn, nhãn `llm`, không có `escalate`, mã `L*`."),
    ("P6", "Mỗi nguồn dữ liệu được dùng có đúng một truy vấn độ phủ; nguồn của phần lõi thì độ phủ cũng là lõi."),
    ("P7", "Quy trình: R0 duyệt (có câu hỏi cho người) → bind → độ phủ → mỗi truy vấn đúng một bước → cổng người sau mỗi giai đoạn → nộp kết quả → quyết định cuối."),
    ("P8", "Bước của gợi ý LLM là tuỳ chọn; bước của phần lõi thì không."),
    ("P9", "`core_digest` và `plan_digest` lưu trong kế hoạch khớp với tính lại."),
    ("P10", "Giới hạn: lookback ≤ 90 ngày, cửa sổ hợp lệ, chỉ đọc, trần dòng 1..1000."),
    ("P11", "Nguồn gốc: không chạy PoC, không dùng dữ liệu nội bộ, đầu vào được coi là không tin cậy."),
    ("P12", "Gắn thử (`bind`) với chỉ mục giả và cửa sổ cố định thành công cho phần lõi và cho cả gợi ý LLM, và mọi truy vấn đã gắn qua `lint_bound`."),
    ("P13", "Mọi truy vấn lõi có chuỗi lấy nguyên văn từ PoC/CVE (`grounded`), trừ truy vấn tiến trình con suy ra từ họ sản phẩm."),
    ("P14", "Giai đoạn lõi nào vắng mặt (S1/S2/S3) phải được nêu trong \"Việc con người phải tự làm\": không để lỗ hổng phát hiện bị im lặng."),
    ("V1", "Kết quả thiếu người duyệt hoặc sai `plan_digest` luôn là REJECT_RESULTS."),
    ("V2", "ACCEPT_NO_EVIDENCE chỉ khi mọi truy vấn lõi chạy ok, 0 dòng, không bị cắt và độ phủ của nguồn lõi đều có dữ liệu."),
    ("V3", "Truy vấn giai đoạn impact của phần lõi có kết quả (và đã ký) luôn là ESCALATE_AFFECTED."),
    ("V4", "Kết quả của gợi ý LLM không bao giờ đổi quyết định."),
    ("V5", "Chỉ REFINE mới sinh kế hoạch vòng sau; kế hoạch đó có digest mới, vòng +1, và tự đạt chuẩn P1..P13."),
    ("V6", "`human_required` luôn đúng; quyết định luôn thuộc tập đã định."),
]


@dataclass(frozen=True)
class Finding:
    rule: str
    level: str  # FAIL | WARN
    where: str
    message: str

    def __str__(self) -> str:
        return f"[{self.level}] {self.rule} {self.where}: {self.message}"


def _expected_stop_whens() -> set[str]:
    return {"no_data", "truncated", "error", "budget_exceeded"}


def check_plan(plan: HuntPlan) -> list[Finding]:
    out: list[Finding] = []

    def fail(rule: str, where: str, msg: str) -> None:
        out.append(Finding(rule, "FAIL", where, msg))

    def warn(rule: str, where: str, msg: str) -> None:
        out.append(Finding(rule, "WARN", where, msg))

    detect = [(s, q) for s in plan.stages for q in s.queries]
    # ---- P1 / P2
    for s, q in detect:
        norm, errors, _ = check_spl(q.spl)
        if norm is None:
            fail("P1", q.query_id, "không qua check_spl: " + "; ".join(errors))
        elif norm != q.spl:
            fail("P1", q.query_id, "SPL không ở dạng đã chuẩn hoá (bị sửa tay sau khi kiểm tra?)")
        problem = parent_process_problem(q.spl, q.data_source)
        if problem:
            fail("P1", q.query_id, problem)
        if re.search(r"(?i)\bindex\s*=\s*\*", q.spl) or re.search(r"(?i)\bindex\s*=\s*[A-Za-z]", q.spl):
            fail("P2", q.query_id, "có index chữ hoặc index=*")
        if "{{MAX_ROWS}}" not in q.spl or "{{EARLIEST}}" not in q.spl or "{{LATEST}}" not in q.spl:
            fail("P2", q.query_id, "thiếu {{EARLIEST}}/{{LATEST}}/{{MAX_ROWS}}")
    for q in plan.coverage_probes:
        if not re.search(r"index=\{\{INDEX_[A-Z]+\}\}", q.spl) or "{{EARLIEST}}" not in q.spl or not re.search(r"\|\s*head\s+\d+\s*$", q.spl):
            fail("P2", q.query_id, "truy vấn độ phủ thiếu index placeholder, mốc thời gian hoặc head")
    # ---- P3 / P4 / P5
    core = [s for s in plan.stages if s.origin == "core"]
    llm = [s for s in plan.stages if s.origin == "llm"]
    order = {"context": 0, "indicator": 1, "impact": 2}
    sigs = [order[s.significance] for s in core]
    if plan.parent_plan_id is None and sigs != sorted(sigs):  # pivot rounds (P1..P3) have their own fixed shape
        fail("P3", "stages", "giai đoạn lõi không theo thứ tự ngữ cảnh → nỗ lực → hậu khai thác")
    for s in plan.stages:
        escalates = any(c.action == "escalate" for c in s.stop_conditions)
        if escalates and (s.origin != "core" or s.significance != "impact"):
            fail("P3", s.stage_id, "có điểm dừng escalate nhưng không phải giai đoạn impact của phần lõi")
        if s.origin == "core" and s.significance == "impact" and s.queries and not escalates:
            fail("P3", s.stage_id, "giai đoạn impact của phần lõi thiếu điểm dừng escalate")
        missing = _expected_stop_whens() - {c.when for c in s.stop_conditions}
        if missing:
            fail("P4", s.stage_id, "thiếu điểm dừng: " + ", ".join(sorted(missing)))
        if any(q.origin != s.origin for q in s.queries):
            fail("P5", s.stage_id, "nhãn origin của truy vấn khác nhãn của giai đoạn")
        if not s.queries:
            warn("P3", s.stage_id, "giai đoạn không có truy vấn nào (verify sẽ đọc là INCOMPLETE)")
    if len(llm) > 2 or any(len(s.queries) > 2 for s in llm):
        fail("P5", "llm", "quá 2 giai đoạn hoặc quá 2 truy vấn mỗi giai đoạn gợi ý")
    if any(not s.stage_id.startswith("L") for s in llm) or any(s.stage_id.startswith("L") for s in core):
        fail("P5", "llm", "mã giai đoạn không khớp nhãn origin")
    # ---- P6
    sources_used = {q.data_source for _, q in detect}
    probes = {}
    for p in plan.coverage_probes:
        if p.data_source in probes:
            fail("P6", p.query_id, "nguồn có hơn một truy vấn độ phủ")
        probes[p.data_source] = p
    for src in sorted(sources_used):
        if src not in probes:
            fail("P6", src, "nguồn được dùng nhưng không có truy vấn độ phủ")
    core_sources = {q.data_source for s in core for q in s.queries}
    for src in core_sources & set(probes):
        if probes[src].origin != "core":
            fail("P6", probes[src].query_id, "nguồn của phần lõi nhưng độ phủ không phải lõi")
    for src in set(probes) - sources_used:
        warn("P6", probes[src].query_id, "truy vấn độ phủ cho nguồn không có truy vấn nào dùng")
    # ---- P7 / P8
    steps = plan.runbook
    if not steps:
        fail("P7", "runbook", "kế hoạch không có quy trình")
    else:
        if [s.step_id for s in steps] != [f"R{i}" for i in range(len(steps))]:
            fail("P7", "runbook", "mã bước không liên tục R0..Rn")
        if steps[0].kind != "precheck" or not steps[0].human_decision:
            fail("P7", "R0", "bước đầu phải là duyệt của người, có câu hỏi quyết định")
        if len(steps) < 2 or steps[1].kind != "bind":
            fail("P7", "R1", "bước thứ hai phải là bind")
        if len(steps) >= 2 and (steps[-1].kind != "decision" or not steps[-1].human_decision or steps[-2].kind != "handoff"):
            fail("P7", "runbook", "phải kết thúc bằng nộp kết quả rồi quyết định của người")
        kinds = [s.kind for s in steps]
        if "coverage" in kinds and "query" in kinds and kinds.index("coverage") > kinds.index("query"):
            fail("P7", "runbook", "độ phủ phải chạy trước truy vấn phát hiện")
        planned = sorted(q.query_id for q in plan.all_queries())
        in_steps = sorted(qid for s in steps for qid in s.query_ids)
        if planned != in_steps:
            fail("P7", "runbook", f"truy vấn và bước không khớp một-một (thiếu/thừa: {sorted(set(planned) ^ set(in_steps))[:6]})")
        for stage in plan.stages:
            ids = {q.query_id for q in stage.queries}
            idx = [i for i, s in enumerate(steps) if set(s.query_ids) & ids]
            if not idx:
                continue
            nxt = steps[max(idx) + 1] if max(idx) + 1 < len(steps) else None
            if nxt is None or nxt.kind != "gate" or not nxt.human_decision:
                fail("P7", stage.stage_id, "không có cổng quyết định của người ngay sau giai đoạn")
        by_id = {q.query_id: q for q in plan.all_queries()}
        for s in steps:
            if s.kind in ("query", "coverage") and s.query_ids:
                q = by_id.get(s.query_ids[0])
                if q is not None and s.optional != (q.origin == "llm"):
                    fail("P8", s.step_id, "tính tuỳ chọn của bước không khớp nhãn origin của truy vấn")
            if s.kind in ("precheck", "bind", "handoff", "decision") and s.optional:
                fail("P8", s.step_id, "bước bắt buộc bị đánh dấu tuỳ chọn")
        if plan.manual_todo and not any("tự làm" in d or "tự bổ sung" in d or "Việc người phải" in d for d in steps[0].do):
            fail("P7", "R0", "kế hoạch có việc người phải tự làm nhưng R0 không nhắc")
    # ---- P9
    if plan.provenance.core_digest != core_digest(plan):
        fail("P9", "core_digest", "không khớp với tính lại")
    if plan.provenance.plan_digest != plan_digest(plan):
        fail("P9", "plan_digest", "không khớp với tính lại")
    # ---- P10
    lim = plan.limits
    try:
        if lookback_delta(lim.lookback).days > MAX_LOOKBACK_DAYS:
            fail("P10", "limits", "lookback quá dài")
    except ValueError as exc:
        fail("P10", "limits", str(exc))
    if not lim.read_only or not 1 <= lim.max_rows_per_query <= 1000:
        fail("P10", "limits", "không chỉ đọc hoặc trần dòng ngoài 1..1000")
    # ---- P11
    pv = plan.provenance
    if pv.poc_executed or pv.internal_data_used or not pv.untrusted_input:
        fail("P11", "provenance", "vi phạm ranh giới: chạy PoC, dùng dữ liệu nội bộ hoặc coi đầu vào là tin cậy")
    # ---- P12
    dummy = {src: f"chk_{src}" for src in sources_used | set(probes)}
    try:
        for accept in ((), tuple(s.stage_id for s in llm)):
            bound, _ = bind_plan(plan, dummy, earliest="2020-01-01T00:00:00Z", latest="2020-01-08T00:00:00Z", accept_llm=accept,
                                 now=datetime(2020, 2, 1, tzinfo=timezone.utc))
            for b in bound:
                problems = lint_bound(b.spl, max_rows=lim.max_rows_per_query)
                if problems:
                    fail("P12", b.query_id, "; ".join(problems))
    except BindError as exc:
        fail("P12", "bind", str(exc).replace("\n", " | ")[:300])
    # ---- P13
    for s in core:
        for q in s.queries:
            if q.role != "pivot" and (q.grounded is False or (q.grounded is None and "parent_process_name" not in q.spl)):  # pivot values come from logs
                fail("P13", q.query_id, "truy vấn lõi không có chuỗi lấy nguyên văn từ PoC/CVE")
    for s in llm:
        for q in s.queries:
            if q.grounded is False:
                warn("P13", q.query_id, "gợi ý LLM không có chuỗi nào lấy từ PoC (suy luận): người duyệt cần xem kỹ")
    # ---- P14
    if plan.parent_plan_id is None:
        present = {s.stage_id for s in core}
        for sid in CORE_STAGE_IDS:
            if sid not in present and not any(f"giai đoạn {sid}" in t for t in plan.manual_todo):
                fail("P14", sid, "phần lõi thiếu giai đoạn này nhưng kế hoạch không nói ra trong việc người phải tự làm")
    # ---- language (WARN only): free text of LLM suggestions
    known = vocabulary(plan.intel.summary + " " + " ".join(r.name for r in plan.intel.poc_repos))
    for s in llm:
        for text in (s.name, s.description, *[q.purpose + " " + q.benign_notes for q in s.queries]):
            stray = foreign_words(text, known)
            if stray:
                warn("P5", s.stage_id, "có thể lẫn từ ngoại ngữ: " + ", ".join(stray[:5]))
                break
    return out


# ------------------------------------------------------------------------------------------------ verify fuzzing


def _random_results(plan: HuntPlan, rng: random.Random, *, sign: bool = True, accept: list[str] | None = None) -> ResultBundle:
    rows: list[QueryResult] = []
    for q in plan.all_queries():
        status = rng.choices(["ok", "error", "timeout", "skipped"], weights=[70, 10, 5, 15])[0]
        count = 0 if rng.random() < 0.6 else rng.randint(1, 300)
        if q.role == "coverage":
            count = 0 if rng.random() < 0.2 else rng.randint(1, 50)
        sample = [{"src": f"203.0.113.{rng.randint(1, 9)}", "dest": f"web-{rng.randint(1, 3)}", "count": count,
                   "_time": "2026-10-18T10:00:00Z"}] if count else []
        rows.append(QueryResult(query_id=q.query_id, status=status, row_count=count if status == "ok" else 0,  # type: ignore[arg-type]
                                truncated=status == "ok" and rng.random() < 0.1, sample=sample if status == "ok" else []))
    return ResultBundle(
        plan_id=plan.plan_id, iteration=plan.iteration, executor="fuzz", results=rows,
        plan_digest=plan.provenance.plan_digest if sign else "", approved_by="fuzz" if sign else "", approved_at="2026-10-20T00:00:00Z" if sign else "",
        accepted_llm_stages=accept if accept is not None else [s.stage_id for s in plan.stages if s.origin == "llm" and rng.random() < 0.5],
    )


DECISIONS = {"ESCALATE_AFFECTED", "ACCEPT_NO_EVIDENCE", "REFINE", "COLLECT_DATA", "RERUN_INCOMPLETE", "STOP_REVIEW", "REJECT_RESULTS"}


def fuzz_verify(plan: HuntPlan, trials: int = 300, seed: int = 0) -> list[Finding]:
    rng = random.Random(seed)
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def fail(rule: str, msg: str, trial: int) -> None:
        key = (rule, msg)
        if key not in seen:
            seen.add(key)
            out.append(Finding(rule, "FAIL", f"trial {trial}", msg))

    core_detect = [q for s in plan.stages if s.origin == "core" for q in s.queries]
    core_impact = [q.query_id for s in plan.stages if s.origin == "core" and s.significance == "impact" for q in s.queries]
    core_sources = {q.data_source for q in core_detect}
    llm_ids = {q.query_id for s in plan.stages if s.origin == "llm" for q in s.queries} | {p.query_id for p in plan.coverage_probes if p.origin == "llm"}
    for i in range(trials):
        bundle = _random_results(plan, rng)
        by = {r.query_id: r for r in bundle.results}
        v, nxt = verify(plan, bundle)
        if v.decision not in DECISIONS or not v.human_required:
            fail("V6", f"quyết định ngoài tập hoặc human_required sai: {v.decision}", i)
        if (nxt is not None) != (v.decision == "REFINE"):
            fail("V5", f"kế hoạch vòng sau không khớp quyết định ({v.decision}, next={'có' if nxt else 'không'})", i)
        if v.decision == "ACCEPT_NO_EVIDENCE":
            bad = [q.query_id for q in core_detect if not (by[q.query_id].status == "ok" and by[q.query_id].row_count == 0 and not by[q.query_id].truncated)]
            cov_bad = [p.query_id for p in plan.coverage_probes if p.data_source in core_sources
                       and not (by[p.query_id].status == "ok" and by[p.query_id].row_count > 0)]
            if bad or cov_bad:
                fail("V2", f"ACCEPT_NO_EVIDENCE dù truy vấn/độ phủ lõi chưa sạch: {(bad + cov_bad)[:4]}", i)
        impact_hit = any(by[qid].status == "ok" and by[qid].row_count > 0 for qid in core_impact)
        if impact_hit and v.decision != "ESCALATE_AFFECTED":
            fail("V3", f"giai đoạn impact lõi có kết quả nhưng quyết định là {v.decision}", i)
        # V4: results of LLM suggestions never change the decision
        silent = bundle.model_copy(deep=True)
        silent.accepted_llm_stages = []
        silent.results = [QueryResult(query_id=r.query_id, status="skipped") if r.query_id in llm_ids else r for r in silent.results]
        v2, _ = verify(plan, silent)
        for sv in v.stages:
            if sv.stage_id.startswith("L") and sv.status == "CLEAR":
                stage = next(s for s in plan.stages if s.stage_id == sv.stage_id)
                if any(by[q.query_id].status in ("error", "timeout", "skipped") for q in stage.queries):
                    fail("V4", f"giai đoạn gợi ý {sv.stage_id} có truy vấn lỗi/chưa chạy nhưng hiển thị CLEAR", i)
        if v2.decision != v.decision:
            fail("V4", f"kết quả gợi ý LLM đổi quyết định: {v2.decision} → {v.decision}", i)
        if nxt is not None:
            if nxt.provenance.plan_digest == plan.provenance.plan_digest or nxt.iteration != plan.iteration + 1:
                fail("V5", "kế hoạch vòng sau không có digest mới hoặc sai số vòng", i)
            broken = [f for f in check_plan(nxt) if f.level == "FAIL"]
            for f in broken[:3]:
                fail("V5", f"kế hoạch vòng sau không đạt chuẩn: {f}", i)
        # V1
        for tamper in ("approved_by", "plan_digest", "approved_at"):
            t = bundle.model_copy(update={tamper: ""})
            if verify(plan, t)[0].decision != "REJECT_RESULTS":
                fail("V1", f"thiếu {tamper} nhưng không bị REJECT_RESULTS", i)
        if verify(plan, bundle.model_copy(update={"plan_digest": "0" * 32}))[0].decision != "REJECT_RESULTS":
            fail("V1", "sai plan_digest nhưng không bị REJECT_RESULTS", i)
    return out
