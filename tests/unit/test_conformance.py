"""The procedure standard (plan/conformance.py): clean plans pass, every kind of damage is caught, verify holds under random input."""
from __future__ import annotations

from pathlib import Path

import pytest

from hunting.plan import build_plan
from hunting.plan.conformance import STANDARD, check_plan, fuzz_verify
from hunting.plan.digest import stamp
from hunting.plan.schema import HuntPlan, StopCondition
from tests.unit.test_intel_plan import GOOD, ScriptedLlm, _bundle


@pytest.fixture()
def plan(tmp_path: Path) -> HuntPlan:
    return build_plan(_bundle(tmp_path), ScriptedLlm(GOOD), attempts=1, model_name="m")


def fails(p: HuntPlan) -> set[str]:
    return {f.rule for f in check_plan(p) if f.level == "FAIL"}


def test_generated_plans_meet_the_standard_with_and_without_llm(plan: HuntPlan, tmp_path: Path):
    assert fails(plan) == set()
    assert fails(build_plan(_bundle(tmp_path), None)) == set()
    assert {r for r, _ in STANDARD} >= {f"P{i}" for i in range(1, 15)} | {f"V{i}" for i in range(1, 7)}


def test_verify_holds_its_invariants_under_random_results(plan: HuntPlan, tmp_path: Path):
    assert [str(f) for f in fuzz_verify(plan, trials=120, seed=3)] == []
    offline = build_plan(_bundle(tmp_path), None)
    assert [str(f) for f in fuzz_verify(offline, trials=60, seed=5)] == []


@pytest.mark.parametrize("damage,rule", [
    ("index_star", "P2"),
    ("drop_gate", "P7"),
    ("llm_escalates", "P3"),
    ("tamper_after_stamp", "P9"),
    ("core_marked_optional", "P8"),
    ("missing_probe", "P6"),
    ("no_stop_conditions", "P4"),
    ("poc_executed", "P11"),
    ("window_too_long", "P10"),
])
def test_each_kind_of_damage_is_caught(plan: HuntPlan, damage: str, rule: str):
    p = plan.model_copy(deep=True)
    if damage == "index_star":
        p.stages[0].queries[0].spl = p.stages[0].queries[0].spl.replace("index={{INDEX_WEB}}", "index=*")
    elif damage == "drop_gate":
        p.runbook = [s for s in p.runbook if s.kind != "gate"]
        for i, s in enumerate(p.runbook):
            s.step_id = f"R{i}"
    elif damage == "llm_escalates":
        llm = next(s for s in p.stages if s.origin == "llm")
        llm.stop_conditions.append(StopCondition(when="hits_ge", threshold=1, action="escalate"))
    elif damage == "tamper_after_stamp":
        p.stages[0].queries[0].purpose += " (edited)"
    elif damage == "core_marked_optional":
        next(s for s in p.runbook if s.kind == "query" and not s.optional).optional = True
    elif damage == "missing_probe":
        p.coverage_probes = [q for q in p.coverage_probes if q.data_source != "web"]
    elif damage == "no_stop_conditions":
        p.stages[1].stop_conditions = []
    elif damage == "poc_executed":
        p.provenance.poc_executed = True
    elif damage == "window_too_long":
        p.limits.lookback = "400d"
    if damage != "tamper_after_stamp":
        stamp(p)  # keep the digests consistent so that only the intended rule fires
    assert rule in fails(p), (damage, [str(f) for f in check_plan(p)])


def test_a_path_that_carries_the_exploit_is_an_attempt_not_background_scanning(tmp_path: Path):
    from hunting.intel.models import CveInfo, Indicator, IntelBundle, PocFile, PocRepo

    traversal = "/cgi-bin/.%2e/%2e%2e/%2e%2e/bin/sh"
    bundle = IntelBundle(
        query="CVE-2099-0003", cves=[CveInfo(cve_id="CVE-2099-0003", description="Apache HTTP Server path traversal")],
        repos=[PocRepo(full_name="a/b", url="u", stars=500, files=[PocFile(path="poc.sh", size=9, text=traversal + " /icons/")])],
        indicators=[Indicator(kind="http_path", value=traversal, count=3), Indicator(kind="http_path", value="/all", count=9),
                    Indicator(kind="file_name", value="svchost.exe", count=2)],
    )
    plan = build_plan(bundle, None)
    s2 = next(s for s in plan.stages if s.stage_id == "S2")
    assert s2.significance == "indicator" and ".%2e/%2e%2e" in s2.queries[0].spl
    assert not any(s.stage_id == "S1" for s in plan.stages)  # "/all" is far too generic to search for
    assert any("quá chung" in d for d in plan.dropped)
    assert any("giai đoạn S1" in t for t in plan.manual_todo) and "P14" not in fails(plan)


def test_check_command_exit_codes(plan: HuntPlan, tmp_path: Path, capsys):
    from hunting import plan_cli
    from hunting.plan.files import write_plan

    out = write_plan(plan, tmp_path / "iter1")
    assert plan_cli.main(["check", "--plan", str(out / "plan.json"), "--fuzz", "20"]) == 0
    assert "0 FAIL" in capsys.readouterr().out
    broken = plan.model_copy(deep=True)
    broken.provenance.poc_executed = True
    stamp(broken)
    (out / "broken.json").write_text(broken.model_dump_json(), encoding="utf-8")
    assert plan_cli.main(["check", "--plan", str(out / "broken.json")]) == 6
    assert plan_cli.main(["check", "--list"]) == 0 and "P14" in capsys.readouterr().out
    assert plan_cli.main(["check", "--plan", str(out / "nope.json")]) == 2


def test_a_missing_core_stage_must_be_named_not_left_silent(tmp_path: Path):
    p = build_plan(_bundle(tmp_path), None)
    s2 = next(s for s in p.stages if s.stage_id == "S2")
    p.stages.remove(s2)
    p.manual_todo = []
    stamp(p)
    assert "P14" in fails(p)
    p.manual_todo = ["Phần lõi KHÔNG có giai đoạn S2 (nỗ lực khai thác): bổ sung tay."]
    stamp(p)
    assert "P14" not in fails(p)
