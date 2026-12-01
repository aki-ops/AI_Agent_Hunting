"""Coverage gaps in the deterministic core: a name the hard-coded lists do not know must not vanish silently."""
from __future__ import annotations

from pathlib import Path

import pytest

from hunting.intel import CveInfo, Indicator, IntelBundle, PocFile, PocRepo, extract_indicators
from hunting.plan.core import build_core, cpe_terms, load_families, parent_family
from hunting.plan.safety import check_spl, parent_process_problem


def _bundle(
    *,
    description: str = "Apache Log4j2 JNDI features do not protect against attacker controlled endpoints.",
    affected: tuple[str, ...] = ("apache:log4j >=2.0.1 <2.15.0",),
    indicators: tuple[Indicator, ...] = (),
    repo_text: str = "",
) -> IntelBundle:
    repos = []
    if repo_text:
        repos = [PocRepo(full_name="a/b", url="https://github.com/a/b", stars=100,
                         files=[PocFile(path="exploit.py", size=len(repo_text), text=repo_text)])]
    return IntelBundle(
        query="CVE-2099-0001",
        cves=[CveInfo(cve_id="CVE-2099-0001", description=description, affected=list(affected))],
        repos=repos,
        indicators=list(indicators),
    )


def _queries(core, source: str | None = None) -> list:
    return [q for s in core.stages for q in s.queries if source is None or q.data_source == source]


# --------------------------------------------------------------------------- 1. an unknown file extension is not lost


def test_a_file_extension_outside_the_lists_still_gets_a_search_and_a_note():
    core = build_core(_bundle(indicators=(Indicator("file_name", "shell.phar"), Indicator("file_name", "payload.weird"))), 200)
    endpoint = [q for q in _queries(core, "endpoint") if "file_name=" in q.spl]
    assert len(endpoint) == 1
    assert "shell.phar" in endpoint[0].spl and "payload.weird" in endpoint[0].spl
    assert any("chưa phân loại" in n and "payload.weird" in n for n in core.notes)


def test_a_known_web_extension_is_classified_without_a_note():
    core = build_core(_bundle(indicators=(Indicator("file_name", "shell.jsp"), Indicator("file_name", "back.cfm"))), 200)
    assert [q for q in _queries(core, "web") if "uri_path" in q.spl and "shell.jsp" in q.spl]
    assert not any("chưa phân loại" in n for n in core.notes)


def test_the_extractor_now_sees_web_shell_extensions_it_used_to_miss():
    text = 'curl -F "f=@shell.phar" http://h/x ; cp back.cfm /var/www ; touch beacon.shtml'
    names = {i.value for i in extract_indicators([("a/b:README.md", text)]) if i.kind == "file_name"}
    assert {"shell.phar", "back.cfm", "beacon.shtml"} <= names


# --------------------------------------------------------------------------- 2. a custom child-process name is caught


def test_any_child_of_the_attacked_service_is_searched_not_only_the_known_names():
    core = build_core(_bundle(), 200)
    endpoint = _queries(core, "endpoint")
    broad = [q for q in endpoint if "NOT process_name IN" in q.spl]
    assert len(broad) == 1, "the broad child search is missing: a custom binary name would be invisible"
    spl = broad[0].spl
    assert 'parent_process_name IN ("java","java.exe","javaw.exe","tomcat*")' in spl
    assert 'NOT process_name IN ("java","java.exe","javaw.exe","tomcat*")' in spl
    assert check_spl(spl)[0] is not None and parent_process_problem(spl, "endpoint") is None
    assert "tên tuỳ biến" in broad[0].purpose and "quản trị viên" in broad[0].benign_notes


def test_without_a_family_there_is_no_endpoint_search_and_the_gap_is_named():
    core = build_core(_bundle(description="A cross-site scripting bug in a widget.", affected=("acme:widget 1.0",)), 200)
    assert not [q for q in _queries(core, "endpoint") if "process_name" in q.spl]
    assert any("tiến trình cha" in t for t in core.manual_todo)


# --------------------------------------------------------------------------- 3. families are extensible per site


def test_a_site_can_add_a_family_in_yaml_without_touching_code(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "families.yaml"
    cfg.write_text("families:\n  - label: Widget\n    products: [widget]\n    parents: [widgetd, widget.exe]\n",
                   encoding="utf-8")
    monkeypatch.setenv("HUNTING_FAMILIES", str(cfg))
    bundle = _bundle(description="A widget bug.", affected=("acme:widget 1.0",))
    assert parent_family(bundle) == ("Widget", ("widgetd", "widget.exe"))
    core = build_core(bundle, 200)
    assert [q for q in _queries(core, "endpoint") if 'parent_process_name IN ("widgetd","widget.exe")' in q.spl]


def test_a_yaml_entry_overrides_a_builtin_with_the_same_label(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "families.yaml"
    cfg.write_text("families:\n  - label: ứng dụng Java\n    products: [log4j]\n    parents: [custom-java]\n",
                   encoding="utf-8")
    monkeypatch.setenv("HUNTING_FAMILIES", str(cfg))
    assert parent_family(_bundle()) == ("ứng dụng Java", ("custom-java",))
    labels = [label for label, _, _ in load_families()]
    assert labels.count("ứng dụng Java") == 1


def test_a_missing_or_broken_yaml_falls_back_to_the_builtins(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HUNTING_FAMILIES", str(tmp_path / "nope.yaml"))
    assert parent_family(_bundle())[0] == "ứng dụng Java"
    broken = tmp_path / "broken.yaml"
    broken.write_text("families: [ this is not: valid", encoding="utf-8")
    monkeypatch.setenv("HUNTING_FAMILIES", str(broken))
    assert parent_family(_bundle())[0] == "ứng dụng Java"  # a broken file never stops a plan


def test_family_process_searches_are_exempt_from_the_quoted_intel_rule():
    """Their literals are process names from the family table, not strings from the PoC; P13 says so."""
    core = build_core(_bundle(), 200)  # no indicators, so no PoC string could be quoted
    endpoint = [q for q in _queries(core, "endpoint") if "parent_process_name" in q.spl]
    assert endpoint and all(q.grounded is None for q in endpoint)


def test_repos_without_files_are_reported_as_a_hole_in_the_core():
    bundle = _bundle(indicators=())
    bundle.repos.append(PocRepo(full_name="a/b", url="https://github.com/a/b", stars=10, files=[]))
    core = build_core(bundle, 200)
    assert any("Không đọc được tệp nào của PoC" in t for t in core.manual_todo)
    assert any("GITHUB_TOKEN" in t for t in core.manual_todo)


def test_cpe_wins_over_a_passing_mention_in_the_prose():
    bundle = _bundle(
        description="A flaw in spring_framework; deployments behind nginx are also affected.",
        affected=("vmware:spring_framework >=5.3.0",),
    )
    assert "spring" in cpe_terms(bundle.primary_cve)
    assert parent_family(bundle)[0] == "ứng dụng Java"


@pytest.mark.parametrize("name", ["shell.jsp", "x.phar", "no-extension"])
def test_classification_never_loses_a_file(name: str):
    core = build_core(_bundle(indicators=(Indicator("file_name", name),)), 200)
    seen = " ".join(q.spl for q in _queries(core))
    assert name in seen, f"{name} disappeared from the plan"
