"""Contract tests every telemetry adapter must pass.

The harness talks to telemetry only through ``hunting.tools.RowSource``. A new adapter (Splunk, Elastic, ...) is
accepted when it passes this file unchanged; the tests assert *properties*, not one vendor's SQL, so they run against
any source that already holds data.

To add an adapter:

1. implement ``RowSource`` (see ``docs/ADAPTER-SPLUNK.md``);
2. add a branch to ``targets()`` below that returns a seeded ``Target``;
3. run ``pytest tests/contract -q``.

The CDB target seeds its own rows. A remote adapter cannot: point it at a small index that holds the three sample
events described in ``_seed_rows`` and fill ``Target`` from what that index actually contains.
"""
from __future__ import annotations

from dataclasses import dataclass

import pytest

from hunting.adapters.cdb_adapter import CdbAdapter
from hunting.tools import RowSource


@dataclass
class Target:
    """A source plus the facts the contract needs about the data inside it."""

    name: str
    source: RowSource
    earliest: str  # covers the first two rows
    latest: str
    host: str  # a host that exists in the window
    native_type: str  # a native_type that exists in the window
    outside: str  # a timestamp after ``latest``


def _seed_rows() -> list[dict]:
    return [
        {"timestamp": "2016-08-10T10:00:00Z", "native_type": "process_creation", "event_id": "1",
         "host": "ws01", "user": "bob", "image": "powershell.exe", "cmdline": "powershell -enc AAA"},
        {"timestamp": "2016-08-10T12:00:00Z", "native_type": "process_creation", "event_id": "1",
         "host": "ws01", "user": "bob", "image": "cmd.exe", "cmdline": "cmd /c whoami"},
        {"timestamp": "2016-08-12T09:00:00Z", "native_type": "dns", "event_id": "dns",
         "host": "ws02", "user": "alice", "domain": "example.com", "cmdline": "query=example.com"},
    ]


def _cdb(tmp_path) -> Target:
    adapter = CdbAdapter(str(tmp_path / "contract.sqlite"))
    adapter.insert_events(_seed_rows())
    return Target(
        name="cdb", source=adapter,
        earliest="2016-08-10T00:00:00Z", latest="2016-08-10T23:59:59Z",
        host="ws01", native_type="process_creation", outside="2016-08-12T09:00:00Z",
    )


@pytest.fixture(params=["cdb"])
def target(request, tmp_path) -> Target:
    if request.param == "cdb":
        return _cdb(tmp_path)
    raise AssertionError(f"add a branch for adapter {request.param!r} in targets()")


# --- describe_data -------------------------------------------------------------------------


def _advertised_columns(source: RowSource) -> list[str]:
    line = next(row for row in source.describe_data().splitlines() if row.startswith("Columns:"))
    return [name.strip() for name in line.split(":", 1)[1].rstrip(".").split(",")]


def test_describe_data_is_a_prompt_not_a_log(target: Target):
    text = target.source.describe_data()
    assert text.strip() and "Columns:" in text
    assert target.native_type in text  # the model must be able to see which source exists
    assert "|" in text  # a markdown table: the shape the prompt was written against


def test_returned_rows_carry_exactly_the_advertised_columns(target: Target):
    """The model can only filter on what it can see; advertised and returned columns must not drift."""
    rows = target.source.select_rows("1=1", 10, earliest=target.earliest, latest=target.latest)
    assert rows, "the test index must hold at least one row in the window"
    assert set(rows[0]) == set(_advertised_columns(target.source))


# --- select_rows ---------------------------------------------------------------------------


def test_the_window_is_inclusive_and_excludes_rows_outside_it(target: Target):
    inside = target.source.select_rows("1=1", 50, earliest=target.earliest, latest=target.latest)
    assert all(target.earliest <= row["timestamp"] <= target.latest for row in inside)
    assert target.outside not in {row["timestamp"] for row in inside}


def test_a_malformed_bound_is_refused(target: Target):
    with pytest.raises(ValueError, match="ISO-8601"):
        target.source.select_rows("1=1", 10, earliest="yesterday")


def test_limit_is_clamped(target: Target):
    assert len(target.source.select_rows("1=1", 1, earliest=target.earliest, latest=target.latest)) <= 1
    assert len(target.source.select_rows("1=1", 100_000, earliest=target.earliest, latest=target.latest)) <= 200


def test_a_second_statement_is_refused(target: Target):
    with pytest.raises(ValueError, match="may not contain"):
        target.source.select_rows("1=1; DROP TABLE events", 10, earliest=target.earliest, latest=target.latest)


def test_a_compound_select_is_refused(target: Target):
    with pytest.raises(ValueError, match="compound"):
        target.source.select_rows("1=0 UNION SELECT 1", 10, earliest=target.earliest, latest=target.latest)


def test_a_bad_filter_is_a_value_error_not_a_crash(target: Target):
    with pytest.raises(ValueError):
        target.source.select_rows("no_such_column = 1", 10, earliest=target.earliest, latest=target.latest)


# --- count_events --------------------------------------------------------------------------


def test_count_matches_the_rows_for_the_same_filter(target: Target):
    rows = target.source.select_rows(f"host = '{target.host}'", 200, earliest=target.earliest, latest=target.latest)
    counted = target.source.count_events(f"host = '{target.host}'", earliest=target.earliest, latest=target.latest)
    assert counted["rows"] == len(rows) >= 1
    assert counted["group_by"] is None


def test_group_by_returns_groups_that_add_up(target: Target):
    total = target.source.count_events("1=1", earliest=target.earliest, latest=target.latest)["rows"]
    grouped = target.source.count_events("1=1", group_by="host", earliest=target.earliest, latest=target.latest)
    assert sum(group["rows"] for group in grouped["groups"]) == total
    assert "truncated" in grouped


def test_group_by_outside_the_allowlist_is_refused(target: Target):
    with pytest.raises(ValueError, match="group_by must be one of"):
        target.source.count_events("1=1", group_by="cmdline", earliest=target.earliest, latest=target.latest)


def test_count_uses_the_same_filter_guard(target: Target):
    with pytest.raises(ValueError, match="may not contain"):
        target.source.count_events("1=1; DROP TABLE events", earliest=target.earliest, latest=target.latest)


# --- identity_values / interrupt -----------------------------------------------------------


def test_identity_values_exposes_the_hosts_used_for_redaction(target: Target):
    values = target.source.identity_values()
    assert target.host in values.get("host", [])


def test_interrupt_can_be_called_when_nothing_is_running(target: Target):
    target.source.interrupt()  # must not raise; the harness calls it on timeout
