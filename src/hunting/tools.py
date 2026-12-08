"""Tools the harness may call. The harness itself knows none of this; this module is the first real function.

Two read-only tools over the local CDB. Nothing here writes, and every result is clamped, because the observation
goes into the next prompt (and therefore, unless the caller redacts, to the model).
"""
from __future__ import annotations

from typing import Any, Protocol

from hunting.harness import Tool, ToolError

MAX_TOOL_ROWS = 200
DEFAULT_TOOL_ROWS = 50


class RowSource(Protocol):
    """What the tools need from an adapter: a description, read-only rows, and exact counts."""

    def describe_data(self) -> str: ...

    def select_rows(self, where: str = "1=1", limit: int = 50) -> list[dict[str, Any]]: ...

    def count_events(self, where: str = "1=1", group_by: str = "", limit: int = 20) -> dict[str, Any]: ...


def telemetry_tools(source: RowSource) -> list[Tool]:
    """``describe_data`` first, then ``query_events`` and ``count_events``; describe before querying."""

    def describe(args: dict[str, Any]) -> str:
        return source.describe_data()

    def query(args: dict[str, Any]) -> dict[str, Any]:
        try:
            rows = source.select_rows(str(args.get("where") or "1=1"), int(args.get("limit") or DEFAULT_TOOL_ROWS))
        except ValueError as exc:  # a bad filter is the model's fault, and it can fix it from the message
            raise ToolError("bad_filter", str(exc)) from exc
        return {
            "rows": len(rows),
            "columns": list(rows[0]) if rows else [],
            "events": rows,
            "note": "empty means no row matched this filter; it does not mean the source has no data",
        }

    def count(args: dict[str, Any]) -> dict[str, Any]:
        try:
            return source.count_events(
                str(args.get("where") or "1=1"),
                str(args.get("group_by") or ""),
                int(args.get("limit") or 20),
            )
        except ValueError as exc:
            raise ToolError("bad_filter", str(exc)) from exc

    def check_result(value: Any) -> str | None:
        """What a usable answer looks like: the two keys the model is told to read."""
        if not isinstance(value, dict) or "events" not in value or "rows" not in value:
            return "result must be an object with rows and events"
        if not isinstance(value["events"], list):
            return "events must be a list"
        return None

    def check_count(value: Any) -> str | None:
        if not isinstance(value, dict) or ("rows" not in value and "groups" not in value):
            return "result must be an object with rows or groups"
        return None

    return [
        Tool(
            name="describe_data",
            description="List telemetry types, event ids, row counts and the time span available locally.",
            parameters={},
            run=describe,
            cancel=getattr(source, "interrupt", None),
        ),
        Tool(
            name="query_events",
            description=(
                "Read-only rows from the local events table. Use SQL WHERE syntax over the columns describe_data shows "
                "(e.g. image=\"powershell.exe\", domain LIKE '%example%', timestamp >= '2016-08-10T21:36:00Z'). "
                "Timestamps are ISO-8601 strings; keep the `T` when you include a time. "
                "One predicate only: no semicolons and no UNION/INTERSECT/EXCEPT."
            ),
            parameters={
                "where": "SQL boolean filter over the event columns; use 1=1 only if you really need a sample",
                "limit": f"rows to return, 1..{MAX_TOOL_ROWS} [default: {DEFAULT_TOOL_ROWS}]",
            },
            required=("where",),  # limit is optional: the tool already defaults and clamps it
            run=query,
            check=check_result,
            read_only=True,
            cancel=getattr(source, "interrupt", None),
        ),
        Tool(
            name="count_events",
            description=(
                "Count matching rows exactly, in SQL, without returning them. Omit group_by for a single total; "
                "set it to one low-cardinality column (event_id, native_type, host, user, image, domain, ip, port, "
                "action, status) to get the top values and their counts. Prefer this over paging through rows to count."
            ),
            parameters={
                "where": "same SQL boolean filter as query_events [default: 1=1]",
                "group_by": "one column to group by; leave empty for one total",
                "limit": "groups to return, 1..50 [default: 20]",
            },
            required=(),  # both filters are optional; the adapter supplies safe defaults
            run=count,
            check=check_count,
            read_only=True,
            cancel=getattr(source, "interrupt", None),
        ),
    ]
