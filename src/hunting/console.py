"""Console encoding for terminals that default to a legacy code page.

On Windows the console often reports ``cp1252``, and printing a Vietnamese stage name or note then raises
``UnicodeEncodeError`` and kills the command mid-run. Every file this tool writes is explicitly UTF-8; only the
console lags behind, so the streams are switched to UTF-8 once at start-up instead of guarding each ``print``.
"""
from __future__ import annotations

import sys
from typing import TextIO


def force_utf8_console(*streams: TextIO) -> None:
    """Switch the given streams (default: stdout/stderr) to UTF-8, ignoring ones that cannot be reconfigured.

    ``errors="replace"`` keeps a run alive on a terminal whose font cannot draw a character: a mangled glyph is
    better than a traceback that hides the plan.
    """
    for stream in streams or (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:  # captured output in tests, pipes, or an exotic stream
            continue
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("_", "").replace("-", "")
        if encoding == "utf8":
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # already detached or backed by a non-text buffer
            continue


__all__ = ["force_utf8_console"]
