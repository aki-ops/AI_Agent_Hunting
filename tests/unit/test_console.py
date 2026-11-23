"""Tests for the console encoding helper: a legacy code page must not kill a run that prints Vietnamese."""
from __future__ import annotations

import io
import sys

from hunting.console import force_utf8_console

VIETNAMESE = "Giai đoạn: dấu hiệu thành công và hậu khai thác"


def _cp1252_stdout() -> tuple[io.TextIOWrapper, io.BytesIO]:
    buffer = io.BytesIO()
    return io.TextIOWrapper(buffer, encoding="cp1252", errors="strict"), buffer


def test_a_cp1252_stream_cannot_print_vietnamese_until_it_is_switched():
    stream, buffer = _cp1252_stdout()
    try:
        stream.write(VIETNAMESE)
    except UnicodeEncodeError:
        pass
    else:  # pragma: no cover - this is the bug being fixed, so it must fail here
        raise AssertionError("cp1252 accepted Vietnamese: the test no longer reproduces the bug")

    force_utf8_console(stream)
    stream.write(VIETNAMESE)
    stream.flush()
    assert stream.encoding.lower().replace("-", "").replace("_", "") == "utf8"
    assert VIETNAMESE in buffer.getvalue().decode("utf-8")


def test_a_utf8_stream_is_left_alone():
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    force_utf8_console(stream)
    stream.write(VIETNAMESE)
    stream.flush()
    assert stream.encoding.lower().replace("-", "") == "utf8"


def test_streams_without_reconfigure_are_skipped():
    class Bare:
        encoding = "cp1252"

    force_utf8_console(Bare())  # must not raise


def test_default_streams_are_the_console(monkeypatch):
    stream, buffer = _cp1252_stdout()
    monkeypatch.setattr(sys, "stdout", stream)
    force_utf8_console()
    print(VIETNAMESE, file=sys.stdout)
    sys.stdout.flush()
    assert VIETNAMESE in buffer.getvalue().decode("utf-8")
