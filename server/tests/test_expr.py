"""Breakpoint condition and log expressions. No VM."""

import pytest

from box86mcp import expr


def test_registers_and_operators():
    n = expr.register_names({"eax": 0x12345678, "esi": 0x10003, "eflags": 0x246, "cs": 0x0bf3, "eip": 0x2d})
    assert (n["ax"], n["al"], n["ah"], n["si"], n["flags"], n["ip"]) == (0x5678, 0x78, 0x56, 3, 0x246, 0x2d)
    assert expr.evaluate("AX == 0x5678 and si > 2", n)
    assert expr.evaluate("eflags & 0x40", n) == 0x40
    assert expr.evaluate("1 < si < 4", n) is True
    assert expr.evaluate("(eax >> 16) + -1", n) == 0x1233
    assert not expr.evaluate("not si", n)


def test_functions():
    mem = {0x36e: 120}
    f = {"word": lambda a: mem.get(a, 0)}
    assert expr.evaluate("word(0x36e) == 120", {}, f)
    assert expr.evaluate("word('x') == 0", {}, {"word": lambda a: 0 if a == "x" else 1})


@pytest.mark.parametrize("bad", ["__import__('os')", "ax.real", "[1][0]", "lambda: 1", "word(a=1)",
                                 "1.5", "open", "(x for x in ax)"])
def test_rejected(bad):
    with pytest.raises(ValueError):
        expr.evaluate(bad, {"ax": 1}, {"word": lambda a: 0})
