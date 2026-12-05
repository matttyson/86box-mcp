"""Linker maps -> symbols at linear addresses, and the disassembly helpers of the stop report. No VM."""

from __future__ import annotations

import pytest

from box86mcp import disasm
from box86mcp import symbols as S

WATCOM16 = """Open Watcom Linker Version 2.0 beta
Executable Image: T.EXE

                        +------------+
                        |   Groups   |
                        +------------+

Group                           Address              Size
=====                           =======              ====

DGROUP                          26c7:0000            00005850

                        +----------------+
                        |   Memory Map   |
                        +----------------+

Address        Symbol
=======        ======

Module: T.obj(T.CPP)
0000:172d      void __far TWindow::sizeLimits( TPoint __far &, TPoint __far & )
0000:1758      void __far TWindow::zoom()
0000:419c      void __far TView::sizeLimits( TPoint __far &, TPoint __far & )
0000:4200+     int __far operator !=( TPoint const __far &, TPoint const __far & )
26c7:0bf2      TDeskTop __far * __near TProgram::deskTop
"""

WATCOM32 = """Open Watcom Linker Version 2.0 beta
creating a DOS/32 Advanced DOS Extender (LE-style) executable

                        +----------------+
                        |   Memory Map   |
                        +----------------+

0001:00000c02  char const __near * __near TGroup::streamableName() const
0001:00013e00  void __near TEditor::formatLine( void __near *, int unsigned, int, short unsigned )
0002:00000010  int __near counter
"""


def test_watcom16_placed_from_the_load_segment():
    m = S.parse_map(WATCOM16)
    assert m.kind == "watcom16" and m.groups["DGROUP"] == (0x26C7, 0)
    t = S.place(m, "T.MAP", 0x0A50)
    assert t.resolve("TProgram::deskTop") == (0x26C7 + 0x0A50) * 16 + 0x0BF2 == 0x31D62
    assert t.resolve("TWindow::zoom") == 0xA500 + 0x1758
    assert t.describe(0xA500 + 0x1758 + 0x79) == "TWindow::zoom+0x79"
    assert t.describe(0x31D62) == "TProgram::deskTop"


def test_names_short_partial_and_ambiguous():
    t = S.place(S.parse_map(WATCOM16), "T.MAP", 0)
    assert S.short_name("int __far operator !=( TPoint const __far & )") == "operator!="
    assert t.resolve("operator!=") == 0x4200
    assert t.resolve("zoom") == 0x1758                 # "::zoom" tail
    with pytest.raises(ValueError, match="matches 2 symbols"):
        t.resolve("sizeLimits")
    assert t.resolve("TView::sizeLimits") == 0x419C
    with pytest.raises(ValueError, match="no symbol"):
        t.resolve("nothere")
    assert t.lookup(0x10) is None or t.lookup(0x10)[0].short != "TWindow::zoom"


def test_watcom32_needs_bases_and_takes_an_anchor():
    m = S.parse_map(WATCOM32)
    assert m.kind == "watcom32"
    with pytest.raises(ValueError, match="load address"):
        S.place(m, "T.MAP")
    bases = S.anchor_bases(m, "TEditor::formatLine", 0x123E00)
    assert bases == {1: 0x110000}
    t = S.place(m, "T.MAP", bases=bases)
    assert t.describe(0x123EE0) == "TEditor::formatLine+0xe0"
    assert "objects 2 not placed" in t.placement


def test_plain_address_name_lines():
    t = S.place(S.parse_map("00001234 T main\n0x2000 helper\n"), "nm.txt")
    assert t.resolve("main") == 0x1234 and t.describe(0x2004) == "helper+0x4"


@pytest.mark.skipif(not disasm.available(), reason="capstone not installed")
def test_disassembly_and_calls():
    assert disasm.decode(bytes.fromhex("f3ab"), 0x6B6A, 16, 1)[0].text == "rep stosw word ptr es:[di], ax"
    code = bytes.fromhex("5053ff5c10")         # push ax; push bx; lcall [si+10h]
    c = disasm.call_ending_at(code, 0x105, 16)
    assert c is not None and c.offset == 0x102 and "lcall" in c.text
    assert disasm.call_ending_at(bytes.fromhex("90909090"), 0x104, 16) is None
    sw = disasm.sweep_to(bytes.fromhex("5051f3ab"), 0x100, 0x104, 16)
    assert [i.offset for i in sw] == [0x100, 0x101, 0x102]
    assert disasm.sweep_to(bytes.fromhex("b8341290"), 0x100, 0x101, 16) is None    # lands mid-instruction
