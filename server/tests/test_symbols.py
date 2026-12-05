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


# Borland C++ 3.1, TLINK /c /m /s /l (excerpts of a real map; the large model, C++)
BORLAND = """
 Start  Stop   Length Name               Class

 00000H 0238CH 0238DH _TEXT              CODE
 0238DH 024C7H 0013BH LARGECP_TEXT       CODE
 024D0H 02855H 00386H _DATA              DATA
 02900H 0297FH 00080H _STACK             STACK


Detailed map of segments

 0000:0000 0295 C=CODE   S=_TEXT          G=(none)  M=c0.ASM     ACBP=28
 0238:000D 013B C=CODE   S=LARGECP_TEXT   G=(none)  M=LARGECP.CPP ACBP=28
 024D:0000 0093 C=DATA   S=_DATA          G=DGROUP  M=c0.ASM     ACBP=68

  Address         Publics by Name

 0238:0033       _main
 024D:0094 idle  Grid::cells
 0000:1000  Abs  __AHINCR

  Address         Publics by Value

 0000:1000  Abs  __AHINCR
 0238:000D idle  Point::sum() const
 0238:0022 idle  Grid::grow(int)
 0238:0033       _main
 0238:00D5       Point::Point(int,int)
 0238:011A       Point::operator !=(const Point far&) const
 024D:0094 idle  Grid::cells

Line numbers for largecp.obj(largecp.cpp) segment LARGECP_TEXT

    10 0238:000D    13 0238:0022    15 0238:0033    17 0238:0039
    19 0238:0063    20 0238:0068    21 0238:0072    22 0238:008A
    23 0238:00B8    24 0238:00CD    25 0238:00D1
     6 0238:00D5
     8 0238:011A
Program entry point at 0000:0000
"""


def test_borland_publics_dgroup_and_lines():
    m = S.parse_map(BORLAND)
    assert m.kind == "borland16" and m.groups["DGROUP"] == (0x24D, 0)
    assert len(m.entries) == 6                      # by name and by value merged; Abs left out
    t = S.place(m, "LARGECP.MAP", 0x1000)
    base = (0x238 + 0x1000) * 16
    assert t.resolve("main") == base + 0x33         # "_main" from the C name
    assert t.resolve("Point::operator!=") == base + 0x11A
    assert t.resolve("Grid::cells") == (0x24D + 0x1000) * 16 + 0x94
    assert t.resolve("LARGECP.CPP:21") == base + 0x72        # case of the file name ignored
    assert t.line_at(base + 0x75) == "largecp.cpp:21"
    assert t.line_at(base + 0xD6) == "largecp.cpp:6"
    assert t.line_at(base + 0x500) is None
    assert t.describe(base + 0x75) == "_main+0x42"


def test_borland_without_detail_takes_dgroup_from_data():
    text = BORLAND.split("Detailed map")[0] + "  Address         Publics by Value\n\n 0238:0033       _main\n"
    m = S.parse_map(text)
    assert m.groups["DGROUP"] == (0x24D, 0) and not m.lines


def test_find_psps_from_memory_blocks():
    mem = bytearray(0x20000)
    def block(para, owner, name):
        mem[para * 16:para * 16 + 3] = b"M" + owner.to_bytes(2, "little")
        mem[para * 16 + 8:para * 16 + 8 + len(name)] = name
        mem[(para + 1) * 16:(para + 1) * 16 + 2] = b"\xcd\x20"
    block(0x0800, 0x0801, b"COMMAND")
    block(0x0900, 0x0801, b"LARGECP")       # an environment block: owned by another PSP
    block(0x1000, 0x1001, b"LARGECP")
    assert S.find_psps(bytes(mem), "largecp") == [0x1001]
    assert S.find_psps(bytes(mem), "OTHER") == []


def test_code_like_sifts_return_addresses():
    t = S.place(S.parse_map(BORLAND), "LARGECP.MAP", 0x1000)
    first = (0x238 + 0x1000) * 16 + 0xD          # Point::sum, the first code symbol
    assert t.code_like(first - 0x100)            # startup code before it, no public name
    assert t.code_like(first + 0x200)
    assert not t.code_like(first - 0x2000)
    assert not t.code_like((0x24D + 0x1000) * 16 + 0x94 + 0xD287)    # far past the last symbol


@pytest.mark.skipif(not disasm.available(), reason="capstone not installed")
def test_stack_depth_through_prologues_and_exits():
    # Open Watcom -ox: push bx; mov bx,ax; mov ds,dx; mov ax,[bx]; add ax,[bx+2]; pop bx; retf
    ox = bytes.fromhex("5389c38eda8b070347025bcb")
    assert [disasm.stack_depth(ox, 0, a, 16) for a in (0, 1, 10, 11)] == [0, 2, 2, 0]
    # -d2: push bx; push bp; mov bp,sp; sub sp,6; mov [bp-6],ax; mov sp,bp; pop bp; pop bx; retf
    d2 = bytes.fromhex("535589e583ec068946fa89ec5d5bcb")
    assert [disasm.stack_depth(d2, 0x100, 0x100 + a, 16) for a in (2, 7, 10, 12, 14)] == [4, 10, 10, 4, 0]
    # an exit in the middle: push bx; test ax,ax; je L; pop bx; ret; L: mov ax,1; pop bx; ret
    mid = bytes.fromhex("5385c074025bc3b801005bc3")
    assert [disasm.stack_depth(mid, 0, a, 16) for a in (5, 7, 10, 11)] == [2, 2, 2, 0]
    # push cs; call near (a far call made near): no net change once it returns
    pc = bytes.fromhex("0ee8000090")
    assert disasm.stack_depth(pc, 0, 4, 16) == 0
    # enter/leave, and 32-bit pushes
    assert disasm.stack_depth(bytes.fromhex("c8080000" "90" "c9c3"), 0, 4, 16) == 10
    assert disasm.stack_depth(bytes.fromhex("c8080000" "90" "c9c3"), 0, 6, 16) == 0
    assert disasm.stack_depth(bytes.fromhex("5653" "90"), 0, 2, 32) == 8
