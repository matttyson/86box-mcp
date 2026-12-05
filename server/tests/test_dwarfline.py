"""Open Watcom DWARF line numbers. No VM.

tests/data/OWD1.MAP and OWD1.SYM: a large-model 16-bit program built with wpp -ml -d1 -ox and
wlink debug dwarf all option map, symfile (source in the docstring of test_owd1_lines)."""

from __future__ import annotations

import struct
from pathlib import Path

from box86mcp import dwarfline as D
from box86mcp import symbols as S

DATA = Path(__file__).parent / "data"


def test_owd1_lines():
    """dbgt.cpp, built as ox_d1.cpp:
     7 int Point::sum() const    9 int s = x;  10 s += y;  11 return s;
    14 void grow(int n)         16 total += n;
    18 int main()               20 Point p(1, 2);  21 grow(p.sum());  22 grow(5);  23 printf(...)
    Optimised: line 12 comes before 11, and 20 and 22 have no code of their own."""
    rows = D.lines_from_file(DATA / "OWD1.SYM")
    assert [(s, o, l) for s, o, _, l in rows] == [
        (0, 0x0, 7), (0, 0x5, 9), (0, 0x7, 12), (0, 0xA, 11), (0, 0xC, 14), (0, 0xD, 16),
        (0, 0x18, 17), (0, 0x1A, 21), (0, 0x26, 23), (0, 0x40, 25)]
    assert {f for *_, f, _ in rows} == {"ox_d1.o"}            # -d1 records the object, not the source


def test_map_picks_up_the_sym_next_to_it():
    m = S.load(DATA / "OWD1.MAP")
    assert m.debug_source == "OWD1.SYM" and len(m.lines) == 10
    t = S.place(m, "OWD1.MAP", 0x1000)
    main = t.resolve("main_")
    assert t.resolve("ox_d1.cpp:21") == main                  # the source name finds the object's lines
    assert t.line_at(main + 3) == "ox_d1.o:21"
    assert t.line_at(t.resolve("grow")) == "ox_d1.o:14" and t.line_at(t.resolve("grow") + 1) == "ox_d1.o:16"


def test_appended_debug_info_and_segments():
    # an "executable" with an ELF debug file appended, and a line program that sets segment 0cd3h
    prog = bytes([0, 3, 4]) + struct.pack("<H", 0xCD3)            # Watcom: set segment
    prog += bytes([0, 3, 2]) + struct.pack("<H", 0x441C)          # set address
    prog += bytes([3]) + b"\xed\x3d" + bytes([1])                 # advance line by 7917 to 7918; copy
    prog += bytes([10 + 4 * 3 + 1 + 1])                           # special: address +3, line +1
    prog += bytes([0, 1, 1])                                      # end of sequence
    hdr = bytes([1, 0, 0xFF, 4, 10]) + bytes([0, 1, 1, 1, 1, 0, 0, 0, 1]) + b"\0" + b"big.o\0\0\0\0" + b"\0"
    unit = struct.pack("<HI", 2, len(hdr)) + hdr + prog
    line = struct.pack("<I", len(unit)) + unit
    shstr = b"\0.debug_line\0.shstrtab\0"
    off_line, off_str = 0x34, 0x34 + len(line)
    shoff = off_str + len(shstr)
    elf = bytearray(b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0, 0, shoff, 0, 0x34, 0, 0, 40, 3, 2))
    elf += line + shstr
    elf += bytes(40) + struct.pack("<IIIIIIIIII", 1, 1, 0, 0, off_line, len(line), 0, 0, 1, 0)
    elf += struct.pack("<IIIIIIIIII", 13, 3, 0, 0, off_str, len(shstr), 0, 0, 1, 0)
    exe = b"MZ" + bytes(100) + bytes(elf) + b"TIS\0" + bytes(8) + struct.pack("<I", len(elf) + 16)
    assert D.debug_elf(exe)[:len(elf)] == bytes(elf)
    rows = D.decode_lines(D.elf_section(D.debug_elf(exe), ".debug_line"))
    assert rows == [(0xCD3, 0x441C, "big.o", 7918), (0xCD3, 0x441F, "big.o", 7919)]
