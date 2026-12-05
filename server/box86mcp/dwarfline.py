"""Line numbers from Open Watcom's DWARF debug information (16-bit and 32-bit).

Open Watcom puts its DWARF in an ELF file: wlink's `option symfile=X.sym` writes it next to the
executable, and without symfile it's appended to the executable, followed by a 16-byte trailer
that starts with "TIS" and ends with the ELF file's length. Compile with -d1 (line numbers only;
the code is the same as without debug information) or -d2 (also variables; less optimised code).

Only .debug_line is read: the DWARF 2 line-number program, a small state machine (DWARF 2
specification, section 6.2). For 16-bit code, Watcom uses extended opcode 4 to set the segment
of the addresses that follow, a segment relative to the load segment, as in its map.

Why not pyelftools (tried with 0.33, 2026-12-05): it can't read Watcom's 16-bit DWARF.
  - It asserts that the address size is 4 or 8; 16-bit units have 2.
  - It takes extended opcode 4 as DWARF 4's DW_LNE_set_discriminator, with a ULEB128 operand,
    where Watcom's is a 2-byte segment: the rest of the program is decoded out of step, giving
    wrong lines.
  - It fails on Watcom's .debug_abbrev, which isn't zero-terminated.
Each can be patched, but only by replacing pyelftools internals, so a decoder of our own for the
one section we need is the sturdier choice. readelf has the same abbreviation complaint, and calls
opcode 4 "set Discriminator"; its raw line dump is still right, and is what this was checked against.
"""

from __future__ import annotations

import struct
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
TRAILER = b"TIS"


def debug_elf(data: bytes) -> bytes | None:
    """The ELF debug file in data: data itself (a .sym), or the one appended to an executable."""
    if data[:4] == ELF_MAGIC:
        return data
    if len(data) >= 16 and data[-16:-13] == TRAILER:
        n = int.from_bytes(data[-4:], "little")
        if 16 < n <= len(data) and data[-n:-n + 4] == ELF_MAGIC:
            return data[-n:]
    return None


def elf_section(elf: bytes, name: str) -> bytes | None:
    """A section's bytes from a 32-bit little-endian ELF file (what Watcom writes)."""
    if elf[:4] != ELF_MAGIC or elf[4] != 1 or elf[5] != 1:
        raise ValueError("not a 32-bit little-endian ELF file")
    shoff, = struct.unpack_from("<I", elf, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x2E)
    sections = [struct.unpack_from("<IIIIII", elf, shoff + i * shentsize) for i in range(shnum)]
    # (name, type, flags, addr, offset, size)
    strtab = sections[shstrndx]
    names = elf[strtab[4]:strtab[4] + strtab[5]]
    for sh in sections:
        end = names.find(b"\0", sh[0])
        if names[sh[0]:end].decode("latin-1") == name:
            return elf[sh[4]:sh[4] + sh[5]]
    return None


def _uleb(b: bytes, i: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << shift
        shift += 7
        if c < 0x80:
            return v, i


def _sleb(b: bytes, i: int) -> tuple[int, int]:
    v = shift = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << shift
        shift += 7
        if c < 0x80:
            if c & 0x40:
                v -= 1 << shift
            return v, i


def _cstr(b: bytes, i: int) -> tuple[str, int]:
    end = b.index(b"\0", i)
    return b[i:end].decode("latin-1"), end + 1


def decode_lines(sec: bytes) -> list[tuple[int, int, str, int]]:
    """Every row of every line program in a .debug_line section: (segment, offset, file, line).
    The segment is 0 unless the program sets one (Watcom 16-bit); end-of-sequence rows, which
    mark the address after the last instruction, are left out."""
    rows: list[tuple[int, int, str, int]] = []
    pos = 0
    while pos + 4 <= len(sec):
        unit_len, = struct.unpack_from("<I", sec, pos)
        if unit_len == 0xFFFFFFFF:
            raise ValueError("64-bit DWARF isn't supported")
        end = pos + 4 + unit_len
        version, header_len = struct.unpack_from("<HI", sec, pos + 4)
        if version > 3:
            raise ValueError(f"line program version {version}: only DWARF 2 and 3 are read")
        i = pos + 10
        prog = i + header_len
        min_inst, default_stmt, line_base, line_range, opcode_base = struct.unpack_from("<BBbBB", sec, i)
        i += 5
        std_lens = list(sec[i:i + opcode_base - 1])
        i += opcode_base - 1
        dirs = [""]
        while sec[i]:
            d, i = _cstr(sec, i)
            dirs.append(d)
        i += 1
        files = [""]
        while sec[i]:
            f, i = _cstr(sec, i)
            d, i = _uleb(sec, i)
            _, i = _uleb(sec, i)        # modification time
            _, i = _uleb(sec, i)        # length
            files.append(f if not dirs[d] or f.startswith(("/", "\\")) or f[1:2] == ":" else dirs[d] + "/" + f)
        i = prog

        def reset():
            return {"addr": 0, "seg": 0, "file": 1, "line": 1}
        st = reset()

        def emit():
            name = files[st["file"]] if st["file"] < len(files) else f"file{st['file']}"
            rows.append((st["seg"], st["addr"], name, st["line"]))

        while i < end:
            op = sec[i]
            i += 1
            if op >= opcode_base:                       # special opcode
                adj = op - opcode_base
                st["addr"] += (adj // line_range) * min_inst
                st["line"] += line_base + adj % line_range
                emit()
            elif op == 0:                               # extended opcode
                n, i = _uleb(sec, i)
                sub, arg = sec[i], sec[i + 1:i + n]
                i += n
                if sub == 1:                            # DW_LNE_end_sequence
                    st = reset()
                elif sub == 2:                          # DW_LNE_set_address
                    st["addr"] = int.from_bytes(arg, "little")
                elif sub == 3:                          # DW_LNE_define_file
                    f, _ = _cstr(arg, 0)
                    files.append(f)
                elif sub == 4:                          # Watcom: set segment (DWARF 4 reused 4)
                    st["seg"] = int.from_bytes(arg, "little")
            elif op == 1:                               # DW_LNS_copy
                emit()
            elif op == 2:                               # DW_LNS_advance_pc
                v, i = _uleb(sec, i)
                st["addr"] += v * min_inst
            elif op == 3:                               # DW_LNS_advance_line
                v, i = _sleb(sec, i)
                st["line"] += v
            elif op == 4:                               # DW_LNS_set_file
                st["file"], i = _uleb(sec, i)
            elif op == 8:                               # DW_LNS_const_add_pc
                st["addr"] += ((255 - opcode_base) // line_range) * min_inst
            elif op == 9:                               # DW_LNS_fixed_advance_pc
                st["addr"] += struct.unpack_from("<H", sec, i)[0]
                i += 2
            else:                                       # set_column, negate_stmt, basic_block, others
                for _ in range(std_lens[op - 1]):
                    _, i = _uleb(sec, i)
        pos = end
    return rows


def lines_from_file(path: str | Path) -> list[tuple[int, int, str, int]] | None:
    """The line rows from a .sym file or an executable with DWARF appended; None if it has none."""
    elf = debug_elf(Path(path).expanduser().read_bytes())
    if elf is None:
        return None
    sec = elf_section(elf, ".debug_line")
    return decode_lines(sec) if sec else None
