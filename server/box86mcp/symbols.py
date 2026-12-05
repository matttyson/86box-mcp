"""Symbols from a linker map, placed at the linear addresses a program was loaded at.

Pure functions and a table class, so they can be tested without a VM. Formats:

- Open Watcom wlink maps. 16-bit DOS: "seg:off name", seg a paragraph relative to the load
  segment (linear = (seg + load_segment) * 16 + off). 32-bit (DOS/32A, DOS/4GW, PMODE/W, LE/LX):
  "object:offset name", linear = the object's load address + offset.
- Borland TLINK maps (/m publics, /s detailed segments, /l line numbers), 16-bit DOS: "seg:off
  name" like Open Watcom's, DGROUP from the detailed map or the _DATA segment; line numbers give
  "FILE.CPP:19" both ways.
- Anything else with one "address name" per line, the address linear (nm output, a hand-made
  list): "0x1234 name", "00001234 T name".
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path

_WATCOM_SYM = re.compile(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{4,8})[+*]?\s+(\S.*?)\s*$")
_WATCOM_GROUP = re.compile(r"^(\w+)\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4,8})\s+[0-9a-fA-F]+\s*$")
_BORLAND_SYM = re.compile(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+(Abs|idle)?\s*(\S.*?)\s*$")
_BORLAND_SEG = re.compile(r"^([0-9a-fA-F]{5})H\s+[0-9a-fA-F]{5}H\s+[0-9a-fA-F]{5}H\s+(\S+)\s+(\S+)\s*$")
_BORLAND_DETAIL = re.compile(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+[0-9a-fA-F]{4}\s+C=\S+\s+S=\S+\s+G=(\S+)")
_BORLAND_LINES = re.compile(r"^Line numbers for (\S+?)(?:\((.*)\))?\s+segment\s+(\S+)\s*$")
_BORLAND_LINE = re.compile(r"(\d+)\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})")
# The runtime's absolute constants, not addresses; marked "Abs" in a map, but "idle" overrides it
_BORLAND_ABS = {"__AHINCR", "__AHSHIFT", "__CVTFAK", "__TURBOCRT"}
_PLAIN_SYM = re.compile(r"^(?:0x)?([0-9a-fA-F]+)\s+(?:[A-Za-z]\s+)?(\S.*?)\s*$")


@dataclass
class MapFile:
    """A parsed map, before it is placed in memory."""
    kind: str                                   # "watcom16", "borland16", "watcom32" or "linear"
    entries: list[tuple[int, int, str]]         # (segment or object, offset, name); segment 0 for linear
    groups: dict[str, tuple[int, int]] = field(default_factory=dict)    # DGROUP -> (segment, offset)
    lines: list[tuple[int, int, str]] = field(default_factory=list)     # (segment or object, offset, "FILE.C:12")
    debug_source: str | None = None             # the file the lines came from, when not the map
    modules: dict[str, str] = field(default_factory=dict)   # object stem -> source file name (Watcom)


SEG16 = ("watcom16", "borland16")       # seg:off maps, placed from a load segment


def _parse_borland(lines: list[str]) -> MapFile:
    entries: set[tuple[int, int, str]] = set()
    groups: dict[str, tuple[int, int]] = {}
    data_seg = None
    line_tab: list[tuple[int, int, str]] = []
    section = "segments"
    src = ""
    for line in lines:
        s = line.strip()
        if s.startswith("Detailed map of segments"):
            section = "detail"
            continue
        if "Publics by" in s:
            section = "publics"
            continue
        m = _BORLAND_LINES.match(s)
        if m:
            section, src = "lines", (m[2] or m[1])
            continue
        if s.startswith("Program entry point"):
            section = ""
            continue
        if section == "segments":
            m = _BORLAND_SEG.match(s)
            if m and m[2] == "_DATA" and data_seg is None:
                data_seg = int(m[1], 16) >> 4
        elif section == "detail":
            m = _BORLAND_DETAIL.match(s)
            if m and m[3] != "(none)" and m[3] not in groups:
                groups[m[3]] = (int(m[1], 16), 0)
        elif section == "publics":
            m = _BORLAND_SYM.match(s)
            if m and m[3] != "Abs" and m[4].upper() not in _BORLAND_ABS:
                entries.add((int(m[1], 16), int(m[2], 16), m[4]))
        elif section == "lines":
            for n, seg, off in _BORLAND_LINE.findall(s):
                line_tab.append((int(seg, 16), int(off, 16), f"{src}:{n}"))
    if "DGROUP" not in groups and data_seg is not None:
        groups["DGROUP"] = (data_seg, 0)
    if not entries:
        raise ValueError("no publics in the Borland map (link with /m, or /s)")
    return MapFile("borland16", sorted(entries), groups, line_tab)


def parse_map(text: str) -> MapFile:
    """Parse a linker map; raises ValueError if it has no symbols."""
    lines = text.splitlines()
    if any("Open Watcom Linker" in l or "WATCOM Linker" in l for l in lines[:5]):
        groups: dict[str, tuple[int, int]] = {}
        entries: list[tuple[int, int, str]] = []
        modules: dict[str, str] = {}
        section = ""
        wide = False
        for line in lines:
            s = line.strip()
            if s.startswith("|") and s.endswith("|"):
                section = s.strip("| ").lower()
                continue
            if section == "groups":
                m = _WATCOM_GROUP.match(s)
                if m:
                    groups[m[1]] = (int(m[2], 16), int(m[3], 16))
            elif section == "memory map":
                if s.startswith("Module:"):
                    mm = re.match(r"Module:\s*(.*?)\((.*)\)\s*$", s)
                    if mm and Path(mm[2].replace("\\", "/")).suffix.lower() not in ("", ".o", ".obj"):
                        src = Path(mm[2].replace("\\", "/")).name
                        modules[Path(src).stem.lower()] = src
                m = _WATCOM_SYM.match(s)
                if m:
                    wide |= len(m[2]) > 4
                    entries.append((int(m[1], 16), int(m[2], 16), m[3]))
        if not entries:
            raise ValueError("no symbols in the map's Memory Map section (link with option map)")
        return MapFile("watcom32" if wide else "watcom16", entries, groups, modules=modules)
    if any(l.split() == ["Start", "Stop", "Length", "Name", "Class"] for l in lines[:10]):
        return _parse_borland(lines)
    entries = []
    for line in lines:
        m = _PLAIN_SYM.match(line.strip())
        if m:
            entries.append((0, int(m[1], 16), m[2]))
    if not entries:
        raise ValueError("no symbols found: expected an Open Watcom map, or lines of \"address name\"")
    return MapFile("linear", entries)


def short_name(name: str) -> str:
    """The qualified name in a demangled entry: "void __far TEditor::formatLine( void __far *, ... )"
    -> "TEditor::formatLine"; "TDeskTop __far * __near TProgram::deskTop" -> "TProgram::deskTop"."""
    head = name.split("(", 1)[0].rstrip()
    i = head.find("operator")
    if i >= 0:
        start = head.rfind(" ", 0, i) + 1
        return head[start:].replace(" ", "")
    return head.split()[-1] if head.split() else name


@dataclass
class Symbol:
    linear: int
    name: str           # as the map gives it
    short: str          # qualified name, for display and lookup


class SymbolTable:
    """Symbols at linear addresses: address -> nearest symbol below, name -> address."""

    def __init__(self, symbols: list[Symbol], source: str, placement: str,
                 lines: list[tuple[int, str]] | None = None):
        self.symbols = sorted(symbols, key=lambda s: s.linear)
        self._keys = [s.linear for s in self.symbols]
        self.lines = sorted(lines or [])            # (linear, "FILE.C:12")
        self._line_keys = [a for a, _ in self.lines]
        self.source = source
        self.placement = placement      # how the addresses were worked out, for the summary

    def __len__(self) -> int:
        return len(self.symbols)

    def extend(self, other: "SymbolTable") -> None:
        self.symbols = sorted(self.symbols + other.symbols, key=lambda s: s.linear)
        self._keys = [s.linear for s in self.symbols]
        self.lines = sorted(self.lines + other.lines)
        self._line_keys = [a for a, _ in self.lines]
        self.source += f", {other.source}"
        self.placement += f"; {other.placement}"

    def lookup(self, linear: int, max_distance: int = 0x10000) -> tuple[Symbol, int] | None:
        """The symbol at or below linear, and the distance to it; None if none within max_distance."""
        i = bisect.bisect_right(self._keys, linear) - 1
        if i < 0:
            return None
        s = self.symbols[i]
        d = linear - s.linear
        return (s, d) if d <= max_distance else None

    def code_like(self, linear: int, max_distance: int = 0x4000, slack: int = 0x1000) -> bool:
        """Whether linear could be inside the program's code: at most max_distance after a symbol,
        or in the slack before the first symbol (startup code often has no public name). For
        sifting return addresses out of stack garbage."""
        if not self._keys:
            return False
        return self.lookup(linear, max_distance) is not None or self._keys[0] - slack <= linear < self._keys[0]

    def describe(self, linear: int, max_distance: int = 0x10000) -> str | None:
        """"TEditor::formatLine+0x79", or None."""
        hit = self.lookup(linear, max_distance)
        if hit is None:
            return None
        s, d = hit
        return s.short + (f"+{d:#x}" if d else "")

    def function_bounds(self, linear: int) -> tuple[Symbol, int] | None:
        """The symbol linear is in, and where the next symbol starts (the end of its code)."""
        i = bisect.bisect_right(self._keys, linear) - 1
        if i < 0:
            return None
        start = self._keys[i]
        j = bisect.bisect_right(self._keys, start)
        return self.symbols[i], (self._keys[j] if j < len(self._keys) else start + 0x10000)

    def lines_between(self, start: int, end: int) -> list[int]:
        """The addresses where a source line's code starts, in start..end."""
        lo = bisect.bisect_left(self._line_keys, start)
        hi = bisect.bisect_left(self._line_keys, end)
        return sorted(set(self._line_keys[lo:hi]))

    def line_at(self, linear: int, max_distance: int = 0x400) -> str | None:
        """The source line whose code holds linear ("FILE.CPP:19"), if the map had line numbers.
        None past the end of the function the line is in, or max_distance after the line's start."""
        i = bisect.bisect_right(self._line_keys, linear) - 1
        if i < 0 or linear - self.lines[i][0] > max_distance:
            return None
        hit = self.lookup(linear)
        if hit is not None and hit[0].linear > self.lines[i][0]:
            return None                     # a symbol with no lines of its own comes after the line
        return self.lines[i][1]

    def find_line(self, spec: str) -> list[int]:
        """The addresses of "FILE.CPP:19" (file name case ignored, the path may be left out)."""
        f, _, n = spec.rpartition(":")
        f = f.lower().replace("\\", "/")
        want = f.rsplit("/", 1)[-1]

        def same(lf: str) -> bool:
            lf = lf.lower().replace("\\", "/")
            if lf == f or lf.endswith("/" + f) or lf.rsplit("/", 1)[-1] == want:
                return True
            # an object name (Open Watcom -d1 doesn't record the source): match by stem
            return Path(lf).suffix in (".o", ".obj") and Path(lf).stem == Path(want).stem
        return [a for a, l in self.lines if l.rpartition(":")[2] == n and same(l.rpartition(":")[0])]

    def find(self, name: str) -> list[Symbol]:
        """Symbols whose full or short name is name; failing that, whose short name ends with
        "::name" or whose name contains it (case-sensitive, then not)."""
        exact = [s for s in self.symbols if name in (s.name, s.short)]
        if exact:
            return exact
        tail = [s for s in self.symbols if s.short.endswith("::" + name) or s.short == "_" + name]
        if tail:
            return tail
        part = [s for s in self.symbols if name in s.name]
        if part:
            return part
        low = name.lower()
        return [s for s in self.symbols if low in s.name.lower()]

    def resolve(self, name: str) -> int:
        """The address of one symbol, or of a source line "FILE.C:12"; ValueError if none or
        several match."""
        if re.fullmatch(r".+\.\w+:\d+", name) and self.lines:
            addrs = self.find_line(name)
            if addrs:
                return min(addrs)           # a line split by the optimizer: its first piece
        hits = self.find(name)
        addrs = {s.linear for s in hits}
        if len(addrs) == 1:
            return hits[0].linear
        if not hits:
            raise ValueError(f"no symbol {name!r} in {self.source}")
        shown = "; ".join(f"{s.short} at {s.linear:#x}" for s in hits[:8])
        more = f" (and {len(hits) - 8} more)" if len(hits) > 8 else ""
        raise ValueError(f"{name!r} matches {len(hits)} symbols: {shown}{more}; give more of the name")


def place(m: MapFile, source: str, load_segment: int | None = None,
          bases: dict[int, int] | None = None) -> SymbolTable:
    """Put a parsed map at linear addresses: a load segment for a 16-bit map, object load addresses
    for a 32-bit one; a linear map is used as is."""
    if m.kind in SEG16:
        if load_segment is None:
            raise ValueError("a 16-bit map needs load_segment")
        lin = lambda seg, off: ((seg + load_segment) & 0xFFFF) * 16 + off
        syms = [Symbol(lin(seg, off), name, short_name(name)) for seg, off, name in m.entries]
        lines = [(lin(seg, off), l) for seg, off, l in m.lines]
        return SymbolTable(syms, source, f"load segment {load_segment:04x}", lines)
    if m.kind == "watcom32":
        if not bases:
            raise ValueError("a 32-bit map needs the load address of each object (bases or anchor)")
        missing = sorted({obj for obj, _, _ in m.entries} - set(bases))
        syms = [Symbol((bases[obj] + off) & 0xFFFFFFFF, name, short_name(name))
                for obj, off, name in m.entries if obj in bases]
        lines = [((bases[obj] + off) & 0xFFFFFFFF, l) for obj, off, l in m.lines if obj in bases]
        placement = ", ".join(f"object {o} at {b:#x}" for o, b in sorted(bases.items()))
        if missing:
            placement += f" (objects {', '.join(map(str, missing))} not placed)"
        return SymbolTable(syms, source, placement, lines)
    return SymbolTable([Symbol(off, name, short_name(name)) for _, off, name in m.entries], source, "linear")


def anchor_bases(m: MapFile, name: str, linear: int) -> dict[int, int]:
    """The load address of the object holding a symbol, from the symbol's known linear address.
    Only that object is placed: anchor (or give bases for) each object you need."""
    probe = SymbolTable([Symbol(off, n, short_name(n)) for _, off, n in m.entries], "", "")
    hits = probe.find(name)
    objs = {(obj, off) for obj, off, n in m.entries for h in hits if n == h.name}
    if len(objs) != 1:
        raise ValueError(f"anchor {name!r} matches {len(objs)} symbols in the map; give more of the name")
    obj, off = objs.pop()
    return {obj: linear - off}


def find_psps(mem: bytes, name: str) -> list[int]:
    """The PSP segments of the DOS programs called name (8 chars, no extension, case ignored),
    from conventional memory (mem from linear 0): each is a memory block whose MCB, the paragraph
    before it, names it as its own owner (DOS 4 and later keep the program's name in the MCB), and
    whose PSP starts with INT 20h. Highest last: a program started from another one sits above it."""
    want = name.upper()[:8].encode()
    out = []
    for para in range(0x40, len(mem) // 16 - 1):
        m = para * 16
        if mem[m] in (0x4D, 0x5A) and int.from_bytes(mem[m + 1:m + 3], "little") == para + 1 \
                and mem[m + 16:m + 18] == b"\xcd\x20" \
                and mem[m + 8:m + 16].split(b"\0", 1)[0].upper() == want:
            out.append(para + 1)
    return out


def debug_info_for(map_path: Path) -> Path | None:
    """Open Watcom DWARF next to a map: FOO.SYM (wlink option symfile), else FOO.EXE (or .EXP,
    .COM) with the debug information appended. Any case of the names."""
    from . import dwarfline
    stem = map_path.stem.lower()
    try:
        near = {f.name.lower(): f for f in map_path.parent.iterdir() if f.is_file()}
    except OSError:
        return None
    for ext in (".sym", ".exe", ".exp", ".com"):
        f = near.get(stem + ext)
        if f is not None:
            with open(f, "rb") as fh:
                head = fh.read(4)
                fh.seek(max(0, f.stat().st_size - 16))
                tail = fh.read(16)
            if head == dwarfline.ELF_MAGIC or tail[:3] == dwarfline.TRAILER:
                return f
    return None


def add_debug_lines(m: MapFile, debug_path: str | Path) -> int:
    """Add the line numbers from Open Watcom DWARF (a .sym, or an executable with it appended) to
    a map; returns how many rows. Segments and objects number as in the map."""
    from . import dwarfline
    rows = dwarfline.lines_from_file(debug_path) or []
    def source(f: str) -> str:
        # -d1 records the object, not the source: the map names the source of library modules
        name = Path(f.replace("\\", "/")).name
        if Path(name).suffix.lower() in (".o", ".obj"):
            return m.modules.get(Path(name).stem.lower(), name)
        return name
    m.lines += [(seg, off, f"{source(f)}:{line}") for seg, off, f, line in rows]
    return len(rows)


def load(path: str | Path) -> MapFile:
    """A map; for an Open Watcom map without line numbers, with those of its debug information
    when that is next to it (debug_info_for)."""
    path = Path(path).expanduser()
    m = parse_map(path.read_text(errors="replace"))
    if m.kind in ("watcom16", "watcom32") and not m.lines:
        dbg = debug_info_for(path)
        if dbg is not None:
            add_debug_lines(m, dbg)
            m.debug_source = dbg.name
    return m
