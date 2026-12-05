"""Linear Executable (LE) files, as Open Watcom links them for DOS/32A, PMODE/W, DOS4GW and other
32-bit DOS extenders, and finding where an extender loaded each object.

An LE file is an MZ stub (the extender itself, when bound) followed by the LE header; each object
(code, data, stack) is a run of pages in the file. The extender reads the pages into memory and
applies fixups, which change a few bytes in every page; nothing in memory says where the objects
went. So they're found by content: an object is where memory matches its file pages, allowing
for the bytes the fixups changed.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass
class LEObject:
    number: int          # 1-based, as the map's "0001:" numbers it
    vsize: int           # size in memory
    flags: int
    data: bytes          # its pages from the file (may be shorter than vsize: the rest is zero)

    @property
    def code(self) -> bool:
        return bool(self.flags & 0x4)


@dataclass
class LEFile:
    objects: list[LEObject]
    entry_object: int
    entry_eip: int


def read(path: str | Path) -> LEFile:
    d = Path(path).expanduser().read_bytes()
    if d[:2] != b"MZ":
        raise ValueError(f"{path}: not an MZ executable")
    off = int.from_bytes(d[0x3C:0x40], "little")
    if d[off:off + 2] != b"LE":
        raise ValueError(f"{path}: no LE header (at {off:#x}); compressed (DOS/32A LC) or another format")
    h = off
    page_size, last_page = struct.unpack_from("<II", d, h + 0x28)
    entry_obj, entry_eip = struct.unpack_from("<II", d, h + 0x18)
    obj_tab, n_obj, page_tab = struct.unpack_from("<III", d, h + 0x40)
    n_pages, = struct.unpack_from("<I", d, h + 0x14)
    data_pages, = struct.unpack_from("<I", d, h + 0x80)
    objects = []
    for i in range(n_obj):
        vsize, _base, flags, first, count, _ = struct.unpack_from("<IIIIII", d, h + obj_tab + 24 * i)
        parts = []
        for p in range(first, first + count):
            e = d[h + page_tab + 4 * (p - 1):h + page_tab + 4 * p]
            num = (e[0] << 16) | (e[1] << 8) | e[2]          # LE: a big-endian 24-bit page number
            ptype = e[3]
            size = last_page if p == n_pages else page_size
            if ptype == 0 and num:                           # a page with data in the file
                start = data_pages + (num - 1) * page_size
                parts.append(d[start:start + size].ljust(size, b"\0") if p != n_pages else d[start:start + size])
            else:                                            # zero-filled or invalid: nothing to match
                parts.append(b"\0" * size)
        objects.append(LEObject(i + 1, vsize, flags, b"".join(parts)[:max(vsize, 0)] or b""))
    return LEFile(objects, entry_obj, entry_eip)


def signatures(data: bytes, n: int = 3, size: int = 24) -> list[tuple[int, bytes]]:
    """Up to n short runs of the object to search for: the longest printable strings (fixups don't
    land in text), else stretches of varied bytes. (offset in the object, bytes)."""
    runs = sorted(((m.start(), m.group()) for m in re.finditer(rb"[\x20-\x7e]{12,}", data)),
                  key=lambda r: -len(r[1]))
    out = [(o + max(0, (len(b) - size) // 2), b[max(0, (len(b) - size) // 2):][:size]) for o, b in runs[:n]]
    if len(out) < n:
        for o in range(0, max(0, len(data) - size), max(size, len(data) // 8 or 1)):
            chunk = data[o:o + size]
            if len(set(chunk)) >= size // 2:
                out.append((o, chunk))
            if len(out) >= n:
                break
    return out


def match_score(data: bytes, mem: bytes, stride: int = 13) -> float:
    """The fraction of sampled bytes of data that mem has at the same offsets (non-zero samples,
    so blank memory doesn't count as a match). 1.0 is exact; fixups take a few percent off."""
    total = same = 0
    for i in range(0, min(len(data), len(mem)), stride):
        if data[i]:
            total += 1
            same += data[i] == mem[i]
    return same / total if total else 0.0


def locate(obj: LEObject, ram: bytes, ram_start: int = 0, threshold: float = 0.8) -> list[tuple[int, float]]:
    """Where obj could be loaded in ram (which starts at linear ram_start): (base, score), best first,
    only bases where the whole object matches to threshold. The extender's transfer buffer holds one
    piece of the file at a time, so it doesn't pass for a whole object."""
    found: dict[int, float] = {}
    for off, sig in signatures(obj.data):
        i = ram.find(sig)
        tries = 0
        while i >= 0 and tries < 64:
            base = i - off
            if base >= 0 and base not in found:
                found[base] = match_score(obj.data, ram[base:base + len(obj.data)])
            i = ram.find(sig, i + 1)
            tries += 1
    return sorted(((b + ram_start, s) for b, s in found.items() if s >= threshold), key=lambda x: -x[1])
