"""Finding LE objects in memory by content. No VM."""

import random
import struct

from box86mcp import le


def _le_file(objs: list[bytes], page=0x1000) -> bytes:
    """A minimal MZ + LE file with the given objects (one or more pages each)."""
    h = 0x80
    pages = []
    table = []
    for o in objs:
        first = len(pages) + 1
        for i in range(0, len(o), page):
            pages.append(o[i:i + page])
        table.append((len(o), 0, 0x2045, first, len(pages) - first + 1, 0))
    obj_tab, page_tab = 0xC4, 0xC4 + 24 * len(objs)
    data_pages = h + page_tab + 4 * len(pages)
    hdr = bytearray(0xC4)
    hdr[0:2] = b"LE"
    struct.pack_into("<I", hdr, 0x14, len(pages))
    struct.pack_into("<II", hdr, 0x18, 1, 0x10)
    struct.pack_into("<II", hdr, 0x28, page, len(pages[-1]))
    struct.pack_into("<III", hdr, 0x40, obj_tab, len(objs), page_tab)
    struct.pack_into("<I", hdr, 0x80, data_pages)
    body = b"".join(struct.pack("<IIIIII", *t) for t in table)
    body += b"".join(bytes([(n >> 16) & 255, (n >> 8) & 255, n & 255, 0]) for n in range(1, len(pages) + 1))
    mz = bytearray(h)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, h)
    return bytes(mz) + bytes(hdr) + body + b"".join(p.ljust(page, b"\0") for p in pages[:-1]) + pages[-1]


def test_read_and_locate_with_fixups(tmp_path):
    rnd = random.Random(1)
    code = bytes(rnd.randrange(256) for _ in range(0x1800))
    code = code[:0x200] + b"Open Watcom C/C++32 Run-Time system." + code[0x224:]
    data = b"\0" * 16 + b"ipstream::readData() const" + bytes(rnd.randrange(256) for _ in range(0x300))
    f = tmp_path / "T.EXE"
    f.write_bytes(_le_file([code, data]))
    x = le.read(f)
    assert [o.data for o in x.objects] == [code, data] and x.entry_eip == 0x10

    ram = bytearray(rnd.randrange(256) for _ in range(0x40000))
    loaded = bytearray(code)
    for i in range(0, len(loaded), 40):          # fixups: 4 bytes changed every 40
        loaded[i:i + 4] = b"\x12\x34\x56\x78"
    ram[0x20000:0x20000 + len(code)] = loaded
    ram[0x1000:0x1000 + 0x200] = code[0x100:0x300]   # a transfer buffer with one piece of it
    ram[0x30000:0x30000 + len(data)] = data
    assert le.locate(x.objects[0], bytes(ram), 0x100000)[0][0] == 0x120000
    assert le.locate(x.objects[1], bytes(ram))[0][0] == 0x30000
    assert le.locate(x.objects[0], bytes(ram[:0x20000])) == []    # only the buffer: not placed
