"""Serial protocol decoders: the Open Watcom trap link ("owtrap") and text lines, without a VM."""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

import pytest

from box86mcp import decoders
from box86mcp.decoders import owtrap as O
from box86mcp.serialtrace import SerialTrace

DATA = Path(__file__).parent / "data"


def decoded(trace: SerialTrace) -> list[str]:
    """The decoded records, without the time columns."""
    return [l.split(" = ", 1)[1].strip() if " = " in l else l.strip()
            for l in trace.read(last=0, view="decoded") if not l.lstrip().startswith("...")]


def test_registry():
    assert {"owtrap", "text"} <= set(decoders.names())
    with pytest.raises(ValueError, match="no decoder 'nope'"):
        decoders.get("nope")


def test_crc_matches_captured_blocks():
    # From a real wd <-> serserv session.
    raw = bytes.fromhex("02 41 1c 0b 00 83 06 00 94 ba 1e 00 00 eb 21 50 00 00 00 03")
    assert O.block(0x683, raw[8:-1]) == raw


def test_session_byte_by_byte():
    """A connect, a request with a reply, a no-reply request and a supplementary service, fed one
    byte at a time (blocks arrive in pieces): each is decoded once, when complete."""
    t = SerialTrace("COM1>", "<COM1", ring=0, decode="owtrap")
    wire = [  # (side, ms, bytes): rx = the debugger on the host, tx = serserv in the guest
        ("rx", 0, O.block(0, bytes([0, 18, 0, 0]))),
        ("tx", 10, b"\x06" + O.block(0, struct.pack("<H", 1024) + b"\0")),
        ("rx", 20, b"\x06" + O.block(1, bytes([9]) + struct.pack("<IHH", 0x1F85, 0x21EB, 8))),
        ("tx", 31, b"\x06" + O.block(1, bytes(range(8)))),
        ("rx", 40, b"\x06" + O.block(2, bytes([0x80 | 20]) + struct.pack("<IHI", 0x1EBA, 0x21EB, 0x50))),
        ("tx", 45, b"\x06"),
        ("rx", 50, O.block(3, bytes([4]) + b"Files\0")),
        ("tx", 61, b"\x06" + O.block(2, struct.pack("<II", 0, 1))),
        ("rx", 70, b"\x06" + O.block(4, bytes([5]) + struct.pack("<IB", 1, 1) + b"\x00TVSD.EXE\0")),
        ("tx", 82, b"\x06" + O.block(3, struct.pack("<Q", 5))),
        ("rx", 90, b"\x06" + O.block(5, bytes([14]))),
        ("tx", 99, b"\x06" + O.block(4, struct.pack("<IHIHH", 0x5A26, 0x4A78, 0x1EEA, 0x21EB, 0x41))),
    ]
    for side, ms, data in wire:
        for b in data:
            (t.tx if side == "tx" else t.rx)(ms, bytes([b]))
    assert decoded(t) == [
        "CONNECT version 18.0",
        "-> CONNECT: max message 1024 bytes  (10 ms)",
        "READ_MEM 21eb:1f85 len 8",
        "-> READ_MEM: 8 bytes 00 01 02 03 04 05 06 07  (11 ms)",
        "CLEAR_BREAK 21eb:1eba restore 00000050 (no reply)",
        "GET_SUPPLEMENTARY_SERVICE 'Files'",
        "-> GET_SUPPLEMENTARY_SERVICE: id 0x1  (11 ms)",
        "PERFORM_SUPPLEMENTARY_SERVICE Files.OPEN ['TVSD.EXE']",
        "-> PERFORM_SUPPLEMENTARY_SERVICE: 05 00 00 00 00 00 00 00  |........|  (12 ms)",
        "PROG_STEP",
        "-> PROG_STEP: stopped at 21eb:1eea, sp 4a78:5a26, CONFIG|TRACE  (9 ms)",
    ]
    # The ACKs that answer good blocks aren't shown; the last block hasn't been ACKed: nothing pending.
    assert not any("block arriving" in l for l in t.read(last=0))


def test_link_trouble():
    """CRC error, NAK of an intact block (the receiver lost it), resend, a block cut off, noise,
    and the speed sync."""
    t = SerialTrace("COM1>", "<COM1", ring=0, decode="owtrap")
    t.rx(0, b"\x01")                                  # HI
    t.tx(1, b"\xff")                                  # LOK
    t.rx(2, b"\x06" + O.block(0, bytes([0])))         # ACK, speed limit 115200
    t.tx(3, b"\x06" + O.block(0, bytes([4])))         # ACK, speed limit 9600
    t.rx(4, b"\x06" + bytes(n * 11 & 0xFF for n in range(256)))
    t.rx(5, O.block(1, bytes([0, 18, 0, 0])))
    bad = bytearray(O.block(1, b"\x00\x04\x00\x00"))
    bad[9] ^= 0xFF
    t.tx(6, b"\x06" + bytes(bad))                     # CRC error
    t.rx(7, b"\x15")                                  # NAK (it was garbled on the line)
    t.tx(8, O.block(1, b"\x00\x04\x00\x00"))          # resent, good: the reply
    t.rx(9, b"\x15")                                  # NAKed although intact
    t.tx(10, O.block(1, b"\x00\x04\x00\x00"))
    t.rx(11, b"\x06\x30\x31")                         # ACK, then noise
    t.tx(12, O.block(2, b"\x01\x02\x03")[:6])         # a block that never finishes...
    t.rx(13, b"\x1d")                                 # ...the other side asks again (RLR)
    got = decoded(t)
    assert got == [
        "HI", "LOK", "ACK", "speed limit: 115200 baud", "speed limit: 9600 baud",
        "sync string, 256 of 256 bytes",
        "CONNECT version 18.0",
        "block #1 CRC error, 4 bytes",
        "NAK",
        "-> CONNECT: max message 1024 bytes  (3 ms)",
        "NAK of block #1, which crossed the line intact: the receiver lost or garbled it on its own side",
        "block #1 resent (after a NAK)",
        "noise: 30 31",
        "block abandoned after 6 bytes",
        "RLR (request last response)",
    ], got


def test_fold_and_pending():
    t = SerialTrace("COM1>", "<COM1", ring=0, decode="owtrap")
    t.rx(0, O.block(0, bytes([0, 18, 0, 0])))
    reply = O.block(0, b"\x00\x04\x00\x00")
    t.tx(1, reply)
    for i in range(50):                               # wd NAKs the reply over and over
        t.rx(2 + 2 * i, b"\x15")
        t.tx(3 + 2 * i, reply)
    t.rx(200, b"\x06" + O.block(1, bytes([9]) + bytes(8)))
    t.tx(201, O.block(1, bytes(16))[:10])
    lines = t.read(last=0)
    assert sum("NAK of block #0" in l for l in lines) == 1
    assert any("the 2 lines above repeated 49 more times, to 101 ms" in l for l in lines), lines
    assert lines[-2].endswith("= block arriving: 10 of 25 bytes")
    assert lines[-1].endswith("= (waiting for the reply to READ_MEM, asked at 200 ms)")
    # raw and both views: the hex is there, unfolded
    assert len(t.read(last=0, view="raw")) > 100
    assert any(" = " in l for l in t.read(last=0, view="both"))


def test_decoded_ring_outlasts_raw():
    t = SerialTrace("COM1>", "<COM1", ring=50, decode="owtrap")
    t.rx(0, O.block(0, bytes([0, 18, 0, 0])))
    for i in range(1, 40):
        blk = O.block(i, bytes([6]))                  # GET_SYS_CONFIG, a byte at a time: 10 raw events
        for j, b in enumerate(blk):
            t.rx(i * 100 + j, bytes([b]))
    assert t.dropped > 300 and t.decoded_dropped == 0
    assert decoded(t)[0] == "CONNECT version 18.0"


def test_captured_sessions():
    """Real wd <-> serserv traffic from 86Box (a TVSD.EXE session): the connect, and stepping."""
    out = decoders.decode_log(str(DATA / "owtrap-connect-step.log"), "owtrap")
    text = "\n".join(out)
    for want in ("sync string, 256 of 256 bytes", "CONNECT version 18.0", "max message 1024 bytes",
                 "cpu 386, fpu 0, DOS 6.22", "GET_SUPPLEMENTARY_SERVICE 'Files'", "PROG_LOAD ['TVSD.EXE'] true argv",
                 "PROG_STEP: stopped at 21eb:1eea, sp 4a78:5a26, CONFIG|TRACE", "SET_BREAK 21eb:1eba"):
        assert want in text, want
    assert not any(w in text for w in ("noise", "nothing", "CRC", "request 0x"))
    # Started mid-session: the first reply's request is before the log, then the NAK loop of the
    # BlockBuff overflow bug (fixed in OW commit 7844ca13cc): wd lost an intact reply.
    out = decoders.decode_log(str(DATA / "owtrap-nak-loop.log"), "owtrap")
    text = "\n".join(out)
    assert "<COM1 = GET_SYS_CONFIG" in text
    assert "NAK of block #317, which crossed the line intact" in text
    assert "the 2 lines above repeated 4 more times" in text


def test_cli():
    r = subprocess.run([sys.executable, "-m", "box86mcp.decoders", "owtrap", str(DATA / "owtrap-nak-loop.log")],
                       capture_output=True, text=True, cwd=Path(__file__).parents[1])
    assert r.returncode == 0 and "MACHINE_DATA" in r.stdout


def test_text_decoder():
    t = SerialTrace("COM1>", "<COM1", ring=0, decode="text")
    t.tx(0, b"C:\\>dir\r")
    t.tx(1, b"\n Volume in drive C\r\n\x1b[2J\tx")
    t.rx(2, b"AT\r")
    assert decoded(t) == ["C:\\>dir", "Volume in drive C", "AT"]
    lines = t.read(last=0)
    assert lines[-1].endswith("= \\e[2J\\tx  (no line end yet)")


def test_decoder_failure_is_contained():
    class Broken(decoders.Decoder):
        name = "broken"

        def feed(self, side, ms, data):
            raise RuntimeError("boom")

    t = SerialTrace("COM1>", "<COM1", ring=0)
    t.decoder = Broken()
    t.tx(0, b"x")
    t.tx(1, b"y")
    assert t.decoder is None
    assert "decoder broken failed: RuntimeError('boom'); turned off" in t.read(last=0, view="both")[1]
    assert len(t.read(last=0, view="raw")) == 2
