"""Open Watcom remote debugging over a serial line (wd -tr=ser <-> serserv), as in
bld/trap/ser/c/serlink.c and bld/dig/h/trp*.h.

Link layer: a block is STX crc(2) len(2) blk#(2) err(1) data(len) ETX, little-endian, answered
by ACK (06) or NAK (15); RLR (1D) asks for the last answer again. blk# counts each side's own
blocks; err is how many errors the sender had sending its previous block. The CRC (poly 1021)
covers blk#, err and the data, then two FF bytes. One block carries one trap message.
Before blocks, the two sides find a common speed: HI (01) at each baud, SYNC_BYTE (08), a
256-byte sync string (0, 11, 22, ...), SYNC_END (04), TAK (AA), LOK (FF) and ACK.

Trap layer: the debugger's message starts with a request code (bit 7 set: it wants no reply);
the server's next block is the reply. Supplementary services (Files, Environment, Threads...)
are looked up by name (GET_SUPPLEMENTARY_SERVICE gives an id), then called through
PERFORM_SUPPLEMENTARY_SERVICE with the id and a request code of their own.

Which side is the debugger: learnt from the CONNECT request. Until one is seen (a trace started
mid-session), the host side of a serial_attach peer ("rx", end B of a link) is assumed.
"""

from __future__ import annotations

import struct

from . import Decoder

STX, ETX, ACK, NAK, RLR = 0x02, 0x03, 0x06, 0x15, 0x1D
CONTROL = {0x01: "HI", 0x04: "SYNC_END", 0x08: "SYNC_BYTE", 0xAA: "TAK", 0xFF: "LOK",
           ACK: "ACK", NAK: "NAK", RLR: "RLR (request last response)"}
SYNC_LEN, SYNC_INC = 256, 11
MAX_BLOCK = 0xFFFF
BAUDS = ["115200", "57600", "38400", "19200", "9600", "4800", "2400", "1200", "pre-set (modem)"]

REQUESTS = ["CONNECT", "DISCONNECT", "SUSPEND", "RESUME", "GET_SUPPLEMENTARY_SERVICE",
            "PERFORM_SUPPLEMENTARY_SERVICE", "GET_SYS_CONFIG", "MAP_ADDR", "CHECKSUM_MEM", "READ_MEM",
            "WRITE_MEM", "READ_IO", "WRITE_IO", "PROG_GO", "PROG_STEP", "PROG_LOAD", "PROG_KILL",
            "SET_WATCH", "CLEAR_WATCH", "SET_BREAK", "CLEAR_BREAK", "GET_NEXT_ALIAS", "SET_USER_SCREEN",
            "SET_DEBUG_SCREEN", "READ_USER_KEYBOARD", "GET_LIB_NAME", "GET_ERR_TEXT", "GET_MESSAGE_TEXT",
            "REDIRECT_STDIN", "REDIRECT_STDOUT", "SPLIT_CMD", "READ_REGS", "WRITE_REGS", "MACHINE_DATA"]
NO_REPLY_BIT = 0x80

SERVICES = {
    "Files": ["GET_CONFIG", "OPEN", "SEEK", "READ", "WRITE", "WRITE_CONSOLE", "CLOSE", "ERASE",
              "STRING_TO_FULLPATH", "RUN_CMD"],
    "Environment": ["GET_VAR", "SET_VAR"],
    "Capabilities": ["GET_EXACT_BP", "SET_EXACT_BP"],
    "Threads": ["GET_NEXT", "SET", "FREEZE", "THAW", "GET_EXTRA"],
    "Rfx": ["RENAME", "MKDIR", "RMDIR", "SETDRIVE", "GETDRIVE", "SETCWD", "GETCWD", "SETDATETIME",
            "GETDATETIME", "GETFREESPACE", "SETFILEATTR", "GETFILEATTR", "NAMETOCANONICAL", "FINDFIRST",
            "FINDNEXT", "FINDCLOSE"],
    "Overlays": ["STATE_SIZE", "GET_DATA", "READ_STATE", "WRITE_STATE", "TRANS_VECT_ADDR",
                 "TRANS_RET_ADDR", "GET_REMAP_ENTRY"],
    "Asynch": ["GO", "STEP", "POLL", "STOP", "ADD_BREAK", "REMOVE_BREAK"],
    "RunThread": ["INFO", "GET_NEXT", "GET_RUNTIME", "POLL", "SET", "GET_NAME", "STOP", "SIGNAL_STOP"],
}

CONDITIONS = ["CONFIG", "SECTIONS", "LIBRARIES", "ALIASING", "THREAD", "THREAD_EXTRA", "TRACE", "BREAK",
              "WATCH", "USER", "TERMINATE", "EXCEPTION", "MESSAGE", "STOP", "RUNNING"]
CPUS = {0: "8086", 1: "186", 2: "286", 3: "386", 4: "486", 5: "Pentium", 6: "P6"}
OSES = {0: "unknown", 1: "DOS", 2: "OS/2", 3: "386 extender", 4: "QNX", 5: "NetWare", 6: "Win16",
        7: "Windows", 8: "NT", 9: "AutoCAD", 10: "Linux"}


def crc16(blk_err: bytes, data: bytes) -> int:
    """serlink.c CRC(): bits fed LSB first into a left-shifting register, poly 1021."""
    crc = 0
    for byte in bytes(blk_err) + bytes(data) + b"\xff\xff":
        for _ in range(8):
            high = crc & 0x8000
            crc = ((crc << 1) | (byte & 1)) & 0xFFFF
            if high:
                crc ^= 0x1021
            byte >>= 1
    return crc


def block(blkno: int, data: bytes, err: int = 0) -> bytes:
    """A link block as BlockSend builds it (for tests)."""
    extra = bytes([blkno & 0xFF, blkno >> 8 & 0xFF, err])
    return bytes([STX]) + struct.pack("<HH", crc16(extra, data), len(data)) + extra + bytes(data) + bytes([ETX])


def _hex(data: bytes, limit: int = 16) -> str:
    s = data[:limit].hex(" ")
    return s + (f" ... ({len(data)} bytes)" if len(data) > limit else "")


def _addr(data: bytes, at: int = 0) -> str:
    """An addr48_ptr: 32-bit offset, then 16-bit segment."""
    if len(data) < at + 6:
        return "?"
    off, seg = struct.unpack_from("<IH", data, at)
    return f"{seg:04x}:{off:04x}" if off < 0x10000 else f"{seg:04x}:{off:08x}"


def _cstrings(data: bytes) -> list[str]:
    parts = bytes(data).split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    return [p.decode("latin-1") for p in parts]


def _u(fmt: str, data: bytes, at: int = 0):
    try:
        return struct.unpack_from(fmt, data, at)
    except struct.error:
        return None


def _err(e: int) -> str:
    return "ok" if e == 0 else f"error {e:#x}"


def _conditions(c: int) -> str:
    names = [n for i, n in enumerate(CONDITIONS) if c >> i & 1]
    return "|".join(names) or "none"


class _Side:
    def __init__(self):
        self.buf = bytearray()
        self.ms: list[int] = []          # emulated ms each buffered byte arrived
        self.last_good: int | None = None
        self.owes_ack = False            # the other side sent a block this side hasn't answered yet
        self.naked = False               # this side's last block was NAKed


class OwTrapDecoder(Decoder):
    name = "owtrap"
    description = ("Open Watcom remote debugger serial link (wd -tr=ser / serserv): blocks, ACK/NAK, "
                   "speed sync, and trap requests with their replies")

    def __init__(self):
        self.sides = {"tx": _Side(), "rx": _Side()}
        self.client = "rx"               # the debugger's side: learnt from CONNECT
        self.client_known = False
        self.connected = False
        self.speed_blocks = 0            # 1-byte speed-limit blocks expected (after LOK, before CONNECT)
        self.seen_request = False
        self.waiting: tuple | None = None   # (ms, name, request data) of the request awaiting a reply
        self.services: dict[int, str] = {}
        self.asking_service: str | None = None

    # ---- byte stream -> link events -------------------------------------------------------

    def feed(self, side: str, ms: int, data: bytes) -> list[tuple[int, str, str]]:
        s = self.sides[side]
        s.buf += data
        s.ms += [ms] * len(data)
        out: list[tuple[int, str, str]] = []
        other = self.sides["rx" if side == "tx" else "tx"]
        # The other side gave up on a block it was sending (we answer it): drop the fragment.
        if any(b in (NAK, RLR) for b in data) and other.buf[:1] == bytes([STX]):
            out.append((other.ms[0], self._other(side), f"block abandoned after {len(other.buf)} bytes"))
            self._take(other, len(other.buf))
        self._parse(side, s, out)
        return out

    @staticmethod
    def _other(side: str) -> str:
        return "rx" if side == "tx" else "tx"

    @staticmethod
    def _take(s: _Side, n: int) -> tuple[bytes, int]:
        data, ms = bytes(s.buf[:n]), s.ms[0]
        del s.buf[:n]
        del s.ms[:n]
        return data, ms

    def _parse(self, side: str, s: _Side, out: list) -> None:
        while s.buf:
            b = s.buf[0]
            if b == STX:
                if len(s.buf) < 8:
                    return
                length = s.buf[3] | s.buf[4] << 8
                need = 9 + length
                if length <= MAX_BLOCK and len(s.buf) < need:
                    return                           # the rest is still on its way
                if length <= MAX_BLOCK and s.buf[need - 1] == ETX:
                    raw, ms = self._take(s, need)
                    self._block(side, ms, raw, out)
                    continue
            if b == 0 and len(s.buf) >= 2 and s.buf[1] == SYNC_INC or b == 0 and len(s.buf) == 1:
                n = 0
                while n < min(len(s.buf), SYNC_LEN) and s.buf[n] == n * SYNC_INC & 0xFF:
                    n += 1
                if n == len(s.buf) and n < SYNC_LEN:
                    return                           # a sync string, still arriving
                if n >= 2:
                    _, ms = self._take(s, n)
                    out.append((ms, side, f"sync string, {n} of {SYNC_LEN} bytes"
                                + ("" if n == SYNC_LEN else " (broken off)")))
                    continue
            if b in CONTROL:
                n = 1
                while n < len(s.buf) and s.buf[n] == b:
                    n += 1
                _, ms = self._take(s, n)
                if b == ACK and s.owes_ack:
                    s.owes_ack = False                # the usual answer to a good block: not shown
                    if n == 1:
                        continue
                    n -= 1
                text = CONTROL[b] + (f" x{n}" if n > 1 else "")
                if b == 0xFF and not self.connected:
                    self.speed_blocks = 2             # RemoteConnect: each side's speed limit comes next
                if b == NAK:
                    sender = self.sides[self._other(side)]
                    sender.naked = True
                    if s.owes_ack:
                        text += (f" of block #{sender.last_good}, which crossed the line intact: the receiver "
                                 "lost or garbled it on its own side")
                out.append((ms, side, text))
                if b in (NAK, RLR):
                    s.owes_ack = False
                continue
            n = 1
            while n < len(s.buf) and s.buf[n] not in CONTROL and s.buf[n] not in (STX, 0):
                n += 1
            raw, ms = self._take(s, n)
            out.append((ms, side, f"noise: {_hex(raw)}"))

    def _block(self, side: str, ms: int, raw: bytes, out: list) -> None:
        crc, length = struct.unpack_from("<HH", raw, 1)
        blkno, err = raw[5] | raw[6] << 8, raw[7]
        data = raw[8:8 + length]
        s, other = self.sides[side], self.sides[self._other(side)]
        note = f" (sender had {err} error{'s' if err != 1 else ''} on its last block)" if err else ""
        if crc16(raw[5:8], data) != crc:
            out.append((ms, side, f"block #{blkno} CRC error, {length} bytes{note}"))
            return
        other.owes_ack = True
        if s.last_good == blkno:
            why = "after a NAK" if s.naked else "no ACK reached the sender"
            s.naked = False
            out.append((ms, side, f"block #{blkno} resent ({why}){note}"))
            return
        s.naked = False
        s.last_good = blkno
        if note:
            out.append((ms, side, "link:" + note))
        for text, who in self._message(side, ms, data):
            out.append((ms, who, text))

    # ---- trap messages -------------------------------------------------------------------

    def _message(self, side: str, ms: int, data: bytes) -> list[tuple[str, str]]:
        if self.speed_blocks and len(data) == 1:
            self.speed_blocks -= 1
            i = data[0]
            return [(f"speed limit: {BAUDS[i] if i < len(BAUDS) else i} baud", side)]
        code = data[0] & 0x7F if data else None
        is_connect = code == 0 and len(data) == 4 and not data[0] & NO_REPLY_BIT
        if is_connect and not self.client_known or is_connect and side == self.client:
            self.client, self.client_known, self.connected = side, True, True
            self.speed_blocks = 0
        if side == self.client and data:
            return [(self._request(ms, data), side)]
        return [(self._reply(ms, data), side)]

    def _request(self, ms: int, data: bytes) -> str:
        code, no_reply = data[0] & 0x7F, bool(data[0] & NO_REPLY_BIT)
        self.seen_request = True
        if code >= len(REQUESTS):
            self.waiting = None
            return f"request {code:#x}? {_hex(data)}"
        name = REQUESTS[code]
        body = data[1:]
        detail = self._request_detail(name, body)
        if self.waiting is not None:
            prev = self.waiting[1]
            self.waiting = None
            detail += f"  [no reply came to {prev}]"
        if no_reply:
            return f"{name} {detail}".rstrip() + " (no reply)"
        self.waiting = (ms, name, body)
        return f"{name} {detail}".rstrip()

    def _request_detail(self, name: str, b: bytes) -> str:
        if name == "CONNECT":
            v = _u("<BBB", b)
            return f"version {v[0]}.{v[1]}" + (" remote" if v[2] else "") if v else _hex(b)
        if name == "GET_SUPPLEMENTARY_SERVICE":
            self.asking_service = _cstrings(b)[0] if b else ""
            return repr(self.asking_service)
        if name == "PERFORM_SUPPLEMENTARY_SERVICE":
            v = _u("<IB", b)
            if not v:
                return _hex(b)
            svc = self.services.get(v[0], f"service {v[0]:#x}")
            subs = SERVICES.get(svc, [])
            sub = subs[v[1]] if v[1] < len(subs) else f"request {v[1]}"
            rest = b[5:]
            strings = [x for x in _cstrings(rest) if len(x) >= 2 and x.isprintable()]
            return f"{svc}.{sub}" + (f" {strings!r}" if strings else (f"  {_hex(rest)}" if rest else ""))
        if name in ("READ_MEM", "CHECKSUM_MEM"):
            n = _u("<H", b, 6)
            return f"{_addr(b)} len {n[0]}" if n else _hex(b)
        if name == "WRITE_MEM":
            return f"{_addr(b)} {_hex(b[6:])}"
        if name == "READ_IO":
            v = _u("<IB", b)
            return f"port {v[0]:#x} len {v[1]}" if v else _hex(b)
        if name == "WRITE_IO":
            v = _u("<I", b)
            return f"port {v[0]:#x} {_hex(b[4:])}" if v else _hex(b)
        if name in ("SET_BREAK", "MAP_ADDR"):
            return _addr(b) + (f" module {_u('<I', b, 6)[0]}" if name == "MAP_ADDR" and len(b) >= 10 else "")
        if name == "CLEAR_BREAK":
            old = _u("<I", b, 6)
            return f"{_addr(b)} restore {old[0]:08x}" if old else _addr(b)
        if name in ("SET_WATCH", "CLEAR_WATCH"):
            return f"{_addr(b)} size {b[6]}" if len(b) >= 7 else _hex(b)
        if name == "PROG_LOAD":
            return f"{_cstrings(b[1:])!r}" + (" true argv" if b[:1] == b"\x01" else "")
        if name in ("PROG_KILL", "GET_LIB_NAME", "GET_ERR_TEXT"):
            v = _u("<I", b)
            return f"{v[0]:#x}" if v else ""
        if name == "GET_NEXT_ALIAS":
            v = _u("<H", b)
            return f"seg {v[0]:04x}" if v else ""
        if name == "READ_USER_KEYBOARD":
            v = _u("<H", b)
            return f"wait {v[0]}" if v else ""
        if name in ("REDIRECT_STDIN", "REDIRECT_STDOUT", "SPLIT_CMD"):
            return repr(b.split(b"\0")[0].decode("latin-1"))
        if name == "MACHINE_DATA":
            return f"type {b[0]} {_addr(b, 1)} {_hex(b[7:])}" if len(b) >= 7 else _hex(b)
        if name == "WRITE_REGS":
            return f"{len(b)} bytes"
        return _hex(b) if b else ""

    def _reply(self, ms: int, data: bytes) -> str:
        if self.waiting is None:
            if not self.seen_request:
                return f"reply to a request from before the trace began: {_hex(data)}"
            return f"reply to nothing: {_hex(data)}"
        t0, name, req = self.waiting
        self.waiting = None
        return f"-> {name}: {self._reply_detail(name, req, data)}  ({ms - t0} ms)"

    def _reply_detail(self, name: str, req: bytes, b: bytes) -> str:
        if name == "CONNECT":
            v = _u("<H", b)
            msg = b[2:].split(b"\0")[0].decode("latin-1")
            return (f"max message {v[0]} bytes" if v else _hex(b)) + (f", {msg!r}" if msg else "")
        if name == "GET_SUPPLEMENTARY_SERVICE":
            v = _u("<II", b)
            if not v:
                return _hex(b)
            if v[0] == 0 and v[1]:
                self.services[v[1]] = self.asking_service or f"service {v[1]:#x}"
            return f"id {v[1]:#x}" if v[0] == 0 and v[1] else ("not available" if v[0] == 0 else _err(v[0]))
        if name == "GET_SYS_CONFIG":
            v = _u("<7B", b)
            if not v:
                return _hex(b)
            cpu, fpu, major, minor, os_, shift, arch = v
            return (f"cpu {CPUS.get(cpu & 0x0F, cpu)}, fpu {fpu}, {OSES.get(os_, os_)} {major}.{minor:02d}, "
                    f"huge shift {shift}, arch {arch}")
        if name in ("READ_MEM", "READ_IO", "READ_REGS"):
            return f"{len(b)} bytes {_hex(b)}".rstrip()
        if name in ("PROG_GO", "PROG_STEP"):
            if len(b) < 14:
                return _hex(b)
            return f"stopped at {_addr(b, 6)}, sp {_addr(b, 0)}, {_conditions(_u('<H', b, 12)[0])}"
        if name == "SET_BREAK":
            v = _u("<I", b)
            return f"saved {v[0]:08x}" if v else _hex(b)
        if name == "CHECKSUM_MEM":
            v = _u("<I", b)
            return f"{v[0]:#x}" if v else _hex(b)
        if name in ("WRITE_MEM",):
            v = _u("<H", b)
            return f"wrote {v[0]}" if v else _hex(b)
        if name == "WRITE_IO":
            return f"wrote {b[0]}" if b else ""
        if name == "PROG_LOAD":
            v = _u("<IIIB", b)
            if not v:
                return _hex(b)
            return f"{_err(v[0])}, task {v[1]:#x}, module {v[2]:#x}, flags {v[3]:#x}"
        if name in ("PROG_KILL", "REDIRECT_STDIN", "REDIRECT_STDOUT", "SET_WATCH"):
            v = _u("<I", b)
            return (_err(v[0]) if v else _hex(b)) + (f", multiplier {_u('<I', b, 4)[0]}" if name == "SET_WATCH" and len(b) >= 8 else "")
        if name == "MAP_ADDR":
            return f"{_addr(b)}" + (f" bounds {_u('<II', b, 6)[0]:#x}-{_u('<II', b, 6)[1]:#x}" if len(b) >= 14 else "")
        if name == "GET_NEXT_ALIAS":
            v = _u("<HH", b)
            return f"seg {v[0]:04x} alias {v[1]:04x}" if v else _hex(b)
        if name == "READ_USER_KEYBOARD":
            return f"key {b[0]:#x}" if b else ""
        if name == "GET_LIB_NAME":
            return f"module {_u('<I', b)[0]:#x} {b[4:].split(bytes(1))[0].decode('latin-1')!r}" if len(b) >= 4 else _hex(b)
        if name == "GET_ERR_TEXT":
            return repr(b.split(b"\0")[0].decode("latin-1"))
        if name == "GET_MESSAGE_TEXT":
            return f"flags {b[0]:#x} {b[1:].split(bytes(1))[0].decode('latin-1')!r}" if b else ""
        if name == "SPLIT_CMD":
            v = _u("<HH", b)
            return f"command ends at {v[0]}, parameters at {v[1]}" if v else _hex(b)
        if name == "MACHINE_DATA":
            v = _u("<II", b)
            return f"cache {v[0]:#x}-{v[1]:#x} {_hex(b[8:])}" if v else _hex(b)
        if name == "PERFORM_SUPPLEMENTARY_SERVICE":
            return f"{_hex(b)}  |{''.join(chr(c) if 32 <= c < 127 else '.' for c in b[:16])}|" if b else "empty"
        return _hex(b) if b else "empty"

    def pending(self) -> list[tuple[str, str]]:
        out = []
        for side, s in self.sides.items():
            if s.buf[:1] == bytes([STX]) and len(s.buf) >= 5:
                out.append((side, f"block arriving: {len(s.buf)} of {9 + (s.buf[3] | s.buf[4] << 8)} bytes"))
            elif s.buf:
                out.append((side, f"{len(s.buf)} bytes not decoded yet: {_hex(bytes(s.buf))}"))
        if self.waiting is not None:
            out.append((self._other(self.client), f"(waiting for the reply to {self.waiting[1]}, "
                                                  f"asked at {self.waiting[0]} ms)"))
        return out


DECODER = OwTrapDecoder
