"""Text lines: each direction's bytes cut into lines at CR, LF or CR LF, with control bytes shown
as escapes. For consoles (CTTY COM1), modem AT commands and debug printouts."""

from __future__ import annotations

from . import Decoder

_MAX_LINE = 200     # a line this long with no end is shown in pieces


def _show(data: bytes) -> str:
    out = []
    for b in data:
        if 32 <= b < 127:
            out.append(chr(b))
        elif b == 9:
            out.append("\\t")
        elif b == 0x1B:
            out.append("\\e")
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


class TextDecoder(Decoder):
    name = "text"
    description = "lines of text each way (split at CR/LF), control bytes as escapes"

    def __init__(self):
        self.buf = {"tx": bytearray(), "rx": bytearray()}
        self.start = {"tx": 0, "rx": 0}       # ms of the first byte of the unfinished line
        self.after_cr = {"tx": False, "rx": False}

    def feed(self, side: str, ms: int, data: bytes) -> list[tuple[int, str, str]]:
        out = []
        buf = self.buf[side]
        for b in data:
            if b == 10 and self.after_cr[side]:
                self.after_cr[side] = False      # the LF of a CR LF: the line already ended
                continue
            self.after_cr[side] = b == 13
            if b in (10, 13):
                out.append((self.start[side] if buf else ms, side, _show(buf)))
                buf.clear()
                continue
            if not buf:
                self.start[side] = ms
            buf.append(b)
            if len(buf) >= _MAX_LINE:
                out.append((self.start[side], side, _show(buf) + " ..."))
                buf.clear()
        return out

    def pending(self) -> list[tuple[str, str]]:
        return [(s, _show(b) + "  (no line end yet)") for s, b in self.buf.items() if b]


DECODER = TextDecoder
