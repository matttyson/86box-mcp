"""x86 disassembly for the debugger's reports, with Capstone when it is installed.

Without Capstone the reports show raw bytes instead. Addresses given to and shown by these
functions are code-segment offsets (IP/EIP), so branch targets read as the program's own offsets.
"""

from __future__ import annotations

from dataclasses import dataclass

try:
    import capstone as _cs
except ImportError:         # optional: pip install capstone
    _cs = None

_engines: dict[int, object] = {}


def available() -> bool:
    return _cs is not None


def _engine(bits: int):
    if bits not in _engines:
        _engines[bits] = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_16 if bits == 16 else _cs.CS_MODE_32)
    return _engines[bits]


@dataclass
class Insn:
    offset: int         # in the code segment
    size: int
    raw: bytes
    text: str           # "rep stosw", or the bytes as hex without Capstone

    @property
    def is_call(self) -> bool:
        return self.text.startswith(("call", "lcall"))


def decode(code: bytes, offset: int, bits: int, count: int) -> list[Insn]:
    """Up to count instructions from the start of code, which sits at offset."""
    if _cs is None:
        return [Insn(offset, len(code), code, code.hex(" ") + "  (no disassembler: pip install capstone)")][:count]
    out = []
    for i in _engine(bits).disasm(code, offset, count):
        out.append(Insn(i.address, i.size, bytes(i.bytes), f"{i.mnemonic} {i.op_str}".rstrip()))
    return out


def sweep_to(code: bytes, start: int, target: int, bits: int) -> list[Insn] | None:
    """Decode linearly from start (a function's entry) up to target. The instructions before
    target, or None if the decoding doesn't land exactly on it (data in the code, a wrong start)."""
    if _cs is None or not start <= target <= start + len(code):
        return None
    out: list[Insn] = []
    pos = start
    for i in _engine(bits).disasm(code[:target - start], start):
        out.append(Insn(i.address, i.size, bytes(i.bytes), f"{i.mnemonic} {i.op_str}".rstrip()))
        pos = i.address + i.size
    return out if pos == target else None


def call_ending_at(code: bytes, end: int, bits: int) -> Insn | None:
    """A call instruction whose last byte is just before end, where code holds the bytes leading up
    to end. That's what a return address on the stack points after."""
    if _cs is None:
        # Common forms only: call rel16/rel32 (E8), far call ptr16:16 (9A)
        if bits == 16:
            if len(code) >= 3 and code[-3] == 0xE8:
                return Insn(end - 3, 3, code[-3:], "call (E8)")
            if len(code) >= 5 and code[-5] == 0x9A:
                return Insn(end - 5, 5, code[-5:], "lcall (9A)")
        elif len(code) >= 5 and code[-5] == 0xE8:
            return Insn(end - 5, 5, code[-5:], "call (E8)")
        return None
    for size in range(2, min(len(code), 7) + 1):
        insns = decode(code[-size:], end - size, bits, 1)
        if insns and insns[0].size == size and insns[0].is_call:
            return insns[0]
    return None
