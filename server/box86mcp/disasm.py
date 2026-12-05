"""x86 disassembly for the debugger's reports, with Capstone when it is installed.

Without Capstone the reports show raw bytes instead. Addresses given to and shown by these
functions are code-segment offsets (IP/EIP), so branch targets read as the program's own offsets.
"""

from __future__ import annotations

import re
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


_REG32 = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
_REG16 = ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "cs", "ds", "es", "ss", "fs", "gs")
_JUMP = re.compile(r"^(j\w+|loop\w*)\s+(0x[0-9a-f]+|\d+)$")


def _operand_size(text: str, bits: int) -> int:
    """Bytes a push or pop moves: the operand's size, else the code's default."""
    arg = text.split(None, 1)[1] if " " in text else ""
    if "dword" in arg or arg in _REG32:
        return 4
    if "word ptr" in arg or arg in _REG16:
        return 2
    return bits // 8


def stack_depth(code: bytes, start: int, target: int, bits: int) -> int | None:
    """How many bytes the code from start (a function's entry, where the return address is at
    [sp]) has pushed by the time it reaches target: the return address is then at [sp + that].
    A straight sweep of compiled code: pushes, pops, sub/add sp, enter/leave, and mov bp, sp /
    mov sp, bp. Code after a ret or jmp continues from the depth at a jump to it, so exit paths
    in the middle don't throw it off. None if the sweep can't reach target or loses track."""
    if _cs is None:
        return None
    w = bits // 8
    depth, bp_depth, alive = 0, None, True
    at_target: dict[int, int] = {}
    prev = ""
    for i in _engine(bits).disasm(code[:target - start + 16], start):
        if i.address == target:
            return depth if alive else at_target.get(i.address)
        if i.address > target:
            return None
        if i.address in at_target:
            depth, alive = at_target[i.address], True
        if not alive:
            prev = ""
            continue
        text = f"{i.mnemonic} {i.op_str}".strip()
        m, ops = i.mnemonic, i.op_str.replace(" ", "")
        if m == "push":
            depth += _operand_size(text, bits)
        elif m == "pop":
            depth -= _operand_size(text, bits)
        elif m in ("pushf", "pushfd", "pushfw"):
            depth += 4 if m == "pushfd" else 2 if (m == "pushfw" or bits == 16) else 4
        elif m in ("popf", "popfd", "popfw"):
            depth -= 4 if m == "popfd" else 2 if (m == "popfw" or bits == 16) else 4
        elif m in ("pusha", "pushaw", "pushal", "pushad"):
            depth += 32 if m in ("pushal", "pushad") or (m == "pusha" and bits == 32) else 16
        elif m in ("popa", "popaw", "popal", "popad"):
            depth -= 32 if m in ("popal", "popad") or (m == "popa" and bits == 32) else 16
        elif m == "sub" and ops.split(",")[0] in ("sp", "esp"):
            try:
                depth += int(ops.split(",")[1], 0)
            except ValueError:
                return None                         # sub sp, register: unknown
        elif m == "add" and ops.split(",")[0] in ("sp", "esp"):
            try:
                depth -= int(ops.split(",")[1], 0)
            except ValueError:
                return None
        elif m == "mov" and ops in ("bp,sp", "ebp,esp"):
            bp_depth = depth
        elif m == "mov" and ops in ("sp,bp", "esp,ebp"):
            if bp_depth is None:
                return None
            depth = bp_depth
        elif m == "enter":
            bp_depth = depth + w
            depth += w + int(i.op_str.split(",")[0], 0)
        elif m == "leave":
            if bp_depth is None:
                return None
            depth = bp_depth - w
        elif m in ("call", "lcall") and prev == "push cs":
            depth -= 2                              # push cs; call near: a far call the callee retf's
        elif m in ("ret", "retf", "iret", "iretd", "jmp", "ljmp"):
            if m == "jmp":
                jm = re.match(r"^(0x[0-9a-f]+|\d+)$", i.op_str)
                if jm:
                    at_target.setdefault(int(jm[1], 0), depth)
            alive = False
        jm = _JUMP.match(text)
        if jm:
            at_target.setdefault(int(jm[2], 0), depth)
        prev = text
        if depth < 0:
            return None
    return None
