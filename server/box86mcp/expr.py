"""Small, safe expressions for conditional and logging breakpoints: "ax == 2", "word('ds:036e') > 5",
"cx & 0xff", "eflags & 0x40". Evaluated with Python's ast, allowing only numbers, strings, names
(registers, from the caller's table), arithmetic, bitwise, comparison and boolean operators, and
the caller's functions (byte, word, dword...). No attributes, subscripts, lambdas or builtins."""

from __future__ import annotations

import ast
import operator

_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.FloorDiv: operator.floordiv, ast.Div: operator.floordiv, ast.Mod: operator.mod,
        ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
        ast.LShift: operator.lshift, ast.RShift: operator.rshift}
_UN = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert, ast.Not: operator.not_}
_CMP = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
        ast.Gt: operator.gt, ast.GtE: operator.ge}


def check(text: str) -> ast.Expression:
    """Parse text, raising ValueError for anything outside the allowed subset."""
    try:
        tree = ast.parse(text.strip(), mode="eval")
    except SyntaxError as e:
        raise ValueError(f"can't parse {text!r}: {e.msg}") from None
    for n in ast.walk(tree):
        ok = isinstance(n, (ast.Expression, ast.Constant, ast.Name, ast.Load, ast.BinOp, ast.UnaryOp,
                            ast.BoolOp, ast.Compare, ast.Call, ast.IfExp, ast.And, ast.Or)) or \
            type(n) in _BIN or type(n) in _UN or type(n) in _CMP
        if not ok:
            raise ValueError(f"{text!r}: {type(n).__name__} isn't allowed in a breakpoint expression")
        if isinstance(n, ast.Call) and (not isinstance(n.func, ast.Name) or n.keywords):
            raise ValueError(f"{text!r}: only plain calls like word('ds:036e') are allowed")
        if isinstance(n, ast.Constant) and not isinstance(n.value, (int, str)):
            raise ValueError(f"{text!r}: only integer and string constants are allowed")
    return tree


def evaluate(text: str | ast.Expression, names: dict, funcs: dict | None = None):
    """The value of text, with names (lower-case, looked up case-insensitively) and funcs."""
    tree = check(text) if isinstance(text, str) else text
    funcs = funcs or {}

    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            k = n.id.lower()
            if k not in names:
                raise ValueError(f"unknown name {n.id!r} (registers such as ax, eax, al, cs, eflags; "
                                 f"hits; functions {', '.join(sorted(funcs)) or 'none'})")
            return names[k]
        if isinstance(n, ast.BinOp):
            return _BIN[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp):
            return _UN[type(n.op)](ev(n.operand))
        if isinstance(n, ast.BoolOp):
            if isinstance(n.op, ast.And):
                v = True
                for x in n.values:
                    v = ev(x)
                    if not v:
                        return v
                return v
            v = False
            for x in n.values:
                v = ev(x)
                if v:
                    return v
            return v
        if isinstance(n, ast.Compare):
            left = ev(n.left)
            for op, c in zip(n.ops, n.comparators):
                right = ev(c)
                if not _CMP[type(op)](left, right):
                    return False
                left = right
            return True
        if isinstance(n, ast.IfExp):
            return ev(n.body) if ev(n.test) else ev(n.orelse)
        if isinstance(n, ast.Call):
            f = funcs.get(n.func.id.lower())
            if f is None:
                raise ValueError(f"unknown function {n.func.id!r} (have {', '.join(sorted(funcs))})")
            return f(*[ev(a) for a in n.args])
        raise ValueError(f"can't evaluate {type(n).__name__}")
    return ev(tree)


def register_names(r: dict) -> dict:
    """eax/ax/al/ah style names (and segment registers, eip/ip, eflags/flags) from a regs dict."""
    out = {}
    for k, val in r.items():
        if isinstance(val, int):
            out[k.lower()] = val
    for x in "abcd":
        e = out.get(f"e{x}x")
        if e is not None:
            out.setdefault(f"{x}x", e & 0xFFFF)
            out.setdefault(f"{x}l", e & 0xFF)
            out.setdefault(f"{x}h", (e >> 8) & 0xFF)
    for x in ("si", "di", "bp", "sp", "ip"):
        e = out.get(f"e{x}")
        if e is not None:
            out.setdefault(x, e & 0xFFFF)
    if "eflags" in out:
        out.setdefault("flags", out["eflags"] & 0xFFFF)
    return out
