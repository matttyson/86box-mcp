"""Protocol decoders for serial traces.

A decoder turns the raw bytes crossing a serial connection into readable records as they arrive
(serial_attach/serial_link/serial_trace decode=NAME). It sees both directions: "tx" is the guest's
output (end A's, on a link) and "rx" what reaches the guest (end B's output). Bytes come in
whatever chunks the pump moved, so a decoder keeps its own state and reassembles across them.

To add one, put a module in this package that defines DECODER, a Decoder subclass with a name
and a description. It's found by its name; nothing else needs to change.

Decode a saved log= file afterwards with decode_log(), or from the shell:
    python3 -m box86mcp.decoders owtrap com1.log
"""

from __future__ import annotations

import importlib
import pkgutil


class Decoder:
    name = ""
    description = ""

    def feed(self, side: str, ms: int, data: bytes) -> list[tuple[int, str, str]]:
        """Take a chunk from one side ("tx" or "rx") at emulated time ms. Returns the records
        it completes, as (ms, side, text): ms and side of the thing decoded, not of this chunk."""
        raise NotImplementedError

    def pending(self) -> list[tuple[str, str]]:
        """What is started but not finished, as (side, text): shown at the end of a trace read
        (a block still arriving, a request waiting for its reply, a line with no newline yet)."""
        return []


def _modules() -> dict[str, type[Decoder]]:
    found = {}
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_"):
            continue
        cls = getattr(importlib.import_module(f"{__name__}.{info.name}"), "DECODER", None)
        if cls is not None and cls.name:
            found[cls.name] = cls
    return found


def names() -> dict[str, str]:
    """Decoder name -> description."""
    return {n: c.description for n, c in sorted(_modules().items())}


def get(name: str) -> Decoder:
    mods = _modules()
    if name not in mods:
        raise ValueError(f"no decoder {name!r}; there are: {', '.join(sorted(mods)) or 'none'}")
    return mods[name]()


def read_log(path: str):
    """The raw byte events of a serial_attach/serial_link log file, as (ms, host_s, tag, side, bytes).
    Line changes and decoded lines in it are skipped."""
    out = []
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                continue
            head = line.rstrip("\n").partition("  |")[0]
            fields = head.split()
            if len(fields) < 4 or fields[2] == "lines" or fields[3] == "=":
                continue
            try:
                data = bytes.fromhex("".join(fields[3:]))
            except ValueError:
                continue
            tag = fields[2]
            out.append((int(fields[0]), float(fields[1]), tag, "rx" if tag.startswith("<") else "tx", data))
    return out


def decode_log(path: str, name: str, raw: bool = False) -> list[str]:
    """Decode a log file with the named decoder: the lines serial_trace would show (raw=True
    interleaves the hex)."""
    from ..serialtrace import SerialTrace

    events = read_log(path)
    tx_tag = next((t for _, _, t, s, _ in events if s == "tx"), "tx>")
    rx_tag = next((t for _, _, t, s, _ in events if s == "rx"), "<rx")
    trace = SerialTrace(tx_tag, rx_tag, ring=0, decode=name)
    for ms, host, _tag, side, data in events:
        (trace.tx if side == "tx" else trace.rx)(ms, data, host=host)
    return trace.read(last=0, view="both" if raw else "decoded")
