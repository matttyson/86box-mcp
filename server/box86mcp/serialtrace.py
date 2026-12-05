"""A record of the bytes and handshake lines crossing one serial connection.

Every host-side peer (serial_attach) and VM-to-VM link (serial_link) keeps one: a ring of recent
events, always on and bounded, and optionally a log file that gets every event as it happens.
Times are emulated milliseconds (the guest's clock, which lines up with its timer ticks) and host
seconds since the trace began (the far end of a peer runs on the host's clock).
"""

from __future__ import annotations

import collections
import time
from dataclasses import dataclass


@dataclass
class Event:
    ms: int                 # emulated time
    host: float             # host seconds since the trace began
    tag: str                # direction ("COM1>", "<COM1") or "lines"
    data: bytes = b""
    text: str = ""          # for line changes


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


class SerialTrace:
    """tx is the guest's output (or end A's, on a link), rx what reaches the guest (or B's output)."""

    def __init__(self, tx_tag: str, rx_tag: str, log: str | None = None, ring: int = 4000):
        self.tx_tag, self.rx_tag = tx_tag, rx_tag
        self.events: collections.deque[Event] = collections.deque(maxlen=ring)
        self.t0 = time.monotonic()
        self.path = log
        self.file = open(log, "w", buffering=1) if log else None
        self.lines: dict[str, tuple] = {}
        self.dropped = 0           # events pushed out of the ring
        self.count = 0
        if self.file:
            self.file.write(f"# emulated_ms host_s direction hex |ascii|   ({tx_tag} out, {rx_tag} in)\n")

    def _add(self, ev: Event) -> None:
        if len(self.events) == self.events.maxlen:
            self.dropped += 1
        self.events.append(ev)
        self.count += 1
        if self.file:
            self.file.write(self.format(ev, ascii=True) + "\n")

    def tx(self, ms: int, data: bytes) -> None:
        if data:
            self._add(Event(ms, time.monotonic() - self.t0, self.tx_tag, bytes(data)))

    def rx(self, ms: int, data: bytes) -> None:
        if data:
            self._add(Event(ms, time.monotonic() - self.t0, self.rx_tag, bytes(data)))

    def set_lines(self, ms: int, who: str, **lines: bool) -> None:
        """Record a side's handshake lines when they change (not on every quantum)."""
        state = tuple(sorted((k, bool(v)) for k, v in lines.items()))
        if self.lines.get(who) == state:
            return
        self.lines[who] = state
        text = who + " " + " ".join(f"{k.upper()}={int(v)}" for k, v in state)
        self._add(Event(ms, time.monotonic() - self.t0, "lines", text=text))

    def note(self, ms: int, text: str) -> None:
        """A marker in the trace, such as a restart of the VM."""
        self._add(Event(ms, time.monotonic() - self.t0, "lines", text=text))
        self.lines.clear()           # report every line state afresh after it

    @staticmethod
    def format(ev: Event, ascii: bool = True) -> str:
        head = f"{ev.ms:10d} {ev.host:9.3f} {ev.tag:>6}"
        if ev.tag == "lines":
            return f"{head} {ev.text}"
        line = f"{head} {ev.data.hex(' ')}"
        return f"{line}  |{_printable(ev.data)}|" if ascii else line

    def read(self, last: int = 40, since_ms: int | None = None, ascii: bool = True,
             lines: bool = True) -> list[str]:
        evs = [e for e in self.events if (since_ms is None or e.ms >= since_ms) and (lines or e.tag != "lines")]
        return [self.format(e, ascii) for e in evs[-last:]] if last else [self.format(e, ascii) for e in evs]

    def clear(self) -> None:
        self.events.clear()

    def describe(self) -> dict:
        d = {"events": self.count, "in_ring": len(self.events)}
        if self.dropped:
            d["dropped_from_ring"] = self.dropped
        if self.path:
            d["log"] = self.path
        return d

    def close(self) -> None:
        if self.file:
            self.file.close()
            self.file = None
