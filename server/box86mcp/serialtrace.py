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
    text: str = ""          # for line changes, and decoded records
    seq: int = 0            # order of arrival, to merge the raw and decoded rings
    decoded: bool = False


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


VIEWS = ("auto", "raw", "decoded", "both")


def _fold(evs: list[Event], fmt) -> list[str]:
    """Format events, folding a record (or pair of records) repeated back to back into one line
    saying how often: a NAK loop or a polling loop is one line, not thousands."""
    key = lambda e: (e.tag, e.text, e.data)
    out, i = [], 0
    while i < len(evs):
        for period in (1, 2):
            n = 0
            while i + (n + 2) * period <= len(evs) and all(
                    key(evs[i + k]) == key(evs[i + (n + 1) * period + k]) for k in range(period)):
                n += 1
            if n >= 2:
                out += [fmt(e) for e in evs[i:i + period]]
                end = evs[i + (n + 1) * period - 1]
                what = "the line above" if period == 1 else f"the {period} lines above"
                out.append(f"{'':10} {'':9} {'':>6}   ({what} repeated {n} more times, to {end.ms} ms)")
                i += (n + 1) * period
                break
        else:
            out.append(fmt(evs[i]))
            i += 1
    return out


class SerialTrace:
    """tx is the guest's output (or end A's, on a link), rx what reaches the guest (or B's output).

    Two rings: raw byte chunks, and records from the decoder (if one is set: see decoders/). Line
    changes and notes go in both. A decoded record is much smaller than the chunks it came from,
    so the decoded ring reaches much further back. ring=0: unbounded."""

    def __init__(self, tx_tag: str, rx_tag: str, log: str | None = None, ring: int = 4000,
                 decode: str | None = None):
        self.tx_tag, self.rx_tag = tx_tag, rx_tag
        self.events: collections.deque[Event] = collections.deque(maxlen=ring or None)
        self.decoded: collections.deque[Event] = collections.deque(maxlen=ring or None)
        self.t0 = time.monotonic()
        self.path = log
        self.file = open(log, "w", buffering=1) if log else None
        self.lines: dict[str, tuple] = {}
        self.dropped = 0           # raw events pushed out of the ring
        self.decoded_dropped = 0
        self.count = 0
        self.decoder = None
        self.last_ms: dict[str, int | None] = {"tx": None, "rx": None}   # emulated ms of the latest bytes
        if self.file:
            self.file.write(f"# emulated_ms host_s direction hex |ascii|   ({tx_tag} out, {rx_tag} in)\n")
        self.set_decoder(decode)

    def set_decoder(self, name: str | None) -> None:
        """Start decoding with the named decoder (from here on; None or "none": stop)."""
        from . import decoders

        self.decoder = decoders.get(name) if name and name != "none" else None
        if self.file and name:
            self.file.write(f"# decoder: {self.decoder.name if self.decoder else 'none'}"
                            " (decoded lines have '=' after the direction)\n")

    def _ring(self, ring: collections.deque, ev: Event) -> None:
        if ring.maxlen is not None and len(ring) == ring.maxlen:
            if ring is self.events:
                self.dropped += 1
            else:
                self.decoded_dropped += 1
        ring.append(ev)

    def _add(self, ev: Event) -> None:
        self.count += 1
        ev.seq = self.count
        if ev.decoded:
            self._ring(self.decoded, ev)
        else:
            self._ring(self.events, ev)
            if ev.tag == "lines":
                self._ring(self.decoded, ev)
        if self.file:
            self.file.write(self.format(ev, ascii=True) + "\n")

    def _bytes(self, side: str, ms: int, data: bytes, host: float | None) -> None:
        if not data:
            return
        host = time.monotonic() - self.t0 if host is None else host
        self.last_ms[side] = ms
        tag = self.tx_tag if side == "tx" else self.rx_tag
        self._add(Event(ms, host, tag, bytes(data)))
        if self.decoder is not None:
            try:
                records = self.decoder.feed(side, ms, bytes(data))
            except Exception as e:                    # a decoder bug mustn't stop the traffic
                records = [(ms, side, f"decoder {self.decoder.name} failed: {e!r}; turned off")]
                self.decoder = None
            for rms, rside, text in records:
                self._add(Event(rms, host, self.tx_tag if rside == "tx" else self.rx_tag, text=text, decoded=True))

    def tx(self, ms: int, data: bytes, host: float | None = None) -> None:
        self._bytes("tx", ms, data, host)

    def rx(self, ms: int, data: bytes, host: float | None = None) -> None:
        self._bytes("rx", ms, data, host)

    def set_lines(self, ms: int, who: str, **lines: bool) -> None:
        """Record a side's handshake lines when they change (not on every quantum)."""
        state = tuple(sorted((k, bool(v)) for k, v in lines.items()))
        if self.lines.get(who) == state:
            return
        self.lines[who] = state
        text = who + " " + " ".join(f"{k.upper()}={int(v)}" for k, v in state)
        self._add(Event(ms, time.monotonic() - self.t0, "lines", text=text))

    def note(self, ms: int, text: str) -> None:
        """A marker in the trace, such as a restart of the VM. The decoder starts afresh after it."""
        self._add(Event(ms, time.monotonic() - self.t0, "lines", text=text))
        self.lines.clear()           # report every line state afresh after it
        if self.decoder is not None:
            self.decoder = type(self.decoder)()

    @staticmethod
    def format(ev: Event, ascii: bool = True) -> str:
        head = f"{ev.ms:10d} {ev.host:9.3f} {ev.tag:>6}"
        if ev.tag == "lines":
            return f"{head} {ev.text}"
        if ev.decoded:
            return f"{head} = {ev.text}"
        line = f"{head} {ev.data.hex(' ')}"
        return f"{line}  |{_printable(ev.data)}|" if ascii else line

    def read(self, last: int = 40, since_ms: int | None = None, ascii: bool = True,
             lines: bool = True, view: str = "auto") -> list[str]:
        """view: "raw" (byte chunks), "decoded" (the decoder's records, and what it has half-done
        at the end), "both" interleaved; "auto": decoded if there's a decoder, else raw."""
        if view not in VIEWS:
            raise ValueError(f"view must be one of {', '.join(VIEWS)}")
        if view == "auto":
            view = "decoded" if self.decoder is not None else "raw"
        if view == "raw":
            evs = list(self.events)
        elif view == "decoded":
            evs = list(self.decoded)
        else:
            merged = {e.seq: e for e in self.events}
            merged.update((e.seq, e) for e in self.decoded)
            evs = [merged[k] for k in sorted(merged)]
        evs = [e for e in evs if (since_ms is None or e.ms >= since_ms) and (lines or e.tag != "lines")]
        evs = evs[-last:] if last else evs
        out = _fold(evs, lambda e: self.format(e, ascii)) if view == "decoded" else [self.format(e, ascii) for e in evs]
        if view != "raw" and self.decoder is not None:
            for side, text in self.decoder.pending():
                tag = self.tx_tag if side == "tx" else self.rx_tag
                out.append(f"{'...':>10} {'':9} {tag:>6} = {text}")
        return out

    def clear(self) -> None:
        self.events.clear()
        self.decoded.clear()

    def describe(self) -> dict:
        d = {"events": self.count, "in_ring": len(self.events)}
        if self.decoder is not None:
            d["decoder"] = self.decoder.name
            d["decoded_in_ring"] = len(self.decoded)
        if self.dropped:
            d["dropped_from_ring"] = self.dropped
        if self.decoded_dropped:
            d["decoded_dropped_from_ring"] = self.decoded_dropped
        if self.path:
            d["log"] = self.path
        return d

    def close(self) -> None:
        if self.file:
            self.file.close()
            self.file = None
