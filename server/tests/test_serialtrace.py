"""The serial traffic trace: the SerialTrace record itself, and serial_trace / log= through the tools."""

from __future__ import annotations

import os
import time

import pytest

from box86mcp.serialtrace import SerialTrace

from conftest import make_dos_vm


def test_trace_ring_format_and_log(tmp_path):
    log = tmp_path / "t.log"
    t = SerialTrace("COM1>", "<COM1", str(log), ring=3)
    t.tx(100, b"AT\r")
    t.rx(110, b"")                                  # empty chunks aren't events
    t.set_lines(110, "guest", dtr=True, rts=False)
    t.set_lines(120, "guest", dtr=True, rts=False)  # unchanged: not recorded again
    t.rx(130, b"OK\r\n")
    t.tx(140, b"\x02\xff")
    rows = t.read(last=0)
    assert len(rows) == 3 and t.count == 4 and t.dropped == 1      # the first chunk left the ring
    assert "guest DTR=1 RTS=0" in rows[0]
    assert rows[1].split()[0] == "130" and "<COM1 4f 4b 0d 0a  |OK..|" in rows[1]
    assert rows[2].endswith("02 ff  |..|")
    assert t.read(last=1, ascii=False)[0].endswith("COM1> 02 ff")
    assert [r.split()[0] for r in t.read(last=0, since_ms=135)] == ["140"]
    assert all("lines" not in r for r in t.read(last=0, lines=False))
    t.close()
    text = log.read_text().splitlines()
    assert text[0].startswith("#") and len(text) == 5               # the file keeps every event
    assert "COM1> 41 54 0d  |AT.|" in text[1]


@pytest.fixture
def server():
    from box86mcp import server as S
    yield S
    try:
        S.vm_stop()
    except Exception:
        pass


@pytest.mark.skipif(os.name == "nt", reason="POSIX pty")
def test_serial_trace_through_a_pty_peer(tmp_path, server):
    server.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=[1])
    assert "found" in server.wait_for_text("C:\\>", 60000)
    log = tmp_path / "com1.log"
    out = server.serial_attach(peer="pty", log=str(log))
    assert f"logging to {log}" in out
    path = server.serial_status()[0]["path"]
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        server.type_text("ECHO hello trace> COM1\n")
        server.step(500)
        got = b""
        for _ in range(50):
            try:
                got += os.read(fd, 4096)
            except BlockingIOError:
                pass
            if b"hello trace" in got:
                break
            time.sleep(0.01)
        assert b"hello trace" in got
        os.write(fd, b"pong")
        server.step(100)
    finally:
        os.close(fd)
    text = server.serial_trace(last=0)
    sent = bytes.fromhex("".join(r.split("COM1>")[1].split("|")[0] for r in text.splitlines() if " COM1> " in r))
    assert b"hello trace\r\n" in sent                 # DOS sends a byte at a time: several chunks
    assert "<COM1 70 6f 6e 67  |pong|" in text
    assert "guest DTR=" in text and "peer CTS=1" in text
    assert server.serial_status()[0]["trace"]["log"] == str(log)
    cleared = server.serial_trace(clear=True)
    assert "(no traffic yet)" in server.serial_trace() and "pong" in cleared
    server.serial_attach(detach=True)
    body = log.read_text()
    assert "|pong|" in body and "COM1>" in body
    with pytest.raises(ValueError, match="nothing attached"):
        server.serial_trace()


def test_serial_trace_on_a_link(tmp_path, server):
    for name in ("a", "b"):
        server._select(name)
        server.vm_start(str(make_dos_vm(tmp_path / name)), serial=[1])
        assert "found" in server.wait_for_text("C:\\>", 60000)
    log = tmp_path / "link.log"
    try:
        assert "logging to" in server.serial_link("a", "b", wiring="none", log=str(log))
        server._select("a")
        server.type_text("ECHO over the cable> COM1\n")
        server.step(500)
        for name in ("a", "b"):                        # either end finds the link's trace
            server._select(name)
            text = server.serial_trace(last=0)
            sent = bytes.fromhex("".join(r.split("a:COM1>")[1].split("|")[0]
                                         for r in text.splitlines() if " a:COM1> " in r))
            assert b"over the cable" in sent
            assert "a:COM1 DTR=" in text
        server.serial_link("a", "b", unlink=True)
        assert "a:COM1>" in log.read_text()
    finally:
        for name in ("b", "a"):
            server._select(name)
            try:
                server.vm_stop()
            except Exception:
                pass


@pytest.mark.skipif(os.name == "nt", reason="POSIX pty")
def test_released_vm_pty_round_trip(tmp_path, server):
    """A released VM's peer is pumped by the background thread: bytes from the host wake it at
    once and the guest's echo is polled every 1 ms while traffic flows. DOS on CTTY COM1 echoes
    each byte. (Measured 2026-12-05: 7 ms median at 9600 baud, against 13 ms with a fixed 10 ms poll.)"""
    import statistics
    import tty
    server.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=[1])
    assert "found" in server.wait_for_text("C:\\>", 60000)
    server.dos_run("MODE COM1:9600,N,8,1")
    server.serial_attach(peer="pty")
    fd = os.open(server.serial_status()[0]["path"], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        server.type_text("CTTY COM1\n")
        server.step(500)
        server.release()
        time.sleep(1.0)
        try:
            while os.read(fd, 4096):
                pass
        except BlockingIOError:
            pass
        rtts = []
        for i in range(20):
            ch = bytes([ord("a") + i])
            t0 = time.monotonic()
            os.write(fd, ch)
            got = b""
            while ch not in got and time.monotonic() - t0 < 1.0:
                try:
                    got += os.read(fd, 64)
                except BlockingIOError:
                    time.sleep(0.0002)
            assert ch in got, f"byte {i} not echoed"
            rtts.append(time.monotonic() - t0)
            time.sleep(0.02)
        assert statistics.median(rtts) < 0.05      # loose: a correctness check, not a benchmark
        assert "<COM1 61" in server.serial_trace(last=0)
    finally:
        os.close(fd)


def _read_until(fd, want: bytes, timeout_s: float = 10.0) -> bytes:
    got = b""
    end = time.monotonic() + timeout_s
    while want not in got and time.monotonic() < end:
        try:
            got += os.read(fd, 4096)
        except BlockingIOError:
            time.sleep(0.01)
    return got


def test_vm_restart_keeps_serial_peer(tmp_path, server):
    """vm_restart reboots a VM stuck with its console on COM1 (CTTY: the keyboard is dead, like a
    debug server waiting for a debugger that died), runs commands, and the same pty peer (path,
    open file, log) carries on: after a hard reset, and after relaunching 86Box, held and released."""
    import tty
    server.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=[1])
    assert "found" in server.wait_for_text("C:\\>", 60000)
    link, log = tmp_path / "com1", tmp_path / "com1.log"
    server.serial_attach(peer="pty", link=str(link), log=str(log))
    fd = os.open(link, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(fd)
        server.dos_run("MODE COM1:9600,N,8,1")
        server.type_text("CTTY COM1\n")
        server.step(500)
        out = server.vm_restart(commands=["MODE COM1:9600,N,8,1", "ECHO READY1>COM1"])
        assert out.startswith("hard reset; kept pty on COM1"), out
        assert b"READY1" in _read_until(fd, b"READY1")

        server.release()
        out = server.vm_restart(relaunch=True, commands=["MODE COM1:9600,N,8,1", "ECHO READY2>COM1"])
        assert out.startswith("relaunched 86Box") and "released again" in out, out
        assert not server.vm_status()["held"]
        assert b"READY2" in _read_until(fd, b"READY2")
        server.hold()

        # A last command that doesn't return to the prompt, waited on by its text.
        out = server.vm_restart(commands=["CTTY COM1"], wait_text="CTTY COM1")
        assert "'CTTY COM1' showing" in out, out
        trace = server.serial_trace(last=0)
        assert "restart (hard reset)" in trace and "restart (relaunched 86Box" in trace
        assert log.read_text().count("restart (") == 3
    finally:
        os.close(fd)


def test_decode_live(tmp_path, server):
    """decode= on serial_attach decodes as the bytes flow; serial_trace switches decoders and views;
    serial_decode_log decodes the log file afterwards."""
    server.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=[1])
    assert "found" in server.wait_for_text("C:\\>", 60000)
    log = tmp_path / "com1.log"
    assert "decoding text" in server.serial_attach(peer="pty", log=str(log), decode="text")
    assert {"owtrap", "text"} <= set(server.serial_decoders())
    server.dos_run("MODE COM1:9600,N,8,1")
    server.dos_run("ECHO HELLO WORLD>COM1")
    server.dos_run("ECHO SECOND LINE>COM1")
    out = server.serial_trace()
    assert "decoder text" in out
    assert "COM1> = HELLO WORLD" in out and "COM1> = SECOND LINE" in out
    assert "COM1> 0d 0a" not in out                          # decoded view: no hex
    raw = server.serial_trace(view="raw", last=0)
    assert "COM1> = " not in raw and "0d 0a" in raw
    both = server.serial_trace(view="both", last=0)
    assert both.index("COM1> 4") < both.index("= HELLO WORLD") < both.rindex("0d 0a")
    # Switch decoder mid-session: the text isn't Watcom blocks, so owtrap calls it noise.
    server.serial_trace(decode="owtrap")
    server.dos_run("ECHO XY>COM1")
    assert "noise: 58 59" in server.serial_trace(last=5)
    text = server.serial_decode_log(str(log), "text", last=0)
    assert "HELLO WORLD" in text and "SECOND LINE" in text
    assert log.read_text().count(" = HELLO WORLD") == 1       # decoded lines are in the log too


def test_wait_for_serial_idle(tmp_path, server):
    """Quiet vs busy: DIR > COM1 at 1200 baud keeps the line busy for seconds; the wait returns
    once it has been quiet, held and released (where the wait itself has to keep the pty pumped)."""
    import re
    server.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=[1])
    assert "found" in server.wait_for_text("C:\\>", 60000)
    server.serial_attach(peer="pty", decode="text")
    fd = os.open(server.serial_status()[0]["path"], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        server.dos_run("MODE COM1:1200,N,8,1")
        out = server.wait_for_serial_idle(quiet_ms=200)
        assert out.startswith("quiet for") and "no bytes yet" in out, out
        assert "no traffic came" in server.wait_for_serial_idle(after_traffic=True, timeout_ms=500)

        server.type_text("DIR > COM1\n")
        busy = server.wait_for_serial_idle(direction="out", quiet_ms=2000, timeout_ms=1000)
        assert busy.startswith("TIMED OUT") and "still busy" in busy, busy
        t0 = server.vm_status()["ms"]
        out = server.wait_for_serial_idle(direction="out", quiet_ms=300, after_traffic=True, timeout_ms=30000)
        assert out.startswith("quiet for"), out
        assert "bytes free" in out.splitlines()[-1], out              # it waited for the whole listing
        assert "bytes free" in _read_until(fd, b"bytes free", 2).decode("latin-1")

        server.type_text("DIR > COM1\n")
        server.release()
        out = server.wait_for_serial_idle(direction="out", quiet_ms=300, after_traffic=True, timeout_ms=30000)
        assert out.startswith("quiet for"), out
        assert re.search(r"COM1> = .*bytes free", out), out
        assert "bytes free" in _read_until(fd, b"bytes free", 2).decode("latin-1")
    finally:
        os.close(fd)
