"""Copying files in and out of a disk image with mtools. No VM."""

from __future__ import annotations

import shutil
import struct
import subprocess

import pytest

from box86mcp import disk

pytestmark = pytest.mark.skipif(shutil.which("mformat") is None, reason="mtools not installed")


@pytest.fixture
def img(tmp_path):
    """A 4 MB image: an MBR with one FAT partition at sector 63."""
    path = tmp_path / "hd.img"
    path.write_bytes(b"\0" * (4 << 20))
    mbr = bytearray(512)
    mbr[446:462] = bytes([0, 1, 1, 0, 0x01, 0, 0, 0]) + struct.pack("<II", 63, (4 << 20) // 512 - 63)
    mbr[510:512] = b"\x55\xaa"
    with open(path, "r+b") as f:
        f.write(mbr)
    subprocess.run(["mformat", "-i", f"{path}@@{63 * 512}", "-T", str((4 << 20) // 512 - 63), "::"], check=True)
    return path


def test_files_round_trip(img, tmp_path):
    src = tmp_path / "in"
    (src / "SUB").mkdir(parents=True)
    (src / "A.MAP").write_text("map")
    (src / "B.EXE").write_bytes(b"MZ")
    (src / "SUB" / "C.TXT").write_text("c")
    disk.put_files(img, [src / "A.MAP", src / "B.EXE", src / "SUB"], "\\BUILD")
    out = tmp_path / "out"
    got = disk.get_files(img, ["\\BUILD\\*.MAP", "C:\\BUILD\\SUB"], out)
    assert got == ["\\BUILD\\A.MAP", "\\BUILD\\SUB\\C.TXT"]
    assert (out / "A.MAP").read_text() == "map" and (out / "SUB" / "C.TXT").read_text() == "c"
    assert not (out / "B.EXE").exists()
    with pytest.raises(FileNotFoundError, match="NOPE"):
        disk.get_files(img, ["\\NOPE.TXT"], out)


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="needs a pseudo-terminal (POSIX)")
def test_get_files_overwrites_with_a_terminal(img, tmp_path):
    """Copying out over existing host files must not ask. mcopy's -o covers only the DOS side: without
    -n it asks "File ... exists, overwrite (y/n) ?" on /dev/tty, which for an MCP server started from a
    terminal is the person's terminal (the call then never returned). Run get_files where /dev/tty
    exists, as there, and check it overwrites at once."""
    import os
    import pty
    import select
    import time

    src = tmp_path / "in"
    src.mkdir()
    (src / "R.TXT").write_text("new")
    disk.put_files(img, [src / "R.TXT"], "\\OUT")
    out = tmp_path / "out"
    out.mkdir()
    (out / "R.TXT").write_text("old")

    pid, fd = pty.fork()
    if pid == 0:                                  # child: a session whose controlling terminal is the pty
        try:
            disk.get_files(img, ["\\OUT\\R.TXT"], out)
            os._exit(0)
        except BaseException:
            os._exit(2)
    seen, done, deadline = b"", 0, time.monotonic() + 20
    while not done and time.monotonic() < deadline:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                seen += os.read(fd, 4096)
            except OSError:                       # the child closed the terminal
                pass
        done, status = os.waitpid(pid, os.WNOHANG)
    os.close(fd)
    if not done:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        pytest.fail(f"get_files did not return; terminal showed {seen[:200]!r}")
    assert os.waitstatus_to_exitcode(status) == 0, seen
    assert b"overwrite" not in seen
    assert (out / "R.TXT").read_text() == "new"
