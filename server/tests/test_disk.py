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
