"""86box.cfg is put back as it was before vm_start when 86Box exits, however it exits; keep_config
keeps the run's changes. The guard does it, so the first tests run the guard on its own (no 86Box);
the last ones boot DOS."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from box86mcp.vm import ORIG_CFG_NAME, VM

GUARD = Path(__file__).parents[1] / "box86mcp" / "guard.py"
CFG = "[General]\nvid_renderer = qt_software\n\n[Ports (COM & LPT)]\nserial1_enabled = 1\nserial1_device = mouse\n"


def _guard(tmp_path, child: list[str], restore=True):
    cfg, orig = tmp_path / "86box.cfg", tmp_path / ORIG_CFG_NAME
    cfg.write_text("original\n")
    orig.write_text("original\n")
    cfg.write_text("changed by the run\n")
    args = [sys.executable, str(GUARD)] + (["--restore", str(orig), str(cfg)] if restore else []) + child
    return cfg, orig, subprocess.Popen(args, stdin=subprocess.PIPE)


def test_guard_restores_after_command_exits(tmp_path):
    cfg, orig, g = _guard(tmp_path, [sys.executable, "-c", "pass"])
    assert g.wait(10) == 0
    assert cfg.read_text() == "original\n" and not orig.exists()


def test_guard_restores_when_controller_goes(tmp_path):
    cfg, orig, g = _guard(tmp_path, [sys.executable, "-c", "import time; time.sleep(60)"])
    g.stdin.close()                       # the controller went away: the guard stops the command
    g.wait(15)
    assert cfg.read_text() == "original\n" and not orig.exists()


def test_guard_without_restore_leaves_config(tmp_path):
    cfg, orig, g = _guard(tmp_path, [sys.executable, "-c", "pass"], restore=False)
    g.wait(10)
    assert cfg.read_text() == "changed by the run\n" and orig.exists()


def test_guard_detach_outlives_controller(tmp_path):
    flag = tmp_path / "done"
    cfg, orig, g = _guard(tmp_path, [sys.executable, "-c",
                                     f"import time, pathlib; time.sleep(1.5); pathlib.Path({str(flag)!r}).touch()"])
    g.stdin.write(b"detach")
    g.stdin.flush()
    g.stdin.close()                       # handed over: the command must carry on
    time.sleep(0.5)
    assert g.poll() is None
    g.wait(15)
    assert flag.exists(), "the command was stopped although the guard was detached"
    assert cfg.read_text() == "original\n" and not orig.exists()


@pytest.fixture
def vmdir(tmp_path):
    d = tmp_path / "vm"
    d.mkdir()
    (d / "86box.cfg").write_text(CFG)
    return d


def test_failed_start_restores_at_once(vmdir):
    # COM1 already has a device, so serial=[1] fails after the config edits, before 86Box starts.
    (vmdir / "86box.cfg").write_text("uuid = 1234\n" + CFG)
    with pytest.raises(ValueError, match="COM1 already has a device"):
        VM(vmdir, binary=Path("/bin/true")).start(serial_ports=[1])
    assert (vmdir / "86box.cfg").read_text() == "uuid = 1234\n" + CFG
    assert not (vmdir / ORIG_CFG_NAME).exists()


def test_leftover_copy_is_restored_first(vmdir):
    # A run whose guard was killed too left its copy: that copy is the real original.
    (vmdir / ORIG_CFG_NAME).write_text("uuid = 1234\n" + CFG)
    (vmdir / "86box.cfg").write_text(CFG.replace("mouse", "automation"))
    with pytest.raises(ValueError):
        VM(vmdir, binary=Path("/bin/true")).start(serial_ports=[1])
    assert (vmdir / "86box.cfg").read_text() == "uuid = 1234\n" + CFG
    assert not (vmdir / ORIG_CFG_NAME).exists()


# With 86Box --------------------------------------------------------------------------------------

def _boot(tmp_path, **kw):
    from conftest import make_dos_vm
    d = make_dos_vm(tmp_path / "dos622")
    before = (d / "86box.cfg").read_bytes()
    v = VM(d)
    v.start(held=True, serial_ports=[2], **kw)          # serial=[2] edits the config
    assert (d / "86box.cfg").read_bytes() != before
    v.auto.step(200)
    return d, before, v


def test_stop_restores_config(tmp_path):
    d, before, v = _boot(tmp_path)
    v.stop()
    assert (d / "86box.cfg").read_bytes() == before
    assert not (d / ORIG_CFG_NAME).exists()


def test_keep_config(tmp_path):
    d, before, v = _boot(tmp_path, keep_config=True)
    v.stop()
    assert "serial2_device = automation" in (d / "86box.cfg").read_text()
    assert not (d / ORIG_CFG_NAME).exists()


def test_handoff(tmp_path):
    d, before, v = _boot(tmp_path)
    with pytest.raises(RuntimeError, match="no window"):
        v.handoff()
    v.windowed = True                    # (headless here; handoff only needs someone able to see it)
    proc = v.proc
    pid = v.handoff()
    assert not v.running()
    time.sleep(1)
    assert proc.poll() is None, "86Box stopped when it was handed over"
    # The person closes it. (86Box ignores SIGTERM, so end it here the hard way: the guard's own
    # child, 86Box, killed; the guard then restores the config and exits.)
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    for child in children:
        os.kill(int(child), 9)
    proc.wait(20)
    assert (d / "86box.cfg").read_bytes() == before
    assert not (d / ORIG_CFG_NAME).exists()


def test_held_window_note():
    from types import SimpleNamespace
    from box86mcp.server import _held_window_note
    assert "vm_handoff" in _held_window_note(SimpleNamespace(windowed=True), held=True)
    assert _held_window_note(SimpleNamespace(windowed=True), held=False) == ""
    assert _held_window_note(SimpleNamespace(windowed=False), held=True) == ""
