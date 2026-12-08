"""vm_start refuses a VM folder that another 86Box already has open (two emulators would both
write its disks). Uses a fake /proc tree, so it runs without 86Box."""
import os
from pathlib import Path

import pytest

from box86mcp.vm import VM, _vm_dir_users


def _proc(root: Path, pid: int, argv: list[str], cwd: Path, fds: list[Path] = ()) -> None:
    d = root / str(pid)
    (d / "fd").mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    os.symlink(cwd, d / "cwd")
    for i, f in enumerate(fds):
        os.symlink(f, d / "fd" / str(i))


@pytest.fixture
def vmdir(tmp_path):
    d = tmp_path / "vms" / "486DX2-66"
    d.mkdir(parents=True)
    (d / "86box.cfg").write_text("[Machine]\nmachine = ibmpc\n")
    (d / "hdd.vhd").write_bytes(b"")
    return d


def test_manager_started_by_vmpath(tmp_path, vmdir):
    proc = tmp_path / "proc"
    _proc(proc, 100, ["/home/u/86box/86Box", "--vmpath", str(vmdir), "--vmname", "486DX2-66"], tmp_path)
    assert [pid for pid, _ in _vm_dir_users(vmdir, proc)] == [100]


def test_relative_dash_p_and_equals_form(tmp_path, vmdir):
    proc = tmp_path / "proc"
    _proc(proc, 101, ["./86Box", "-P", "486DX2-66"], vmdir.parent)
    _proc(proc, 102, ["86Box", f"--vmpath={vmdir}/"], tmp_path)
    assert sorted(pid for pid, _ in _vm_dir_users(vmdir, proc)) == [101, 102]


def test_open_disk_image(tmp_path, vmdir):
    proc = tmp_path / "proc"
    _proc(proc, 103, ["/usr/bin/86Box"], tmp_path, fds=[vmdir / "hdd.vhd"])
    assert [pid for pid, _ in _vm_dir_users(vmdir, proc)] == [103]


def test_unrelated_processes_ignored(tmp_path, vmdir):
    proc = tmp_path / "proc"
    other = tmp_path / "vms" / "other"
    other.mkdir()
    _proc(proc, 104, ["./86Box", "-R", "roms/roms-6.0/"], tmp_path)                   # the VM manager
    _proc(proc, 105, ["86Box", "-P", str(other)], tmp_path)                            # another VM
    _proc(proc, 106, ["/usr/bin/mcopy", "-i", str(vmdir / "hdd.vhd")], tmp_path,       # not 86Box
          fds=[vmdir / "hdd.vhd"])
    _proc(proc, 107, ["86Box", "-P", str(vmdir) + "-copy"], tmp_path)                  # prefix only
    (proc / "self").mkdir()
    assert _vm_dir_users(vmdir, proc) == []


def test_no_proc(tmp_path, vmdir):
    assert _vm_dir_users(vmdir, tmp_path / "missing") == []


def test_start_refuses(tmp_path, vmdir, monkeypatch):
    import box86mcp.vm as vmmod
    monkeypatch.setattr(vmmod, "_vm_dir_users", lambda d: [(4242, f"86Box --vmpath {d}")])
    v = VM(vmdir, binary=Path("/bin/true"))
    cfg = (vmdir / "86box.cfg").read_text()
    with pytest.raises(RuntimeError, match="already open in another 86Box.*pid 4242"):
        v.start()
    assert (vmdir / "86box.cfg").read_text() == cfg      # refused before touching the config
