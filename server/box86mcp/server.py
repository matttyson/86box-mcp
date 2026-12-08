"""MCP server exposing a headless 86Box machine as tools."""

from __future__ import annotations

import functools
import inspect
import io
import os
import re
import shutil
import sys
import select
import threading
import time
from pathlib import Path

from mcp.server.mcpserver import Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from PIL import Image as PILImage

from . import disk
from . import keys as K
from . import x86
from . import disasm
from . import expr
from . import le
from . import symbols as S
from .gdbrsp import BREAK_KINDS, Gdb, describe_stop
from . import serialpeers
from . import serialtrace
from .protocol import AutomationError
from .vm import VM, DebuggerStopped, machine_of, prime_nvr, write_config

mcp = MCPServer(
    "86box",
    instructions=(
        "Drives a PC emulated by 86Box. vm_start boots a VM (vm_create or dos_create_vm makes one). "
        "Time: by default the machine is HELD, so emulated time only advances inside tool calls (step, act, "
        "press_keys, type_text, wait_for_text, dos_run): a real-time program waits while you think, and runs "
        "are repeatable. vm_start(held=False), or release, runs it in real time instead, for a person "
        "watching, a server or agent inside the guest, or real-time behaviour; hold goes back. "
        "measure_speed reports emulated speed: paced (does it keep up with real time?) or unpaced (raw "
        "throughput, for comparing builds). vm_start(binary=...) picks the 86Box executable for that start, "
        "so one session can compare builds. Prefer screen_text over screenshot in text modes; it is cheaper "
        "and exact. A failing tool says why. Several VMs: name them with vm=... on any tool. Held VMs are "
        "linked in groups (all in \"default\" unless vm_group/vm_start(group=) says otherwise): time "
        "passing on one (any tool) passes on every held VM of its group, in 10 ms lockstep quanta, so "
        "networked guests stay in step. step_all runs a group; record_stop_all renders its recordings "
        "side by side on the shared clock."
    ),
)



class _VMState:
    """What the tools keep about one VM. The selected VM's state lives in the module globals below,
    which every tool uses; _select() swaps another VM's in."""

    def __init__(self):
        self.vm: VM | None = None
        self.held = True
        self.mouse_state: dict = {}
        self.record_dirs: list[Path] = []
        self.snapshots: dict[str, dict] = {}
        self.last_dir: Path | None = None    # the VM folder last created or started under this name


_vms: dict[str, _VMState] = {}          # by name; "main" unless a tool names another
_current = "main"
_lock = threading.RLock()               # one tool call at a time: the globals belong to one VM
_groups: dict[str, str] = {}            # VM name -> its group; held VMs in a group step together
_quantum_ms = 10                        # their lockstep quantum


def _group_of(name: str) -> str:
    return _groups.get(name, "default")


def _save_current() -> None:
    st = _vms.setdefault(_current, _VMState())
    st.vm, st.held, st.mouse_state, st.record_dirs, st.snapshots, st.last_dir = (
        _vm, _held, _mouse_state, _record_dirs, _snapshots, _last_dir)


def _select(name: str) -> None:
    global _current, _vm, _held, _mouse_state, _record_dirs, _snapshots, _last_dir
    if name == _current:
        return
    _save_current()
    st = _vms.setdefault(name, _VMState())
    _current = name
    _vm, _held, _mouse_state, _record_dirs, _snapshots, _last_dir = (
        st.vm, st.held, st.mouse_state, st.record_dirs, st.snapshots, st.last_dir)


VM_PARAM_DOC = ("\n\nvm: which VM, by name, when the server runs more than one (vm_start(vm=\"p2\", ...) starts "
                "one called p2). By default the one last named; \"main\" if none has been.")


def tool():
    """Register a function as an MCP tool, with an optional vm argument that picks the VM it acts on.

    Whatever the tool raises reaches the client as the error's own message: the MCP library passes on
    only a ToolError's text, and reports anything else as just "Error executing tool X". The function
    itself is returned unchanged, so Python callers still use the selected VM and see the original
    exceptions."""
    register = mcp.tool()

    def decorate(fn):
        sig = inspect.signature(fn, eval_str=True)

        @functools.wraps(fn)
        def wrapper(*args, vm: str | None = None, **kwargs):
            with _lock:
                try:
                    if vm is not None:
                        _select(vm)
                    return fn(*args, **kwargs)
                except ToolError:
                    raise
                except DebuggerStopped as e:   # say where it stopped, in full, while the CPU is there
                    try:        # (the vm parameter hides vm() here; _vm is the selected VM)
                        report = _stop_report(_vm, e.why, heading=False)
                    except Exception as e2:
                        report = f"(no stop report: {type(e2).__name__}: {e2})"
                    raise ToolError(f"{e}\n{report}") from e
                except (AutomationError, ValueError, FileNotFoundError) as e:
                    raise ToolError(str(e)) from e
                except Exception as e:      # still worth seeing: say what kind of failure it was
                    raise ToolError(f"{type(e).__name__}: {e}") from e
                finally:
                    _save_current()

        if "vm" not in sig.parameters:
            wrapper.__signature__ = sig.replace(parameters=[
                *sig.parameters.values(),
                inspect.Parameter("vm", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=str | None)])
            wrapper.__doc__ = (fn.__doc__ or "") + VM_PARAM_DOC
        register(wrapper)
        return fn

    return decorate


_vm: VM | None = None
_held = True


def vm() -> VM:
    if _vm is None or not _vm.running():
        raise AutomationError("no VM running; call vm_start first")
    return _vm


def _advance(ms: int) -> None:
    """Let ms of emulated time pass: exactly, if held; approximately, if free-running."""
    if ms <= 0:
        return
    if _held:
        _step(ms)
    else:
        _sleep_pumping(ms / 1000)


def _sleep_pumping(seconds: float) -> None:
    """Sleep while a released VM runs. A tool holds the server lock, which the serial pump thread
    needs, so pump the released VMs' serial peers and links here meanwhile."""
    end = time.monotonic() + seconds
    while True:
        if _serial_peers or _serial_links:
            with _lock:          # a tool holds it already; a direct Python caller may not
                free = [(n, st) for n, st in _running_states() if not st.held and _has_serial(n)]
                if free:
                    _pump_serial(free)
        left = end - time.monotonic()
        if left <= 0:
            return
        time.sleep(min(left, 0.001 if (_serial_peers or _serial_links) else left))


def _step(ms: int) -> dict:
    """Step the selected VM ms, and every other held VM in its group with it, in lockstep."""
    states = [(n, st) for n, st in _group_states(_group_of(_current)) if st.held]
    if (len(states) > 1 or _has_serial(_current)) and any(n == _current for n, _ in states):
        _run_in_lockstep(states, ms, _quantum_ms)
        return vm().auto.status()
    return vm().auto.step(ms)


def _wait(native, timeout_ms: int, carry=None) -> dict:
    """Run a native wait (native(timeout_ms) -> reply with "matched") on the selected VM. With other
    held VMs in its group, they step with it a quantum at a time, concurrently; when the wait is
    satisfied part way through a quantum, the selected VM is brought up to the others' time.
    carry(reply) is called between quanta, for waits that continue from where the last left off."""
    from concurrent.futures import ThreadPoolExecutor

    states = [(n, st) for n, st in _group_states(_group_of(_current)) if st.held]
    if (len(states) <= 1 and not _has_serial(_current)) or not any(n == _current for n, _ in states):
        return native(timeout_ms)
    me = vm()
    others = [st for n, st in states if n != _current]
    waited = 0
    with ThreadPoolExecutor(len(states)) as pool:
        while True:
            q = max(1, min(_quantum_ms, timeout_ms - waited))
            before = me.auto.status()["ms"]
            jobs = [pool.submit(st.vm.auto.step, q) for st in others]
            r = native(q)
            for j in jobs:
                j.result()
            ran = r["ms"] - before
            if ran < q:
                me.auto.step(q - ran)
            _pump_serial(states)
            waited += q
            if r.get("matched") or waited >= timeout_ms:
                return r
            if carry:
                carry(r)


def _snapshot(max_width: int) -> tuple[bytes, dict]:
    v = vm()
    info = v.auto.screenshot()
    img = PILImage.open(io.BytesIO(info.pop("png")))
    img.load()
    if max_width and img.width > max_width:
        img = img.resize((max_width, round(img.height * max_width / img.width)), PILImage.Resampling.BILINEAR)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue(), info


def _time_note(info: dict) -> str:
    note = f"emulated t={info.get('ms')}ms frame={info.get('frames')}"
    if info.get("stopped") == "debugger":
        note += "; STOPPED: 86Box's GDB stub has the CPU stopped"
    return note


# Lifecycle -----------------------------------------------------------------




@tool()
def vm_create(vm_dir: str, cylinders: int = 993, heads: int = 16, sectors: int = 63,
              config: str | None = None, nvr: str | None = None) -> str:
    """Create a VM in vm_dir with a blank hard disk, ready for installing an OS from floppy or CD.

    The machine is a 486DX2-66 with 16 MB, unless config names an 86box.cfg to copy: then that
    machine, with its first hard disk replaced by the new blank one. nvr is a saved CMOS (.nvr file,
    or a folder of them) so the BIOS boots without stopping at setup; by default the bundled one is
    used when the machine is the default 486DX2-66. The default geometry, 993/16/63, matches a 512 MB
    CompactFlash card. To boot from media: vm_start (held, so the machine hasn't run yet), then
    floppy_insert or cdrom_insert, then step. The bundled CMOS boots from C: first, so once an
    installer has partitioned the disk, change the boot sequence in BIOS setup to boot the floppy.
    """
    d = Path(vm_dir).expanduser()
    if (d / "86box.cfg").exists():
        raise FileExistsError(f"{d} already has an 86box.cfg")
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "hdd.img", "wb") as f:
        f.truncate(cylinders * heads * sectors * 512)
    write_config(d, cylinders, heads, sectors, template=config)
    cmos = prime_nvr(d, nvr)
    global _last_dir
    _last_dir = d.resolve()
    mb = cylinders * heads * sectors * 512 // (1024 * 1024)
    return f"created {d} ({machine_of(d)}) with a blank {mb} MB disk ({cylinders}/{heads}/{sectors}); {cmos}"


@tool()
def dos_create_vm(vm_dir: str, base_image: str | None = None, cylinders: int = 993,
                  heads: int = 16, sectors: int = 63, autoexec: str = "@ECHO OFF\nPROMPT $P$G\n",
                  config: str | None = None, nvr: str | None = None) -> str:
    """Create a new VM in vm_dir with a fresh bootable DOS hard disk.

    The machine is a 486DX2-66 with 16 MB, unless config names an 86box.cfg to copy (its first hard
    disk becomes the new DOS disk). nvr: a saved CMOS file or folder, as for vm_create.

    The default geometry, 993/16/63, matches a 512 MB CompactFlash card. The disk uses 86Box's RAM-disk
    speed (no seek or rotation delays). DOS system files are taken from base_image, a bootable DOS hard
    disk image (default: $BOX86_DOS_BASE_IMG).
    """
    base_image = base_image or os.environ.get("BOX86_DOS_BASE_IMG")
    if not base_image:
        raise ValueError("pass base_image (a bootable DOS hard disk image) or set BOX86_DOS_BASE_IMG")
    d = Path(vm_dir).expanduser()
    if (d / "86box.cfg").exists():
        raise FileExistsError(f"{d} already has an 86box.cfg")
    d.mkdir(parents=True, exist_ok=True)
    img = d / "hdd.img"
    disk.make_dos_disk(img, Path(base_image).expanduser(), (cylinders, heads, sectors))
    disk.write_text(img, "AUTOEXEC.BAT", autoexec)
    write_config(d, cylinders, heads, sectors, template=config)
    cmos = prime_nvr(d, nvr)
    global _last_dir
    _last_dir = d.resolve()
    mb = cylinders * heads * sectors * 512 // (1024 * 1024)
    return f"created {d} ({machine_of(d)}) with a {mb} MB DOS disk ({cylinders}/{heads}/{sectors}); {cmos}"


@tool()
def dos_install_files(paths: list[str], dest_dir: str = "\\", vm_dir: str | None = None) -> str:
    """Copy host files/directories onto the VM's C: drive, e.g. dest_dir="\\GAME".

    The VM must be stopped (vm_stop): 86Box caches the disk, so writing to it while running corrupts it.
    No size limit, unlike dos_put_floppy. vm_dir defaults to the last VM started.
    """
    if _vm is not None and _vm.running():
        raise AutomationError("stop the VM first (vm_stop); then dos_install_files, then vm_start")
    target = VM(vm_dir) if vm_dir else _vm
    if target is None:
        raise ValueError("no VM known yet; pass vm_dir")
    copied = disk.put_files(target.hdd_image(), paths, dest_dir)
    return f"copied {', '.join(copied)} to C:{dest_dir}"


@tool()
def dos_get_files(paths: list[str], dest_dir: str, vm_dir: str | None = None) -> str:
    """Copy files from the VM's C: drive to a host directory: the way back from dos_install_files,
    e.g. a build's outputs (paths=["\\SRC\\*.EXE", "\\SRC\\*.MAP"]). Wildcards work, and a
    directory is copied whole; existing host files are overwritten; DOS timestamps are kept.

    The VM must be stopped (vm_stop): while 86Box runs, its cached writes may not be on the disk yet.
    vm_dir defaults to the last VM started.
    """
    if _vm is not None and _vm.running():
        raise AutomationError("stop the VM first (vm_stop): its latest writes may still be in 86Box's cache")
    target = VM(vm_dir) if vm_dir else _vm
    if target is None:
        raise ValueError("no VM known yet; pass vm_dir")
    copied = disk.get_files(target.hdd_image(), paths, dest_dir)
    if not copied:
        return "nothing matched"
    return f"copied {len(copied)} to {Path(dest_dir).expanduser()}: {', '.join(copied)}"


_binary: Path | None = None     # chosen with vm_start(binary=...); sticks for the session


def _find_binary(given: str) -> Path:
    """An 86Box executable, from a path to one, a bare name on PATH (86Box-nightly.exe), a CMake build
    folder, or an 86Box checkout."""
    path = Path(given).expanduser()
    if not path.is_absolute():
        on_path = shutil.which(given) if not (Path.cwd() / path).exists() and os.sep not in given \
            and "/" not in given else None
        path = Path(on_path) if on_path else Path.cwd() / path
    exe = "86Box.exe" if os.name == "nt" else "86Box"
    if path.is_dir():
        candidates = [path / "src" / exe, path / exe] + sorted(path.glob(f"*/src/{exe}"))
        found = next((c for c in candidates if c.is_file()), None)
        if found is None:
            raise FileNotFoundError(f"no {exe} in {path}: looked for src/{exe}, {exe} and */src/{exe} "
                                    "(a build folder, or a checkout with one inside)")
        return found
    if not path.exists():
        raise FileNotFoundError(f"86Box binary {path} not found")
    return path


def _state_file() -> Path:
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
    return Path(base or Path.home() / ".cache").expanduser() / "box86mcp" / "last_vm"


def _remember_vm_dir(vm_dir: Path) -> None:
    try:
        f = _state_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(str(vm_dir) + "\n")
    except OSError:
        pass        # only a convenience


_last_dir: Path | None = None   # the folder the selected VM last created or started


def _default_vm_dir() -> str:
    if _last_dir is not None:
        return str(_last_dir)
    if _vm is not None and _vm.vm_dir is not None:
        return str(_vm.vm_dir)
    if os.environ.get("BOX86_VM_DIR"):
        return os.environ["BOX86_VM_DIR"]
    try:
        last = _state_file().read_text().strip()
        if last and (Path(last) / "86box.cfg").exists():
            return last
    except OSError:
        pass
    raise ValueError("no VM to start: pass vm_dir, a folder with an 86box.cfg (vm_create or dos_create_vm "
                     "makes one), or set BOX86_VM_DIR")


@tool()
def vm_start(vm_dir: str | None = None, held: bool = True, window: bool | None = None, com1_log: bool = False,
             debugger: bool = False, binary: str | None = None, group: str | None = None,
             serial: list[int] | None = None, keep_config: bool = False) -> str:
    """Boot the 86Box machine whose 86box.cfg lives in vm_dir. Without vm_dir: the VM this session
    last created or started, else $BOX86_VM_DIR, else the last VM started by any session.

    held=True (default) freezes emulated time between tool calls, for deterministic, turn-based control.
    window=True shows the 86Box window on the host's display so a person can watch (and also type),
    and window=False runs without one. By default the window shows on Windows, and not elsewhere
    (BOX86_WINDOW=1 or 0 sets the default).
    serial: COM ports to carry over the automation socket, both ways and in emulated time, e.g. [1]
    or [1, 2]: serial_read, wait_for_serial and serial_write use them, and serial_attach and
    serial_link put something at the other end. Needs an 86Box with the automation serial backend.
    com1_log=True, for an 86Box without it, captures COM1 output only, through a file; it's off by
    default because with it, runs aren't always exactly reproducible.
    debugger=True attaches to 86Box's GDB stub for breakpoint_set, run_until_break,
    step_instructions, debug_continue, io_read/io_write and the PCI tools; it needs 86Box built with
    -D GDBSTUB=ON.
    binary: the 86Box to run (built with -D AUTOMATION=ON): the executable's path or its name on PATH,
    or a CMake build folder or 86Box checkout to find it in (build/src/86Box, for a worktree). Paths
    are absolute, or relative to the server's working directory. It sticks for the rest of the session; by default $BOX86_BINARY. To compare or
    bisect builds: vm_start(binary=A), measure, vm_stop, then binary=B.
    group: the lockstep group (see vm_group); by default the VM's earlier one, else "default", so
    VMs started together step together.
    keep_config: the VM's 86box.cfg is put back as it was when 86Box exits, however it exits
    (vm_stop, the guest powering off, the window closed, this server gone): the edits vm_start makes
    (uuid, serial ports, the debugger's port) and 86Box's own rewrite (mounted media, image history,
    settings changed in the window) are undone. keep_config=True keeps them.
    vm_handoff gives a running VM to a person, in its window.
    """
    global _vm, _held, _last_dir
    if group is not None:
        _groups[_current] = group
    if vm_dir is None:
        vm_dir = _default_vm_dir()
    if _vm is not None and _vm.running():
        _vm.stop()
    global _binary
    if binary:
        _binary = _find_binary(binary)
    _vm = VM(vm_dir, binary=_binary) if _binary else VM(vm_dir)
    _detach_serial(_current)
    status = _vm.start(held=held, window=window, com1_log=com1_log, debugger=debugger, serial_ports=serial,
                       keep_config=keep_config)
    _held = held
    _last_dir = _vm.vm_dir
    _remember_vm_dir(_vm.vm_dir)
    extras = (", windowed" if _vm.windowed else "") + (f", debugger on port {_vm.gdb_port}" if debugger else "")
    return (f"86Box {status.get('version')} ({_vm.binary}) running from {vm_dir} "
            f"({'held' if held else 'real-time'}{extras}). Log: {_vm.log_path}{_held_window_note(_vm, held)}")


def _held_window_note(v, held: bool) -> str:
    """For a held VM with a window: a person typing or clicking in it sees nothing happen."""
    if not (held and getattr(v, "windowed", False)):
        return ""
    return ("\nNote: the machine is held, so it only runs inside tool calls: keys and clicks a person "
            "gives the window wait until then. release lets them use it; vm_handoff hands it over.")


@tool()
def vm_attach(endpoint: str, token: str | None = None, gdb_port: int | None = None) -> str:
    """Control an 86Box that is already running, possibly on another machine, instead of starting one.

    endpoint: "tcp:<host>:<port>" or "unix:<path>". token: the contents of the token file that 86Box
    wrote at startup (for TCP, unless 86Box runs with --automation-insecure). gdb_port: its GDB stub's
    port, for the debugger tools, if 86Box doesn't say (86Box from before 2026-10-22; default 12345);
    the stub is reached on the endpoint's host.

    Over the connection, with an 86Box from 2026-10-22 or later: media (an image file on this
    machine given to floppy_insert or cdrom_insert, a .cue with its tracks, and the images
    dos_put_floppy and cdrom_insert(files=) build) is sent to 86Box, into its VM directory's
    automation-media folder, and vm_status's log comes from 86Box. A path that isn't a file here,
    or any path with an older 86Box, is a path on 86Box's machine. A floppy the guest writes to
    changes the copy there, not the file here. Screenshots, and recordings (frames and sound, with an
    86Box from 2026-10-20 or later), come back over the connection: record_start's directory is on
    this machine. vm_create, dos_create_vm and dos_install_files work on VM folders on this machine
    only.
    """
    global _vm, _held
    if _vm is not None and _vm.running():
        _vm.stop()
    from .vm import AttachedVM

    _vm = AttachedVM(endpoint, token, gdb_port)
    status = _vm.auto.status()
    _held = bool(status.get("held"))
    info = _vm.auto.info()
    return (f"attached to 86Box {status.get('version')} at {endpoint}: {info.get('machine_name')}, "
            f"{'held' if _held else 'running in real time'}, emulated t={status.get('ms')}ms")


@tool()
def vm_stop(power_off: bool = True, soft: bool = False, timeout_s: int = 60) -> str:
    """Power off the emulated machine and exit 86Box.

    soft=True presses the power button instead, like 86Box's "Power off (soft)": the machine runs in
    real time until the guest shuts itself down (an ACPI OS such as Windows 98 does), for up to
    timeout_s seconds. If it hasn't by then, it's left running, released; call vm_stop again to cut
    the power. A machine with no power button at all is just powered off.
    For a VM joined with vm_attach, power_off=False just disconnects and leaves it running.
    """
    global _held
    from .vm import AttachedVM

    if _vm is None or not _vm.running():
        return "no VM running"
    _detach_serial(_current)
    if soft and power_off:
        stopped = _vm.power_off_soft(timeout_s)
        _held = False
        if not stopped:
            return (f"pressed the power button, but 86Box is still running after {timeout_s}s; the machine "
                    "is released. vm_stop() cuts the power")
        return "powered off (soft); 86Box exited"
    if isinstance(_vm, AttachedVM):
        if not power_off:
            _vm.stop()
            return "disconnected; the VM is still running"
        _vm.power_off()
        return "powered off the attached VM (86Box exited)"
    _vm.stop()
    return "stopped"


@tool()
def vm_handoff() -> str:
    """Give the running VM to a person, in its 86Box window, instead of stopping it.

    It is released to real time (fast forward off) and this server lets go of it: 86Box keeps
    running after the server exits or reconnects, until the person closes its window. Then its
    86box.cfg is put back as it was before vm_start (unless that had keep_config=True). Needs a VM
    started here with window=True; for one joined with vm_attach, use vm_stop(power_off=False).
    """
    global _held
    from .vm import AttachedVM

    if _vm is None or not _vm.running():
        return "no VM running"
    if isinstance(_vm, AttachedVM):
        raise ValueError("an attached VM isn't this server's to hand over: vm_stop(power_off=False) disconnects")
    _detach_serial(_current)
    vm_dir, restore = _vm.vm_dir, _vm.restore_config
    pid = _vm.handoff()
    _held = False
    after = ("its 86box.cfg is put back as it was" if restore else "its 86box.cfg keeps this run's changes")
    return (f"handed over: {vm_dir} runs in real time in its window (guard pid {pid}), no longer controlled "
            f"here. When the window is closed, {after}.")


@tool()
def vm_restart(commands: list[str] | None = None, wait_text: str | None = None, relaunch: bool = False,
               timeout_ms: int = 60000) -> str:
    """Reboot the VM and get it back to a known point, keeping what is attached to its COM ports.

    For when a program in the guest is stuck (a debug server left waiting by a debugger that died):
    one call instead of stopping, starting, re-attaching serial peers and retyping commands.

    By default a hard reset (power cycle) inside the same 86Box: serial_attach peers and serial_link
    cables stay as they are, so a pty keeps its path, a TCP peer its port, and the trace and its log
    file carry on (with a "restart" marker). relaunch=True exits 86Box and starts it again with the
    same options (binary, window, debugger, serial ports) and hands the same peers and cables to the
    new process: use it if 86Box itself is wedged, or after editing 86box.cfg. With the debugger, a
    reset keeps breakpoints and loaded symbols (but a program may load at another segment after the
    reboot: load_symbols again); a relaunch starts with none.

    commands: DOS commands to run once the prompt is back, each waiting for the prompt to return.
    wait_text: text to wait for at the end instead; with commands, the last one is only typed, not
    waited on, for a program that doesn't return (a server: `serserv -tr=std`, wait_text="Press 'q'").
    Without either, it waits for a DOS prompt. Booting and commands run held; a VM that was released
    is released again at the end. timeout_ms (emulated) applies to each wait.
    """
    global _vm, _held
    from .vm import AttachedVM

    v = vm()
    was_held = _held
    name = _current
    if not was_held:
        hold()
    peers = {k: e for k, e in _serial_peers.items() if k[0] == name}
    links = [l for l in _serial_links if any(e.vm_name == name for e in l)]
    if relaunch:
        if isinstance(v, AttachedVM):
            raise ValueError("relaunch needs a VM this server started; reset (the default) works on attached ones")
        opts = dict(held=True, window=v.windowed, debugger=v.gdb is not None,
                    keep_config=not v.restore_config,
                    serial_ports=sorted(v.serial_ports), com1_log=1 in v.serial_logs and 1 not in v.serial_ports)
        for k in peers:
            del _serial_peers[k]         # kept open: they move to the new process
        for l in links:
            _serial_links.remove(l)
        try:
            v.stop()
            _vm = v = VM(v.vm_dir, binary=v.binary)
            v.start(**opts)
            _held = True
        finally:
            _serial_peers.update(peers)
            _serial_links.extend(links)
        for (_, port), end in peers.items():
            end.next, end.carry, end.lines = v.auto.serial_out(port, 0, 1)["pos"], b"", None
        for l in links:
            for end in l:
                if end.vm_name == name:
                    end.next, end.carry = v.auto.serial_out(end.port, 0, 1)["pos"], b""
        _ensure_serial_pump_thread()
        how = f"relaunched 86Box ({v.binary})"
    else:
        v.auto.call("reset hard")
        how = "hard reset"
        # The old screen (and its prompt) lasts until the video BIOS clears it: don't take it for the new one.
        waited = 0
        while _at_prompt(v) is not None and waited < 10000:
            _advance(50)
            waited += 50
    ms = v.auto.status().get("ms", 0)
    for end in peers.values():
        end.trace.note(ms, f"restart ({how})")
    for l in links:
        l[0].trace.note(ms, f"restart of {name} ({how})")

    steps = []
    cmds = list(commands or [])
    last = cmds.pop() if cmds and wait_text else None
    for cmd in cmds:
        out = dos_run(cmd, timeout_ms=timeout_ms)
        if out.startswith(("NOT TYPED", "TIMED OUT")):
            raise AutomationError(f"after the {how}, {cmd!r}: {out}")
        steps.append(cmd)
    if last is not None:
        if not _wait_prompt(v, timeout_ms):
            raise AutomationError(f"after the {how}, no DOS prompt to type {last!r} at:\n{_screen_or_note(v)}")
        _type(last + "\n", 40)
        steps.append(last)
    if wait_text:
        if not wait_for_text(wait_text, timeout_ms).startswith("found"):
            raise AutomationError(f"after the {how}, {wait_text!r} didn't appear within {timeout_ms} ms:\n"
                                  f"{_screen_or_note(v)}")
    elif not steps and not _wait_prompt(v, timeout_ms):
        raise AutomationError(f"after the {how}, no DOS prompt within {timeout_ms} ms:\n{_screen_or_note(v)}")
    if not was_held:
        release()
    kept = [f"{e.peer.kind} on COM{p}" for (_, p), e in peers.items()] + \
        [f"link {l[0].vm_name} COM{l[0].port} - {l[1].vm_name} COM{l[1].port}" for l in links]
    return (f"{how}" + (f"; kept {', '.join(kept)}" if kept else "") +
            (f"; ran {steps}" if steps else "") + (f"; {wait_text!r} showing" if wait_text else "; at the prompt") +
            ("; released again" if not was_held else "") + f"\n{_screen_or_note(v)}")


@tool()
def vm_status() -> dict:
    """Emulated time, frame count, held state, video mode, and the tail of the 86Box log."""
    v = vm()
    s = v.auto.status()
    s.pop("ok", None)
    s["log_tail"] = v.log_tail(10)
    return s


@tool()
def vm_info() -> dict:
    """What the running emulator actually is: 86Box version, machine, CPU and clock, RAM, video and
    sound cards, mounted disk/floppy/CD images, emulation speed, and resets so far.

    hard_resets/soft_resets count every CPU reset, including ones the guest causes itself (a triple
    fault, or a reboot through the keyboard controller). A soft_resets count that goes up unexpectedly
    usually means a crash. speed_percent is measured while running; 100 = real time.
    Each floppy and CD-ROM gives its image as a plain path, with write_protected true or false.
    """
    return _media_paths(vm().auto.info())


def _media_paths(info: dict) -> dict:
    """86Box marks a write-protected image by a wp:// prefix on its path: give the path as it is on
    disk, and say so in write_protected instead."""
    for kind in ("floppy", "cdrom"):
        for m in info.get(kind, []):
            f = m.get("file") or ""
            m["write_protected"] = f.startswith("wp://")
            if m["write_protected"]:
                m["file"] = f[len("wp://"):]
    return info


def _running_states() -> list[tuple[str, _VMState]]:
    _save_current()
    return [(n, st) for n, st in _vms.items() if st.vm is not None and st.vm.running()]


def _group_states(group: str | None) -> list[tuple[str, _VMState]]:
    """The running VMs of a group; None: the current VM's group."""
    group = _group_of(_current) if group is None else group
    return [(n, st) for n, st in _running_states() if _group_of(n) == group]


def _set_held(name: str, st: _VMState, held: bool) -> None:
    global _held
    st.held = held
    if name == _current:
        _held = held


def _align(states) -> dict[str, int]:
    """Hold every VM, then step the ones behind up to the one furthest along. Returns the times."""
    for name, st in states:
        st.vm.auto.hold()
        _set_held(name, st, True)
    ms = {name: st.vm.auto.status()["ms"] for name, st in states}
    lead = max(ms.values())
    for name, st in states:
        if ms[name] < lead:
            st.vm.auto.step(lead - ms[name])
    return {name: st.vm.auto.status()["ms"] for name, st in states}


@tool()
def vm_list() -> list[dict]:
    """The VMs this server knows: name, group, folder, 86Box binary, running, held, emulated time.
    The one marked current is the one tools act on without a vm argument."""
    _save_current()
    out = []
    for name, st in _vms.items():
        v = st.vm
        if v is None:
            continue                    # a name that never had a VM
        running = v.running()
        out.append({"name": name, "group": _group_of(name), "current": name == _current, "running": running,
                    "vm_dir": str(v.vm_dir) if v.vm_dir else None,
                    "binary": str(v.binary) if hasattr(v, "binary") else None,
                    "held": st.held if running else None,
                    "ms": v.auto.status()["ms"] if running else None})
    return out


@tool()
def step_all(ms: int, quantum_ms: int | None = None, group: str | None = None) -> str:
    """Run every running VM of a group ms of emulated time in lockstep, for multiplayer between VMs.

    group: by default the current VM's ("default" unless vm_group or vm_start put it in another).
    All of them are held first, and any behind the furthest along are stepped up to it. Then they all
    run quantum_ms (default the group quantum, 10 ms) at a time, in parallel, waiting for every VM
    after each quantum, so their clocks never drift apart by more than one quantum. Packets between
    them (86Box's network switch) travel in host time, so an exchange lands within a quantum of when
    it was sent: close, but not bit-for-bit repeatable the way one held VM is. Smaller quanta are
    closer and slower. Other tools step a group together too; this is the one that needs no input.
    """
    quantum_ms = quantum_ms or _quantum_ms
    if ms <= 0 or quantum_ms <= 0:
        raise ValueError("ms and quantum_ms must be positive")
    states = _states_or_fail(group)
    t0 = time.monotonic()
    start = _align(states)
    _run_in_lockstep(states, ms, quantum_ms)
    end = {name: st.vm.auto.status()["ms"] for name, st in states}
    wall = time.monotonic() - t0
    times = ", ".join(f"{n} t={end[n]}ms" for n in end)
    return (f"{len(states)} VMs ran {ms} ms in lockstep ({quantum_ms} ms quanta), in {wall:.1f} s wall; "
            f"started at t={max(start.values())}ms; now {times}")


def _states_or_fail(group: str | None) -> list[tuple[str, _VMState]]:
    states = _group_states(group)
    if not states:
        raise AutomationError(f"no VM running in group {group or _group_of(_current)!r}; call vm_start first")
    return states


def _run_in_lockstep(states, ms: int, quantum_ms: int) -> None:
    from concurrent.futures import ThreadPoolExecutor

    rounds, rest = divmod(ms, quantum_ms)
    with ThreadPoolExecutor(len(states)) as pool:
        for q in [quantum_ms] * rounds + ([rest] if rest else []):
            list(pool.map(lambda nst: nst[1].vm.auto.step(q), states))
            _pump_serial(states)


class _SerialEnd:
    """One end of a serial link: a VM's COM port, and how far its output has been passed on."""

    def __init__(self, vm_name: str, port: int, wiring: str = "full"):
        self.vm_name, self.port, self.next, self.carry = vm_name, port, 0, b""
        self.wiring = wiring
        self.sent = 0
        self.lost = 0
        self.trace: serialtrace.SerialTrace | None = None   # shared by both ends of a link


# Null-modem cables between VMs' COM ports (each with serialN_device = automation).
_serial_links: list[tuple[_SerialEnd, _SerialEnd]] = []


def _has_serial(name: str) -> bool:
    """Whether a VM's COM ports have something at the other end that needs pumping."""
    return any(n == name for n, _ in _serial_peers) or any(e.vm_name == name for link in _serial_links for e in link)


def _pump_serial(states) -> int:
    """Between quanta: move bytes over the serial links and to and from the host-side peers.
    Returns how many bytes moved, or are still waiting to (so the real-time pump keeps up its pace)."""
    moved = 0
    if _serial_peers:
        moved += _pump_serial_peers(states)
    if _serial_links:
        moved += _pump_serial_links(states)
    return moved


def _pump_serial_links(states) -> int:
    """Each end's new output becomes the other end's input, and each end's DTR and RTS become the
    other's DSR/DCD and CTS, as a null-modem cable wires them. Both VMs are held here, so where the
    bytes land in emulated time doesn't depend on the host."""
    running = {n: st for n, st in states}
    moved = 0
    for a, b in _serial_links:
        if a.vm_name not in running or b.vm_name not in running:
            continue
        auto = {a: running[a.vm_name].vm.auto, b: running[b.vm_name].vm.auto}
        out = {}
        trace = a.trace
        for src in (a, b):
            r = auto[src].serial_out(src.port, src.next)
            src.next, src.lost = r["next"], src.lost + r["lost"]
            out[src] = r
            if trace:
                (trace.tx if src is a else trace.rx)(r["ms"], r["data"])
                trace.set_lines(r["ms"], f"{src.vm_name}:COM{src.port}", dtr=r["dtr"], rts=r["rts"])
        for src, dst in ((a, b), (b, a)):
            data = src.carry + out[src]["data"]
            src.carry = b""
            if data:
                taken = auto[dst].serial_in(dst.port, data)
                src.sent += taken
                src.carry = data[taken:]        # the peer's UART is behind: the rest goes next quantum
                moved += len(data)
            _set_link_lines(auto[dst], dst, out[src], out[dst])
    return moved


# How a cable drives a port's CTS, DSR and DCD, from the far end's and its own DTR and RTS.
_WIRINGS = ("full", "loopback", "none")


def _set_link_lines(auto, end: _SerialEnd, far: dict, own: dict) -> None:
    if end.wiring == "full":
        lines = far["rts"], far["dtr"], far["dtr"]
    elif end.wiring == "loopback":
        lines = own["rts"], own["dtr"], own["dtr"]
    else:
        lines = 1, 1, 1
    auto.serial_lines(end.port, cts=lines[0], dsr=lines[1], dcd=lines[2])


@tool()
def serial_link(vm_a: str, vm_b: str, port_a: int = 1, port_b: int = 1, wiring: str = "full",
                unlink: bool = False, log: str | None = None, decode: str | None = None) -> str:
    """Join two VMs' COM ports with a null-modem cable, for serial multiplayer and file transfer
    between guests. unlink=True removes it.

    Both ports need the automation backend (serialN_device = automation in each 86box.cfg), and both
    VMs must be held in one lockstep group (see vm_group): bytes cross after every lockstep quantum,
    so a quantum of 10 ms delays each byte by up to 10 ms. The guests' baud rates are their own
    business: bytes reach each guest at the rate its UART is set to.

    wiring, the handshake lines as null-modem cables wire them:
    - "full": each side's RTS drives the other's CTS, and DTR the other's DSR and DCD. Software
      that raises them (most comms programs and games) needs this.
    - "loopback": each side's own RTS drives its CTS, and DTR its DSR and DCD. The BIOS serial
      routines (INT 14h, so DOS's COPY to and from COM1) raise only DTR while receiving, which
      stalls the sender on a full cable.
    - "none": CTS, DSR and DCD always on.

    The traffic is traced both ways: serial_trace shows the latest bytes and line changes, and log
    (a file path) also writes every event to that file as it happens.
    decode: a protocol decoder that turns the traffic into readable records as it flows (see
    serial_trace; serial_decoders lists them): "owtrap" (Open Watcom remote debugging), "text".
    """
    for name in (vm_a, vm_b):
        st = _vms.get(name)
        if st is None or st.vm is None or not st.vm.running():
            raise AutomationError(f"no running VM called {name!r}")
    key = {(vm_a, port_a), (vm_b, port_b)}
    for link in list(_serial_links):
        if {(e.vm_name, e.port) for e in link} == key:
            _serial_links.remove(link)
            if link[0].trace:
                link[0].trace.close()
            if unlink:
                return f"unlinked {vm_a} COM{port_a} and {vm_b} COM{port_b}"
    if unlink:
        raise ValueError(f"no link between {vm_a} COM{port_a} and {vm_b} COM{port_b}")
    if wiring not in _WIRINGS:
        raise ValueError(f"wiring must be one of {', '.join(_WIRINGS)}")
    if _group_of(vm_a) != _group_of(vm_b):
        raise ValueError(f"{vm_a} and {vm_b} are in different groups; put them in one with vm_group")
    for name, port in ((vm_a, port_a), (vm_b, port_b)):
        if any((e.vm_name, e.port) == (name, port) for link in _serial_links for e in link):
            raise ValueError(f"{name} COM{port} is already linked")
    ends = (_SerialEnd(vm_a, port_a, wiring), _SerialEnd(vm_b, port_b, wiring))
    state = {}
    for end in ends:
        # From now on: what the guest sent before the cable was plugged in stays on its side.
        state[end] = _vms[end.vm_name].vm.auto.serial_out(end.port, 0, 1)
        end.next = state[end]["pos"]
    for end, far in (ends, ends[::-1]):
        _set_link_lines(_vms[end.vm_name].vm.auto, end, state[far], state[end])
    ends[0].trace = ends[1].trace = serialtrace.SerialTrace(f"{vm_a}:COM{port_a}>", f"<{vm_b}:COM{port_b}", log,
                                                            decode=decode)
    _serial_links.append(ends)
    extra = (f", logging to {log}" if log else "") + (f", decoding {decode}" if decode else "")
    return f"linked {vm_a} COM{port_a} and {vm_b} COM{port_b} (null modem, {wiring} handshake{extra})"


@tool()
def serial_links() -> list[dict]:
    """The serial links: each end's VM, port, bytes passed to the other end, and bytes lost because
    the guest sent more than 64 KiB within one quantum."""
    return [{"a": f"{a.vm_name} COM{a.port}", "b": f"{b.vm_name} COM{b.port}", "wiring": a.wiring,
             "a_to_b": a.sent, "b_to_a": b.sent, "lost": a.lost + b.lost,
             "waiting": len(a.carry) + len(b.carry)} for a, b in _serial_links]


class _PeerEnd:
    """A host-side peer on one VM's COM port, and how far the guest's output has gone to it."""

    def __init__(self, peer: serialpeers.Peer, start: int, trace: serialtrace.SerialTrace):
        self.peer, self.next, self.carry = peer, start, b""
        self.to_peer = self.to_guest = self.lost = 0
        self.lines: tuple | None = None
        self.trace = trace


_serial_peers: dict[tuple[str, int], _PeerEnd] = {}    # (VM name, port) -> its peer


def _pump_serial_peers(states) -> int:
    running = {n: st for n, st in states}
    moved = 0
    for (name, port), end in list(_serial_peers.items()):
        st = running.get(name)
        if st is None:
            continue
        auto = st.vm.auto
        r = auto.serial_out(port, end.next)
        end.next, end.lost = r["next"], end.lost + r["lost"]
        end.to_peer += len(r["data"])
        end.trace.tx(r["ms"], r["data"])
        end.trace.set_lines(r["ms"], "guest", dtr=r["dtr"], rts=r["rts"])
        peer = end.peer
        if getattr(peer, "pending_dial", None) is not None:
            # CONNECT reports the guest UART's speed, as a modem would report the line's.
            peer.baud = next((p.get("baud") for p in auto.info().get("serial", []) if p["port"] == port), None)
        peer.from_guest(r["data"], r["ms"], bool(r["dtr"]), bool(r["rts"]))
        data = end.carry + peer.to_guest(r["ms"])
        moved += len(r["data"]) + len(data)
        if data:
            taken = auto.serial_in(port, data)
            end.to_guest += taken
            end.carry = data[taken:]
            end.trace.rx(r["ms"], data[:taken])
        lines = peer.lines().as_tuple()
        if lines != end.lines:
            auto.serial_lines(port, *lines)
            end.lines = lines
            cts, dsr, dcd, ri = lines
            end.trace.set_lines(r["ms"], "peer", cts=cts, dsr=dsr, dcd=dcd, ri=ri)
    return moved


def _detach_serial(name: str, port: int | None = None) -> list[str]:
    """Remove a VM's peers and links (on one port, or all); returns what was removed."""
    gone = []
    for (n, p), end in list(_serial_peers.items()):
        if n == name and port in (None, p):
            end.peer.close()
            end.trace.close()
            del _serial_peers[(n, p)]
            gone.append(f"{end.peer.kind} on {n} COM{p}")
    for link in list(_serial_links):
        if any(e.vm_name == name and port in (None, e.port) for e in link):
            _serial_links.remove(link)
            if link[0].trace:
                link[0].trace.close()
            gone.append(f"link {link[0].vm_name} COM{link[0].port} - {link[1].vm_name} COM{link[1].port}")
    return gone


def _serial_port(port: int) -> int:
    v = vm()
    if port not in v.serial_ports:
        raise ValueError(f"COM{port} isn't on the automation socket: start the VM with serial=[{port}]")
    return port


@tool()
def serial_attach(port: int = 1, peer: str = "modem", dial: dict[str, str] | None = None,
                  default: str | None = None, address: str = "127.0.0.1:0", link: str | None = None,
                  detach: bool = False, log: str | None = None, decode: str | None = None) -> str:
    """Put a device on the host side of one of the VM's COM ports (started with vm_start(serial=[port])).

    peer:
    - "modem": a Hayes-compatible modem whose phone line is TCP. A terminal program in the guest
      (Telix, Procomm, Terminate) dials it as usual: ATDT 5551234 connects to the "host:port" that
      dial maps the number to ({"5551234": "127.0.0.1:2323"}), or to default for any other number;
      ATDT 127.0.0.1:2323 dials an address directly. It answers AT commands (Z, E, V, Q, H, O, S,
      &F, &C, &D, I; others are accepted), reports CONNECT at the guest's speed, raises DCD while a
      call is up, and hangs up on ATH, on +++ then ATH, when the guest drops DTR, or with NO CARRIER
      when the far end closes the connection.
    - "tcp": listens on address (port 0: any free one); the client that connects gets the guest's
      port raw, with DCD and DSR up while connected, as the far end of a null-modem cable.
    - "pty": a pseudo-terminal (POSIX) a host program opens, e.g. `minicom -D <path>`; link makes a
      symlink to it at that path.
    detach=True removes whatever is on the port (a peer or a serial_link).
    The traffic is traced both ways, with DTR/RTS and CTS/DSR/DCD/RI changes: serial_trace shows the
    latest events, and log (a file path) also writes every event to that file as it happens, with
    emulated ms, host seconds, direction, hex and ASCII. Use it to debug a serial protocol.
    decode: a protocol decoder that turns the traffic into readable records as it flows (see
    serial_trace; serial_decoders lists them): "owtrap" (Open Watcom remote debugging), "text".

    A held VM moves bytes every lockstep quantum (10 ms of emulated time): it steps in quanta so
    traffic flows during step and the wait tools too. A released VM's bytes move in host time: the
    peer's bytes reach the guest as soon as they arrive, and the guest's output is collected every
    1 ms while traffic flows (every 10 ms once the line has been quiet for 200 ms). The far end runs
    on the host's clock, so these sessions aren't reproducible run to run the way a held VM alone is.
    """
    name = _current
    if detach:
        gone = _detach_serial(name, port)
        return "removed " + ", ".join(gone) if gone else f"nothing on {name} COM{port}"
    _serial_port(port)
    if (name, port) in _serial_peers or any((e.vm_name, e.port) == (name, port) for l in _serial_links for e in l):
        raise ValueError(f"{name} COM{port} already has something attached; detach=True first")
    if peer == "modem":
        p = serialpeers.Modem(dial=dial, default=default)
    elif peer == "tcp":
        host, _, prt = address.rpartition(":")
        p = serialpeers.TcpPeer(host or "127.0.0.1", int(prt or 0))
    elif peer == "pty":
        if os.name == "nt":
            raise ValueError("pty needs a POSIX host; use peer='tcp' on Windows")
        p = serialpeers.PtyPeer(link)
    else:
        raise ValueError("peer must be modem, tcp or pty")
    v = vm()
    trace = serialtrace.SerialTrace(f"COM{port}>", f"<COM{port}", log, decode=decode)
    _serial_peers[(name, port)] = _PeerEnd(p, v.auto.serial_out(port, 0, 1)["pos"], trace)
    v.auto.serial_lines(port, *p.lines().as_tuple())
    _ensure_serial_pump_thread()
    d = p.describe()
    where = {"modem": lambda: f"dialling {default or 'nothing by default'}" + (f", numbers {dial}" if dial else ""),
             "tcp": lambda: f"listening on {d['address']}",
             "pty": lambda: f"at {d['path']}" + (f" (link {link})" if link else "")}[peer]()
    return (f"{peer} on {name} COM{port}, {where}" + (f", logging to {log}" if log else "")
            + (f", decoding {decode}" if decode else ""))


@tool()
def serial_status() -> list[dict]:
    """Every COM port with something on its host side: the peer (modem state and recent events,
    pty path, TCP address and client) and the bytes moved each way."""
    out = []
    for (name, port), end in _serial_peers.items():
        out.append({"vm": name, "port": port, **end.peer.describe(), "to_peer": end.to_peer,
                    "to_guest": end.to_guest, "lost": end.lost, "waiting": len(end.carry),
                    "trace": end.trace.describe()})
    return out + [{"link": l["a"] + " - " + l["b"], **l} for l in serial_links()]


@tool()
def serial_trace(port: int = 1, last: int = 40, since_ms: int | None = None, ascii: bool = True,
                 lines: bool = True, clear: bool = False, decode: str | None = None, view: str = "auto") -> str:
    """The latest traffic on a COM port that has a serial_attach peer or a serial_link: one line per
    chunk moved (per 10 ms quantum when held; as it arrives, or per 1-10 ms poll, when released), as `emulated_ms host_s direction hex |ascii|`, plus handshake line
    changes (guest DTR/RTS, the peer's CTS/DSR/DCD/RI). "COM1>" is the guest sending, "<COM1" bytes
    reaching it; on a link, end A's output and end B's. The trace is always on and keeps the last
    4000 events; serial_attach(log=...) or serial_link(log=...) also writes everything to a file.

    last: how many events (0 = all kept); since_ms: only events from this emulated time on;
    ascii: add the printable characters; lines: include line changes; clear: empty it after reading.

    decode: start decoding with this protocol decoder from now on ("none" stops); it can also be
    set on serial_attach/serial_link, to decode from the first byte. serial_decoders lists them.
    Decoded records are `emulated_ms host_s direction = record`: for "owtrap", each trap request
    with its fields, the reply with its round trip in ms, and link trouble (NAKs, CRC errors,
    resends, speed sync). They're kept in their own ring, so they reach much further back than the
    raw chunks; records repeated back to back (a NAK loop) are folded into one line with a count,
    and what is half done (a block still arriving, a request awaiting its reply) is listed last.
    view: "decoded", "raw" (the hex chunks), "both" interleaved, or "auto" (decoded when a decoder
    is on, else raw).
    """
    trace = _trace_for(_current, port)
    if decode is not None:
        trace.set_decoder(decode)
    rows = trace.read(last, since_ms, ascii, lines, view)
    shown = view if view != "auto" else ("decoded" if trace.decoder else "raw")
    head = f"{trace.count} events" + (f", decoder {trace.decoder.name}" if trace.decoder else "") \
        + (f", log {trace.path}" if trace.path else "")
    dropped = trace.dropped if shown != "decoded" else trace.decoded_dropped
    if dropped:
        head += (f"\nWARNING: {dropped} older {'raw ' if shown != 'decoded' else 'decoded '}events have been "
                 "dropped from the ring" + (f"; all of them are in {trace.path}" if trace.path else
                                            "; serial_attach/serial_link log=PATH keeps everything"))
    if clear:
        trace.clear()
    return head + "\n" + ("\n".join(rows) if rows else "(no traffic yet)")


def _trace_for(name: str, port: int) -> serialtrace.SerialTrace:
    end = _serial_peers.get((name, port))
    if end is not None:
        return end.trace
    for link in _serial_links:
        if any((e.vm_name, e.port) == (name, port) for e in link):
            return link[0].trace
    raise ValueError(f"nothing attached to {name} COM{port}: use serial_attach or serial_link first")


_DIRECTIONS = {"any": ("tx", "rx"), "out": ("tx",), "in": ("rx",)}


@tool()
def wait_for_serial_idle(port: int = 1, quiet_ms: int = 500, direction: str = "any", after_traffic: bool = False,
                         timeout_ms: int = 30000) -> str:
    """Run until the line on a COM port with a serial_attach peer or serial_link has been quiet for
    quiet_ms of emulated time, and say what came last. Tells "waiting for the other end" from "busy":
    e.g. after a debugger's Go, whether the program is running (the line stays quiet) or stopped at
    a breakpoint (the debugger's requests and the replies, then quiet again).

    direction: "any" (default), "out" (the guest sending; end A on a link) or "in" (bytes reaching
    the guest; end B's output). Quiet time counts from the latest bytes that way, even before this
    call: a line already quiet long enough returns at once, unless after_traffic=True, which first
    waits for at least one byte that way (to let an exchange you just started begin and finish).
    Held: exact, in steps of the lockstep quantum. Released: in host time while the VM runs.
    Returns the quiet time and the last records (decoded, if a decoder is on; see serial_trace).
    """
    if direction not in _DIRECTIONS:
        raise ValueError("direction must be any, out or in")
    v = vm()
    trace = _trace_for(_current, port)
    sides = _DIRECTIONS[direction]
    start = v.auto.status()["ms"]
    seen = {s: trace.last_ms[s] for s in sides}

    def last() -> int | None:
        times = [t for t in (trace.last_ms[s] for s in sides) if t is not None]
        return max(times) if times else None

    def moved() -> bool:
        return any(trace.last_ms[s] != seen[s] for s in sides)

    poll = _quantum_ms
    while True:
        now = v.auto.status()["ms"]
        quiet_since = max(start, last() or start) if after_traffic else (last() if last() is not None else start)
        if (not after_traffic or moved()) and now - quiet_since >= quiet_ms:
            tail = "\n".join(trace.read(8))
            what = f"last bytes {'either way' if direction == 'any' else direction} at {last()} ms" \
                if last() is not None else "no bytes yet"
            return f"quiet for {now - quiet_since} ms at t={now}ms ({what})\n{tail}"
        if now - start >= timeout_ms:
            state = "no traffic came" if after_traffic and not moved() else \
                f"still busy: last bytes at {last()} ms"
            return f"TIMED OUT after {timeout_ms} ms ({state})\n" + "\n".join(trace.read(8))
        _advance(poll)


@tool()
def serial_decoders() -> dict[str, str]:
    """The protocol decoders that serial_attach, serial_link and serial_trace take as decode=."""
    from . import decoders
    return decoders.names()


@tool()
def serial_decode_log(log: str, decode: str, last: int = 200, raw: bool = False) -> str:
    """Decode a log file written by serial_attach/serial_link(log=...) with a protocol decoder, as
    serial_trace would show it: for a session that ran without decode=, or one long enough that the
    ring lost its start. last: how many lines from the end (0 = all); raw=True interleaves the hex.
    From a shell: python3 -m box86mcp.decoders DECODER LOGFILE."""
    from . import decoders
    lines = decoders.decode_log(log, decode, raw=raw)
    total = len(lines)
    lines = lines[-last:] if last else lines
    return f"{total} lines" + (f", the last {len(lines)}" if len(lines) < total else "") + "\n" + "\n".join(lines)


_pump_thread: threading.Thread | None = None

# Real-time pump pacing (host seconds). Bytes from a host peer wake the pump at once; the guest's
# output has to be polled (86Box doesn't announce it), quickly while traffic flows and slowly when
# the link has been quiet for a while, so an idle link costs 100 polls a second, not 1000.
_PUMP_FAST_S = 0.001
_PUMP_IDLE_S = 0.01
_PUMP_LINGER_S = 0.2


def _peer_wait_fds(names: set) -> list:
    """Wake-up descriptors of the peers on these (released) VMs. A held VM's peer is left out:
    its bytes wait for the VM to step, and its readable pty would keep the pump spinning."""
    fds = []
    for (name, _port), end in list(_serial_peers.items()):
        if name not in names:
            continue
        try:
            fds += end.peer.wait_fds()
        except Exception:
            pass
    return fds


def _ensure_serial_pump_thread() -> None:
    """Released (real-time) VMs don't step through the server, so a thread pumps their peers and
    links: at once when a host peer has bytes for the guest, every 1 ms while traffic flows, and
    every 10 ms once the link has been quiet for 200 ms. Held VMs are pumped as they step."""
    global _pump_thread
    if _pump_thread and _pump_thread.is_alive():
        return

    def run():
        last_traffic = 0.0
        free_names: set = set()
        while _serial_peers or _serial_links:
            busy = time.monotonic() - last_traffic < _PUMP_LINGER_S
            timeout = _PUMP_FAST_S if busy else _PUMP_IDLE_S
            fds = _peer_wait_fds(free_names)
            woke = False
            try:
                if fds:
                    woke = bool(select.select(fds, [], [], timeout)[0])
                else:
                    time.sleep(timeout)
            except (OSError, ValueError):
                time.sleep(timeout)      # a peer closed under us; the next round lists the rest
            if not _lock.acquire(timeout=0.05):
                continue                 # a tool call is running; it pumps if it steps
            moved = 0
            try:
                _save_current()
                free = [(n, st) for n, st in _running_states() if not st.held and _has_serial(n)]
                free_names = {n for n, _ in free}
                if free:
                    moved = _pump_serial(free)
                    if moved:
                        last_traffic = time.monotonic()
            except Exception:
                pass
            finally:
                _lock.release()
            if woke and not moved:
                time.sleep(_PUMP_FAST_S)  # readable but nothing to move: never spin faster than this

    _pump_thread = threading.Thread(target=run, name="serial-pump", daemon=True)
    _pump_thread.start()


@tool()
def vm_group(group: str | None = None, quantum_ms: int | None = None) -> str:
    """Put the current VM in a group (group=None just reports), or set the lockstep quantum.

    Held VMs in one group step together: any tool that lets held time pass on one of them (step,
    mouse, mouse_to, press_keys, wait_for_text...) steps them all, quantum_ms at a time, so a
    multiplayer game sees its peers keep up rather than dropping one that froze while another got
    input. Every VM starts in "default", so by default they all step together. A VM in a group of its
    own runs independently: its time passes only in its own tool calls. Joining a group brings the
    VM to the group's emulated time. quantum_ms (default 10) applies to every group.
    """
    global _quantum_ms
    if quantum_ms is not None:
        if quantum_ms <= 0:
            raise ValueError("quantum_ms must be positive")
        _quantum_ms = quantum_ms
    if group is not None:
        _groups[_current] = group
        held = [(n, st) for n, st in _group_states(group) if st.held]
        if len(held) > 1:
            _align(held)
    g = _group_of(_current)
    members = [n for n, _ in _group_states(g)]
    return f"{_current} is in group {g!r} with {', '.join(members) or 'no running VMs'}; quantum {_quantum_ms} ms"


@tool()
def hold_all(group: str | None = None) -> str:
    """Hold every running VM of a group (default: the current VM's), at the same emulated time."""
    states = _states_or_fail(group)
    at = _align(states)
    return f"held {len(states)} VMs at t={max(at.values())}ms"


@tool()
def release_all(align: bool = True, group: str | None = None) -> str:
    """Let every running VM of a group (default: the current VM's) run in real time, released
    together. With align (default), they are first brought to the same emulated time, so they start
    out level; each then paces itself to real time, and measure_speed(vm=...) shows one that falls
    behind."""
    from concurrent.futures import ThreadPoolExecutor

    states = _states_or_fail(group)
    at = _align(states) if align else {}
    for _, st in states:
        st.vm.let_cpu_run()
    with ThreadPoolExecutor(len(states)) as pool:
        list(pool.map(lambda nst: nst[1].vm.auto.release(), states))
    for name, st in states:
        _set_held(name, st, False)
    return f"released {len(states)} VMs" + (f" from t={max(at.values())}ms" if at else "")


@tool()
def measure_speed(seconds: float = 10, paced: bool = True) -> str:
    """How fast 86Box emulates this machine on this host: emulated seconds per wall second, in %.

    paced=True runs the machine in real time for `seconds` of wall time, as a person would use it:
    100 % means 86Box keeps up, and it never reads above 100 (86Box waits for real time).
    paced=False steps `seconds` of emulated time as fast as the host allows: the throughput, uncapped.
    That is the number to compare 86Box builds or settings by (vm_start(binary=...) for each, the same
    VM and workload). The machine is left held or running, as it was. The result depends on what the
    guest is doing at the time and on host load, so measure the same point of the same workload, a
    few times.
    """
    if not 0 < seconds <= 600:
        raise ValueError("seconds must be in (0, 600]")
    v = vm()
    was_held = _held
    if paced:
        v.let_cpu_run()
        v.auto.release()
        ms0, t0 = v.auto.status()["ms"], time.monotonic()
        time.sleep(seconds)
        ms1, t1 = v.auto.status()["ms"], time.monotonic()
        if was_held:
            v.auto.hold()
    else:
        if not was_held:
            v.auto.hold()
        ms0, t0 = v.auto.status()["ms"], time.monotonic()
        ms1 = v.auto.step(int(seconds * 1000))["ms"]
        t1 = time.monotonic()
        if not was_held:
            v.auto.release()
    emulated, wall = (ms1 - ms0) / 1000, t1 - t0
    pct = 100 * emulated / wall if wall else 0.0
    own = v.auto.info().get("speed_percent")
    return (f"{pct:.0f} % of real time, {'paced' if paced else 'unpaced'}: {emulated:.1f} s emulated in "
            f"{wall:.1f} s wall. 86Box's own speed_percent: {own}. "
            f"Machine left {'held' if was_held else 'running in real time'}.")


@tool()
def hold() -> str:
    """Freeze emulated time between tool calls (turn-based mode)."""
    global _held
    _held = True
    v = vm()
    return _time_note(v.auto.hold()) + _held_window_note(v, True)


@tool()
def release() -> str:
    """Let the machine run in real time between tool calls."""
    global _held
    _held = False
    v = vm()
    v.let_cpu_run()
    return _time_note(v.auto.release())


@tool()
def fast_forward(on: bool | None = None) -> str:
    """Turn 86Box's fast forward on or off (on=None just reports it), as its menu does.

    With it on, a released machine runs as fast as the host allows instead of in real time: good for
    getting through a slow install or boot. A held machine is unaffected; its steps are already unpaced.
    Released, tools that wait (press_keys, type_text) wait in host time, so more emulated time passes.
    """
    r = vm().auto.fast_forward(on)
    return f"fast forward {'on' if r.get('ff') else 'off'}; {_time_note(r)}"


@tool()
def step(ms: int) -> str:
    """Run exactly ms milliseconds of emulated time (as fast as the host allows), then hold again."""
    return _time_note(_step(ms))


@tool()
def reset(kind: str = "hard") -> str:
    """Reset the machine: kind='hard' (power cycle) or 'cad' (Ctrl+Alt+Del)."""
    if kind not in ("hard", "cad"):
        raise ValueError("kind must be 'hard' or 'cad'")
    return _time_note(vm().auto.call(f"reset {kind}"))


# Screen --------------------------------------------------------------------


@tool()
def screenshot(max_width: int = 0) -> list:
    """The current frame as an image, at the display's own resolution, so its pixels are the
    coordinates mouse_to, tablet and wait_for_screen's region take. max_width scales it down to
    that many pixels wide (smaller images, for large modes); the result then says so."""
    png, info = _snapshot(max_width)
    return [Image(data=png, format="png"), f"{info['w']}x{info['h']} native{_scaled_note(info, max_width)}, "
                                           f"{_time_note(info)}"]


def _scaled_note(info: dict, max_width: int) -> str:
    if not max_width or info["w"] <= max_width:
        return ""
    return f", scaled to {max_width}x{round(info['h'] * max_width / info['w'])} (x{max_width / info['w']:.3f})"


@tool()
def screen_text() -> str:
    """The text-mode screen as plain text (CP437 decoded), with video mode and cursor position.
    In a graphics mode it fails, saying which mode the screen is in."""
    v = vm()
    try:
        return v.auto.text().render()
    except AutomationError as e:
        if "not a text mode" not in str(e):
            raise
        raise AutomationError(_graphics_note(v)) from e


def _graphics_note(v: VM) -> str:
    """Why the text tools see nothing: the screen is in a graphics mode, and which."""
    st = v.auto.status()
    mode = st.get("bios_mode")
    what = f"BIOS mode {mode:02X}h, " if isinstance(mode, int) else ""
    return (f"the screen is in a graphics mode ({what}{st.get('w')}x{st.get('h')}), which the text tools "
            "can't read: use screenshot to see it, or wait_for_screen to wait for it to change")


def _in_graphics(v: VM) -> bool:
    try:
        v.auto.text()
        return False
    except AutomationError as e:
        return "not a text mode" in str(e)


# Input ---------------------------------------------------------------------


@tool()
def press_keys(keys: list[str], hold_ms: int = 60, gap_ms: int = 60) -> str:
    """Press keys or combos in sequence, e.g. ["enter"], ["ctrl+c"], ["up","up","space"], ["alt+f","x"].

    Names: letters, digits, f1-f12, esc, enter, space, tab, backspace, up/down/left/right, home/end,
    pageup/pagedown, insert/delete, ctrl/alt/shift (and l/r variants), kp0-kp9, pause, "ctrl+break"
    (Ctrl-Break), or hex scancodes like 0x1c (0x100 + code for E0-prefixed keys: 0x148 = Up).
    """
    v = vm()
    for combo in keys:
        codes = K.parse_combo(combo)
        v.auto.keys(True, codes)
        _advance(hold_ms)
        v.auto.keys(False, K.release_order(codes))
        _advance(gap_ms)
    return f"pressed {len(keys)} key(s); {_time_note(v.auto.status())}"


@tool()
def together(actions: list[dict], hold_ms: int = 60, gap_ms: int = 60) -> str:
    """Give several VMs input at the same emulated time, e.g. every player's order on one game tick.

    actions: one per VM, each {"vm": name} plus one of
      "keys": ["esc", "ctrl+c", ...]   key combos, pressed one after another
      "text": "Alpha\n"                typed
      "tablet": [x, y] or [x, y, buttons]   a touch at that pixel (see tablet)
      "mouse": [dx, dy] or [dx, dy, buttons]   relative motion, with buttons
      "pointer": [x, y]                  the pointer to that pixel, through MOUSEBOX (see mouse_to)
    In each round, every VM gets its next press at once (a key or character down, the finger down,
    the mouse moved and its buttons down); then the VMs run hold_ms together, everything is
    released, and they run gap_ms. Keys and text go one per round, so the k-th key reaches every VM
    at the same time. The VMs must all be held and in one group (see vm_group).
    """
    by_vm = {}
    for a in actions:
        name = a.get("vm")
        kinds = [k for k in ("keys", "text", "tablet", "mouse", "pointer") if k in a]
        if name is None or len(kinds) != 1:
            raise ValueError(f"each action needs a vm and exactly one of keys, text, tablet, mouse, pointer: {a}")
        if name in by_vm:
            raise ValueError(f"two actions for {name}")
        kind = kinds[0]
        if kind == "keys":
            seq = [("keys", K.parse_combo(c)) for c in a["keys"]]
        elif kind == "text":
            seq = []
            for ch in a["text"]:
                code, shifted = K.char_keys(ch)
                seq.append(("keys", ([K.scancode("shift")] if shifted else []) + [code]))
        elif kind == "pointer":
            seq = [("pointer", [int(n) for n in a["pointer"][:2]])]
        else:
            v = list(a[kind]) + ([1] if kind == "tablet" else [0]) * (3 - len(a[kind]))
            seq = [(kind, [int(n) for n in v[:3]])]
        by_vm[name] = seq
    _save_current()
    for name in by_vm:
        st = _vms.get(name)
        if st is None or st.vm is None or not st.vm.running():
            raise AutomationError(f"no VM running called {name!r}")
        if not st.held:
            raise ValueError(f"{name} isn't held: together needs held VMs (hold_all)")
    groups = {_group_of(n) for n in by_vm}
    if len(groups) != 1:
        raise ValueError(f"the VMs are in different groups: {sorted(groups)}")
    states = [(n, st) for n, st in _group_states(groups.pop()) if st.held]
    _align(states)
    rounds = max(len(q) for q in by_vm.values())
    if any(q[0][0] == "pointer" for q in by_vm.values()):
        hold_ms = max(hold_ms, 120)               # MOUSEBOX takes moves on a timer tick (55 ms)
    for r in range(rounds):
        now = [(n, _vms[n].vm.auto, q[r]) for n, q in by_vm.items() if r < len(q)]
        waits = {}                                # MOUSEBOX moves to see acknowledged
        for name, auto, (kind, arg) in now:            # press
            if kind == "keys":
                auto.keys(True, arg)
            elif kind == "tablet":
                auto.call(f"tablet {arg[0]} {arg[1]} {arg[2]}")
            elif kind == "pointer":
                vmobj = _vms[name].vm
                addr = _mousebox(vmobj)
                if addr is None:
                    raise ValueError(f"MOUSEBOX isn't loaded in {name}")
                waits[name] = (vmobj, addr, _mousebox_send(vmobj, addr, *_mousebox_units(vmobj, addr, arg[0], arg[1])))
            else:
                auto.mouse(arg[0], arg[1], arg[2])
        _align(states)                                    # key events take a little time each
        _run_in_lockstep(states, max(hold_ms, 1), _quantum_ms)
        for _ in range(20):                               # MOUSEBOX takes a move on a timer tick,
            waits = {n: w for n, w in waits.items()       # later if the program was in the driver
                     if _mousebox_read(w[0], w[1])["ack"] != w[2]}
            if not waits:
                break
            _run_in_lockstep(states, 30, _quantum_ms)
        if waits:
            raise AutomationError(f"MOUSEBOX didn't take the move in {', '.join(waits)} within 600 ms")
        for name, auto, (kind, arg) in now:            # release
            if kind == "keys":
                auto.keys(False, K.release_order(arg))
            elif kind == "tablet":
                auto.call(f"tablet {arg[0]} {arg[1]} 0")
                auto.call("tablet out")
            elif kind == "pointer":
                pass
            elif arg[2]:
                auto.mouse(0, 0, 0)
        _align(states)
        if gap_ms > 0:
            _run_in_lockstep(states, gap_ms, _quantum_ms)
    end = {n: st.vm.auto.status()["ms"] for n, st in states}
    return (f"{len(by_vm)} VMs got their input together in {rounds} round(s); "
            f"now t={max(end.values())}ms on all {len(states)} VMs of the group")


def _type(text: str, ms_per_key: int) -> None:
    v = vm()
    shift = K.scancode("shift")
    for ch in text:
        code, shifted = K.char_keys(ch)
        if shifted:
            v.auto.keys(True, [shift])
        v.auto.keys(True, [code])
        _advance(ms_per_key // 2)
        v.auto.keys(False, [code])
        if shifted:
            v.auto.keys(False, [shift])
        _advance(ms_per_key - ms_per_key // 2)


@tool()
def type_text(text: str, ms_per_key: int = 50) -> str:
    """Type text on the emulated keyboard (US layout). A line break in text presses Enter: put an
    actual newline character in the string. A backslash followed by n is typed as those two
    characters, as DOS paths need (C:\\NEW)."""
    _type(text, ms_per_key)
    return f"typed {len(text)} chars; {_time_note(vm().auto.status())}"


@tool()
def mouse(dx: int = 0, dy: int = 0, left: bool = False, right: bool = False, middle: bool = False,
          hold_ms: int = 30, release: bool = True) -> str:
    """Move the mouse by (dx, dy) and set buttons, run hold_ms, then release the buttons.
    release=False leaves the buttons down (held in place, e.g. a dropdown that picks on release, or
    a fire button); the next mouse call sets them again, so call with no buttons to let go. For a
    drag between two points, use mouse_drag."""
    v = vm()
    buttons = (1 if left else 0) | (2 if right else 0) | (4 if middle else 0)
    v.auto.mouse(dx, dy, buttons)
    _advance(hold_ms)
    if buttons and release:
        v.auto.mouse(0, 0, 0)
        _advance(hold_ms)
    return _time_note(v.auto.status())


@tool()
def tablet(x: int, y: int, buttons: int = 1, hold_ms: int = 30, release: bool = True) -> str:
    """Touch the screen, or put a tablet's pen, at pixel (x, y) of the frame (screenshot coordinates):
    absolute input, for a VM with a touch screen, tablet or light pen configured (86box.cfg
    [Input devices] tablet_type, e.g. microtouch_touchpen on COM1) and its guest driver loaded.

    buttons: 1 = touching (the pen's tip), 0 = hovering, other bits for a pen's side buttons.
    Runs hold_ms, then lifts the finger or pen away, unless release=False, which leaves it there
    (the next tablet call moves it: drag by calling again with release=False, then once more to
    let go). The relative mouse keeps working alongside: mouse() goes to the mouse, tablet() to the
    tablet. Needs 86Box with the automation "tablet" command.
    """
    v = vm()
    v.auto.call(f"tablet {int(x)} {int(y)} {int(buttons)}")
    _advance(hold_ms)
    if release:
        if buttons:
            v.auto.call(f"tablet {int(x)} {int(y)} 0")
            _advance(hold_ms)
        v.auto.call("tablet out")
    return _time_note(v.auto.status())


def _frame() -> PILImage.Image:
    img = PILImage.open(io.BytesIO(vm().auto.screenshot()["png"]))
    img.load()
    return img.convert("RGB")


def _changes(a: PILImage.Image, b: PILImage.Image) -> PILImage.Image:
    from PIL import ImageChops

    return ImageChops.difference(a, b).convert("L").point(lambda v: 255 if v > 24 else 0)


def _pointer_from_screen(frame: PILImage.Image, home: PILImage.Image, corner: int, hotspot: str,
                         noise: PILImage.Image | None = None):
    """Where the pointer is: the changed region versus the pointer-at-home frame, ignoring the home
    corner and anything that changes by itself (noise: e.g. a blinking caret)."""
    from PIL import ImageChops, ImageDraw

    if frame.size != home.size:
        return None
    diff = _changes(frame, home)
    if noise is not None and noise.size == diff.size:
        diff = ImageChops.subtract(diff, noise)
    ImageDraw.Draw(diff).rectangle([0, 0, corner, corner], fill=0)
    if not diff.getbbox():
        return None
    # Other things change too (a blinking caret, a clock): take the densest pointer-sized area,
    # not the bounding box of every change.
    cell = 16
    small = diff.resize((max(1, diff.width // cell), max(1, diff.height // cell)), PILImage.Resampling.BOX)
    w = small.width
    data = list(small.tobytes())
    best = max(range(len(data)), key=lambda i: sum(
        data[j] for j in (i - 1, i, i + 1, i - w, i + w) if 0 <= j < len(data) and abs(j % w - i % w) <= 1))
    cx, cy = (best % w) * cell, (best // w) * cell
    box = diff.crop((max(0, cx - 32), max(0, cy - 32), cx + cell + 32, cy + cell + 32)).getbbox()
    if not box:
        return None
    box = (box[0] + max(0, cx - 32), box[1] + max(0, cy - 32), box[2] + max(0, cx - 32), box[3] + max(0, cy - 32))
    if hotspot == "center":
        return (box[0] + box[2]) // 2, (box[1] + box[3]) // 2
    return box[0], box[1]


_mouse_state: dict = {}


# Slow moves: at most this many counts per ~10 ms (one PS/2 packet at the default 100 Hz). Guest
# drivers accelerate fast motion (Windows 3.x doubles it above 2 counts per report), which makes the
# pointer gain depend on speed; below the threshold the gain is constant and measurable.
SLOW_COUNTS = 2


def _move_counts(dx: int, dy: int, buttons: int, slow: bool = False) -> None:
    """Relative move, holding the given buttons: packet-sized chunks, or unaccelerated slow chunks."""
    v = vm()
    per, wait = (SLOW_COUNTS, 10) if slow else (250, 25)
    n = max(1, (max(abs(dx), abs(dy)) + per - 1) // per)
    sent_x = sent_y = 0
    for i in range(1, n + 1):
        tx, ty = round(dx * i / n), round(dy * i / n)
        v.auto.mouse(tx - sent_x, ty - sent_y, buttons)
        sent_x, sent_y = tx, ty
        _advance(wait)


@tool()
def mouse_drag(x1: int, y1: int, x2: int, y2: int, pointer_addr: int | None = None,
               hotspot: str = "top-left") -> str:
    """Drag with the left button from (x1, y1) to (x2, y2), e.g. a card, a window or an icon.

    Places the pointer on (x1, y1) with mouse_to, presses, moves to (x2, y2) in a few steps using the
    pointer gain mouse_to just measured (the pointer can't be tracked while it carries something),
    then releases. Check the result with a screenshot.

    If drags overshoot or the reported gain varies between calls, the guest is accelerating the
    pointer: in Windows 3.x set Control Panel > Mouse > Mouse Tracking Speed to Slow first.
    """
    v = vm()
    placed = mouse_to(x1, y1, pointer_addr=pointer_addr, hotspot=hotspot, tolerance=2)
    if not placed.startswith("at target"):
        return f"could not grab: {placed}"
    gx, gy = _mouse_state["gain"]
    v.auto.mouse(0, 0, 1)
    _advance(60)
    # Same slow, unaccelerated motion mouse_to measured its gain with.
    _move_counts(round((x2 - x1) / gx), round((y2 - y1) / gy), 1, slow=True)
    _advance(80)
    v.auto.mouse(0, 0, 0)
    _advance(100)
    return f"dragged from ({x1},{y1}) to about ({x2},{y2}); gain {gx:.2f}x{gy:.2f} px/count"


MOUSEBOX_SIG = b"MOUSEBOX"
_MB_FIELDS = ("seq", "ack", "x", "y", "xmin", "xmax", "ymin", "ymax", "xfull", "yfull",
              "dx", "dy", "buttons", "hmask")


def _mousebox(v) -> int | None:
    """Where MOUSEBOX's mailbox is in this VM (examples/touch), or None. Cached; checked on use."""
    addr = getattr(v, "_mousebox_addr", None)
    if addr is not None and v.auto.memr(addr - 3, 11) == b"\xe9" + v.auto.memr(addr - 2, 2) + MOUSEBOX_SIG:
        return addr
    data = b"".join(v.auto.memr(a, min(CHUNK, 0xA0000 - a)) for a in range(0, 0xA0000, CHUNK))
    v._mousebox_addr = None
    i = data.find(MOUSEBOX_SIG)
    while i >= 0:
        # The resident copy: a .COM's code starts at offset 100h of its segment with a near jump,
        # and the signature follows it. The name also turns up in the environment, AUTOEXEC.BAT's
        # buffers and messages, which must not be written to.
        if i >= 3 and (i - 0x103) % 16 == 0 and data[i - 3] == 0xE9:
            v._mousebox_addr = i
            break
        i = data.find(MOUSEBOX_SIG, i + 1)
    return v._mousebox_addr


def _mousebox_read(v, addr: int) -> dict:
    import struct

    raw = v.auto.memr(addr + 8, 40 + 128)
    words = struct.unpack("<14H", raw[:28])
    st = dict(zip(_MB_FIELDS, words))
    for k in ("x", "y", "xmin", "xmax", "ymin", "ymax", "xfull", "yfull", "dx", "dy"):
        st[k] = st[k] - 65536 if st[k] >= 32768 else st[k]
    st["handler"] = struct.unpack("<I", raw[28:32])[0]
    calls = struct.unpack("<64H", raw[32:160])
    st["calls"] = {f"{n:02X}h": c for n, c in enumerate(calls) if c}
    return st


def _mousebox_units(v, addr: int, x: int, y: int) -> tuple[int, int]:
    """Frame pixel -> the driver's units, over the widest range the program set (the screen)."""
    st = _mousebox_read(v, addr)
    status = v.auto.status()
    w, h = status.get("w") or 640, status.get("h") or 480
    return (int((x + 0.5) * (st["xfull"] + 1) / w), int((y + 0.5) * (st["yfull"] + 1) / h))


def _mousebox_send(v, addr: int, ux: int, uy: int) -> int:
    import struct

    seq = (_mousebox_read(v, addr)["seq"] + 1) & 0xFFFF
    v.auto.memw(addr + 12, struct.pack("<hh", ux, uy))
    v.auto.memw(addr + 8, struct.pack("<H", seq))
    return seq


@tool()
def mouse_state() -> dict:
    """How the program in a DOS VM reads the mouse, from MOUSEBOX (examples/touch) if it is loaded:
    the range it set (functions 7, 8), the widest range since its reset (the whole screen, in the
    driver's units), the driver's pointer and buttons, whether it has an event handler, and which
    INT 33h functions it has called how often. A program calling 0Ch (an event handler) may draw its
    own pointer from mickeys; 0Bh means it reads motion counters (mouselook: use relative mouse)."""
    v = vm()
    addr = _mousebox(v)
    if addr is None:
        raise ValueError("MOUSEBOX isn't loaded in this VM (examples/touch/MOUSEBOX.COM, after a mouse driver)")
    st = _mousebox_read(v, addr)
    st["address"] = addr
    return st


@tool()
def mouse_to(x: int, y: int, pointer_addr: int | None = None, hotspot: str = "top-left",
             tolerance: int = 1, max_moves: int = 10, use_mousebox: bool = True) -> str:
    """Put the pointer at (x, y), closing the loop on where it actually lands.

    Guest mouse drivers scale and accelerate relative motion, so this homes the pointer to the top-left
    corner, moves, measures, and corrects. Two ways to measure:
    - pointer_addr: physical address of the program's pointer position, two little-endian int16 (x, y).
      Exact; x/y are then in the program's own units.
    - otherwise the screen: the pointer is found by comparing with a frame taken while it sits in the
      corner, so the rest of the screen must be still (menus, installers, desktops). x/y are native
      frame pixels (screenshot reports the native size). hotspot: "top-left" for arrow pointers,
      "center" for crosshairs. Targets within ~32 px of the top-left corner can't be measured this way.
    With MOUSEBOX loaded in a DOS guest (examples/touch, after the mouse driver) and no pointer_addr,
    neither: MOUSEBOX puts the pointer there directly, for every way programs read the mouse,
    including ones that draw their own pointer from mickeys. x/y are frame pixels. Then click with
    mouse(left=True). use_mousebox=False forces the screen method.
    """
    v = vm()
    if pointer_addr is None and use_mousebox:
        addr = _mousebox(v)
        if addr is not None:
            ux, uy = _mousebox_units(v, addr, x, y)
            seq = _mousebox_send(v, addr, ux, uy)
            for _ in range(20):
                _advance(30)
                if _mousebox_read(v, addr)["ack"] == seq:
                    _advance(30)
                    st = _mousebox_read(v, addr)
                    return (f"at target via MOUSEBOX: ({x},{y}) is ({ux},{uy}) in the driver's units; the driver "
                            f"has the pointer at ({st['dx']},{st['dy']}) (range x {st['xmin']}..{st['xmax']}, "
                            f"y {st['ymin']}..{st['ymax']})")
            raise AutomationError("MOUSEBOX didn't take the move within 600 ms of emulated time: is the guest "
                                  "running DOS code (not halted in a debugger)?")
    corner = 32

    noise = None

    def measure(home):
        if pointer_addr is not None:
            raw = v.auto.memr(pointer_addr, 4)
            return int.from_bytes(raw[:2], "little", signed=True), int.from_bytes(raw[2:], "little", signed=True)
        return _pointer_from_screen(_frame(), home, corner, hotspot, noise)

    # Home in packet-sized chunks: 86Box hands motion to the guest at most 255 counts per mouse
    # packet and queues the rest, so one huge move would still be draining (and would swallow the
    # next moves) long after it was sent.
    for _ in range(12):
        v.auto.mouse(-250, -250, 0)
        _advance(25)
    _advance(50)
    home = _frame() if pointer_addr is None else None
    if home is not None:
        # Learn what changes on its own (blinking carets, clocks) while the pointer sits still.
        from PIL import ImageFilter

        _advance(270)
        noise = _changes(_frame(), home)
        _advance(270)
        noise = PILImage.composite(noise, _changes(_frame(), home), noise).filter(ImageFilter.MaxFilter(9))
    pos = None
    if pointer_addr is None:
        # Nudge out of the corner so there is something to measure; how far one count moves the
        # pointer depends on the guest's driver, so keep pushing until it shows up.
        nudge = corner * 2
        for _ in range(5):
            v.auto.mouse(nudge, nudge, 0)
            _advance(60)
            pos = measure(home)
            if pos is not None:
                break
    else:
        pos = measure(home)
    gain_x = gain_y = 1.0
    moves = 0
    while moves < max_moves:
        if pos is None:
            return ("could not find the pointer on screen. Is it visible? Some programs hide it, e.g. dialogs "
                    "meant for the keyboard; use press_keys there. Animation elsewhere on screen can also hide it.")
        ex, ey = x - pos[0], y - pos[1]
        if abs(ex) <= tolerance and abs(ey) <= tolerance:
            break
        dx, dy = round(ex / gain_x), round(ey / gain_y)
        dx = dx or (1 if ex > 0 else -1 if ex < 0 else 0)
        dy = dy or (1 if ey > 0 else -1 if ey < 0 else 0)
        _move_counts(dx, dy, 0, slow=True)
        _advance(40)
        moves += 1
        new = measure(home)
        if new is not None:
            # Learn how far one count moves the pointer; keep the estimate sane.
            if dx and new[0] != pos[0]:
                gain_x = min(max((new[0] - pos[0]) / dx, 0.1), 10.0)
            if dy and new[1] != pos[1]:
                gain_y = min(max((new[1] - pos[1]) / dy, 0.1), 10.0)
        pos = new
    if pos is None:
        return "lost the pointer while moving"
    _mouse_state.update(pos=pos, gain=(gain_x, gain_y))
    ok = abs(x - pos[0]) <= tolerance and abs(y - pos[1]) <= tolerance
    return (f"{'at' if ok else 'NOT at'} target: pointer ({pos[0]},{pos[1]}), target ({x},{y}), "
            f"{moves} corrective moves")


@tool()
def act(hold_keys: list[str] | None = None, ms: int = 150, mouse_dx: int = 0, mouse_dy: int = 0,
        mouse_buttons: int = 0, max_width: int = 0) -> list:
    """Game-loop primitive: hold keys (and mouse) for ms of emulated time, release, return a screenshot.

    With the machine held, the game is frozen between calls, so each call is one turn. Example for DOOM:
    act(["up","ctrl"], 200) = run forward firing for 0.2 s.
    The frame is at the display's resolution; max_width scales it down (as screenshot does).
    """
    v = vm()
    codes = [c for combo in (hold_keys or []) for c in K.parse_combo(combo)]
    v.auto.keys(True, codes)
    if mouse_dx or mouse_dy or mouse_buttons:
        v.auto.mouse(mouse_dx, mouse_dy, mouse_buttons)
    _advance(ms)
    v.auto.keys(False, K.release_order(codes))
    if mouse_buttons:
        v.auto.mouse(0, 0, 0)
    png, info = _snapshot(max_width)
    return [Image(data=png, format="png"), _time_note(info)]


# Waiting and DOS -----------------------------------------------------------


@tool()
def wait_for_text(text: str, timeout_ms: int = 10000) -> str:
    """Run until text appears on one row of the text-mode screen, or timeout_ms of emulated time passes.
    Text-mode screens only: a timeout says so when the screen is in a graphics mode."""
    v = vm()
    a = v.auto
    r = _wait(lambda t: a.wait_text(text, t), timeout_ms)
    if r.get("matched"):
        return f"found; {_time_note(r)}"
    note = f"; {_graphics_note(v)}" if _in_graphics(v) else ""
    return f"TIMED OUT; {_time_note(r)}{note}"


_TEXT_MODES = (0, 1, 2, 3, 7)


def _screen_key(v: VM, region: list[int] | None, ignore_rows: list[int] | None, chars_only: bool):
    """What wait_for_screen compares: the text cells (and colours) in text modes, else the pixels
    of the frame, cut to region and without ignore_rows. Returns (key, text screen or None)."""
    try:
        t = v.auto.text()
    except AutomationError:
        t = None    # 86Box answers "not a text mode" in graphics modes: compare the frame
    if t is not None and (t.mode in _TEXT_MODES
                          or t.mode > 0x13 and t.cols and t.lines and any(l.strip() for l in t.lines)):
        top, left, bottom, right = region or (0, 0, t.rows - 1, t.cols - 1)
        skip = set(ignore_rows or ())
        rows = []
        for y in range(top, min(bottom, t.rows - 1) + 1):
            if y in skip:
                continue
            rows.append(t.lines[y][left:right + 1])
            if not chars_only:
                rows.append(t.attrs[y][left:right + 1].hex())
        return "\n".join(rows), t
    img = _frame()
    if region:
        top, left, bottom, right = region
        img = img.crop((left, top, right + 1, bottom + 1))
    if ignore_rows:
        from PIL import ImageDraw
        d = ImageDraw.Draw(img)
        for y in ignore_rows:
            d.line([(0, y), (img.width, y)], fill=(0, 0, 0))
    import hashlib
    return hashlib.sha1(img.tobytes() + bytes(str(img.size), "ascii")).hexdigest(), None


@tool()
def wait_for_screen(until: str = "settle", settle_ms: int = 300, timeout_ms: int = 10000,
                    poll_ms: int | None = None, region: list[int] | None = None,
                    ignore_rows: list[int] | None = None, chars_only: bool = False,
                    keys: list[str] | None = None) -> list:
    """Run until the screen changes, or until it stops changing: instead of guessing how long to
    step after a key or click.

    until: "change" (run until the screen differs from now: the program reacted) or "settle"
    (run until it has stayed the same for settle_ms: a redraw, menu or dialog has finished).
    Text modes compare the characters and their colours (chars_only=True: characters only, e.g.
    to ignore a text-mode mouse pointer, which is drawn by changing colours); graphics modes
    compare frames. region [top, left, bottom, right] (inclusive; character cells in text modes,
    pixels in graphics modes) watches only that part; ignore_rows leaves out rows that change by
    themselves (a clock, a heap counter: Turbo Vision's status line). Polls every poll_ms of
    emulated time (default 20 in text modes, 50 in graphics). Returns the screen text (text
    modes) or the frame, with the emulated time it took, or says it timed out. Held VMs only
    advance in the polls, so the result is the same each run.

    keys: press these first (as press_keys takes them), comparing against the screen from before
    them. Use it with "change": pressing keys separately already runs time, so a quick program has
    redrawn before wait_for_screen looks, and "change" then waits for a second change.
    """
    if until not in ("change", "settle"):
        raise ValueError('until must be "change" or "settle"')
    v = vm()
    key, t = _screen_key(v, region, ignore_rows, chars_only)
    poll = poll_ms or (20 if t is not None else 50)
    start = v.auto.status()["ms"]
    if keys:
        press_keys(keys)
        k2, t = _screen_key(v, region, ignore_rows, chars_only)
        if until == "change" and k2 != key:
            return _screen_result(v, f"changed after {v.auto.status()['ms'] - start} ms (while the keys were pressed)", t)
    last_change = start
    changed = False
    while True:
        now = v.auto.status()["ms"]
        if now - start >= timeout_ms:
            what = "no change" if until == "change" else f"didn't settle for {settle_ms} ms"
            return _screen_result(v, f"TIMED OUT after {timeout_ms} ms: {what}", t)
        _advance(min(poll, timeout_ms - (now - start)))
        k2, t = _screen_key(v, region, ignore_rows, chars_only)
        now = v.auto.status()["ms"]
        if k2 != key:
            key, last_change, changed = k2, now, True
            if until == "change":
                return _screen_result(v, f"changed after {now - start} ms", t)
        elif until == "settle" and now - last_change >= settle_ms:
            how = f"settled: last change {last_change - start} ms in" if changed else "settled: no change at all"
            return _screen_result(v, f"{how}, steady for {now - last_change} ms", t)


def _screen_result(v: VM, head: str, t):
    note = _time_note(v.auto.status())
    if t is not None:
        return f"{head}; {note}\n{t.render()}"
    png, info = _snapshot(0)
    return [Image(data=png, format="png"), f"{head}; {note}"]


_PROMPT = re.compile(r"^[A-Z]:\\[^>]*>$")


@tool()
def dos_run(command: str, timeout_ms: int = 30000, poll_ms: int = 100, wait_for_prompt: bool = True) -> str:
    """Type a DOS command plus Enter, run until the command prompt returns, and return the screen text.

    First waits (up to timeout_ms of emulated time) for a prompt to be showing, so a command given
    straight after vm_start, while the machine still boots, isn't typed into the BIOS or a startup
    program and lost. wait_for_prompt=False types at once, e.g. to answer a program's question.
    Gives up after timeout_ms of emulated time (the program may still be running or waiting for input).
    """
    v = vm()
    if wait_for_prompt and _at_prompt(v) is None:
        waited = 0
        while waited < timeout_ms and _at_prompt(v) is None:
            _advance(poll_ms)
            waited += poll_ms
        if _at_prompt(v) is None:
            return (f"NOT TYPED: no DOS prompt within {timeout_ms} ms emulated (still booting, or a program "
                    f"is running); wait longer, or wait_for_prompt=False to type anyway.\n{_screen_or_note(v)}")
    _type(command + "\n", 40)
    waited = 0
    while waited < timeout_ms:
        _advance(poll_ms)
        waited += poll_ms
        scr = _at_prompt(v)
        if scr is not None:
            return scr.render()
    return f"TIMED OUT after {timeout_ms} ms emulated; still running or waiting for input.\n{_screen_or_note(v)}"


def _wait_prompt(v: VM, timeout_ms: int, poll_ms: int = 100) -> bool:
    """Run until a DOS prompt shows, for up to timeout_ms emulated. Whether one does."""
    waited = 0
    while _at_prompt(v) is None:
        if waited >= timeout_ms:
            return False
        _advance(poll_ms)
        waited += poll_ms
    return True


def _at_prompt(v: VM):
    """The text screen if the cursor sits at the end of a DOS prompt line, else None."""
    if v.auto.status().get("bios_mode", 0) not in (2, 3, 7):
        return None
    scr = v.auto.text()
    row, col = scr.cursor
    line = scr.lines[row].rstrip() if row < len(scr.lines) else ""
    return scr if _PROMPT.match(line) and col == len(line) else None


def _screen_or_note(v: VM) -> str:
    try:
        return v.auto.text().render()
    except AutomationError as e:
        return f"(no text screen: {e})"


# Recording -----------------------------------------------------------------


@tool()
def record_start(directory: str, interval_ms: int = 100, audio: bool = True) -> str:
    """Record the screen: 86Box saves the displayed frame every interval_ms of emulated time into
    directory (one PNG per frame, named by emulated ms), whatever advances the clock. With audio
    (default), also every sound stream as WAVs on the same emulated clock, sample-exact for the
    sound cards, OPL and PC speaker (needs an 86Box from 2026-10-20 or later, 86Box#8420; without it,
    video only). The sound is fetched over the automation connection, so it is saved here even for
    a VM attached on another machine (vm_attach); the frames are saved on 86Box's machine.

    Use record_stop to finish; it can render a video, one video frame per recorded frame. For video
    as smooth as the guest's screen, use interval_ms 1: every frame the guest displays (at 60-70 Hz,
    about 4 MB of PNGs per second).
    """
    d = Path(directory).expanduser().resolve()
    d.mkdir(parents=True, exist_ok=True)
    v = vm()
    from . import audio as A

    # Frames and sound are kept in 86Box's memory and fetched over the automation connection, so a
    # VM on another machine (vm_attach) records here too. An 86Box without that writes the frames
    # itself, on its own machine.
    try:
        r = v.auto.call(f"record start {int(interval_ms)}")
        pulled = True
    except AutomationError:
        r = v.auto.call(f"record start {int(interval_ms)} {d}")
        pulled = False
    note = ""
    if audio or pulled:
        try:
            v.puller = A.Puller(v.auto, d, audio=audio, frames=pulled)
            if audio:
                note = " with sound" if v.puller.audio else " (no sound: this 86Box has no audio capture)"
        except AutomationError as e:
            note = f" (no sound: {e})"
    _record_dirs.append(d)
    return f"recording every {interval_ms} ms of emulated time{note} to {d}; {_time_note(r)}"


def _stop_audio(v: VM, d: Path) -> str:
    """Fetch the rest of a VM's recording (frames and sound) into d, after record stop; describe it."""
    from . import audio as A

    puller = getattr(v, "puller", None)
    if puller is None:
        return ""
    v.puller = None
    try:
        segs = puller.finish()
    except AutomationError as e:
        return f"; sound not saved: {e}"
    if puller.frames:
        lost_frames = (f", {puller.frames_lost} frames LOST (fetched too late)" if puller.frames_lost else "")
        if not puller.audio:
            return f"; {puller.frames_saved} frames fetched{lost_frames}"
    else:
        lost_frames = ""
    if not segs:
        return "; no sound" + lost_frames
    drift = [s.drift_frames for s in segs if s.drift_frames is not None]
    worst = f", worst drift {max(abs(x) for x in drift):.0f} frames" if drift else ""
    lost = sum(s.lost for s in segs)
    return ("; sound: " + ", ".join(f"{s.stream} {s.frames / s.rate:.1f} s" for s in segs) + worst +
            (f"; LOST {lost} samples (pulled too late)" if lost else "") + lost_frames)


@tool()
def record_stop(video: str | None = None, calls_log: str | None = None, fast_factor: int = 8,
                speed: list[str] | None = None, sync: bool = False) -> str:
    """Stop recording. With video (.mp4 or .gif), render it.

    With sound recorded (and no calls_log), the video plays on the emulated clock with its sound:
    real speed unless speed says otherwise ("from_ms:factor" list, as record_stop_all; sped-up
    stretches are silent), at the recording's frame rate. Otherwise real speed around interactions,
    idle stretches fast-forwarded fast_factor times; calls_log is an optional JSONL of
    {"start_ms", "end_ms", "caption"} for captions (mcpctl writes one). sync=True shows each frame's
    block, CPU cycles, sound sample position and hashes of its pixels and sound under the picture.
    """
    from . import audio as A

    v = vm()
    r = v.auto.call("record stop")
    msg = f"stopped recording; {r.get('frames')} frames"
    if _record_dirs:
        msg += _stop_audio(v, _last_record_dir())
    if video:
        frames = _last_record_dir()
        out = Path(video).expanduser()
        if A.load(frames) and not calls_log and out.suffix == ".mp4":
            from .montage import frame_period, parse_speed, render_grid

            msg += "; " + render_grid([(_current, [frames])], out, parse_speed(speed),
                                      frame_ms=frame_period([frames]), audio="first", sync=sync)
        else:
            from .ctl import render_timeline

            render_timeline(frames, out, Path(calls_log).expanduser() if calls_log else None,
                            fast_factor=fast_factor)
            msg += f"; rendered {video}"
    return msg


@tool()
def record_stop_all(video: str | None = None, speed: list[str] | None = None, labels: dict[str, str] | None = None,
                    group: str | None = None, audio: str = "first", sync: bool = False) -> str:
    """Stop recording on every VM of a group (default: the current VM's) and, with video (.mp4), render
    their recordings side by side on the shared emulated clock: two VMs next to each other, up to
    four 2x2, up to eight 4x2, each labelled, with the emulated time on top. Each VM's frames are all
    its recordings this session (record_start again to go on in a new directory), from the time all
    of them were recording to when the first stopped.

    speed: stretches of emulated time and how much faster than real time to play them, as
    "from_ms:factor", e.g. ["0:4", "75000:1"] plays boot at 4x and the rest at real speed (default
    real speed throughout; the factor shows next to the clock). labels: {vm name: caption}.
    audio (when sound was recorded): "first" VM's sound, "mix" of all, "split" (each VM panned to
    its column, so two VMs play left and right: any misalignment is audible), a VM name, or "none".
    Sound plays only in real-speed stretches. sync=True shows each frame's block, CPU cycles, sound
    sample position and hashes of its pixels and sound under each picture, and compares every VM
    with the first in the top bar: identical VMs show zero differences and matching hashes.
    """
    from .montage import frame_period, parse_speed, render_grid

    states = [(n, st) for n, st in _states_or_fail(group) if st.record_dirs]
    if not states:
        raise ValueError("no VM in the group has recorded anything this session")
    parts = []
    for n, st in states:
        frames = st.vm.auto.call("record stop").get("frames")
        parts.append(f"{n} {frames} frames" + _stop_audio(st.vm, st.record_dirs[-1]))
    msg = "stopped recording: " + ", ".join(parts)
    if video:
        sources = [((labels or {}).get(n, n), st.record_dirs) for n, st in states]
        label_audio = (labels or {}).get(audio, audio)
        frame_ms = min(frame_period(st.record_dirs) for _, st in states)
        msg += "; " + render_grid(sources, Path(video).expanduser(), parse_speed(speed), frame_ms=frame_ms,
                                  audio=label_audio, sync=sync)
    return msg


# Sound -----------------------------------------------------------------------


def _ring_mix(v: VM, ms: int, stream: str | None):
    """The last ms of every stream (or one), mixed at 48 kHz, as numpy (frames, 2)."""
    import numpy as np

    from . import audio as A

    levels = v.auto.audio_level(ms)
    names = [stream] if stream else [n for n, l in levels.items() if l["peak_db"] > -120]
    if stream and stream not in levels:
        raise AutomationError(f"no sound from stream {stream!r} yet; streams: {', '.join(levels) or 'none'}")
    n = A.RATE * ms // 1000
    out = np.zeros((n, 2), np.float32)
    end = max((levels[name]["last_ms"] for name in names), default=0)
    for name in names:
        r = v.auto.audio_read(name, ms)
        x = np.frombuffer(r["pcm"], dtype=np.int16).reshape(-1, 2) / 32768.0
        if r["rate"] != A.RATE:
            idx = np.arange(round(len(x) * A.RATE / r["rate"])) * r["rate"] / A.RATE
            x = np.stack([np.interp(idx, np.arange(len(x)), x[:, c]) for c in (0, 1)], axis=1)
        x = x[-n:]
        # Streams arrive in blocks: line them up by when each last block came.
        shift = round((end - r["end_ms"]) * A.RATE / 1000)
        lo = max(0, n - len(x) - shift)
        hi = n - shift
        if hi > lo:
            out[lo:hi] += x[len(x) - (hi - lo):]
    return np.clip(out, -1, 1), names, end


@tool()
def sound_level(ms: int = 200) -> str:
    """How loud each sound stream was over the last ms of emulated time (up to 10 s): peak and RMS
    in dBFS (0 = full scale, -120 = digital silence). Streams: main (sound cards' digital audio),
    music (OPL FM and the PC speaker), wavetable, cd, fdd, hdd, ym2151, midi (synths). Sound comes
    in blocks of about 20 ms (CD 100 ms), so the newest few ms may not be in yet."""
    levels = vm().auto.audio_level(ms)
    if not levels:
        return "no sound streams yet"
    return "\n".join(f"{name:9} peak {l['peak_db']:6.1f} dB  rms {l['rms_db']:6.1f} dB  ({l['rate']} Hz)"
                     for name, l in levels.items())


@tool()
def wait_for_sound(threshold_db: float = -40.0, timeout_ms: int = 10000) -> str:
    """Run until any sound stream reaches threshold_db (peak, dBFS), or timeout_ms of emulated time
    passes. Reports which stream and the onset time (to about 1 ms; the run stops up to one 20 ms
    block later). For example, wait for a game's music or a beep before taking a screenshot."""
    a = vm().auto
    r = _wait(lambda t: a.wait_sound(t, threshold_db), timeout_ms)
    if r.get("matched"):
        return f"sound on {r['stream']} from t={r['onset_ms']:.1f}ms; {_time_note(r)}"
    return f"TIMED OUT: nothing reached {threshold_db} dB; {_time_note(r)}"


@tool()
def wait_for_silence(threshold_db: float = -60.0, for_ms: int = 500, timeout_ms: int = 10000) -> str:
    """Run until every sound stream has stayed below threshold_db for for_ms of emulated time, or
    timeout_ms passes. For example, wait for a sound effect or a track to finish."""
    a = vm().auto
    since = [a.status()["ms"]]

    def carry(reply):
        since[0] = reply.get("quiet_since_ms", since[0])

    r = _wait(lambda t: a.wait_silence(t, threshold_db, for_ms, since[0]), timeout_ms, carry)
    if r.get("matched"):
        return f"quiet since t={r['quiet_since_ms']}ms; {_time_note(r)}"
    return f"TIMED OUT: still sound above {threshold_db} dB; {_time_note(r)}"


@tool()
def sound_spectrogram(ms: int = 3000, stream: str | None = None) -> Image:
    """A spectrogram of the last ms of emulated sound (up to 10 s), all streams mixed or one: time
    left to right, frequency up to 8 kHz, brighter = louder. Shows at a glance whether there is
    music, speech, a steady tone (a horizontal line) or noise, and where it starts and stops. The
    dominant frequencies are in the title."""
    from . import audio as A

    x, names, end = _ring_mix(vm(), min(int(ms), 10000), stream)
    top = A.dominant_hz(x)
    title = (f"{', '.join(names) or 'silence'} until t={end}ms; " +
             ", ".join(f"{hz:.0f} Hz" for hz, _ in top))
    buf = io.BytesIO()
    A.spectrogram(x, title=title).save(buf, format="PNG")
    return Image(data=buf.getvalue(), format="png")


@tool()
def sound_save(path: str, ms: int = 5000, stream: str | None = None) -> str:
    """Save the last ms of emulated sound (up to 10 s), mixed or one stream, as a 48 kHz WAV, for a
    person to listen to (DC removed, as a real card's output capacitor does). Also reports the
    dominant frequencies."""
    from . import audio as A

    x, names, end = _ring_mix(vm(), min(int(ms), 10000), stream)
    out = Path(path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    x = A.fade_edges(A.dc_block(x))
    A.write_wav(out, x)
    peak = A.to_db(float(abs(x).max())) if len(x) else -120
    top = ", ".join(f"{hz:.0f} Hz" for hz, _ in A.dominant_hz(x))
    return f"saved {len(x) / A.RATE:.2f} s of {', '.join(names) or 'silence'} to {out} (peak {peak:.1f} dB; {top})"


@tool()
def sound_check(directory: str | None = None) -> str:
    """Check a recording's sound (default: the last record_stop) for gaps: the recording itself
    (each stream's sample count against the emulated time it covered) and what the guest played:
    dropouts (silence inside sustained sound, as when a program fails to refill its sound buffer in
    time)."""
    from . import audio as A

    d = Path(directory).expanduser() if directory else _last_record_dir()
    segs = A.load(d)
    if not segs:
        return f"no sound recorded in {d}"
    lines = []
    for s in segs:
        line = f"{s.stream}: {s.frames / s.rate:.2f} s at {s.rate} Hz from t={s.start_ms:.1f}ms"
        if s.drift_frames is not None:
            line += f", {s.drift_frames:+.0f} frames ({s.drift_frames * 1000 / s.rate:+.2f} ms) against the clock" + (
                " (continuous)" if A.drift_ok(s) else " (FRAMES MISSING)")
        elif not s.exact:
            line += " (block-timed stream)"
        if s.lost:
            line += f"; {s.lost} frames LOST before they could be fetched from 86Box"
        gaps = A.find_gaps(A.read(s), s.start_ms)
        line += f"; {len(gaps)} dropouts"
        lines.append(line)
        for g in gaps[:8]:
            lines.append(f"  {g}")
        if len(gaps) > 8:
            lines.append(f"  ... {len(gaps) - 8} more")
    return "\n".join(lines)


_record_dirs: list[Path] = []


def _last_record_dir() -> Path:
    if not _record_dirs:
        raise ValueError("no recording made in this session")
    return _record_dirs[-1]


# Serial --------------------------------------------------------------------


@tool()
def serial_read(port: int = 1, from_start: bool = False) -> str:
    """Output the guest has written to a COM port since the last serial_read (from_start: since boot).

    Needs the port on the automation socket (vm_start(serial=[port])), or for COM1 on an older 86Box,
    vm_start(com1_log=True). The automation socket keeps the last 64 KiB. In DOS,
    `ECHO hello > COM1` or a program writing to the port shows up here; it is the easiest way to get
    debug logs out of your own programs.
    """
    text = vm().serial_read(port, from_start)
    return text if text else "(no new output)"


@tool()
def wait_for_serial(text: str, port: int = 1, timeout_ms: int = 10000, poll_ms: int = 20) -> str:
    """Run until `text` appears in new COM port output, or timeout_ms of emulated time passes.

    Returns the output seen while waiting, so a log line can be waited for and read in one call.
    """
    v = vm()
    if port in v.serial_ports:
        start = v.serial_ports[port]
        a = v.auto
        r = _wait(lambda t: a.wait_serial(port, start, text.encode("latin-1"), t), timeout_ms)
        seen = v.serial_read(port)
        if r.get("matched"):
            return f"found at t={r['ms']}ms\n{seen}"
        return f"TIMED OUT after {timeout_ms} ms\n{seen or '(no output)'}"
    seen = ""
    waited = 0
    while True:
        seen += v.serial_read(port)
        if text in seen:
            return f"found after {waited} ms\n{seen}"
        if waited >= timeout_ms:
            return f"TIMED OUT after {timeout_ms} ms\n{seen or '(no output)'}"
        _advance(poll_ms)
        waited += poll_ms


@tool()
def serial_write(text: str = "", port: int = 1, hex: str = "") -> str:
    """Send bytes to the guest on a COM port (started with vm_start(serial=[port])): text as it
    stands (Latin-1; "\\r" for Enter, "\\x1a" for Ctrl+Z), or hex. They reach the guest at the rate
    its UART is set to, as emulated time passes; up to 64 KiB can wait."""
    _serial_port(port)
    data = bytes.fromhex(hex) if hex else text.encode("latin-1")
    if not data:
        raise ValueError("nothing to send: give text or hex")
    queued = vm().auto.serial_in(port, data)
    if queued < len(data):
        raise AutomationError(f"only {queued} of {len(data)} bytes queued: the guest's input queue is full")
    return f"queued {queued} bytes for COM{port}"


# Files ---------------------------------------------------------------------


@tool()
def dos_put_floppy(paths: list[str], drive: str = "A") -> str:
    """Copy host files/directories onto a fresh 1.44 MB floppy image and insert it in drive A: or B:."""
    v = vm()
    img = v.make_floppy(paths)
    v.load_floppy(img, 0 if drive.upper().startswith("A") else 1)
    names = ", ".join(Path(p).name for p in paths)
    return f"inserted floppy with {names} in {drive.upper()[0]}:"


@tool()
def floppy_insert(image: str, drive: str = "A", write_protect: bool = False) -> str:
    """Insert an existing floppy image (.img/.ima/.86f, ...) in drive A: or B:. Works for any guest.

    With the Docker-run 86Box, images outside $HOME and /tmp are copied first. With
    write_protect=False the guest can write to the image file itself. For a VM joined with vm_attach,
    see there.
    """
    v = vm()
    v.load_floppy(image, 0 if drive.upper().startswith("A") else 1, write_protect)
    return f"inserted {Path(image).name} in {drive.upper()[0]}:"


@tool()
def floppy_eject(drive: str = "A") -> str:
    """Eject the floppy from drive A: or B:."""
    vm().auto.call(f"fdd eject {0 if drive.upper().startswith('A') else 1}")
    return f"ejected {drive.upper()[0]}:"


@tool()
def cdrom_insert(image: str | None = None, files: list[str] | None = None, drive: int = 0) -> str:
    """Insert a CD in the emulated CD-ROM drive: an existing image (.iso/.cue) or a new ISO built
    from host files and directories (ISO 9660 8.3 names plus Joliet long names).

    Works for any guest; DOS needs a CD-ROM driver and MSCDEX (or SHSUCDX) to read it. VMs made by
    vm_create/dos_create_vm have an ATAPI CD-ROM drive as primary slave (this board's BIOS leaves the
    secondary IDE channel off). The first read after a disc change may report "drive not ready"; retry.
    """
    v = vm()
    if (image is None) == (files is None):
        raise ValueError("pass exactly one of image or files")
    path = Path(image) if image else v.make_iso(files)
    v.load_cdrom(path, drive)
    mounted = [c["file"] for c in v.auto.info()["cdrom"] if c["drive"] == drive]
    if not mounted:
        raise AutomationError(f"86Box did not mount {path}; is there a CD-ROM drive {drive}? See vm_info.")
    return f"inserted {mounted[0]} in CD-ROM drive {drive}"


@tool()
def cdrom_eject(drive: int = 0) -> str:
    """Eject the CD from an emulated CD-ROM drive."""
    vm().auto.call(f"cd eject {drive}")
    return f"ejected CD-ROM drive {drive}"


# Memory and CPU ------------------------------------------------------------


CHUNK = 65536  # the automation socket's largest memr


def _check_range(addr: int, length: int) -> int:
    """Refuse addresses outside the emulated RAM; returns the RAM size in bytes."""
    size = vm().mem_bytes()
    if addr < 0 or length < 0 or addr + length > size:
        raise ValueError(f"{addr:#x}+{length} is outside the emulated RAM (0..{size:#x}, "
                         f"{size // 1024} KB; see vm_info)")
    return size


def _read_range(start: int, end: int) -> bytes:
    v = vm()
    return b"".join(v.auto.memr(a, min(CHUNK, end - a)) for a in range(start, end, CHUNK))


def _span(start: int, end: int | None) -> tuple[int, int]:
    size = vm().mem_bytes()
    end = size if end is None else end
    _check_range(start, end - start)
    return start, end


MEM_VIEWS = ("bus", "cpu", "normal", "smm", "linear")


def _bus_access(v: VM) -> bool:
    """Whether this 86Box's socket has memory views and access widths, and the ior/iow and pcir/pciw
    commands. Asked once per connection."""
    a = v.auto
    if getattr(a, "bus_access", None) is None:
        try:
            a.memr(0, 1, view="bus")
            a.bus_access = True
        except AutomationError:
            a.bus_access = False
    return a.bus_access


def _need_bus_access(v: VM, what: str) -> None:
    if not _bus_access(v):
        raise AutomationError(f"{what} needs an 86Box whose automation socket has memory views, access "
                              "widths and the ior/iow/pcir/pciw commands")


def _mem_args(addr: int, length: int, view: str, width: int) -> None:
    if view not in MEM_VIEWS:
        raise ValueError(f"view is one of {', '.join(MEM_VIEWS)}")
    if width not in (1, 2, 4):
        raise ValueError("width must be 1, 2 or 4")
    if not 0 <= length <= CHUNK or length % width:
        raise ValueError(f"length is 0..{CHUNK}, a multiple of the width")
    if not 0 <= addr or addr + length > 1 << 32:
        raise ValueError(f"{addr:#x}+{length} is outside the 4 GB address space")


@tool()
def read_memory(addr: int | str, length: int = 256, linear: bool = False, view: str = "bus",
                width: int = 1) -> str:
    """Hex dump of memory anywhere in the 4 GB address space: RAM, ROM, video memory, a device's
    memory-mapped registers (real-mode seg:off -> seg*16+off). Up to 65536 bytes.

    addr is a number, or a string: "seg:off" in hex ("4118:3aa8", "ds:0bf2"; a selector in
    protected mode), or with load_symbols a symbol plus an optional offset ("TProgram::deskTop+4").
    A string address is linear, so with paging on it is read through the page tables.

    view picks whose view of memory: "bus" (the default) is what DMA and bus masters see, the
    physical memory map; "cpu" is the processor's as it is now (in SMM, that includes SMRAM);
    "normal" and "smm" are the processor's outside and inside SMM, whichever it is in; "linear"
    (or linear=True) reads at a linear address through the page tables, as the CPU sees it with
    paging on, with supervisor rights (translate_address shows the walk). width (1, 2 or 4) is the
    size of each access, for registers that must be read as words or dwords; the dump then shows
    little-endian values. Reading a device's registers can change its state (a FIFO, a status that
    clears on read), as the guest's own reads would."""
    if linear:
        view = "linear"
    v = vm()
    addr, note = _resolve(v, addr)
    named = note is not None             # a symbol or seg:off, not a number
    if named and view == "bus" and v.auto.regs().get("cr0", 0) & x86.CR0_PG:
        view = "linear"
    _mem_args(addr, length, view, width)
    if view == "bus" and width == 1:
        data = v.auto.memr(addr, length)
    elif view == "linear" and width == 1 and not _bus_access(v):
        try:        # an older 86Box: walk the page tables here, reading RAM only
            data = _linear_reader(v, _pm_regs(v))(addr, length)
        except ValueError as e:
            raise AutomationError(str(e))
    else:
        _need_bus_access(v, f'view="{view}", width={width}')
        data = v.auto.memr(addr, length, view=view, width=width)
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        if width == 1:
            vals = chunk.hex(" ")
        else:
            vals = " ".join(chunk[i:i + width][::-1].hex() for i in range(0, len(chunk), width))
        lines.append(f"{addr + off:08x}  {vals:<47}  {asc}")
    if note:
        lines.insert(0, note)
    return "\n".join(lines)


@tool()
def write_memory(addr: int | str, hex_bytes: str | None = None, value: int | None = None, view: str = "bus",
                 width: int = 1) -> str:
    """Write bytes (hex string, e.g. "90 90 cc") anywhere in the 4 GB address space: RAM, video
    memory, a device's memory-mapped registers. Or value: one number, written as a single access
    of width bytes, little-endian. view and width are as for read_memory: width is the size of each
    access ("linear" writes through the page tables, read-only pages included). The device acts on
    the write at once, as if the guest had made it. addr can be a string, as for read_memory."""
    if (hex_bytes is None) == (value is None):
        raise ValueError("give hex_bytes or value")
    data = bytes.fromhex(hex_bytes) if hex_bytes is not None else value.to_bytes(width, "little", signed=value < 0)
    v = vm()
    addr, note = _resolve(v, addr)
    named = note is not None             # a symbol or seg:off, not a number
    if named and view == "bus" and v.auto.regs().get("cr0", 0) & x86.CR0_PG:
        view = "linear"
    _mem_args(addr, len(data), view, width)
    if view == "bus" and width == 1:
        v.auto.memw(addr, data)
    else:
        _need_bus_access(v, f'view="{view}", width={width}')
        v.auto.memw(addr, data, view=view, width=width)
    return f"wrote {len(data)} bytes at {addr:#x}" + (f" ({view})" if view != "bus" else "") + \
        (f" [{note}]" if note else "")


@tool()
def wait_for_memory(addr: int, hex_bytes: str, timeout_ms: int = 10000) -> str:
    """Run until physical memory at addr equals hex_bytes, or timeout_ms of emulated time passes."""
    data = bytes.fromhex(hex_bytes)
    _check_range(addr, len(data))
    a = vm().auto
    r = _wait(lambda t: a.wait_mem(addr, data, t), timeout_ms)
    return ("matched" if r.get("matched") else "TIMED OUT") + f"; {_time_note(r)}"


def _pattern(hex_bytes: str | None, text: str | None, value: int | None, size: int, signed: bool) -> bytes:
    given = [x is not None for x in (hex_bytes, text, value)]
    if sum(given) != 1:
        raise ValueError("give exactly one of hex_bytes, text or value")
    if hex_bytes is not None:
        return bytes.fromhex(hex_bytes)
    if text is not None:
        return text.encode("latin-1")
    if size not in (1, 2, 4):
        raise ValueError("size must be 1, 2 or 4")
    return value.to_bytes(size, "little", signed=signed)


@tool()
def find_memory(hex_bytes: str | None = None, text: str | None = None, value: int | None = None,
                size: int = 2, signed: bool = False, start: int = 0, end: int | None = None,
                max_results: int = 50) -> str:
    """Search physical memory for bytes (hex), text, or a little-endian number of `size` bytes.

    Searches start..end, by default the whole emulated RAM. For a real-mode DOS program, the first
    640 KB (end=0xA0000) is enough; DOS-extended programs and Windows use memory above 1 MB too.
    The BIOS's own count of conventional memory, in KB, is the word at 0x413.
    Lists the addresses where it occurs, at any alignment.
    """
    pat = _pattern(hex_bytes, text, value, size, signed)
    start, end = _span(start, end)
    data = _read_range(start, end)
    hits, i = [], data.find(pat)
    while i >= 0 and len(hits) < max_results:
        hits.append(start + i)
        i = data.find(pat, i + 1)
    more = " (more not shown)" if i >= 0 else ""
    return f"{len(hits)} found{more} in {start:#x}..{end:#x}: " + " ".join(f"{a:#x}" for a in hits)


_snapshots: dict[str, dict] = {}


@tool()
def snapshot_memory(name: str = "default", start: int = 0, end: int | None = None) -> str:
    """Remember the contents of start..end (default: all emulated RAM), for diff_memory.

    The way to find a variable: snapshot, make the game change it (move, score, lose a life), then
    diff_memory with the kind of change you expect. Each diff keeps only the addresses that matched,
    so repeat until a few are left.
    """
    start, end = _span(start, end)
    _snapshots[name] = {"start": start, "end": end, "data": _read_range(start, end), "candidates": None}
    return f"snapshot {name!r}: {end - start} bytes from {start:#x}"


def _num(buf: bytes, off: int, size: int, signed: bool) -> int:
    return int.from_bytes(buf[off:off + size], "little", signed=signed)


@tool()
def diff_memory(change: str = "changed", name: str = "default", size: int = 1, signed: bool = False,
                value: int | None = None, max_results: int = 50) -> str:
    """Compare memory with snapshot `name` and keep only the addresses that changed as described.

    change: "changed", "unchanged", "increased", "decreased", or "equals" (now equal to value).
    size: 1, 2 or 4 bytes, read little-endian, signed or not. The first diff after a snapshot looks
    at every address; later ones only at the survivors, and the snapshot then moves to the present.
    """
    if change not in ("changed", "unchanged", "increased", "decreased", "equals"):
        raise ValueError("change must be changed, unchanged, increased, decreased or equals")
    if change == "equals" and value is None:
        raise ValueError("change='equals' needs value")
    if size not in (1, 2, 4):
        raise ValueError("size must be 1, 2 or 4")
    snap = _snapshots.get(name)
    if snap is None:
        raise ValueError(f"no snapshot {name!r}; call snapshot_memory first")
    start, end, old = snap["start"], snap["end"], snap["data"]
    new = _read_range(start, end)

    def keep(off: int) -> bool:
        if off + size > len(new):
            return False
        a, b = _num(old, off, size, signed), _num(new, off, size, signed)
        return {"changed": a != b, "unchanged": a == b, "increased": b > a, "decreased": b < a,
                "equals": b == value}[change]

    if snap["candidates"] is not None:
        survivors = [off for off in snap["candidates"] if keep(off)]
    elif change in ("unchanged", "equals"):
        survivors = [off for off in range(len(new) - size + 1) if keep(off)]
    else:
        # Only bytes that differ can start a changed value: look near them, chunk by chunk.
        survivors = []
        for c in range(0, len(new), 4096):
            if old[c:c + 4096] == new[c:c + 4096]:
                continue
            for off in range(max(0, c - size + 1), min(len(new), c + 4096)):
                if (not survivors or survivors[-1] < off) and keep(off):
                    survivors.append(off)
    snap["candidates"], snap["data"] = survivors, new
    shown = survivors[:max_results]
    def fmt(off):
        return f"{start + off:#x}={_num(new, off, size, signed)}"
    more = f" (showing {len(shown)})" if len(survivors) > len(shown) else ""
    return f"{len(survivors)} addresses {change}{more}: " + " ".join(fmt(o) for o in shown)


@tool()
def registers() -> dict:
    """CPU registers at the current instruction boundary (sampled between 1 ms quanta).

    General registers, eip, eflags, segment selectors and cr0 on every CPU. From the 286, each
    segment's descriptor cache (ds_base, ds_limit, ds_ar...; ar = descriptor bytes 5-6), gdtr/idtr
    base and limit, ldtr and tr, and cpl. From the 386, cr2 (last page-fault address), cr3 (page
    directory base), dr0-dr3, dr6, dr7 and smm. cr4 and tsc where the CPU has them. x86 has no CR1.
    The x87 and MMX registers are in fpu_registers(). Needs 86Box with 86Box/86Box#8416 for more
    than eip, eflags, selectors, cs_base and cr0."""
    return vm().auto.regs()


@tool()
def fpu_registers() -> dict:
    """The x87 FPU: fcw, fsw (with TOP), ftw (full tag word, 2 bits per physical register), top,
    st0-st7 as 20 hex digits (sign+exponent, then significand, as FSAVE stores them), and with
    MMX mm0-mm7 as 16 hex digits. Fails on a machine without an FPU. Needs 86Box/86Box#8416."""
    return vm().auto.fpu()


# Protected mode: descriptor tables and page tables, read through the registers above ------------


def _pm_regs(v: VM) -> dict:
    r = v.auto.regs()
    if "gdtr_base" not in r:
        raise AutomationError("this 86Box doesn't report the descriptor-table and control registers; "
                              "it needs 86Box/86Box#8416")
    return r


def _phys_reader(v: VM):
    size = v.mem_bytes()

    def read(addr: int, length: int) -> bytes:
        if addr < 0 or addr + length > size:
            raise ValueError(f"physical {addr:#x}+{length} is outside the emulated RAM (0..{size:#x})")
        return v.auto.memr(addr, length)
    return read


def _linear_reader(v: VM, r: dict):
    phys = _phys_reader(v)
    return lambda addr, length: x86.read_linear(phys, r["cr0"], r.get("cr3", 0), r.get("cr4", 0), addr, length)


@tool()
def descriptor_table(table: str = "gdt", first: int = 0, count: int = 16) -> str:
    """Decode entries of the GDT, LDT or IDT (table "gdt", "ldt" or "idt"), from the CPU's GDTR,
    LDTR or IDTR: base, limit, type, DPL and flags for segments; selector:offset for gates.
    first is the entry index (a selector >> 3, or an interrupt vector). In real mode the IDT is
    the interrupt vector table (seg:off per vector). The tables are read at their linear
    addresses, through the page tables when paging is on."""
    v = vm()
    r = _pm_regs(v)
    table = table.lower()
    if table not in ("gdt", "ldt", "idt"):
        raise ValueError('table is "gdt", "ldt" or "idt"')
    base, limit = r[f"{table}r_base"], r[f"{table}r_limit"]
    real = not r["cr0"] & x86.CR0_PE
    size = 4 if (table == "idt" and real) else 8
    total = (limit + 1) // size
    head = f"{table.upper()} base {base:#010x} limit {limit:#06x} ({total} entries), CPU {x86.mode(r)}"
    if table == "ldt":
        if real or not r.get("ldtr"):
            return head + "\nno LDT loaded (LDTR is 0)"
        head += f", LDTR {r['ldtr']:04x}"
    if table == "gdt" and real:
        head += " (real mode: the GDT isn't in use)"
    read = _linear_reader(v, r)
    lines = [head]
    for i in range(max(first, 0), min(first + count, total)):
        try:
            raw = read(base + i * size, size)
        except ValueError as e:
            lines.append(f"{i:4x}  {e}")
            break
        if size == 4:
            off, seg = int.from_bytes(raw[:2], "little"), int.from_bytes(raw[2:], "little")
            lines.append(f"{i:4x}  {seg:04x}:{off:04x}")
            continue
        sel = f"sel {i * 8 | (4 if table == 'ldt' else 0):04x}  " if table != "idt" else "     "
        lines.append(f"{i:4x}  {sel}{x86.decode_descriptor(raw)}")
    if first >= total:
        lines.append(f"(entry {first:#x} is past the limit)")
    return "\n".join(lines)


def _segment_base(v: VM, r: dict, selector: int | str) -> tuple[int, int | None, str]:
    """Base, limit (None in real or V86 mode) and a description of a selector or segment register."""
    if isinstance(selector, str):
        name = selector.lower()
        if name not in ("cs", "ds", "es", "ss", "fs", "gs"):
            raise ValueError("a segment register is cs, ds, es, ss, fs or gs")
        base = r["cs_base"] if name == "cs" else r[f"{name}_base"]
        limit = r.get(f"{name}_limit")
        return base, limit, f"{name} = {r[name]:04x}, cached base {base:#x} limit {limit:#x}"
    mode = x86.mode(r)
    if mode in ("real", "virtual-8086"):
        return selector * 16, None, f"{mode} mode: {selector:04x} * 16"
    table = "ldt" if selector & 4 else "gdt"
    tbase, tlimit = r[f"{table}r_base"], r[f"{table}r_limit"]
    if (selector & ~7) + 7 > tlimit:
        raise ValueError(f"selector {selector:04x} is past the {table.upper()} limit {tlimit:#x}")
    d = x86.decode_descriptor(_linear_reader(v, r)(tbase + (selector & ~7), 8))
    if d.selector is not None:      # a TSS or LDT descriptor still has a base worth translating
        raise ValueError(f"selector {selector:04x} is a {d.kind}, not a segment")
    note = "" if d.present else "\nthe segment isn't present: loading it would fault (#NP, or #SS for SS)"
    return d.base, d.limit, f"selector {selector:04x} ({table.upper()} entry {selector >> 3:#x}, RPL {selector & 3}): {d}{note}"


@tool()
def translate_address(address: int | str, selector: int | str | None = None) -> str:
    """Translate an address as the CPU would: selector:offset -> linear -> physical. With selector
    (a number, looked up in the GDT or LDT, or a segment register name such as "ds", using its
    cached base), address is the offset; without, address is already linear. The page walk shows
    each page directory and table entry. In real and V86 mode a selector is a paragraph number.
    address can also be a string, as for read_memory ("ds:0bf2", a symbol): then it is resolved to a
    linear address and selector must be left out."""
    v = vm()
    r = _pm_regs(v)
    lines = [f"CPU {x86.mode(r)}"]
    if isinstance(address, str):
        if selector is not None:
            raise ValueError("give a selector with a numeric offset, or a string address alone")
        address, note = _resolve(v, address)
        if note:
            lines.append(note)
    linear = address
    if selector is not None:
        base, limit, desc = _segment_base(v, r, selector)
        lines.append(desc)
        if limit is not None and address > limit:
            lines.append(f"offset {address:#x} is past the limit {limit:#x}: the CPU would fault")
        linear = (base + address) & 0xFFFFFFFF
    lines.append(str(x86.walk(_phys_reader(v), r["cr0"], r.get("cr3", 0), r.get("cr4", 0), linear)))
    return "\n".join(lines)


# Addresses as numbers, seg:off or symbols; symbols from a linker map ------------------------------

_NUM_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9a-f]+h|\d+)$", re.I)
_SEGOFF_RE = re.compile(r"^(0x[0-9a-f]{1,4}|[0-9a-f]{1,4}h?|[cdefgs]s)\s*:\s*(0x[0-9a-f]{1,8}|[0-9a-f]{1,8}h?)$", re.I)
_SYMOFF_RE = re.compile(r"^(.*?\S)\s*([+-])\s*(0x[0-9a-f]+|[0-9a-f]+h|\d+)$", re.I)


def _parse_num(s: str) -> int:
    """0x1f, 1fh (hex) or 31 (decimal)."""
    s = s.strip().lower()
    return int(s[:-1], 16) if s.endswith("h") else int(s, 0)


def _parse_hex(s: str) -> int:
    """seg:off parts are hex, with or without 0x or h."""
    s = s.strip().lower()
    return int(s.removeprefix("0x").removesuffix("h"), 16)


def _symbols(v: VM):
    return getattr(v, "symbols", None)


def _sym_name(v: VM, linear: int) -> str | None:
    """"Func+0x12", with the source line when the map had line numbers: "Func+0x12 (FILE.C:40)"."""
    t = _symbols(v)
    if t is None:
        return None
    name, line = t.describe(linear), t.line_at(linear)
    return f"{name} ({line})" if name and line else (name or line)


def _resolve(v: VM, addr: int | str) -> tuple[int, str | None]:
    """A linear address from a number, a "seg:off" (hex; seg a paragraph in real mode, a selector in
    protected mode, or a segment register name, as translate_address takes), or a symbol from
    load_symbols with an optional +/- offset ("TProgram::deskTop", "TEditor::formatLine+0x79").
    Returns the address and, for anything but a plain number, a line saying how it was resolved."""
    if isinstance(addr, int):
        return addr, None
    s = addr.strip()
    if _NUM_RE.match(s):
        return _parse_num(s), None
    m = _SEGOFF_RE.match(s)
    if m:
        seg = m[1].lower()
        off = _parse_hex(m[2])
        r = v.auto.regs()
        if seg in ("cs", "ds", "es", "ss", "fs", "gs") and seg != "cs" and f"{seg}_base" not in r:
            r = _pm_regs(v)
        sel: int | str = seg if seg in ("cs", "ds", "es", "ss", "fs", "gs") else _parse_hex(seg)
        if isinstance(sel, int) and x86.mode(r) not in ("real", "virtual-8086"):
            r = _pm_regs(v)
        base, limit, _ = _segment_base(v, r, sel)
        lin = (base + off) & 0xFFFFFFFF
        note = f"{s} = linear {lin:#x}"
        if limit is not None and off > limit:
            note += f" (past the segment limit {limit:#x})"
        sym = _sym_name(v, lin)
        return lin, note + (f", {sym}" if sym else "")
    t = _symbols(v)
    if t is None:
        raise ValueError(f"{s!r} isn't a number or seg:off, and no symbols are loaded (load_symbols)")
    try:
        lin = t.resolve(s)
    except ValueError:
        m = _SYMOFF_RE.match(s)
        if not m:
            raise
        d = _parse_num(m[3])
        lin = (t.resolve(m[1]) + (d if m[2] == "+" else -d)) & 0xFFFFFFFF
    return lin, f"{s} = linear {lin:#x}"


def _resolve_note(v: VM, linear: int, note: str | None) -> str:
    """The resolution line for a tool's reply, or the symbol a plain address falls in."""
    if note:
        return note
    sym = _sym_name(v, linear)
    return f"linear {linear:#x} = {sym}" if sym else ""


def _conventional(v: VM) -> bytes:
    """Linear 0 to 640 KB."""
    return b"".join(v.auto.memr(a, min(CHUNK, 0xA0000 - a)) for a in range(0, 0xA0000, CHUNK))


def _anchor_list(anchor: str) -> list[tuple[str, int]]:
    out = []
    for part in anchor.split(","):
        if "=" not in part:
            raise ValueError('anchor is "symbol=address", several separated by commas')
        name, a = part.rsplit("=", 1)
        out.append((name.strip(), _parse_num(a)))
    return out


@tool()
def load_symbols(path: str, load_segment: int | str | None = None, bases: dict[str, int] | None = None,
                 anchor: str | None = None, append: bool = False) -> str:
    """Load a linker map, so addresses can be given and shown as symbols: breakpoint_set,
    read_memory, write_memory and translate_address take "TProgram::deskTop" or
    "TEditor::formatLine+0x79" (and "seg:off"); stops, step_instructions and debug_where name the
    function the CPU is in. The table belongs to this run of the VM; append=True adds to it.

    Maps: Open Watcom wlink (option map), 16-bit and 32-bit; Borland TLINK (/m or /s; /l adds
    line numbers, so "FILE.CPP:19" works as an address and stops show the line). An Open Watcom
    map picks up line numbers from the program's DWARF debug information next to it (compile -d1
    or -d2, link "debug dwarf all"): FOO.SYM (option symfile) or FOO.EXE with it appended. Or plain
    "address name" lines with linear addresses (nm output).

    Where the program sits in memory:
    - 16-bit DOS (seg:off map): load_segment, the paragraph the image was loaded at (PSP + 10h),
      as hex. Leave it out (or "auto") once the program has started: it is found from DOS's memory
      blocks, as the PSP of the program named like the map (FOO.MAP -> FOO.EXE; DOS 4 or later).
      Failing that, as SS - DGROUP for Open Watcom, DS - DGROUP for Borland, which holds while the
      program runs its own code (not inside a DOS call, nor in Borland's huge model).
    - 32-bit (object:offset map, DOS/32A, DOS/4GW, PMODE/W): bases {"1": linear address of object
      1, "2": ...}, or anchor "symbol=linear address" for each object you need (comma-separated),
      e.g. a function's address found with find_memory on its first bytes, or a stop in known code.
    - A linear map needs neither."""
    v = vm()
    m = S.load(path)
    name = Path(path).name
    how = ""
    seg = None
    obj_bases: dict[int, int] | None = None
    if m.kind in S.SEG16:
        if anchor:
            (aname, alin), *_ = _anchor_list(anchor)
            probe = S.place(m, name, 0)
            off = alin - probe.resolve(aname)
            if off % 16:
                raise ValueError(f"anchor {aname} at {alin:#x} isn't on a paragraph boundary from the map's address")
            seg = (off // 16) & 0xFFFF
            how = f" (from anchor {aname})"
        elif (load_segment is None or str(load_segment).lower() == "auto") and \
                (psps := S.find_psps(_conventional(v), Path(path).stem)):
            seg = (psps[-1] + 0x10) & 0xFFFF
            how = f" (PSP {psps[-1]:04x} of {Path(path).stem.upper()} + 10h, from DOS's memory blocks)"
        elif load_segment is None or str(load_segment).lower() == "auto":
            if "DGROUP" not in m.groups:
                raise ValueError("the map has no DGROUP to work out the load segment from: give load_segment")
            r = v.auto.regs()
            # Open Watcom runs with SS = DGROUP; Borland with DS = DGROUP (its compact and large
            # models have a stack segment of their own)
            sr = "ds" if m.kind == "borland16" else "ss"
            if x86.mode(r) != "real":
                raise ValueError(f"the CPU is in {x86.mode(r)} mode, so {sr.upper()} isn't the program's: give load_segment")
            dg = m.groups["DGROUP"][0]
            seg = (r[sr] - dg) & 0xFFFF
            how = f" ({sr.upper()} {r[sr]:04x} - DGROUP {dg:04x}; no block named {Path(path).stem.upper()} in DOS's memory)"
        else:
            seg = _parse_hex(load_segment) if isinstance(load_segment, str) else load_segment
    elif m.kind == "watcom32":
        obj_bases = {int(k): int(b) for k, b in (bases or {}).items()}
        for aname, alin in _anchor_list(anchor) if anchor else []:
            obj_bases.update(S.anchor_bases(m, aname, alin))
        if not obj_bases:
            objs = sorted({o for o, _, _ in m.entries})
            raise ValueError(f"a 32-bit map: give bases for objects {objs} or an anchor (\"symbol=linear\")")
    t = S.place(m, name, seg, obj_bases)
    cur = _symbols(v)
    if append and cur is not None:
        cur.extend(t)
        t = cur
    else:
        v.symbols = t
    out = [f"{len(t)} symbols ({m.kind}) from {t.source}: {t.placement}{how}" +
           (f", {len(t.lines)} line numbers" if t.lines else "") +
           (f" (from {m.debug_source})" if m.debug_source and t.lines else "")]
    try:
        r = v.auto.regs()
        lin = (r["cs_base"] + r["eip"]) & 0xFFFFFFFF
        here = _sym_name(v, lin)
        out.append(f"the CPU is at linear {lin:#x}" + (f", in {here}" if here else ", outside these symbols"))
    except (AutomationError, KeyError):
        pass
    return "\n".join(out)


@tool()
def break_at_program_start(map_path: str, command: str | None = None, timeout_ms: int = 30000,
                           program: str | None = None, exe_path: str | None = None,
                           stop_at: str = "main") -> str:
    """Catch a 16-bit DOS program as it starts, load its map, and stop before its own code runs:
    for programs too quick to catch with load_symbols while they run.

    With command, waits for the DOS prompt and types it (e.g. "LARGECP" or "TVSAMPLE /x");
    without, start the program some other way within timeout_ms (a batch file already running).
    The program is the one named like the map (FOO.MAP -> FOO.EXE), or program. It is caught at
    its first DOS call (INT 21h), which every C runtime makes in its startup code before main:
    the CPU stops just after that call returns, its load segment is read from DOS's memory blocks,
    and the map is loaded there (as load_symbols would). Then set breakpoints ("main",
    "FILE.C:12") and run_until_break. Open Watcom and Borland 16-bit maps; DOS 4 or later.

    32-bit programs (an Open Watcom 32-bit map: DOS/32A, PMODE/W, or another extender loading an
    LE executable): caught the same way, as the extender's stub starts; then at each DOS call the
    extender makes while it loads the program, memory is searched for each object of the LE file
    (exe_path, by default next to the map), allowing for the bytes fixups change. Once every
    object is found, the map is placed there and the CPU runs to stop_at (a symbol or source line;
    default main), so it stops before the program's own code (stop_at="" stops as soon as the
    objects are placed). Needs memory without paging remapping it (no EMM386/VCPI paging).
    """
    v, g = _debugger()
    m = S.load(map_path)
    if m.kind not in S.SEG16 and m.kind != "watcom32":
        raise ValueError(f"a {m.kind} map: break_at_program_start handles Open Watcom and Borland DOS maps")
    lefile = None
    if m.kind == "watcom32":
        exe = Path(exe_path).expanduser() if exe_path else next(
            (q for q in (Path(map_path).with_suffix(x) for x in (".EXE", ".exe", ".Exe")) if q.exists()), None)
        if exe is None:
            raise ValueError("a 32-bit program: give exe_path, the LE executable (not found next to the map)")
        lefile = le.read(exe)
    name = (program or Path(map_path).stem).upper()
    if v.gdb_stopped:
        _resume(v, g)
    deadline = v.auto.status()["ms"] + timeout_ms
    if command is not None:
        while _at_prompt(v) is None:
            if v.auto.status()["ms"] >= deadline:
                return f"NOT STARTED: no DOS prompt within {timeout_ms} ms emulated.\n{_screen_or_note(v)}"
            _advance(100)
        _type(command, 40)
    old = set(S.find_psps(_conventional(v), name))      # an earlier copy still loaded, e.g. a shell-out
    int21 = int.from_bytes(v.auto.memr(0x84, 4), "little")
    int21 = (int21 >> 16) * 16 + (int21 & 0xFFFF)
    temp = [(int21, "exec", 1)]
    temp = [k for k in temp if k not in v.breaks]
    for k in temp:
        g.set_break(*k)
        v.breaks.add(k)
    try:
        pending = False         # a stop the stub has reported but we haven't received yet
        if command is not None:
            enter = K.scancode("enter")
            with v.expecting_stop():        # the replies report a stop as soon as the CPU reaches INT 21h
                for down in (True, False):
                    pending |= v.auto.keys(down, [enter]).get("stopped") == "debugger"
        calls = 0
        while True:
            if not pending:
                left = deadline - v.auto.status()["ms"]
                if left <= 0:
                    return f"{name} didn't start (no DOS call from it) within {timeout_ms} ms; {calls} other DOS calls passed"
                _resume(v, g)
                with v.expecting_stop():
                    r = v.auto.step(left)
                if r.get("stopped") != "debugger":
                    continue
            pending = False
            g.recv(timeout=10)
            v.gdb_stopped = True
            regs = g.regs()
            if (regs["eip"] & 0xFFFFF) != int21:
                return _stop_report(v, "another breakpoint, before the program started")
            calls += 1
            frame = v.auto.memr(regs["ss"] * 16 + (regs["esp"] & 0xFFFF), 4)
            ip, cs = int.from_bytes(frame[:2], "little"), int.from_bytes(frame[2:], "little")
            mem = _conventional(v)
            for psp in set(S.find_psps(mem, name)) - old:
                size = int.from_bytes(mem[(psp - 1) * 16 + 3:(psp - 1) * 16 + 5], "little")
                if psp <= cs < psp + size:
                    break
            else:
                continue
            break
    finally:
        for k in temp:
            g.clear_break(*k)
            v.breaks.discard(k)
    if lefile is not None:
        return _place_le(v, g, m, Path(map_path).name, lefile, name, int21, deadline, stop_at)
    ah = (regs["eax"] >> 8) & 0xFF
    ret = cs * 16 + ip                     # run to the instruction after its INT 21h
    if (ret, "exec", 1) not in v.breaks:
        g.set_break(ret, "exec", 1)
        _resume(v, g)
        with v.expecting_stop():
            r = v.auto.step(5000)
        if r.get("stopped") == "debugger":
            g.recv(timeout=10)
            v.gdb_stopped = True
        else:
            _stop_cpu(v, g)
        g.clear_break(ret, "exec", 1)
    seg = (psp + 0x10) & 0xFFFF
    t = S.place(m, Path(map_path).name, seg)
    v.symbols = t
    head = (f"{name} started: PSP {psp:04x}, load segment {seg:04x}; {len(t)} symbols from {t.source}" +
            (f", {len(t.lines)} line numbers" if t.lines else "") +
            (f" (from {m.debug_source})" if m.debug_source and t.lines else "") +
            f". Stopped after its first DOS call (INT 21h AH={ah:02x}h), before main.")
    return head + "\n" + _stop_report(v, f"its first DOS call returned")


def _place_le(v: VM, g: Gdb, m, source: str, lefile, name: str, int21: int, deadline: int,
              stop_at: str) -> str:
    """After a 32-bit program's stub has started: watch the extender's DOS calls until every object
    of the LE file is in memory, place the map there, and run to stop_at."""
    want = [o for o in lefile.objects if any(o.data)]
    entry = next((o for o in want if o.number == lefile.entry_object), want[0])
    bases: dict[int, int] = {}
    size = v.mem_bytes()
    key = (int21, "exec", 1)
    added = key not in v.breaks
    if added:
        g.set_break(*key)
        v.breaks.add(key)
    calls = 0
    try:
        while True:
            # only the entry object while it loads: other objects can pass through file buffers
            # that match them as well as the real copy does; they're found once main is reached
            hits = le.locate(entry, _read_range(0, size))
            if hits:
                bases[entry.number] = hits[0][0]
                break
            left = deadline - v.auto.status()["ms"]
            if left <= 0:
                found = ", ".join(f"object {n} at {b:#x}" for n, b in sorted(bases.items())) or "none"
                return (f"{name}: not every object found in memory within the time ({calls} DOS calls; "
                        f"found: {found}). Is the program loaded with paging (EMM386), or compressed?")
            _resume(v, g)
            with v.expecting_stop():
                r = v.auto.step(left)
            if r.get("stopped") != "debugger":
                continue
            g.recv(timeout=10)
            v.gdb_stopped = True
            if (g.regs()["eip"] & 0xFFFFF) != int21 and _frame_state(v)[2] != int21:
                return _stop_report(v, "another breakpoint, before the program's objects were found")
            calls += 1
    finally:
        if added:
            g.clear_break(*key)
            v.breaks.discard(key)
    scores: dict[int, float] = {}

    def place_rest() -> None:
        """The other objects, nearest the entry object (extenders allocate them together; a file
        buffer holding a copy is elsewhere, often in conventional memory)."""
        ram = _read_range(0, size)
        for o in want:
            if o.number not in bases:
                # data objects can be full of pointers, each changed by a fixup: a lower threshold,
                # still behind an exact signature match, and the copy nearest the entry object
                hits = le.locate(o, ram, threshold=0.5)
                if hits:
                    best = min(hits, key=lambda h: abs(h[0] - bases[entry.number]))
                    bases[o.number] = best[0]
                    scores[o.number] = best[1]
        v.symbols = S.place(m, source, bases=bases)

    t = S.place(m, source, bases=bases)
    v.symbols = t
    head = (f"{name} loaded: " + ", ".join(f"object {n} at {b:#x}" for n, b in sorted(bases.items())) +
            f" (found by content, after {calls} DOS calls of the extender); {len(t)} symbols from {source}" +
            (f", {len(t.lines)} line numbers" if t.lines else "") + ".")
    if not stop_at:
        return head + (" Stopped while the extender loads it (only the entry object is placed yet;"
                       " load_symbols with bases places the rest).\n") + _stop_report(v)
    target = None
    for cand in ([stop_at, stop_at + "_", "_" + stop_at] if stop_at == "main" else [stop_at]):
        try:
            target = _resolve(v, cand)[0]
            break
        except ValueError:
            continue
    if target is None:
        return head + f" No {stop_at!r} to run to; stopped while the extender loads it.\n" + _stop_report(v)
    why = _run_to(v, g, {target}, lambda e, sp: True, max(1000, deadline - v.auto.status()["ms"]))
    place_rest()
    t = v.symbols
    head = (f"{name} loaded: " + ", ".join(f"object {n} at {b:#x}" for n, b in sorted(bases.items())) +
            f" (found by content; the entry object after {calls} DOS calls of the extender, the rest at "
            f"{stop_at}); {len(t)} symbols from {source}" + (f", {len(t.lines)} line numbers" if t.lines else "") + ".")
    if scores:
        head += " Match: " + ", ".join(f"object {n} {sc:.0%}" for n, sc in sorted(scores.items())) + \
            " of sampled bytes (fixups change the rest)."
    if calls == 0:
        head += (" The entry object was in memory before the extender read the file: perhaps left over"
                 " from an earlier run; if the program loads elsewhere this time, the placement is wrong.")
    missing = [o.number for o in want if o.number not in bases]
    if missing:
        head += f" Objects {missing} not found, so their symbols aren't placed."
    if why is None:
        return head + f" Didn't reach {stop_at} in time.\n" + _stop_report(v)
    if why != "target":
        return head + f" Stopped before {stop_at}: {why}.\n" + _stop_report(v, why)
    return head + f" Stopped at {stop_at}.\n" + _stop_report(v, f"reached {stop_at}")


@tool()
def symbol_lookup(query: int | str, limit: int = 20) -> str:
    """An address (a number, "seg:off", or a symbol+offset) -> the symbol it falls in and how far
    in (and the source line, from a map with line numbers); "FILE.C:12" -> that line's code; or a name, or part of one -> the matching symbols with their linear addresses. Needs
    load_symbols."""
    v = vm()
    t = _symbols(v)
    if t is None:
        raise ValueError("no symbols loaded: call load_symbols first")
    if isinstance(query, int) or _NUM_RE.match(query.strip()) or _SEGOFF_RE.match(query.strip()):
        lin, note = _resolve(v, query)
        hit = t.lookup(lin)
        if hit is None:
            return f"linear {lin:#x}: no symbol at or below it within 64 KB"
        sym, d = hit
        line = t.line_at(lin)
        return f"linear {lin:#x} = {sym.short}" + (f"+{d:#x}" if d else "") + \
            (f" ({line})" if line else "") + f"\n  {sym.name}"
    if t.lines and re.fullmatch(r".+\.\w+:\d+", query.strip()):
        addrs = t.find_line(query.strip())
        if addrs:
            return "\n".join(f"{a:#010x}  {query.strip()}" + (f" in {t.describe(a)}" if t.describe(a) else "")
                             for a in addrs)
    hits = t.find(query.strip())
    if not hits:
        return f"no symbol matches {query!r}"
    lines = [f"{s.linear:#010x}  {s.name}" for s in hits[:limit]]
    if len(hits) > limit:
        lines.append(f"... {len(hits) - limit} more")
    return "\n".join(lines)


# Debugging, through 86Box's GDB stub ------------------------------------------------------------


def _debugger() -> tuple[VM, Gdb]:
    v = vm()
    if v.gdb is None:
        raise AutomationError("no debugger: start with vm_start(debugger=True), which needs 86Box built "
                              "with -D GDBSTUB=ON")
    return v, v.gdb


def _linear_eip(g: Gdb) -> int:
    return g.regs()["eip"]      # the stub reports eip as a linear address (CS base + EIP)


def _stop_cpu(v: VM, g: Gdb) -> None:
    """Make sure the stub has the CPU stopped at an instruction boundary."""
    if v.gdb_stopped:
        return
    g.sock.sendall(b"\x03")     # interrupt; the stub stops the CPU when it next runs
    with v.expecting_stop():
        v.auto.step(1)
    g.recv(timeout=10)
    v.gdb_stopped = True


def _single_step(v: VM, g: Gdb) -> str:
    """One instruction, stepping over an execution breakpoint at the current address."""
    here = _linear_eip(g)
    over = [(a, k, n) for (a, k, n) in v.breaks if k == "exec" and a == here]
    for a, k, n in over:
        g.clear_break(a, k, n)
    g.send("s")
    with v.expecting_stop():
        v.auto.step(1)
    stop = g.recv(timeout=10)
    for a, k, n in over:
        g.set_break(a, k, n)
    v.gdb_stopped = True
    return stop


def _read_lin(v: VM, r: dict, linear: int, length: int) -> bytes:
    """Bytes at a linear address: through the page tables when paging is on."""
    if r.get("cr0", 0) & x86.CR0_PG:
        return _linear_reader(v, r)(linear, length)
    return v.auto.memr(linear, length)


def _code_bits(v: VM, r: dict) -> int:
    """16 or 32: the default operand size of the code segment the CPU is running."""
    if x86.mode(r) in ("real", "virtual-8086"):
        return 16
    try:
        sel = r["cs"]
        table = "ldt" if sel & 4 else "gdt"
        d = x86.decode_descriptor(_linear_reader(v, r)(r[f"{table}r_base"] + (sel & ~7), 8))
        return 32 if "32-bit" in d.flags else 16
    except (KeyError, ValueError, AutomationError):
        return 32


def _fmt_insn(cs: int, bits: int, i: disasm.Insn, mark: str = "  ") -> str:
    w = 4 if bits == 16 else 8
    return f"{mark} {cs:04x}:{i.offset:0{w}x}  {i.raw.hex(' '):<21} {i.text}"


def _where(v: VM, g: Gdb) -> str:
    r = v.auto.regs()
    lin = _linear_eip(g)
    bits = _code_bits(v, r)
    try:
        code = _read_lin(v, r, lin, 16 if disasm.available() else 8)
        insns = disasm.decode(code, r["eip"], bits, 1)
        text = f"{insns[0].raw.hex(' ')}  {insns[0].text}" if insns and disasm.available() else code.hex(" ")
    except (ValueError, AutomationError):
        text = "?"
    sym = _sym_name(v, lin)
    return f"{r['cs']:04x}:{r['eip']:0{4 if bits == 16 else 8}x} (linear {lin:#x}" + \
        (f", {sym}" if sym else "") + f"), {text}"


_FLAGS = [(0x1, "CF"), (0x4, "PF"), (0x10, "AF"), (0x40, "ZF"), (0x80, "SF"), (0x100, "TF"), (0x200, "IF"),
          (0x400, "DF"), (0x800, "OF"), (0x20000, "VM")]


def _callers(v: VM, r: dict, bits: int, cs_base: int, stack_lin: int, sp: int) -> list[str]:
    """Return addresses on the stack: values that point just after a call instruction. A scan, not
    a frame walk (Open Watcom code doesn't keep a BP chain), so treat each as likely, not certain."""
    try:
        stack = _read_lin(v, r, stack_lin, 256)
    except (ValueError, AutomationError):
        return []
    real = x86.mode(r) in ("real", "virtual-8086")
    seg_code: bytes | None = None
    if bits == 16:
        try:
            seg_code = _read_lin(v, r, cs_base, 0x10000)
        except (ValueError, AutomationError):
            seg_code = None
    found: list[str] = []
    reads = 0
    step = 2 if bits == 16 else 4
    i = 0
    while i + step <= len(stack) and len(found) < 8:
        val = int.from_bytes(stack[i:i + step], "little")
        hit = None
        if bits == 16:
            # far: off, seg (real mode: seg is a paragraph); then near: off in this code segment
            if real and i + 4 <= len(stack) and reads < 48:
                seg = int.from_bytes(stack[i + 2:i + 4], "little")
                ret = seg * 16 + val
                t = _symbols(v)
                plausible = 0x500 <= ret < 0x10FFF0 and (t is None or t.code_like(ret))
                if plausible and seg:
                    reads += 1
                    try:
                        code = _read_lin(v, r, ret - 7, 7)
                        c = disasm.call_ending_at(code, val, 16)
                        if c is not None and "lcall" in c.text:
                            hit = (f"{seg:04x}:{val:04x}", ret, c.text, 4)
                    except (ValueError, AutomationError):
                        pass
            t = _symbols(v)
            if hit is None and seg_code is not None and 7 <= val < len(seg_code) and \
                    (t is None or t.code_like(cs_base + val)):
                c = disasm.call_ending_at(seg_code[val - 7:val], val, 16)
                if c is not None and "lcall" not in c.text:
                    hit = (f"{r['cs']:04x}:{val:04x}", cs_base + val, c.text, 2)
        elif reads < 48:
            ret = (cs_base + val) & 0xFFFFFFFF
            t = _symbols(v)
            plausible = t.code_like(ret) if t is not None else abs(val - r["eip"]) < 0x100000
            if plausible and val > 7:
                reads += 1
                try:
                    code = _read_lin(v, r, ret - 7, 7)
                    c = disasm.call_ending_at(code, val, 32)
                    if c is not None:
                        hit = (f"{val:08x}", ret, c.text, 4)
                except (ValueError, AutomationError):
                    pass
        if hit is None:
            i += step
            continue
        where, ret, call, size = hit
        sym = _sym_name(v, ret)
        found.append(f"  [sp+{i:#x}] -> {where} (linear {ret:#x}" + (f", {sym}" if sym else "") +
                     f"), after {call}")
        i += size
    return found


def _stop_report(v: VM, why: str | None = None, heading: bool = True) -> str:
    """Where the CPU is stopped, in full: symbol, code around it, registers, stack, likely callers."""
    g = v.gdb
    r = v.auto.regs()
    lin = _linear_eip(g) if g is not None else (r["cs_base"] + r["eip"]) & 0xFFFFFFFF
    eip = r["eip"]
    cs_base = (lin - eip) & 0xFFFFFFFF
    bits = _code_bits(v, r)
    sym = _sym_name(v, lin)
    w = 4 if bits == 16 else 8
    lines = []
    if heading:
        lines.append(f"{why or 'stopped'} at {r['cs']:04x}:{eip:0{w}x} (linear {lin:#x})" +
                     (f" in {sym}" if sym else ""))
    elif sym:
        lines.append(f"in {sym}")
    # Code: a few instructions before (from the function's start, when its symbol is known), then
    # the next ones. A watchpoint stops after the access, so the instruction before did it.
    before: list[disasm.Insn] = []
    guessed = False
    t = _symbols(v)
    hit = t.lookup(lin, 0x1000) if t is not None else None
    try:
        if hit is not None and hit[1]:
            code = _read_lin(v, r, hit[0].linear, hit[1])
            before = (disasm.sweep_to(code, eip - hit[1], eip, bits) or [])[-4:]
        if not before and disasm.available() and hit is None:
            for back in range(min(24, eip), 0, -1):
                sw = disasm.sweep_to(_read_lin(v, r, lin - back, back), eip - back, eip, bits)
                if sw and len(sw) >= 3:
                    before, guessed = sw[-3:], True
                    break
        after = disasm.decode(_read_lin(v, r, lin, 48), eip, bits, 5)
    except (ValueError, AutomationError) as e:
        before, after = [], []
        lines.append(f"code: can't read it ({e})")
    if before or after:
        lines.append("code" + (" (the lines before EIP are a guess: no symbol)" if guessed else "") + ":")
        watch = bool(why) and why.split()[0] in ("write", "read", "access")
        for n, i in enumerate(before):
            note = "   <- made the access" if watch and n == len(before) - 1 else ""
            lines.append(_fmt_insn(r["cs"], bits, i) + note)
        for n, i in enumerate(after):
            lines.append(_fmt_insn(r["cs"], bits, i, "=>" if n == 0 else "  "))
    # Registers
    fl = " ".join(n for b, n in _FLAGS if r["eflags"] & b)
    lines.append("eax={eax:08x} ebx={ebx:08x} ecx={ecx:08x} edx={edx:08x}".format(**r))
    lines.append("esi={esi:08x} edi={edi:08x} ebp={ebp:08x} esp={esp:08x}".format(**r))
    lines.append(" ".join(f"{s}={r[s]:04x}" for s in ("cs", "ds", "es", "ss", "fs", "gs")) +
                 f"  eflags={r['eflags']:08x} {fl}")
    # Stack
    ss_base = r.get("ss_base", r["ss"] * 16)
    sp = r["esp"] & (0xFFFF if bits == 16 else 0xFFFFFFFF)
    stack_lin = (ss_base + sp) & 0xFFFFFFFF
    try:
        data = _read_lin(v, r, stack_lin, 32)
        size = 2 if bits == 16 else 4
        vals = " ".join(data[k:k + size][::-1].hex() for k in range(0, len(data), size))
        lines.append(f"stack at ss:{sp:0{w}x} (linear {stack_lin:#x}): {vals}")
    except (ValueError, AutomationError) as e:
        lines.append(f"stack: can't read it ({e})")
    callers = _callers(v, r, bits, cs_base, stack_lin, sp)
    if callers:
        lines.append("likely callers (return addresses found on the stack, nearest first):")
        lines += callers
    if not disasm.available():
        lines.append("(no disassembler: pip install capstone for instructions instead of bytes)")
    return "\n".join(lines) + _take_log(v)


@tool()
def breakpoint_set(addr: int | str, kind: str = "exec", length: int = 1, clear: bool = False,
                   condition: str | None = None, hits: int | None = None, log: str | None = None) -> str:
    """Stop the CPU when it executes the instruction at addr, or when it writes, reads or accesses
    memory at addr..addr+length (kind "exec", "write", "read" or "access"). clear=True removes it.

    addr is linear (in real mode, segment*16 + offset; without paging, physical), or a string:
    "seg:off" in hex ("4118:3aa8", "ds:0bf2"), or with load_symbols a symbol, optionally plus an
    offset ("TWindow::zoom", "TProgram::deskTop", "formatLine+0x79"), or a source line
    ("stept.cpp:9"). Then run_until_break runs to it. Watchpoints stop after the access, with the
    CPU at the next instruction; the stop report marks the instruction that made it. Needs
    vm_start(debugger=True).

    Options (checked by the server each time the CPU reaches the breakpoint, so a busy one slows
    the run; setting the same breakpoint again replaces them):
    - condition: stop only when it's true, e.g. "ax == 2", "si > 3 and cx != 0",
      "word('ds:036e') == 120", "eflags & 0x40". Names: registers (eax, ax, al, ah, esi, si, cs,
      eip, eflags...) and hits (this breakpoint's count so far, this one included). Functions:
      byte(a), word(a), dword(a), signed16(x), signed32(x); a is linear or a string as for addr.
    - hits: stop only from the Nth time on (counting the times the condition was true).
    - log: don't stop; record a line each time instead (with the place, the source line and these
      comma-separated expressions, e.g. "ax, word('ss:0ff6')"; "" for just the place). The lines
      come back with the next run_until_break, until or stepping tool's report.
    """
    v, g = _debugger()
    addr, note = _resolve(v, addr)
    note = _resolve_note(v, addr, note)
    if kind not in BREAK_KINDS or kind == "exec_sw":
        raise ValueError("kind must be exec, write, read or access")
    key = (addr, kind, length)
    if clear:
        if key in v.breaks:
            g.clear_break(addr, kind, length)
        v.breaks.discard(key)
        v.bp_disabled.discard(key)
        v.bp_opts.pop(key, None)
        return f"cleared {kind} breakpoint at {addr:#x}"
    opts = {"count": 0}
    if condition:
        expr.check(condition)
        opts["condition"] = condition
    if hits is not None:
        if hits < 1:
            raise ValueError("hits counts from 1")
        opts["hits"] = hits
    if log is not None:
        opts["log"] = _log_exprs(log)
    g.set_break(addr, kind, length)
    v.breaks.add(key)
    v.bp_disabled.discard(key)
    if len(opts) > 1:
        v.bp_opts[key] = opts
    else:
        v.bp_opts.pop(key, None)
    extra = [f"if {condition}"] if condition else []
    extra += [f"from hit {hits}"] if hits else []
    extra += ["log only, doesn't stop"] if log is not None else []
    return f"{kind} breakpoint at {addr:#x}" + (f" ({length} bytes)" if kind != "exec" else "") + \
        (f" [{note}]" if note else "") + (f" ({'; '.join(extra)})" if extra else "") + f"; {len(v.breaks)} set"


@tool()
def watch(addr: int | str, length: int = 2, equals: int | None = None, condition: str | None = None,
          log: str | None = None) -> str:
    """Stop when the value at addr changes: a write watchpoint that lets writes of the same value
    pass. addr as for breakpoint_set ("TProgram::deskTop", "ds:036e", a linear number); length 1,
    2 or 4 bytes (a map gives no sizes, so say it). equals: stop only when it changes to this value.
    condition and log as for breakpoint_set, with old and new as names too (log= records each
    change without stopping). The report says old -> new. Clear it with
    breakpoint_set(addr, "write", length, clear=True). Needs vm_start(debugger=True)."""
    if length not in (1, 2, 4):
        raise ValueError("length must be 1, 2 or 4")
    v, g = _debugger()
    lin, note = _resolve(v, addr)
    r = v.auto.regs()
    old = int.from_bytes(_read_lin(v, r, lin, length), "little")
    if condition:
        expr.check(condition)
    out = breakpoint_set(lin, "write", length, condition=condition, log=log)
    key = (lin, "write", length)
    o = v.bp_opts.setdefault(key, {"count": 0})
    o["watch"] = {"old": old, "equals": equals, "label": str(addr) if not isinstance(addr, int) else f"{lin:#x}"}
    return (f"watching {length} bytes at {lin:#x}" + (f" [{note}]" if note else "") + f", now {old:#x}" +
            (f"; stops when it becomes {equals:#x}" if equals is not None else "; stops when it changes") +
            (f"; {out.split('(', 1)[1].split(')')[0]}" if "(" in out and (condition or log is not None) else ""))


@tool()
def breakpoint_list() -> str:
    """The breakpoints and watchpoints set with breakpoint_set and watch: address (with the symbol
    and source line), kind, condition, hit options, log, hit count so far, and whether disabled."""
    v, _ = _debugger()
    keys = sorted(v.breaks | v.bp_disabled)
    if not keys:
        return "no breakpoints"
    out = []
    for k in keys:
        a, kind, n = k
        o = v.bp_opts.get(k, {})
        where = _sym_name(v, a) or ""
        bits = [kind if kind == "exec" else f"{kind} {n} bytes"]
        if "watch" in o:
            bits.append("watch (value changes)" + (f" to {o['watch']['equals']:#x}" if o['watch'].get('equals') is not None else ""))
        if "condition" in o:
            bits.append(f"if {o['condition']}")
        if "hits" in o:
            bits.append(f"from hit {o['hits']}")
        if "log" in o:
            bits.append("log " + (", ".join(o["log"]) or "(place)"))
        if o:
            bits.append(f"{o['count']} hits")
        if k in v.bp_disabled:
            bits.append("DISABLED")
        out.append(f"{a:#010x} {where}".rstrip() + "  " + "; ".join(bits))
    return "\n".join(out)


@tool()
def breakpoint_enable(addr: int | str, kind: str = "exec", length: int = 1, enabled: bool = True) -> str:
    """Turn a breakpoint or watchpoint off (enabled=False) or back on, keeping its condition, hit
    options, log and count. addr as breakpoint_set took it; kind and length the same too."""
    v, g = _debugger()
    lin, _ = _resolve(v, addr)
    key = (lin, kind, length)
    if enabled:
        if key in v.breaks:
            return f"{kind} breakpoint at {lin:#x} is already on"
        if key not in v.bp_disabled:
            raise ValueError(f"no disabled {kind} breakpoint at {lin:#x} (length {length}); see breakpoint_list")
        if "watch" in v.bp_opts.get(key, {}):     # its value may have changed while it was off
            v.bp_opts[key]["watch"]["old"] = int.from_bytes(_read_lin(v, v.auto.regs(), lin, length), "little")
        g.set_break(*key)
        v.bp_disabled.discard(key)
        v.breaks.add(key)
        return f"enabled {kind} breakpoint at {lin:#x}"
    if key not in v.breaks:
        raise ValueError(f"no {kind} breakpoint at {lin:#x} (length {length}); see breakpoint_list")
    g.clear_break(*key)
    v.breaks.discard(key)
    v.bp_disabled.add(key)
    return f"disabled {kind} breakpoint at {lin:#x} (kept with its options)"


def _log_exprs(log: str) -> list[str]:
    """The comma-separated expressions of a log option, each checked."""
    if not log.strip():
        return []
    import ast
    try:
        tree = ast.parse(f"({log},)", mode="eval")
    except SyntaxError as e:
        raise ValueError(f"can't parse log {log!r}: {e.msg}") from None
    src = f"({log},)"
    out = [ast.get_source_segment(src, e) for e in tree.body.elts]
    for e in out:
        expr.check(e)
    return out


def _bp_funcs(v: VM, r: dict) -> dict:
    def rd(n):
        def f(a):
            lin = _resolve(v, a)[0] if isinstance(a, str) else a
            return int.from_bytes(_read_lin(v, r, lin & 0xFFFFFFFF, n), "little")
        return f
    return {"byte": rd(1), "word": rd(2), "dword": rd(4),
            "signed16": lambda x: (x & 0xFFFF) - (0x10000 if x & 0x8000 else 0),
            "signed32": lambda x: (x & 0xFFFFFFFF) - (1 << 32 if x & 0x80000000 else 0)}


def _stopping_breaks(v: VM, why: str, eip: int) -> list:
    """The user's breakpoints that this stop came from."""
    m = re.match(r"(write to|read of|access to) (0x[0-9a-f]+)", why or "")
    if m:
        kind = {"write to": ("write", "access"), "read of": ("read", "access"), "access to": ("access",)}[m[1]]
        a = int(m[2], 16)
        return [k for k in v.breaks if k[1] in kind and k[0] <= a < k[0] + max(k[2], 1)]
    return [k for k in v.breaks if k[1] == "exec" and k[0] == eip]


def _wanted_stop(v: VM, why: str) -> bool:
    """Whether a stop at one of the user's breakpoints should be reported: False if every
    breakpoint it came from has a condition that is false, a hit count not yet reached, or only
    logs (the log line is recorded here)."""
    r, _, eip, _ = _frame_state(v)
    keys = _stopping_breaks(v, why, eip)
    if not keys or any(k not in v.bp_opts for k in keys):
        return True
    stop = False
    names = funcs = None
    for k in keys:
        o = v.bp_opts[k]
        if names is None:
            names, funcs = expr.register_names(r), _bp_funcs(v, r)
        names["hits"] = o["count"] + 1
        w = o.get("watch")
        if w is not None:
            new = int.from_bytes(_read_lin(v, r, k[0], k[2]), "little")
            if new == w["old"]:
                continue                    # written, but with the same value
            old, w["old"] = w["old"], new
            names["old"], names["new"] = old, new
            if w.get("equals") is not None and new != w["equals"]:
                continue
        if "condition" in o:
            try:
                ok = expr.evaluate(o["condition"], names, funcs)
            except Exception as e:      # a bad read or name: stop and say so, rather than run past
                v.bp_log.append(f"condition {o['condition']!r} failed at {eip:#x}: {e}; stopped")
                return True
            if not ok:
                continue
        o["count"] += 1
        if o["count"] < o.get("hits", 1):
            continue
        if w is not None and "log" not in o:
            v.bp_log.append(f"watch {w['label']}: {names['old']:#x} -> {names['new']:#x}")
        if "log" in o:
            vals = [f"{w['label']}: {names['old']:#x} -> {names['new']:#x}"] if w is not None else []
            for e in o["log"]:
                try:
                    val = expr.evaluate(e, names, funcs)
                    vals.append(f"{e}={val:#x}" if isinstance(val, int) and not isinstance(val, bool) else f"{e}={val}")
                except Exception as err:
                    vals.append(f"{e}=<{err}>")
            where = _sym_name(v, eip) or ""
            v.bp_log.append(f"[{o['count']}] {r['cs']:04x}:{r['eip']:04x} {where}".rstrip() +
                            (f"  {', '.join(vals)}" if vals else "") + (f"  ({why})" if why != "breakpoint" else ""))
            continue
        stop = True
    return stop


def _take_log(v: VM, limit: int = 100) -> str:
    """The logging breakpoints' lines since the last report, for the end of a report."""
    lines, v.bp_log = v.bp_log, []
    if not lines:
        return ""
    shown = lines if len(lines) <= limit else lines[:limit // 2] + [f"... {len(lines) - limit} more ..."] + lines[-limit // 2:]
    return f"\nlog ({len(lines)} line{'s' if len(lines) != 1 else ''}):\n  " + "\n  ".join(shown)


def _resume(v: VM, g: Gdb, check: bool = False) -> bool:
    """Let the CPU go on from a stop. With check, True if the step off the current instruction
    lands on another exec breakpoint (the CPU is left stopped there: continuing from it would
    pass it without a stop)."""
    if v.gdb_stopped:
        _single_step(v, g)      # over a breakpoint at the current instruction
        if check and any(k[1] == "exec" and k[0] == _frame_state(v)[2] for k in v.breaks):
            return True
        g.cont()
        v.gdb_stopped = False
    return False


def _cont(v: VM, g: Gdb) -> None:
    g.cont()
    v.gdb_stopped = False


def _frame_state(v: VM) -> tuple[dict, int, int, int]:
    """Registers, code size, EIP and the stack top as linear addresses, with the CPU stopped."""
    r = v.auto.regs()
    bits = _code_bits(v, r)
    eip = (r["cs_base"] + r["eip"]) & 0xFFFFFFFF
    sp = r["esp"] & (0xFFFF if bits == 16 else 0xFFFFFFFF)
    return r, bits, eip, (r.get("ss_base", r["ss"] * 16) + sp) & 0xFFFFFFFF


def _run_to(v: VM, g: Gdb, targets: set[int], accept, timeout_ms: int) -> str | None:
    """Run until the CPU reaches one of targets and accept(eip, stack top) agrees (so a recursive
    call reaching the same place doesn't count), or one of the user's breakpoints stops it.
    Returns why it stopped ("target", or the user's breakpoint), None on a timeout."""
    temp = [(a, "exec", 1) for a in targets if (a, "exec", 1) not in v.breaks]
    mine = {k[0] for k in temp}
    if not v.gdb_stopped:
        _stop_cpu(v, g)
    for k in temp:
        g.set_break(*k)
        v.breaks.add(k)
    try:
        deadline = v.auto.status()["ms"] + timeout_ms
        while True:
            left = deadline - v.auto.status()["ms"]
            if left <= 0:
                _stop_cpu(v, g)
                return None
            if _resume(v, g, check=True):
                why = "breakpoint"          # the step off the last stop landed on one
            else:
                with v.expecting_stop():
                    r = v.auto.step(left)
                if r.get("stopped") != "debugger":
                    continue
                why = describe_stop(g.recv(timeout=10))
                v.gdb_stopped = True
            _, _, eip, stack = _frame_state(v)
            if eip in targets and accept(eip, stack):
                return "target"
            if (eip not in mine or why != "breakpoint") and _wanted_stop(v, why):
                return why                  # one of the user's breakpoints or watchpoints
    finally:
        for k in temp:
            g.clear_break(*k)
            v.breaks.discard(k)


def _insn_at(v: VM, r: dict, bits: int, eip: int) -> disasm.Insn:
    return disasm.decode(_read_lin(v, r, eip, 16), r["eip"], bits, 1)[0]


def _depth_here(v: VM, r: dict, bits: int, eip: int) -> tuple[object, int | None]:
    """The function eip is in, and how many bytes it has pushed since its entry (None if the sweep
    loses track): the return address is at [sp + that]."""
    t = _symbols(v)
    fb = t.function_bounds(eip) if t is not None else None
    if fb is None:
        raise ValueError("this needs symbols (load_symbols) to find the function's start")
    if not disasm.available():
        raise ValueError("this needs capstone (pip install capstone) to follow the function's stack")
    sym = fb[0]
    code = _read_lin(v, r, sym.linear, eip - sym.linear + 16)
    return sym, disasm.stack_depth(code, r["eip"] - (eip - sym.linear), r["eip"], bits)


def _caller_frame(v: VM, r: dict, bits: int, eip: int, stack: int) -> dict:
    """The frame the current function returns to: lin (linear return address), cs and off (its
    CS:IP), cs_base, sp (the caller's stack top once the return address is popped; a callee that
    also pops its arguments, ret n, leaves it lower), slot (the return address's own linear
    address, which identifies this call), how (a description). ValueError if it can't be found."""
    sym, depth = _depth_here(v, r, bits, eip)
    if depth is None:
        raise ValueError(f"couldn't follow the stack from {sym.short} to here; use breakpoint_set on the "
                         "caller (debug_where lists likely callers)")
    w = bits // 8
    slot = (stack + depth) & 0xFFFFFFFF
    raw = _read_lin(v, r, slot, 2 * w)
    off = int.from_bytes(raw[:w], "little")
    sel = int.from_bytes(raw[w:w + 2], "little")
    real = x86.mode(r) in ("real", "virtual-8086")
    tries = []
    far_first = "__near" not in sym.name
    for far in ((True, False) if far_first else (False, True)):
        if far and real:
            base = sel * 16
        elif far:
            try:
                base = _segment_base(v, _pm_regs(v), sel)[0]
            except (ValueError, AutomationError, KeyError):
                continue
        else:
            base = r["cs_base"]
        lin = (base + off) & 0xFFFFFFFF
        try:
            before = _read_lin(v, r, lin - 7, 7)
        except (ValueError, AutomationError):
            continue
        if disasm.call_ending_at(before, off, bits) is not None:
            return {"lin": lin, "cs": sel if far else r["cs"], "off": off, "cs_base": base,
                    "sp": (slot + (2 * w if far else w)) & 0xFFFFFFFF, "slot": slot,
                    "how": f"{'far' if far else 'near'} return address at [sp+{depth:#x}]"}
        tries.append(f"{lin:#x}")
    raise ValueError(f"the word(s) at [sp+{depth:#x}] in {sym.short} don't point after a call "
                     f"(tried {', '.join(tries) or 'nothing'}); the stack sweep may be wrong here")


def _return_address(v: VM, r: dict, bits: int, eip: int, stack: int) -> tuple[int, str, int]:
    """Where the current function returns to (linear), how that was found, and the linear address
    of the return-address slot (which identifies this call of the function)."""
    f = _caller_frame(v, r, bits, eip, stack)
    return f["lin"], f["how"], f["slot"]


def _frame_line(v: VM, n: int, cs: int, off: int, lin: int, bits: int) -> str:
    where = _sym_name(v, lin)
    addr = f"{cs:04x}:{off:04x}" if bits == 16 else f"{cs:04x}:{off:08x}"
    return f"#{n:<2d} {addr} (linear {lin:#x})" + (f" {where}" if where else "")


@tool()
def backtrace(max_frames: int = 32) -> str:
    """The call stack, innermost first: each function with the source line it's at (with line
    numbers loaded), found call by call by following each function's stack from its start, as
    finish does, so no BP chain or debug frame data are needed and no stale return addresses
    show. Needs load_symbols and capstone. Stops where a frame can't be followed (code without
    symbols, such as the C startup, or a stack sweep that loses track), and says why. Stops the
    CPU first if it's running; afterwards it stays stopped."""
    v, g = _debugger()
    _stop_cpu(v, g)
    if _symbols(v) is None:
        raise ValueError("backtrace needs symbols: load_symbols (or break_at_program_start) first")
    r, bits, eip, stack = _frame_state(v)
    frame = dict(r)
    lines = [_frame_line(v, 0, r["cs"], r["eip"], eip, bits)]
    seen = set()
    for n in range(1, max_frames):
        try:
            f = _caller_frame(v, frame, bits, eip, stack)
        except ValueError as e:
            lines.append(f"    (stops here: {e})")
            break
        if (f["slot"], f["lin"]) in seen or f["sp"] <= stack:
            lines.append("    (stops here: the stack doesn't move outward)")
            break
        seen.add((f["slot"], f["lin"]))
        lines.append(_frame_line(v, n, f["cs"], f["off"], f["lin"], bits))
        frame = dict(frame, cs=f["cs"], eip=f["off"], cs_base=f["cs_base"])
        eip, stack = f["lin"], f["sp"]
        if _symbols(v).function_bounds(eip) is None or _symbols(v).lookup(eip) is None:
            lines.append("    (stops here: no symbol for the caller's code)")
            break
    else:
        lines.append(f"    (more frames: max_frames={max_frames})")
    return "\n".join(lines)


@tool()
def disassemble(addr: int | str | None = None, count: int = 20, bits: int | None = None) -> str:
    """Instructions from addr (by default the CPU's EIP): a number (linear), "seg:off", a symbol
    ("fact", "TWindow::zoom+0x10") or a source line ("stept.cpp:9"). With symbols loaded, function
    starts are labelled, source lines marked, and call and jump targets named. bits (16 or 32)
    defaults to the size of the code the CPU is running. Up to 200 instructions; needs capstone."""
    if not 1 <= count <= 200:
        raise ValueError("count must be 1..200")
    if not disasm.available():
        raise ValueError("disassemble needs capstone (pip install capstone)")
    v = vm()
    r = v.auto.regs()
    bits = bits or _code_bits(v, r)
    if addr is None:
        lin, seg, off = (r["cs_base"] + r["eip"]) & 0xFFFFFFFF, r["cs"], r["eip"]
        note = None
    else:
        lin, note = _resolve(v, addr)
        m = _SEGOFF_RE.match(addr.strip()) if isinstance(addr, str) else None
        real = x86.mode(r) in ("real", "virtual-8086")
        if m and m[1].lower() not in ("cs", "ds", "es", "ss", "fs", "gs") and real:
            seg, off = _parse_hex(m[1]), _parse_hex(m[2])
        elif r["cs_base"] <= lin < r["cs_base"] + (0x10000 if bits == 16 else 0x100000000):
            seg, off = r["cs"], lin - r["cs_base"]       # in the code segment the CPU is running
        elif real:
            seg, off = (lin >> 4) & 0xFFFF, lin & 0xF
        else:
            seg, off = None, lin
    base = (lin - off) & 0xFFFFFFFF
    code = _read_lin(v, r, lin, count * 15)
    t = _symbols(v)
    out = [note] if note else []
    for i in disasm.decode(code, off, bits, count):
        a = (base + i.offset) & 0xFFFFFFFF
        if t is not None:
            hit = t.lookup(a, 0)
            if hit is not None:
                out.append(f"{hit[0].short}:")
            if t.lines and t.lines_between(a, a + 1):
                out.append(f"  ; {t.line_at(a)}")
        text = i.text
        if t is not None and (i.is_call or text.startswith(("j", "loop"))):
            tm = re.match(r"^(\w+)\s+(0x[0-9a-f]+|\d+)$", text)
            lm = re.match(r"^(\w+)\s+(0x[0-9a-f]+|\d+),\s*(0x[0-9a-f]+|\d+)$", text)
            target = None
            if lm and x86.mode(r) in ("real", "virtual-8086"):
                target = int(lm[2], 0) * 16 + int(lm[3], 0)
            elif tm:
                target = (base + int(tm[2], 0)) & 0xFFFFFFFF
            name = t.describe(target) if target is not None else None
            if name:
                text += f"  <{name}>"
        where = (f"{seg:04x}:{i.offset:04x}" if bits == 16 else f"{seg:04x}:{i.offset:08x}") if seg is not None \
            else f"{a:08x}"
        out.append(f"  {where}  {i.raw.hex(' '):<20}  {text}")
    return "\n".join(out)


@tool()
def step_over(timeout_ms: int = 10000) -> str:
    """One instruction, but a call or INT runs to its end: the CPU stops at the instruction after
    it, in this call of the function (a recursive call reaching the same place doesn't count).
    Stops the CPU first if it's running; afterwards it stays stopped. Reports where."""
    v, g = _debugger()
    _stop_cpu(v, g)
    r, bits, eip, stack = _frame_state(v)
    i = _insn_at(v, r, bits, eip)
    if i.is_call or i.text.startswith(("int ", "into")):
        why = _run_to(v, g, {eip + i.size}, lambda e, sp: sp >= stack, timeout_ms)
        if why is None:
            return f"the {i.text.split()[0]} didn't return within {timeout_ms} ms; " + _where(v, g)
        return _stop_report(v, f"stepped over {i.text}" if why == "target" else why)
    _single_step(v, g)
    return _stop_report(v, f"stepped {i.text}")


@tool()
def finish(timeout_ms: int = 10000) -> str:
    """Run until the current function returns, and stop in its caller just after the call. The
    return address comes from following the function's stack from its start (needs load_symbols,
    unless the CPU is at the function's first instruction, and capstone). Stops the CPU first if
    it's running; afterwards it stays stopped."""
    v, g = _debugger()
    _stop_cpu(v, g)
    r, bits, eip, stack = _frame_state(v)
    ret, how, slot = _return_address(v, r, bits, eip, stack)
    why = _run_to(v, g, {ret}, lambda e, sp: sp > slot, timeout_ms)
    if why is None:
        return f"didn't return within {timeout_ms} ms (to {ret:#x}, {how}); " + _where(v, g)
    return _stop_report(v, f"returned ({how})" if why == "target" else why)


@tool()
def next_line(timeout_ms: int = 10000) -> str:
    """Run to the start of the next source line in this function, stepping over calls: the next
    line by the code, so a loop goes back to its top. If the function returns first, stop in the
    caller just after the call. Needs a map with line numbers (Borland /l, Open Watcom DWARF) and
    capstone. Stops the CPU first if it's running; afterwards it stays stopped."""
    v, g = _debugger()
    t = _symbols(v)
    if t is None or not t.lines:
        raise ValueError("next_line needs line numbers: load_symbols with a Borland /l map, or an Open "
                         "Watcom map with its DWARF debug information next to it")
    _stop_cpu(v, g)
    r, bits, eip, stack = _frame_state(v)
    fb = t.function_bounds(eip)
    if fb is None:
        raise ValueError(f"linear {eip:#x} is outside the loaded symbols")
    sym, end = fb
    targets = set(t.lines_between(sym.linear, end))
    if not targets:
        raise ValueError(f"{sym.short} has no line numbers (a library function?): use step_over or finish")
    here = t.line_at(eip)
    note = ""
    ret = slot = None
    try:
        ret, _, slot = _return_address(v, r, bits, eip, stack)
        targets.add(ret)
    except ValueError as e:
        note = f" (if it returns first it won't stop: {e})"

    def same_call(e: int, sp: int) -> bool:
        if slot is None:
            return True                     # can't tell calls apart: take the first hit
        if e == ret and sp > slot:
            return True                     # back in the caller (inside this function, if recursive)
        rr, b, _, _ = _frame_state(v)
        _, d = _depth_here(v, rr, b, e)
        return d is None or sp + d == slot  # this call's return-address slot, not a recursive one's
    why = _run_to(v, g, targets, same_call, timeout_ms)
    if why is None:
        return f"no next line within {timeout_ms} ms{note}; " + _where(v, g)
    if why != "target":
        return _stop_report(v, why)
    _, _, now, now_sp = _frame_state(v)
    now_line = t.line_at(now)
    left = now == ret and slot is not None and now_sp > slot
    return _stop_report(v, (f"returned from {sym.short}" if left else f"next line, from {here}") +
                        (f" to {now_line}" if now_line else ""))


@tool()
def debug_continue() -> str:
    """Let the CPU go on after a breakpoint or step_instructions, so step, press_keys, dos_run and
    the rest advance the machine again. Breakpoints stay set; a hit during another tool's call stops
    the CPU and that call reports it."""
    v, g = _debugger()
    was = v.gdb_stopped
    _resume(v, g)
    return "the CPU runs again (held: time passes in tool calls)" if was else "the CPU wasn't stopped"


@tool()
def run_until_break(timeout_ms: int = 10000) -> str:
    """Run until a breakpoint or watchpoint stops the CPU, or timeout_ms of emulated time passes.

    Reports where the CPU stopped and why. Running on from a breakpoint steps over it first. The
    CPU then stays stopped, and tools that need time to pass (step, press_keys, dos_run...) fail
    until debug_continue.
    """
    v, g = _debugger()
    start = v.auto.status()["ms"]
    while True:
        left = start + timeout_ms - v.auto.status()["ms"]
        if left <= 0:
            return f"no break in {timeout_ms} ms{_take_log(v)}"
        if _resume(v, g, check=True):
            if _wanted_stop(v, "breakpoint"):
                return f"{_stop_report(v, 'breakpoint')}\nemulated t={v.auto.status()['ms']}ms{_take_log(v)}"
            _cont(v, g)
        with v.expecting_stop():
            r = v.auto.step(left)
        if r.get("stopped") != "debugger":
            return f"no break in {timeout_ms} ms; {_time_note(r)}{_take_log(v)}"
        why = describe_stop(g.recv(timeout=10))
        v.gdb_stopped = True
        if _wanted_stop(v, why):
            return f"{_stop_report(v, why)}\nemulated t={r['ms']}ms{_take_log(v)}"


@tool()
def until(addr: int | str, timeout_ms: int = 10000) -> str:
    """Run to addr once, as a breakpoint that clears itself: a number (linear), "seg:off", a symbol
    or a source line ("stept.cpp:22"). One of your own breakpoints may stop the CPU first; the
    report says which. Needs vm_start(debugger=True)."""
    v, g = _debugger()
    lin, note = _resolve(v, addr)
    why = _run_to(v, g, {lin}, lambda e, sp: True, timeout_ms)
    if why is None:
        return f"didn't reach {lin:#x} in {timeout_ms} ms{_take_log(v)}"
    head = f"reached {addr}" if why == "target" else f"stopped before reaching {addr}: {why}"
    return f"{head}\n{_stop_report(v, None if why == 'target' else why)}{_take_log(v)}"


@tool()
def debug_where() -> str:
    """Where the CPU is, in full: the function (with load_symbols), the instructions before and
    after EIP, registers, the top of the stack, and the likely callers (return addresses found on
    the stack). Stops the CPU first if it's running; debug_continue lets it go on."""
    v, g = _debugger()
    _stop_cpu(v, g)
    return _stop_report(v)


@tool()
def step_instructions(count: int = 1) -> str:
    """Execute count instructions (up to 200) one at a time, listing each address and its first bytes.

    Stops the CPU first if it's running. Afterwards the CPU stays stopped: debug_continue or
    run_until_break go on.
    Each instruction counts as one 1 ms quantum on the automation clock (the guest itself sees only
    the instruction's own cycles).
    """
    if not 1 <= count <= 200:
        raise ValueError("count must be 1..200")
    v, g = _debugger()
    _stop_cpu(v, g)
    lines = [f"start  {_where(v, g)}"]
    for i in range(count):
        _single_step(v, g)
        lines.append(f"{i + 1:5d}  {_where(v, g)}")
    return "\n".join(lines)


_WIDTHS = {1: "b", 2: "w", 4: "l"}


def _io_values(out: str) -> list[int]:
    return [int(x, 16) for line in out.splitlines() if ":" in line for x in line.split(":", 1)[1].split()]


def _io_in(v: VM, port: int, width: int, count: int) -> list[int]:
    """IN from count ports upward: through the automation socket, or on an older 86Box, the GDB stub."""
    if _bus_access(v):
        return v.auto.ior(port, width, count)
    _, g = _debugger()
    return _io_values(g.monitor(f"i{_WIDTHS[width]} {port:x} {count * width:x}"))


def _io_out(v: VM, port: int, width: int, value: int) -> None:
    if _bus_access(v):
        v.auto.iow(port, width, [value])
    else:
        _, g = _debugger()
        g.monitor(f"o{_WIDTHS[width]} {port:x} {value:x}")


@tool()
def io_read(port: int, width: int = 1, count: int = 1) -> str:
    """Read count values of width bytes (1, 2 or 4) from I/O port `port` upward, as the CPU's IN would.

    Reading a port can change the device's state (a status register that clears on read, a FIFO).
    Works while held. An 86Box whose automation socket predates I/O commands needs
    vm_start(debugger=True).
    """
    if width not in _WIDTHS or not 1 <= count <= 256 or not 0 <= port <= 0xFFFF:
        raise ValueError("port must be 0..0xffff, width 1, 2 or 4, and count 1..256")
    vals = _io_in(vm(), port, width, count)
    return f"port {port:#x}: " + " ".join(f"{x:#0{2 + 2 * width}x}" for x in vals)


@tool()
def io_write(port: int, value: int, width: int = 1) -> str:
    """Write value (width 1, 2 or 4 bytes) to I/O port `port`, as the CPU's OUT would.

    The device acts on it at once, as if the guest had written it. Works while held. An 86Box
    whose automation socket predates I/O commands needs vm_start(debugger=True).
    """
    if width not in _WIDTHS or not 0 <= port <= 0xFFFF:
        raise ValueError("port must be 0..0xffff, and width 1, 2 or 4")
    _io_out(vm(), port, width, value & ((1 << (8 * width)) - 1))
    return f"wrote {value:#x} to port {port:#x}"


def _pci_address(bus: int, device: int, function: int) -> None:
    if not (0 <= bus <= 255 and 0 <= device <= 31 and 0 <= function <= 7):
        raise ValueError("bus is 0..255, device 0..31, function 0..7")


_PCI_CLASSES = {0x00: "unclassified", 0x01: "storage", 0x02: "network", 0x03: "display", 0x04: "multimedia",
                0x05: "memory", 0x06: "bridge", 0x07: "communication", 0x08: "system", 0x09: "input",
                0x0C: "serial bus"}


def _pci_dwords(v: VM, bus: int, dev: int, fn: int, offsets: list[int]) -> list[int]:
    """Read config dwords: straight from the function through the automation socket, or on an older
    86Box, through configuration mechanism #1 (ports 0xCF8/0xCFC) with the GDB stub, restoring 0xCF8."""
    if _bus_access(v):
        return [int.from_bytes(v.auto.pcir(bus, dev, fn, off & 0xFC, 4, 4)[1], "little") for off in offsets]
    _, g = _debugger()
    saved = _io_values(g.monitor("il cf8 4"))[0]
    out = []
    for off in offsets:
        g.monitor(f"ol cf8 {0x80000000 | bus << 16 | dev << 11 | fn << 8 | (off & 0xFC):x}")
        out.append(_io_values(g.monitor("il cfc 4"))[0])
    g.monitor(f"ol cf8 {saved:x}")
    return out


@tool()
def pci_scan(bus: int = 0) -> str:
    """List the PCI functions on `bus`: address, vendor:device ID, class, and interrupt line/pin.

    PCI machines only. Reads each function's configuration space directly, without touching the
    guest's 0xCF8; an 86Box whose automation socket predates that goes through configuration
    mechanism #1 and needs vm_start(debugger=True).
    """
    _pci_address(bus, 0, 0)
    v = vm()
    lines = []
    for dev in range(32):
        for fn in range(8):
            ident, cls, hdr, irq = _pci_dwords(v, bus, dev, fn, [0x00, 0x08, 0x0C, 0x3C])
            if ident in (0xFFFFFFFF, 0):
                if fn == 0:
                    break
                continue
            klass = _PCI_CLASSES.get(cls >> 24, f"class {cls >> 24:#04x}")
            pin = "ABCD"[((irq >> 8) & 0xFF) - 1] if 1 <= (irq >> 8) & 0xFF <= 4 else "-"
            lines.append(f"{bus:02x}:{dev:02x}.{fn} {ident & 0xFFFF:04x}:{ident >> 16:04x} {klass} "
                         f"({cls >> 8:06x}) irq line {irq & 0xFF} pin {pin}")
            if fn == 0 and not (hdr >> 16) & 0x80:
                break       # not a multi-function device
    return "\n".join(lines) or f"no PCI functions on bus {bus}"


@tool()
def pci_config_read(bus: int, device: int, function: int = 0, offset: int = 0, length: int = 64) -> str:
    """Hex dump of a PCI function's configuration space, offset..offset+length (up to 256), as
    dwords. Like pci_scan, needs vm_start(debugger=True) only on an older 86Box."""
    _pci_address(bus, device, function)
    if not (0 <= offset < 256 and 1 <= length <= 256 - offset):
        raise ValueError("offset and length must stay within the 256-byte configuration space")
    start = offset & ~3
    offs = list(range(start, offset + length, 4))
    vals = _pci_dwords(vm(), bus, device, function, offs)
    rows = [f"{o:02x}: {v:08x}" for o, v in zip(offs, vals)]
    return f"{bus:02x}:{device:02x}.{function} config:\n" + "\n".join(rows)


@tool()
def pci_config_write(bus: int, device: int, function: int, offset: int, value: int, width: int = 4) -> str:
    """Write value to a PCI function's configuration space at offset, as one configuration cycle
    of width bytes (1, 2 or 4), straight to the function (the guest's 0xCF8 is left alone). The
    function acts on it at once: a BAR moves, a command bit turns decoding on or off."""
    _pci_address(bus, device, function)
    if width not in _WIDTHS or not 0 <= offset <= 256 - width:
        raise ValueError("width must be 1, 2 or 4, and offset..offset+width within the 256 bytes")
    v = vm()
    _need_bus_access(v, "pci_config_write")
    data = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    if not v.auto.pciw(bus, device, function, offset, data, width):
        raise AutomationError(f"no PCI device at {bus:02x}:{device:02x}")
    return f"wrote {value:#x} to {bus:02x}:{device:02x}.{function} offset {offset:#04x}"


_LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def _http_security(host: str, tls: bool):
    """DNS-rebinding protection for a loopback address, allowing https:// origins too (the MCP
    library's own default allows only http://). None, so no checks, on any other address: remote
    clients send that address as their Host, which only insecure mode allows."""
    from mcp.server.transport_security import TransportSecuritySettings

    if host not in _LOOPBACK:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    loopback = ("127.0.0.1", "localhost", "[::1]")
    schemes = ("http", "https") if tls else ("http",)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"{h}:*" for h in loopback],
        allowed_origins=[f"{scheme}://{h}:*" for scheme in schemes for h in loopback],
    )


def _run_http(host: str, port: int, cert: str | None, key: str | None) -> None:
    """Streamable HTTP, over TLS with a certificate. The MCP library's own runner has no TLS
    options, so run its app with uvicorn here."""
    import uvicorn

    app = mcp.streamable_http_app(transport_security=_http_security(host, bool(cert)), host=host)
    tls = {"ssl_certfile": cert, "ssl_keyfile": key} if cert else {}
    uvicorn.run(app, host=host, port=port, log_level=mcp.settings.log_level.lower(), **tls)


def main() -> None:
    from .vm import INSECURE

    httpport = os.environ.get('BOX86_MCP_HTTP_PORT', '0')
    host = os.environ.get("BOX86_MCP_HTTP_HOST", "127.0.0.1")
    cert, key = os.environ.get("BOX86_MCP_TLS_CERT"), os.environ.get("BOX86_MCP_TLS_KEY")
    if bool(cert) != bool(key):
        raise SystemExit("set both BOX86_MCP_TLS_CERT and BOX86_MCP_TLS_KEY (PEM files), or neither")
    if httpport == '0':
        if cert:
            raise SystemExit("BOX86_MCP_TLS_CERT and BOX86_MCP_TLS_KEY need BOX86_MCP_HTTP_PORT")
        mcp.run()
        return
    if host not in _LOOPBACK:
        if not INSECURE:
            raise SystemExit(f"BOX86_MCP_HTTP_HOST={host} is not a loopback address: anyone who can reach "
                             "it could drive the VM and read and write files as you. Set BOX86_INSECURE=1 "
                             "if that's what you want.")
        print(f"box86mcp: WARNING: insecure mode: serving MCP without authentication on {host}:{httpport}; "
              "anyone who can reach it can drive the VM and read and write files as this user",
              file=sys.stderr, flush=True)
    _run_http(host, int(httpport), cert, key)

if __name__ == "__main__":
    main()
