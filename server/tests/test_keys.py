"""Key names: Pause and Ctrl-Break, as a real keyboard sends them, checked against the BIOS."""

from __future__ import annotations

from box86mcp import keys as K

from conftest import make_dos_vm


def test_pause_and_break_codes():
    # Pause = E1 1D (86Box's 0x100) + 45, with 0x100 released first: E1 1D 45 E1 9D C5.
    assert K.parse_combo("pause") == [0x100, 0x45]
    assert K.release_order(K.parse_combo("pause")) == [0x100, 0x45]
    assert K.release_order(K.parse_combo("shift+pause")) == [0x100, 0x45, 0x2A]
    # With Ctrl, the key sends Break (E0 46) instead.
    assert K.parse_combo("ctrl+break") == [0x1D, 0x146]
    assert K.parse_combo("ctrl+pause") == [0x1D, 0x146]
    assert K.release_order([0x1D, 0x146]) == [0x146, 0x1D]
    assert K.release_order(K.parse_combo("ctrl+alt+delete")) == [0x153, 0x38, 0x1D]


def test_bios_sees_pause_and_ctrl_break(tmp_path):
    from box86mcp import server as S
    S.vm_start(str(make_dos_vm(tmp_path / "vm")), serial=None)
    try:
        assert "found" in S.wait_for_text("C:\\>", 60000)
        auto = S.vm().auto
        kbflag1 = lambda: auto.memr(0x418, 1)[0]      # bit 3: the BIOS is paused (in INT 9)
        brk = lambda: auto.memr(0x471, 1)[0]          # bit 7: Ctrl-Break seen
        assert not kbflag1() & 0x08 and not brk() & 0x80
        S.press_keys(["pause"])
        S.step(200)
        assert kbflag1() & 0x08, "BIOS did not enter the pause state"
        S.press_keys(["space"])
        S.step(200)
        assert not kbflag1() & 0x08, "a key did not end the pause"
        S.press_keys(["ctrl+break"])
        S.step(200)
        assert brk() & 0x80, "BIOS did not see Ctrl-Break"
        assert "^C" in S.screen_text() or "C:\\>" in S.screen_text()
    finally:
        S.vm_stop()
