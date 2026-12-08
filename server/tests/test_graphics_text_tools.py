"""screen_text and wait_for_text in a graphics mode say so, with the mode, instead of a bare
"not a text mode" or a silent timeout. Fake VM, through the MCP layer."""
import asyncio

import pytest

import box86mcp.server as srv
from box86mcp.protocol import AutomationError


class FakeAuto:
    def __init__(self, graphics):
        self.graphics, self.ms = graphics, 0

    def status(self):
        return {"ms": self.ms, "frames": 0, "bios_mode": 0x12 if self.graphics else 3, "w": 640, "h": 480}

    def text(self):
        if self.graphics:
            raise AutomationError("not a text mode")
        from box86mcp.protocol import TextScreen
        return TextScreen(mode=3, cols=80, rows=25, cursor=(0, 4), lines=["C:\\>"] + [""] * 24,
                          attrs=[b""] * 25)

    def wait_text(self, text, timeout_ms):
        self.ms += timeout_ms
        return {"matched": False, "ms": self.ms, "frames": 0}


class FakeVM:
    def __init__(self, auto):
        self.auto = auto

    def running(self):
        return True


@pytest.fixture
def screen(monkeypatch):
    def make(graphics):
        monkeypatch.setattr(srv, "_vm", FakeVM(FakeAuto(graphics)))
        monkeypatch.setattr(srv, "_held", True)
    return make


def _call(name, args):
    """(is_error, text). The library raises a tool's error here; a client gets it as an error result."""
    from mcp.server.mcpserver.exceptions import ToolError
    try:
        res = asyncio.run(srv.mcp.call_tool(name, args))
    except ToolError as e:
        return True, str(e)
    return res.is_error, " ".join(c.text for c in res.content if c.type == "text")


def test_screen_text_in_graphics(screen):
    screen(graphics=True)
    err, text = _call("screen_text", {})
    assert err and "graphics mode (BIOS mode 12h, 640x480)" in text and "screenshot" in text


def test_screen_text_in_text_mode(screen):
    screen(graphics=False)
    err, text = _call("screen_text", {})
    assert not err and "C:\\>" in text


def test_wait_for_text_timeout_in_graphics(screen):
    screen(graphics=True)
    err, text = _call("wait_for_text", {"text": "Disk 2", "timeout_ms": 100})
    assert not err and text.startswith("TIMED OUT") and "graphics mode (BIOS mode 12h, 640x480)" in text


def test_wait_for_text_timeout_in_text_mode(screen):
    screen(graphics=False)
    err, text = _call("wait_for_text", {"text": "Disk 2", "timeout_ms": 100})
    assert not err and text.startswith("TIMED OUT") and "graphics" not in text
