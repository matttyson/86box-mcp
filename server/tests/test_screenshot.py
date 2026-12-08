"""Screenshots come at the display's own resolution, so their pixels are the coordinates mouse_to
and tablet take; max_width still scales down on request. Fake VM, through the MCP layer."""
import asyncio
import base64
import io

import pytest
from PIL import Image as PILImage

import box86mcp.server as srv


class FakeAuto:
    def __init__(self, w, h):
        self.w, self.h, self.ms = w, h, 0

    def screenshot(self):
        buf = io.BytesIO()
        PILImage.new("RGB", (self.w, self.h), (0, 0, 128)).save(buf, format="PNG")
        return {"png": buf.getvalue(), "w": self.w, "h": self.h, "ms": self.ms, "frames": 0}

    def status(self):
        return {"ms": self.ms, "frames": 0}

    def step(self, ms):
        self.ms += ms
        return self.status()

    def keys(self, down, codes):
        pass


class FakeVM:
    def __init__(self, auto):
        self.auto = auto

    def running(self):
        return True


@pytest.fixture
def display(monkeypatch):
    def make(w, h):
        auto = FakeAuto(w, h)
        monkeypatch.setattr(srv, "_vm", FakeVM(auto))
        monkeypatch.setattr(srv, "_held", True)
        monkeypatch.setattr(srv, "_step", lambda ms: auto.step(ms))
        return auto
    return make


def _call(name, args):
    res = asyncio.run(srv.mcp.call_tool(name, args))
    assert not res.is_error, res.content
    img = next(c for c in res.content if c.type == "image")
    text = " ".join(c.text for c in res.content if c.type == "text")
    return PILImage.open(io.BytesIO(base64.b64decode(img.data))).size, text


@pytest.mark.parametrize("w, h", [(640, 480), (800, 600), (1024, 768), (720, 400)])
def test_screenshot_native(display, w, h):
    display(w, h)
    size, text = _call("screenshot", {})
    assert size == (w, h) and text.startswith(f"{w}x{h} native, ") and "scaled" not in text


def test_screenshot_max_width_scales_and_says_so(display):
    display(800, 600)
    size, text = _call("screenshot", {"max_width": 400})
    assert size == (400, 300) and "scaled to 400x300 (x0.500)" in text


def test_act_native(display):
    display(800, 600)
    assert _call("act", {"ms": 10})[0] == (800, 600)


def test_wait_for_screen_native(display, monkeypatch):
    from box86mcp.protocol import AutomationError
    auto = display(800, 600)
    def text():
        raise AutomationError("not a text mode")
    auto.text = text
    assert _call("wait_for_screen", {"until": "change", "timeout_ms": 200})[0] == (800, 600)
