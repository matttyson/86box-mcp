"""wait_for_screen in a graphics mode, where 86Box's text command answers "not a text mode":
it compares frames instead of failing. Uses a fake VM, so it runs without 86Box."""
import io

import pytest
from PIL import Image as PILImage

import box86mcp.server as srv
from box86mcp.protocol import AutomationError


class FakeAuto:
    """A graphics-mode screen that turns white at change_at_ms emulated."""

    def __init__(self, change_at_ms):
        self.ms, self.change_at = 0, change_at_ms

    def text(self):
        raise AutomationError("not a text mode")

    def status(self):
        return {"ms": self.ms, "frames": self.ms // 16}

    def step(self, ms):
        self.ms += ms
        return self.status()

    def screenshot(self):
        colour = (255, 255, 255) if self.change_at is not None and self.ms >= self.change_at else (0, 0, 128)
        buf = io.BytesIO()
        PILImage.new("RGB", (64, 48), colour).save(buf, format="PNG")
        return {"png": buf.getvalue(), "ms": self.ms, "frames": self.ms // 16}


class FakeVM:
    def __init__(self, auto):
        self.auto = auto

    def running(self):
        return True


@pytest.fixture
def fake(monkeypatch):
    def make(change_at_ms):
        auto = FakeAuto(change_at_ms)
        monkeypatch.setattr(srv, "_vm", FakeVM(auto))
        monkeypatch.setattr(srv, "_held", True)
        monkeypatch.setattr(srv, "_step", lambda ms: auto.step(ms))
        return auto
    return make


def _head(result):
    assert isinstance(result, list), result     # graphics: [frame, text]
    return result[-1]


def test_change_in_graphics_mode(fake):
    fake(change_at_ms=500)
    head = _head(srv.wait_for_screen("change", timeout_ms=2000))
    assert head.startswith("changed after 500 ms")


def test_settle_in_graphics_mode(fake):
    fake(change_at_ms=200)
    head = _head(srv.wait_for_screen("settle", settle_ms=300, timeout_ms=2000))
    assert head.startswith("settled: last change 200 ms in")


def test_timeout_in_graphics_mode(fake):
    fake(change_at_ms=None)
    head = _head(srv.wait_for_screen("change", timeout_ms=400))
    assert head.startswith("TIMED OUT after 400 ms")
