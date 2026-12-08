"""type_text types a newline as Enter and a backslash-n as those two characters. Fake VM, through
the MCP layer."""
import asyncio
import json

import pytest

import box86mcp.server as srv


class FakeAuto:
    def __init__(self):
        self.typed = []

    def info(self):
        return {"floppy": [{"drive": 0, "file": "wp:///tmp/drv/disk.img"}, {"drive": 1, "file": "/tmp/b.img"},
                           {"drive": 2, "file": ""}],
                "cdrom": [{"drive": 0, "file": "/home/u/game.iso"}],
                "hdd": [{"index": 0, "file": "/vm/hdd.vhd"}]}

    def status(self):
        return {"ms": 0, "frames": 0}


class FakeVM:
    def __init__(self, auto):
        self.auto = auto

    def running(self):
        return True


@pytest.fixture
def auto(monkeypatch):
    a = FakeAuto()
    monkeypatch.setattr(srv, "_vm", FakeVM(a))
    return a


def _call(name, args):
    res = asyncio.run(srv.mcp.call_tool(name, args))
    assert not res.is_error, res.content
    return res


def test_type_text_backslash_n(auto, monkeypatch):
    typed = []
    monkeypatch.setattr(srv, "_type", lambda text, ms: typed.append(text))
    _call("type_text", {"text": "cd C:\\NEW\ndir\n"})
    assert typed == ["cd C:\\NEW\ndir\n"]       # backslash-N kept, the newlines are Enter
