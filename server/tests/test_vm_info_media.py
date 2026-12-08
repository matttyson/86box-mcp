"""vm_info gives media as plain paths with write_protected. Fake VM, through the MCP layer."""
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


def test_vm_info_write_protected(auto):
    res = _call("vm_info", {})
    info = res.structured_content or json.loads(res.content[0].text)
    info = info.get("result", info)
    a, b, empty = info["floppy"]
    assert a == {"drive": 0, "file": "/tmp/drv/disk.img", "write_protected": True}
    assert b == {"drive": 1, "file": "/tmp/b.img", "write_protected": False}
    assert empty["file"] == "" and empty["write_protected"] is False
    assert info["cdrom"][0] == {"drive": 0, "file": "/home/u/game.iso", "write_protected": False}
    assert "write_protected" not in info["hdd"][0]

