"""Every tool's results can reach the client. The MCP library builds a structured-output schema from
a tool's return annotation, and pydantic can't serialise an Image in it: a tool annotated
"-> list | str" that returned [Image, text] reached the client as a bare "Error executing tool"
(wait_for_screen, fixed in dbd47cb). Checked here for all tools, from the registry."""
import inspect
import types
import typing

import pytest

import box86mcp.server as srv
from mcp.server.mcpserver.utilities.types import Image

TOOLS = srv.mcp._tool_manager.list_tools()
PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
                    "0000000c4944415408d763f8cfc0000003010100c9fe92ef0000000049454e44ae426082")


def _ret(tool):
    return inspect.signature(tool.fn).return_annotation


def test_registry_is_populated():
    assert len(TOOLS) > 50 and {"screenshot", "wait_for_screen", "act"} <= {t.name for t in TOOLS}


@pytest.mark.parametrize("tool", TOOLS, ids=lambda t: t.name)
def test_no_union_return(tool):
    ret = _ret(tool)
    assert typing.get_origin(ret) not in (typing.Union, types.UnionType), (
        f"{tool.name} returns {ret}: a union gets a structured-output schema, which can't carry an "
        "Image; annotate it list (content items) or a single type")


IMAGE_TOOLS = [t for t in TOOLS if _ret(t) in (list, Image)]


def test_image_tools_found():
    assert {"screenshot", "wait_for_screen", "act"} <= {t.name for t in IMAGE_TOOLS}


@pytest.mark.parametrize("tool", IMAGE_TOOLS, ids=lambda t: t.name)
def test_image_results_convert(tool):
    assert tool.output_schema is None, f"{tool.name} can return an Image but has an output schema"
    result = Image(data=PNG, format="png") if _ret(tool) is Image else [Image(data=PNG, format="png"), "text"]
    converted = tool.fn_metadata.convert_result(result)
    assert any(c.type == "image" for c in converted.content) and converted.structured_content is None
    if _ret(tool) is list:     # text-only results too (wait_for_screen in a text mode)
        tool.fn_metadata.convert_result("text")
