import asyncio
import json

from crashdump_mcp import server


def _call(name, args):
    result = asyncio.run(server.mcp.call_tool(name, args))
    # SDK versions return different shapes; find the JSON payload.
    if isinstance(result, tuple):
        result = result[1] if len(result) > 1 and isinstance(result[1], dict) else result[0]
    if isinstance(result, dict):
        return result.get("result", result)
    content = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if content:
        return content.get("result", content)
    items = result if isinstance(result, list) else getattr(result, "content", [])
    return json.loads(items[0].text)


def test_tools_listed():
    tools = asyncio.run(server.mcp.list_tools())
    names = {t.name for t in (tools if isinstance(tools, list) else tools.tools)}
    assert {"analyze_core", "get_backtrace", "inspect_frame", "run_gdb", "run_cdb"} <= names


def test_analyze_core_tool(crashes):
    core, exe = crashes["double_free"]
    out = _call("analyze_core", {"core_path": core, "executable_path": exe})
    assert out["ok"] and out["category"] == "heap_corruption"
    assert "# Heap corruption" in out["report_markdown"]


def test_inspect_frame_tool(crashes):
    core, exe = crashes["null_deref"]
    out = _call("inspect_frame", {"core_path": core, "executable_path": exe, "frame": 0})
    assert out["ok"] and out["function"] == "read_balance"


def test_run_gdb_refuses_shell(crashes):
    core, exe = crashes["null_deref"]
    out = _call("run_gdb", {"core_path": core, "executable_path": exe, "commands": ["shell id"]})
    assert out["ok"] is False and "not allowed" in out["error"]
