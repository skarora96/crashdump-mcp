"""Integration test against real Windows minidumps and the real cdb.

Skipped unless CRASHDUMP_MCP_WINDOWS_DUMPS points at the folder that
tests/windows/make_dumps.ps1 produced (it holds bin/ and dumps/).
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from crashdump_mcp import cdb_runner
from crashdump_mcp.triage import classify, report, signature

ROOT = os.environ.get("CRASHDUMP_MCP_WINDOWS_DUMPS")
pytestmark = pytest.mark.skipif(not ROOT, reason="set CRASHDUMP_MCP_WINDOWS_DUMPS to run (see tests/windows/make_dumps.ps1)")

# name: (accepted categories, function expected as first user frame, text expected in title)
EXPECTED = {
    "null_deref": ({"null_pointer_dereference"}, "read_balance", None),
    "assert_fail": ({"assertion_failure"}, "checked_div", "divisor must be non-zero"),
    "double_free": ({"heap_corruption", "invalid_memory_access"}, "release", None),
    "stack_overflow": ({"stack_overflow"}, "depth", None),
    "uncaught": ({"uncaught_exception"}, "load_config", "std::runtime_error"),
    "div_zero": ({"arithmetic_error"}, "average", None),
    "threads": ({"null_pointer_dereference"}, "worker", None),
    "gs_overrun": ({"stack_buffer_overflow"}, "copy_name", None),
}


def _dump(name: str) -> Path:
    path = Path(ROOT) / "dumps" / f"{name}.dmp"
    if not path.exists():
        pytest.skip(f"no dump for {name} (make_dumps.ps1 may not have seen it crash)")
    return path


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_real_dump(name):
    categories, func, title_part = EXPECTED[name]
    bin_dir = str(Path(ROOT) / "bin")
    data = cdb_runner.collect(str(_dump(name)), all_threads=(name == "threads"), symbol_path=bin_dir,
                              image_path=bin_dir, timeout=300)
    res = classify(data)
    print(report(data, res, signature(data)))
    assert res["category"] in categories, res
    user = res["first_user_frame"]
    assert user and func in user["function"], res
    assert user.get("file") and user.get("line"), "no source line: check the .pdb was found"
    if title_part:
        assert title_part in res["title"], res
    if name == "threads":
        assert data["thread_count"] >= 3


def test_real_focus_frame_and_commands():
    dump = _dump("null_deref")
    bin_dir = str(Path(ROOT) / "bin")
    data = cdb_runner.collect(str(dump), symbol_path=bin_dir, image_path=bin_dir, analyze=False)
    user = classify(data)["first_user_frame"]
    info = cdb_runner.collect(str(dump), symbol_path=bin_dir, image_path=bin_dir, analyze=False,
                              focus_frame=user["level"])["focus_frame"]
    assert any(a["name"] == "acct" for a in info["args"]), info
    assert info["disassembly"], info
    out = cdb_runner.run_commands(str(dump), ["kn 5", "dv /i /t", "lm m null_deref"], symbol_path=bin_dir)
    assert "read_balance" in out
