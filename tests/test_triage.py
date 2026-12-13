import pytest

from crashdump_mcp.gdb_runner import GdbError, collect, run_commands, validate_command
from crashdump_mcp.triage import classify, report, signature


def triage(crashes, name, **kw):
    core, exe = crashes[name]
    data = collect(core, exe, include_locals=False, **kw)
    assert data["ok"], data
    return data, classify(data)


def test_null_pointer(crashes):
    data, r = triage(crashes, "null_deref")
    assert r["category"] == "null_pointer_dereference"
    assert r["first_user_frame"]["function"] == "read_balance"
    assert any("offset 8" in e for e in r["evidence"])


def test_assertion(crashes):
    _, r = triage(crashes, "assert_fail")
    assert r["category"] == "assertion_failure"
    assert "divisor must be non-zero" in r["title"]
    assert r["first_user_frame"]["function"] == "checked_div"


def test_double_free(crashes):
    _, r = triage(crashes, "double_free")
    assert r["category"] == "heap_corruption"
    assert "double free" in r["title"].lower()
    assert r["first_user_frame"]["function"] == "release"


def test_stack_overflow(crashes):
    data, r = triage(crashes, "stack_overflow")
    assert r["category"] == "stack_overflow"
    assert data["threads"][0]["truncated"]


def test_uncaught_exception(crashes):
    _, r = triage(crashes, "uncaught")
    assert r["category"] == "uncaught_exception"
    assert "runtime_error" in r["title"]
    assert r["first_user_frame"]["function"].startswith("load_config")


def test_divide_by_zero(crashes):
    _, r = triage(crashes, "div_zero")
    assert r["category"] == "arithmetic_error"
    assert r["first_user_frame"]["function"] == "average"


def test_multithreaded(crashes):
    data, r = triage(crashes, "threads", all_threads=True)
    assert data["thread_count"] >= 3
    assert len(data["threads"]) == data["thread_count"]
    assert r["category"] == "null_pointer_dereference"
    assert r["first_user_frame"]["function"] == "worker"


def test_signature_is_stable(crashes):
    core, exe = crashes["null_deref"]
    a = signature(collect(core, exe))
    b = signature(collect(core, exe, max_frames=10))
    assert a == b


def test_report_mentions_title(crashes):
    data, r = triage(crashes, "assert_fail")
    text = report(data, r, signature(data))
    assert text.startswith("# Assertion failed")
    assert "## Backtrace" in text


def test_focus_frame_has_source_and_disassembly(crashes):
    core, exe = crashes["null_deref"]
    data = collect(core, exe, focus_frame=0)
    ff = data["focus_frame"]
    assert any(line["current"] and "acct->balance" in line["text"] for line in ff["source"])
    assert ff["disassembly"] and any(i.get("current") for i in ff["disassembly"])
    assert ff["args"][0]["name"] == "acct"


def test_run_commands(crashes):
    core, exe = crashes["null_deref"]
    out = run_commands(core, exe, ["bt", "info frame", "print acct"], frame=0)
    assert "read_balance" in out
    assert "0x0" in out


@pytest.mark.parametrize("bad", [
    "shell ls", "python print(1)", "print $_shell(\"id\")", "run", "set logging on",
    "dump memory /tmp/x 0 1", "call system(\"id\")", "pipe bt | cat", "!ls",
    "info set", "thread apply all shell id", "source /tmp/x.py", "bt\nshell id",
])
def test_rejects_unsafe_commands(bad):
    with pytest.raises(GdbError):
        validate_command(bad)


@pytest.mark.parametrize("ok", ["bt full", "info threads", "thread apply all bt", "x/8gx $sp", "p *acct", "frame 1"])
def test_accepts_read_only_commands(ok):
    assert validate_command(ok)


def test_missing_file_is_clear_error(tmp_path):
    with pytest.raises(GdbError, match="not found"):
        collect(str(tmp_path / "nope"), str(tmp_path / "nope2"))


def test_allowed_roots(crashes, monkeypatch, tmp_path):
    core, exe = crashes["null_deref"]
    monkeypatch.setenv("CRASHDUMP_MCP_ROOTS", str(tmp_path))
    with pytest.raises(GdbError, match="outside the allowed"):
        collect(core, exe)
