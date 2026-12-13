"""Windows (cdb) support, tested on any OS with a fake cdb.

The cdb output used here is hand-written to follow cdb's format (see
windows_samples.py). It checks the parsing, classification and server wiring,
not cdb itself. test_windows_real.py runs against real dumps on Windows.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from crashdump_mcp import cdb_runner, server
from crashdump_mcp.dumpformat import detect_format
from crashdump_mcp.gdb_runner import GdbError
from crashdump_mcp.triage import classify, report, signature

import windows_samples as ws

FAKE = Path(__file__).with_name("fake_cdb.py")


@pytest.fixture
def fake_cdb(tmp_path, monkeypatch):
    """Returns run(scenario) -> path of a minidump the fake cdb will answer for."""
    exe = tmp_path / "cdb"  # copy: some filesystems don't allow running files in place
    exe.write_text(FAKE.read_text())
    exe.chmod(0o755)
    monkeypatch.setenv("CRASHDUMP_MCP_CDB", str(exe))
    monkeypatch.delenv("CRASHDUMP_MCP_ROOTS", raising=False)
    argv_log = tmp_path / "argv.json"
    monkeypatch.setenv("FAKE_CDB_ARGV_LOG", str(argv_log))

    def setup(scenario: dict) -> Path:
        path = tmp_path / "scenario.json"
        path.write_text(json.dumps(scenario))
        monkeypatch.setenv("FAKE_CDB_SCENARIO", str(path))
        dump = tmp_path / "app.dmp"
        dump.write_bytes(b"MDMP" + b"\0" * 60)
        return dump

    setup.argv = lambda: json.loads(argv_log.read_text())
    return setup


def src(tmp_path: Path, name: str, lines: list[str]) -> str:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def analyze(dump, **kw):
    data = cdb_runner.collect(str(dump), **kw)
    return data, classify(data)


# --- Format detection --------------------------------------------------------

def test_detect_format(tmp_path):
    (tmp_path / "a.dmp").write_bytes(b"MDMP\x93\xa7")
    (tmp_path / "core").write_bytes(b"\x7fELF\x02\x01")
    (tmp_path / "x").write_bytes(b"hello")
    assert detect_format(str(tmp_path / "a.dmp")) == "minidump"
    assert detect_format(str(tmp_path / "core")) == "elf"
    assert detect_format(str(tmp_path / "x")) == "unknown"
    assert detect_format(str(tmp_path / "missing")) == "unknown"


# --- Parsers -----------------------------------------------------------------

def test_parse_stack_with_lines_inline_and_nosym(tmp_path):
    f = src(tmp_path, "app.c", ["int x;", "void crash(void) {", "  p->x = 7;", "}"])
    text = ws.stack([
        ws.frame(0, "app", "crash", 0x19, f, 3),
        ws.frame(1, "app", "invoke_main", 0x22, "exe_common.inl", 78, inline=True),
        ws.frame(2, "KERNEL32", "BaseThreadInitThunk", 0x14),
        ws.frame(3, "nosyms", None, 0x1234),
    ])
    frames = cdb_runner.parse_stack(text)
    assert [fr["level"] for fr in frames] == [0, 1, 2, 3]
    assert frames[0]["function"] == "crash" and frames[0]["line"] == 3
    assert frames[0]["line_text"] == "p->x = 7;"
    assert frames[0]["sp"].startswith("0x000000a1")
    assert frames[1]["inline"] is True and "sp" not in frames[1]
    assert frames[2]["module"] == "KERNEL32" and "file" not in frames[2]
    assert frames[3]["module"] == "nosyms" and frames[3]["function"] is None


def test_parse_exr_access_violation():
    exc = cdb_runner.parse_exr(ws.exr(0xC0000005, "Access violation", [1, 8],
                                      extra="Attempt to write to address 0000000000000008"))
    assert exc["code"] == 0xC0000005 and exc["code_hex"] == "0xC0000005"
    assert exc["access"] == "write" and int(exc["access_address"], 16) == 8
    assert exc["params"] == [1, 8]
    assert exc["address_symbol"] == "app!crash+0x19"


def test_parse_exr_av_without_attempt_line():
    exc = cdb_runner.parse_exr(ws.exr(0xC0000005, "Access violation", [0, 0x10]))
    assert exc["access"] == "read" and int(exc["access_address"], 16) == 0x10


def test_parse_exr_fail_fast_subcode():
    exc = cdb_runner.parse_exr(ws.exr(0xC0000409, "Security check failure or stack buffer overrun", [2],
                                      extra="Subcode: 0x2 FAST_FAIL_STACK_COOKIE_CHECK_FAILURE"))
    assert exc["subcode"] == 2 and exc["subcode_name"] == "FAST_FAIL_STACK_COOKIE_CHECK_FAILURE"


def test_parse_misc():
    assert cdb_runner.parse_registers(ws.REGS) == {"pc": "0x7ff61a2b1019", "sp": "0xa12f8ff6f0", "fp": "0x0"}
    assert cdb_runner.parse_effmach("Effective machine: x64 (AMD64)") == "x64 (AMD64)"
    assert cdb_runner.parse_current_thread(".  0  Id: 1a2c.3f4 Suspend: 0") == {"num": 0, "tid": 0x3F4}
    assert len(cdb_runner.parse_thread_list(ws.threads_list(4))) == 4
    last = cdb_runner.parse_lastevent("Last event: 1a2c.3f4: Access violation - code c0000005")
    assert last["tid"] == 0x3F4 and last["pid"] == 0x1A2C
    mods = cdb_runner.parse_modules(ws.LM)
    assert [m["name"] for m in mods] == ["app", "KERNEL32", "ntdll"]
    fields = cdb_runner.parse_analyze("FAILURE_BUCKET_ID:  X_Y\nSYMBOL_NAME:  app!crash+19\n")
    assert fields == {"failure_bucket_id": "X_Y", "symbol_name": "app!crash+19"}


def test_parse_dv_with_and_without_addresses():
    text = ("prv param             struct node * n = 0x00000000`00000000\n"
            "prv local  000000a1`2f8ff6e0 @rsp+0x0020                    int i = 0n7\n"
            "prv local             char [16] buf = char [16] \"hello\"")
    args, local_vars = cdb_runner.parse_dv(text)
    assert args == [{"name": "n", "type": "struct node *", "value": "0x00000000`00000000"}]
    assert local_vars[0] == {"name": "i", "type": "int", "value": "0n7"}
    assert local_vars[1]["name"] == "buf" and local_vars[1]["type"] == "char [16]"


def test_parse_all_stacks():
    text = "\n".join([
        ".  0  Id: 1a2c.3f4 Suspend: 0 Teb: 000000a1`2f9f0000 Unfrozen",
        ws.stack([ws.frame(0, "app", "crash"), ws.frame(1, "app", "main")]),
        "",
        "   1  Id: 1a2c.401 Suspend: 0 Teb: 000000a1`2f9f1000 Unfrozen",
        ws.stack([ws.frame(0, "ntdll", "NtWaitForWorkViaWorkerFactory")]),
    ])
    threads = cdb_runner.parse_all_stacks(text)
    assert [(t["num"], len(t["frames"])) for t in threads] == [(0, 2), (1, 1)]


# --- Classification through the fake cdb -------------------------------------

def test_null_write(fake_cdb, tmp_path):
    f = src(tmp_path, "app.c", ["struct node { int a, b, x; };", "void crash(struct node *n) {", "  n->x = 7;", "}"])
    dump = fake_cdb(ws.scenario(
        ws.exr(0xC0000005, "Access violation", [1, 8], extra="Attempt to write to address 0000000000000008"),
        [ws.frame(0, "app", "crash", 0x19, f, 3), ws.frame(1, "app", "main", 0x15, f, 6),
         ws.frame(2, "app", "__scrt_common_main_seh", 0x10C), ws.frame(3, "KERNEL32", "BaseThreadInitThunk", 0x14),
         ws.frame(4, "ntdll", "RtlUserThreadStart", 0x21)]))
    data, res = analyze(dump, symbol_path=r"C:\src")
    assert data["platform"] == "windows"
    assert res["category"] == "null_pointer_dereference"
    assert res["first_user_frame"]["function"] == "crash"
    assert any("offset 8" in e for e in res["evidence"])
    assert any("NULL_CLASS_PTR_WRITE" in e for e in res["evidence"])
    argv = fake_cdb.argv()
    assert argv[argv.index("-y") + 1] == r"C:\src"
    assert "-z" in argv and "-noshell" in argv and "-lines" in argv
    md = report(data, res, signature(data))
    assert "app!crash" in md and "Platform:** windows" in md


def test_assert_via_fail_fast(fake_cdb, tmp_path):
    f = src(tmp_path, "assert_fail.c", ["#include <assert.h>", "int divide(int a, int b) {",
                                        "  assert(b != 0 && \"divisor must be non-zero\");", "  return a / b;", "}"])
    dump = fake_cdb(ws.scenario(
        ws.exr(0xC0000409, "Security check failure or stack buffer overrun", [7],
               extra="Subcode: 0x7 FAST_FAIL_FATAL_APP_EXIT"),
        [ws.frame(0, "ucrtbase", "abort", 0x4E), ws.frame(1, "ucrtbase", "common_assert_to_stderr<wchar_t>", 0x6E),
         ws.frame(2, "ucrtbase", "_wassert", 0x2E), ws.frame(3, "app", "divide", 0x3A, f, 3),
         ws.frame(4, "app", "main", 0x12)],
        last="Security check failure or stack buffer overrun - code c0000409"))
    _, res = analyze(dump)
    assert res["category"] == "assertion_failure"
    assert "divisor must be non-zero" in res["title"]
    assert res["first_user_frame"]["function"] == "divide"


def test_uncaught_cpp_exception(fake_cdb, tmp_path):
    f = src(tmp_path, "uncaught.cpp", ["#include <stdexcept>", "void load_config() {",
                                       "  throw std::runtime_error(\"config missing\");", "}"])
    dump = fake_cdb(ws.scenario(
        ws.exr(0xE06D7363, "CLR exception", [0x19930520, 0xA12F8FF500, 0x7FF61A2C4E10, 0x7FF61A2B0000]),
        [ws.frame(0, "KERNELBASE", "RaiseException", 0x6C), ws.frame(1, "VCRUNTIME140", "_CxxThrowException", 0x97),
         ws.frame(2, "app", "load_config", 0x5D, f, 3), ws.frame(3, "app", "main", 0x9)],
        last="C++ EH exception - code e06d7363 (first/second chance not available)"))
    _, res = analyze(dump)
    assert res["category"] == "uncaught_exception"
    assert res["title"] == "Uncaught C++ exception: std::runtime_error"
    assert res["first_user_frame"]["function"] == "load_config"


def test_stack_overflow(fake_cdb):
    frames = [ws.frame(i, "app", "recurse", 0x2A, "C:\\src\\so.c", 4) for i in range(64)]
    dump = fake_cdb(ws.scenario(ws.exr(0xC00000FD, "Stack overflow", [1, 0xA12F803FF8]), frames))
    _, res = analyze(dump)
    assert res["category"] == "stack_overflow" and res["confidence"] == "high"
    assert any("recurse appears 64 times" in e for e in res["evidence"])


def test_heap_corruption(fake_cdb):
    dump = fake_cdb(ws.scenario(
        ws.exr(0xC0000374, "Unknown exception", [0x7FFE8D7A97F0]),
        [ws.frame(0, "ntdll", "RtlReportFatalFailure", 0x9), ws.frame(1, "ntdll", "RtlReportCriticalFailure", 0x97),
         ws.frame(2, "ntdll", "RtlpHeapHandleError", 0x12), ws.frame(3, "ucrtbase", "_free_base", 0x1B),
         ws.frame(4, "app", "release", 0x22, "C:\\src\\df.c", 9), ws.frame(5, "app", "main", 0x31)]))
    _, res = analyze(dump)
    assert res["category"] == "heap_corruption"
    assert res["first_user_frame"]["function"] == "release"


@pytest.mark.parametrize("code,params,extra,category", [
    (0xC0000409, [2], "Subcode: 0x2 FAST_FAIL_STACK_COOKIE_CHECK_FAILURE", "stack_buffer_overflow"),
    (0xC0000409, [10], "Subcode: 0xa FAST_FAIL_GUARD_ICALL_CHECK_FAILURE", "bad_call_target"),
    (0xC0000409, [5], "Subcode: 0x5 FAST_FAIL_INVALID_ARG", "invalid_parameter"),
    (0xC0000094, [], "", "arithmetic_error"),
    (0xC000001D, [], "", "illegal_instruction"),
    (0x80000003, [], "", "trap"),
    (0xC0000005, [0, 0x7FF61A2B9000], "", "invalid_memory_access"),
    (0xC0000005, [1, 0x7FF61A2B9000], "", "access_violation_write"),
    (0xC0000005, [8, 0x4141414141414141], "", "bad_call_target"),
    (0xC0000005, [0, 0xDEADBEEFDEADBEEF], "", "wild_pointer"),
])
def test_other_categories(fake_cdb, code, params, extra, category):
    dump = fake_cdb(ws.scenario(ws.exr(code, "x", params, extra=extra),
                                [ws.frame(0, "app", "work", 0x10, "C:\\src\\w.c", 5), ws.frame(1, "app", "main")]))
    _, res = analyze(dump)
    assert res["category"] == category


def test_signature_stable_and_code_specific(fake_cdb):
    frames = [ws.frame(0, "app", "crash"), ws.frame(1, "app", "main"), ws.frame(2, "ntdll", "RtlUserThreadStart")]
    a, _ = analyze(fake_cdb(ws.scenario(ws.exr(0xC0000005, "AV", [1, 8]), frames)))
    b, _ = analyze(fake_cdb(ws.scenario(ws.exr(0xC0000005, "AV", [1, 8]), frames)))
    c, _ = analyze(fake_cdb(ws.scenario(ws.exr(0xC0000094, "div", []), frames)))
    assert signature(a) == signature(b) != signature(c)


def test_all_threads_and_count(fake_cdb):
    all_stacks = "\n".join([
        ".  0  Id: 1a2c.3f4 Suspend: 0 Teb: 000000a1`2f9f0000 Unfrozen",
        ws.stack([ws.frame(0, "app", "worker"), ws.frame(1, "ucrtbase", "thread_start<unsigned int (__cdecl*)(void *),1>")]),
        "   1  Id: 1a2c.401 Suspend: 0 Teb: 000000a1`2f9f1000 Unfrozen",
        ws.stack([ws.frame(0, "ntdll", "NtWaitForSingleObject"), ws.frame(1, "app", "main")]),
        "   2  Id: 1a2c.402 Suspend: 0 Teb: 000000a1`2f9f2000 Unfrozen",
        ws.stack([ws.frame(0, "ntdll", "NtWaitForWorkViaWorkerFactory")]),
    ])
    dump = fake_cdb(ws.scenario(ws.exr(0xC0000005, "AV", [1, 0]),
                                [ws.frame(0, "app", "worker", 0x1E, "C:\\src\\threads.cpp", 7)],
                                nthreads=3, all_stacks=all_stacks))
    data, res = analyze(dump, all_threads=True)
    assert data["thread_count"] == 3 and len(data["threads"]) == 3
    assert data["threads"][0]["frames"][0].get("line") == 7  # crashing thread keeps the .ecxr stack
    assert any("3 threads" in e for e in res["evidence"])


def test_focus_frame(fake_cdb, tmp_path):
    f = src(tmp_path, "app.c", ["a", "b", "c", "d", "  n->x = 7;", "f", "g"])
    dump = fake_cdb(ws.scenario(ws.exr(0xC0000005, "AV", [1, 8]),
                                [ws.frame(0, "app", "crash", 0x19, f, 5)],
                                dv="prv param             struct node * n = 0x00000000`00000000\n"
                                   "prv local             int i = 0n3"))
    data = cdb_runner.collect(str(dump), focus_frame=0, source_context_lines=2, analyze=False)
    info = data["focus_frame"]
    assert info["args"][0]["name"] == "n" and info["locals"][0]["value"] == "0n3"
    assert [s["line"] for s in info["source"]] == [3, 4, 5, 6, 7]
    assert [s["current"] for s in info["source"]].index(True) == 2
    assert info["disassembly"][0]["asm"].startswith("mov") and info["disassembly"][0]["current"]
    assert "!analyze -v" not in fake_cdb.argv()[-1]


def test_missing_cdb(monkeypatch, tmp_path):
    monkeypatch.setenv("CRASHDUMP_MCP_CDB", "")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(cdb_runner, "_KNOWN_CDB", [])
    with pytest.raises(GdbError, match="Debugging Tools for Windows"):
        cdb_runner.cdb_path()


def test_cdb_without_output_is_an_error(fake_cdb, monkeypatch):
    dump = fake_cdb({})
    # A cdb that prints nothing stands in for one that could not open the dump.
    monkeypatch.setenv("CRASHDUMP_MCP_CDB", "/bin/true")
    with pytest.raises(GdbError, match="did not return crash data"):
        cdb_runner.collect(str(dump))


# --- Read-only command allowlist ---------------------------------------------

@pytest.mark.parametrize("cmd", [
    "kn 20", "kb", "kv", "kP", "~", "~*kn", "~* kn 30", "~3s", "~3 kn", "~.", ".frame 2", ".ecxr", ".exr -1",
    ".lastevent", "r", "r rax", "dv /i /t", "dt app!node 0x1234", "dq @rsp L8", "db 00007ff6`1a2b1019 L20",
    "da poi(@rcx)", "dps @rsp L10", "u @$scopeip L10", "ub @rip", "uf app!crash", "lm", "lmv m app",
    "x app!*crash*", "ln 00007ff6`1a2b1019", "? @rax + 8", "?? n->x", "!analyze -v", "!heap -s", "!peb",
    "!teb", "!address @rax", "!error c0000005", "!gle", "!locks", "!uniqstack",
])
def test_cdb_allowed(cmd):
    assert cdb_runner.validate_cdb_command(cmd)


@pytest.mark.parametrize("cmd", [
    ".shell dir", ".shell -ci \"k\" findstr x", "kn; .shell calc", "k | .shell x", "$$< c:\\evil.txt",
    "$$>a< c:\\evil.txt", "$><c:\\x", ".load c:\\evil.dll", ".loadby sos clr", ".create cmd.exe",
    ".attach 1234", ".kill", ".dump /ma c:\\x.dmp", ".writemem c:\\x 0 L10", ".logopen c:\\log.txt",
    ".sympath+ \\\\evil\\share", ".symfix", ".srcpath \\\\evil\\src", ".foreach (x {k}) {.echo x}",
    ".if (1) {.shell x}", "dx @$curprocess", "g", "p", "t", "bp app!main", "eb 0 90", "ed @rsp 0",
    ".call app!crash()", "!sos.dumpheap", ".reload /f", "kn\n.shell x", "", "!exts.help", ".echo hi",
    "${$arg1}", ".block { .shell x }",
])
def test_cdb_refused(cmd):
    with pytest.raises(GdbError):
        cdb_runner.validate_cdb_command(cmd)


def test_run_commands_wraps_ecxr_and_echoes(fake_cdb):
    dump = fake_cdb({"kn": "00 000000a1`2f8ff6f0 00007ff6`1a2b1045     app!crash+0x19", "r": "rip=1"})
    out = cdb_runner.run_commands(str(dump), ["kn 5", "~* kn"], thread=1, frame=2)
    assert ">>> kn 5" in out and "app!crash" in out
    script = fake_cdb.argv()[-1].split("; ")
    assert script[:3] == [".ecxr", "~1s", ".frame 2"]
    assert "~*kn" in script


def test_run_commands_limits(fake_cdb):
    dump = fake_cdb({})
    with pytest.raises(GdbError):
        cdb_runner.run_commands(str(dump), [])
    with pytest.raises(GdbError):
        cdb_runner.run_commands(str(dump), ["kn"] * 21)


# --- Server dispatch ---------------------------------------------------------

from test_server import _call  # noqa: E402


def test_server_analyze_minidump_without_executable(fake_cdb, tmp_path):
    dump = fake_cdb(ws.scenario(ws.exr(0xC0000094, "Integer divide-by-zero", []),
                                [ws.frame(0, "app", "average", 0x20, "C:\\src\\div.c", 3), ws.frame(1, "app", "main")]))
    out = _call("analyze_core", {"core_path": str(dump)})
    assert out["ok"] and out["platform"] == "windows"
    assert out["category"] == "arithmetic_error"
    assert out["exception"]["code_hex"] == "0xC0000094"


def test_server_run_cdb_refuses_shell(fake_cdb):
    dump = fake_cdb({})
    out = _call("run_cdb", {"dump_path": str(dump), "commands": [".shell whoami"]})
    assert out["ok"] is False and "not allowed" in out["error"]


def test_server_linux_core_still_needs_executable(tmp_path):
    core = tmp_path / "core"
    core.write_bytes(b"\x7fELF" + b"\0" * 60)
    out = _call("analyze_core", {"core_path": str(core)})
    assert out["ok"] is False and "executable_path is required" in out["error"]
