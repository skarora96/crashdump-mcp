"""MCP server exposing crash dump triage tools over stdio."""

from __future__ import annotations

from typing import Optional

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from . import __version__, cdb_runner
from .dumpformat import detect_format
from .gdb_runner import GdbError, collect, run_commands
from .triage import classify, report, signature

INSTRUCTIONS = """Tools for triaging crash dumps: Linux core files (through GDB) and
Windows minidumps (.dmp, through cdb from Debugging Tools for Windows).
Start with analyze_core(core_path, executable_path). For a Linux core,
executable_path must be the exact build that produced it, ideally built with -g.
For a Windows minidump executable_path is optional; pass symbol_path pointing at
the folder with the .pdb files (and optionally srv*https://msdl.microsoft.com/download/symbols
for system DLLs). It returns a classified crash (category, evidence, suggested next
steps) and a backtrace. Then drill in with inspect_frame on the first frame in the
user's code, get_backtrace for all threads, or run_gdb / run_cdb for read-only
debugger commands. Everything is read-only: nothing runs the program or writes files."""

mcp = _Server(name="crashdump-mcp", instructions=INSTRUCTIONS, version=__version__)


def _err(exc: Exception) -> dict:
    return {"ok": False, "error": str(exc)}


def _is_minidump(path: str) -> bool:
    return detect_format(path) == "minidump"


def _need_exe(executable_path: Optional[str]) -> None:
    if not executable_path:
        raise GdbError("executable_path is required for Linux core files.")


@mcp.tool()
def analyze_core(
    core_path: str,
    executable_path: Optional[str] = None,
    all_threads: bool = False,
    max_frames: int = 64,
    sysroot: Optional[str] = None,
    solib_search_paths: Optional[list[str]] = None,
    symbol_path: Optional[str] = None,
) -> dict:
    """Triage a crash dump (Linux core file or Windows minidump): classify the
    crash (null dereference, access violation, stack overflow, heap corruption,
    assertion, uncaught C++ exception, divide by zero, /GS stack overrun, ...),
    list the evidence, give a grouping signature, the crashing backtrace and
    suggested next steps. Set all_threads to include every thread's backtrace.
    Linux: executable_path is required; use sysroot / solib_search_paths when
    the core came from another machine. Windows: symbol_path is the cdb symbol
    path (folders with .pdb files, ';'-separated, srv* entries allowed)."""
    try:
        if _is_minidump(core_path):
            data = cdb_runner.collect(core_path, executable_path, max_frames=max_frames,
                                      all_threads=all_threads, symbol_path=symbol_path)
        else:
            _need_exe(executable_path)
            data = collect(core_path, executable_path, max_frames=max_frames,
                           all_threads=all_threads, include_locals=False,
                           sysroot=sysroot, solib_paths=solib_search_paths)
    except GdbError as exc:
        return _err(exc)
    if not data.get("ok"):
        return data
    result = classify(data)
    sig = signature(data)
    out = {
        "ok": True,
        "platform": data.get("platform", "linux"),
        "category": result["category"],
        "title": result["title"],
        "confidence": result["confidence"],
        "signature": sig,
        "evidence": result["evidence"],
        "next_steps": result["next_steps"],
        "first_user_frame": result["first_user_frame"],
        "thread_count": data.get("thread_count"),
        "crashing_thread": data.get("crashing_thread"),
        "report_markdown": report(data, result, sig),
        "gdb_warnings": data.get("gdb_warnings", []),
    }
    if data.get("platform") == "windows":
        out["exception"] = data.get("exception")
        out["analyze"] = data.get("analyze")
    return out


@mcp.tool()
def get_backtrace(
    core_path: str,
    executable_path: Optional[str] = None,
    thread: Optional[int] = None,
    all_threads: bool = False,
    include_locals: bool = False,
    max_frames: int = 64,
    symbol_path: Optional[str] = None,
) -> dict:
    """Structured backtrace (function, file, line, module, arguments and
    optionally locals per frame) for the crashing thread, a given thread
    number, or all threads. Works for Linux cores and Windows minidumps
    (on Windows, locals come from inspect_frame)."""
    try:
        if _is_minidump(core_path):
            data = cdb_runner.collect(core_path, executable_path, max_frames=max_frames,
                                      all_threads=all_threads, focus_thread=thread,
                                      symbol_path=symbol_path, analyze=False)
        else:
            _need_exe(executable_path)
            data = collect(core_path, executable_path, max_frames=max_frames,
                           all_threads=all_threads, include_locals=include_locals,
                           focus_thread=thread)
    except GdbError as exc:
        return _err(exc)
    return {"ok": data.get("ok", False), "platform": data.get("platform", "linux"),
            "crashing_thread": data.get("crashing_thread"),
            "thread_count": data.get("thread_count"), "signal": data.get("signal"),
            "exception": data.get("exception"),
            "threads": data.get("threads", []), "error": data.get("error")}


@mcp.tool()
def inspect_frame(
    core_path: str,
    executable_path: Optional[str] = None,
    frame: int = 0,
    thread: Optional[int] = None,
    source_context: int = 8,
    disassembly_count: int = 12,
    symbol_path: Optional[str] = None,
) -> dict:
    """Deep look at one stack frame: arguments, locals, the source lines around
    the current line (if the source file is on this machine), disassembly at
    the frame's pc and its registers. Works for Linux cores and Windows minidumps."""
    try:
        if _is_minidump(core_path):
            data = cdb_runner.collect(core_path, executable_path, max_frames=max(frame + 1, 1),
                                      focus_thread=thread, focus_frame=frame,
                                      source_context_lines=source_context,
                                      disasm_count=disassembly_count,
                                      symbol_path=symbol_path, analyze=False)
        else:
            _need_exe(executable_path)
            data = collect(core_path, executable_path, max_frames=max(frame + 1, 1),
                           include_locals=False, focus_thread=thread, focus_frame=frame,
                           source_context=source_context, disasm_count=disassembly_count)
    except GdbError as exc:
        return _err(exc)
    if "focus_frame" not in data:
        return {"ok": False, "error": data.get("focus_error", "Frame not found.")}
    return {"ok": True, "thread": thread if thread is not None else data.get("crashing_thread"),
            **data["focus_frame"]}


@mcp.tool()
def run_gdb(
    core_path: str,
    executable_path: str,
    commands: list[str],
    thread: Optional[int] = None,
    frame: Optional[int] = None,
) -> dict:
    """Linux cores only. Run up to 20 read-only GDB commands against the core
    and return GDB's text output. Allowed: bt, frame, up, down, thread (and
    thread apply with an allowed command), print/p, output, x, list,
    disassemble, ptype, whatis, explore and info (threads, registers, frame,
    locals, args, sharedlibrary, symbol, line, source, signals, files, proc,
    types, scope, address, vtbl). Anything that runs the program, a shell,
    Python, or writes files is refused."""
    try:
        return {"ok": True, "output": run_commands(core_path, executable_path, commands,
                                                    thread=thread, frame=frame)}
    except GdbError as exc:
        return _err(exc)


@mcp.tool()
def run_cdb(
    dump_path: str,
    commands: list[str],
    executable_path: Optional[str] = None,
    thread: Optional[int] = None,
    frame: Optional[int] = None,
    symbol_path: Optional[str] = None,
) -> dict:
    """Windows minidumps only. Run up to 20 read-only cdb/WinDbg commands
    against the dump, after switching to the exception context (.ecxr), and
    return cdb's text output. Allowed: k variants (kn, kb, kp, kv), ~ thread
    commands (~, ~*kn, ~3s), .frame, .ecxr, .exr, .cxr, .lastevent, .effmach,
    r, dv, dt, d* memory dumps (db, dd, dq, dps, da, du, ...), u/ub/uf, lm, x,
    ln, ?, ??, !analyze, !teb, !peb, !heap, !address, !error, !gle, !locks,
    !cs, !handle, !runaway, !uniqstack, !findstack. Command chaining (;),
    scripts, shell, extension loading, symbol path changes and writes are refused."""
    try:
        return {"ok": True, "output": cdb_runner.run_commands(
            dump_path, commands, executable=executable_path, thread=thread,
            frame=frame, symbol_path=symbol_path)}
    except GdbError as exc:
        return _err(exc)


@mcp.prompt()
def triage_crash(core_path: str, executable_path: str = "") -> str:
    """Step-by-step crash triage workflow (Linux core or Windows minidump)."""
    built = f" produced by {executable_path}" if executable_path else ""
    return (
        f"Triage the crash in dump file {core_path}{built}.\n"
        "1. Call analyze_core and read the category, evidence and first user frame.\n"
        "2. Call inspect_frame on the first user frame. Explain which variable or pointer is bad and why.\n"
        "3. If the category is heap_corruption, wild_pointer, access_violation_write or invalid_memory_access, the crash site may not be "
        "the bug: say so and suggest how to find the first bad write (ASan, Valgrind or watchpoints on Linux; PageHeap or ASan on Windows).\n"
        "4. If there are several threads, check get_backtrace(all_threads=True) for locks or shared data.\n"
        "5. Finish with: root cause (or best hypothesis with confidence), the evidence, and a concrete fix."
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
