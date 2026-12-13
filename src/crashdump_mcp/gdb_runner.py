"""Runs GDB in batch mode against a core file, safely and statelessly."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

# Must match the markers printed by gdb_collect.py (which only runs inside GDB).
BEGIN = "=====CRASHDUMP_MCP_JSON_BEGIN====="
END = "=====CRASHDUMP_MCP_JSON_END====="

COLLECTOR = Path(__file__).with_name("gdb_collect.py")
DEFAULT_TIMEOUT = int(os.environ.get("CRASHDUMP_MCP_TIMEOUT", "120"))

# Flags that stop GDB from running scripts shipped next to the binary or core,
# from reaching the network for symbols, and from paging or prompting.
SAFE_PREFIX = [
    "-nx",
    "-q",
    "-batch",
    "-iex", "set auto-load off",
    "-iex", "set debuginfod enabled off",
    "-iex", "set pagination off",
    "-iex", "set confirm off",
    "-iex", "set width 0",
    "-iex", "set print pretty off",
]


class GdbError(RuntimeError):
    pass


def gdb_path() -> str:
    path = os.environ.get("CRASHDUMP_MCP_GDB") or shutil.which("gdb")
    if not path:
        raise GdbError("gdb was not found. Install gdb or set CRASHDUMP_MCP_GDB.")
    return path


def allowed_roots() -> list[Path]:
    raw = os.environ.get("CRASHDUMP_MCP_ROOTS", "")
    return [Path(p).expanduser().resolve() for p in raw.split(os.pathsep) if p.strip()]


def check_file(path: str, what: str) -> str:
    """Resolve a user-supplied path and make sure it is a readable file inside
    the configured roots (if any)."""
    if not path:
        raise GdbError(f"{what} path is empty.")
    resolved = Path(path).expanduser().resolve()
    if not resolved.is_file():
        raise GdbError(f"{what} not found or not a regular file: {resolved}")
    roots = allowed_roots()
    if roots and not any(resolved.is_relative_to(r) for r in roots):
        raise GdbError(f"{what} is outside the allowed folders (CRASHDUMP_MCP_ROOTS).")
    if not os.access(resolved, os.R_OK):
        raise GdbError(f"{what} is not readable: {resolved}")
    return str(resolved)


def _base_cmd(executable: str, core: str, sysroot: str | None, solib_paths: list[str] | None) -> list[str]:
    cmd = [gdb_path(), *SAFE_PREFIX]
    if sysroot:
        cmd += ["-iex", f"set sysroot {sysroot}"]
    if solib_paths:
        cmd += ["-iex", "set solib-search-path " + os.pathsep.join(solib_paths)]
    cmd += [executable, core]
    return cmd


def _run(cmd: list[str], env_extra: dict | None, timeout: int) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("PYTHONSTARTUP", None)
    if env_extra:
        env.update(env_extra)
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout, env=env, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise GdbError(f"gdb timed out after {timeout}s") from exc


def collect(
    core: str,
    executable: str,
    *,
    max_frames: int = 64,
    all_threads: bool = False,
    include_locals: bool = True,
    focus_thread: int | None = None,
    focus_frame: int | None = None,
    source_context: int = 5,
    disasm_count: int = 8,
    sysroot: str | None = None,
    solib_paths: list[str] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """Load the core in GDB and return the collector's JSON as a dict."""
    core = check_file(core, "Core file")
    executable = check_file(executable, "Executable")
    opts = {
        "max_frames": max(1, min(int(max_frames), 5000)),
        "all_threads": bool(all_threads),
        "include_locals": bool(include_locals),
        "focus_thread": focus_thread,
        "focus_frame": focus_frame,
        "source_context": max(0, min(int(source_context), 50)),
        "disasm_count": max(1, min(int(disasm_count), 64)),
    }
    cmd = _base_cmd(executable, core, sysroot, solib_paths) + ["-x", str(COLLECTOR)]
    proc = _run(cmd, {"CRASHDUMP_MCP_OPTS": json.dumps(opts)}, timeout)
    out = proc.stdout
    start, end = out.find(BEGIN), out.find(END)
    if start < 0 or end < 0:
        tail = (proc.stderr or out)[-2000:]
        raise GdbError(f"gdb did not return crash data. gdb said:\n{tail}")
    data = json.loads(out[start + len(BEGIN):end])
    warnings = [line for line in proc.stderr.splitlines() if line.strip()]
    if warnings:
        data["gdb_warnings"] = warnings[:20]
    return data


# --- Read-only GDB commands -------------------------------------------------

_ALLOWED = {
    "bt", "backtrace", "where", "frame", "f", "up", "down", "thread",
    "print", "p", "output", "x", "list", "l", "disassemble", "ptype",
    "whatis", "info", "i", "explore",
}
_INFO_ALLOWED = {
    "threads", "registers", "all-registers", "frame", "locals", "args",
    "sharedlibrary", "symbol", "line", "source", "signals", "files",
    "inferiors", "proc", "types", "scope", "address", "vtbl", "sharedlib",
}
_FORBIDDEN = re.compile(r"\$_shell|\$_as_string|[|!`]|\bshell\b|\bpython\b|\bpipe\b|\bcall\b|\bset\b|\bdump\b", re.I)


def validate_command(command: str) -> str:
    command = command.strip()
    if not command or "\n" in command or "\r" in command:
        raise GdbError("Each command must be a single non-empty line.")
    if _FORBIDDEN.search(command):
        raise GdbError(f"Command not allowed (read-only commands only): {command}")
    words = command.split()
    head = words[0].split("/")[0].lower()
    if head not in _ALLOWED:
        raise GdbError(f"Command not allowed: {words[0]}. Allowed: {', '.join(sorted(_ALLOWED))}")
    if head in ("info", "i") and (len(words) < 2 or words[1].lower() not in _INFO_ALLOWED):
        raise GdbError(f"Only these info subcommands are allowed: {', '.join(sorted(_INFO_ALLOWED))}")
    if head == "thread" and len(words) > 1 and words[1].lower() == "apply":
        # thread apply <ids> <command>: the inner command must pass too.
        inner = words[3:] if len(words) > 3 else []
        if words[2:3] == ["all"] or (len(words) > 2 and re.fullmatch(r"[\d\- ]+", words[2])):
            if inner and inner[0].startswith("-"):
                inner = inner[1:]
            if not inner:
                raise GdbError("thread apply needs a command.")
            validate_command(" ".join(inner))
        else:
            raise GdbError("Use: thread apply all <command> or thread apply <ids> <command>")
    return command


def run_commands(
    core: str,
    executable: str,
    commands: list[str],
    *,
    thread: int | None = None,
    frame: int | None = None,
    sysroot: str | None = None,
    solib_paths: list[str] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_output: int = 20000,
) -> str:
    core = check_file(core, "Core file")
    executable = check_file(executable, "Executable")
    if not commands:
        raise GdbError("No commands given.")
    if len(commands) > 20:
        raise GdbError("At most 20 commands per call.")
    checked = [validate_command(c) for c in commands]
    cmd = _base_cmd(executable, core, sysroot, solib_paths)
    if thread is not None:
        cmd += ["-ex", f"thread {int(thread)}"]
    if frame is not None:
        cmd += ["-ex", f"frame {int(frame)}"]
    for c in checked:
        cmd += ["-ex", f"echo \\n>>> {c.replace(chr(92), '')}\\n", "-ex", c]
    proc = _run(cmd, None, timeout)
    text = proc.stdout + (("\n[stderr]\n" + proc.stderr) if proc.stderr.strip() else "")
    if len(text) > max_output:
        text = text[:max_output] + f"\n... [truncated at {max_output} characters]"
    return text
