"""Windows minidump support: runs cdb (the console WinDbg engine) in batch
mode and parses its text output into the same shape the GDB collector uses."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from .gdb_runner import DEFAULT_TIMEOUT, GdbError as DebuggerError, check_file

MARK = "==CDMCP:"
_KNOWN_CDB = [
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
    r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\cdb.exe",
    r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe",
]
MAX_VALUE_CHARS = 200


def cdb_path() -> str:
    path = os.environ.get("CRASHDUMP_MCP_CDB") or shutil.which("cdb") or shutil.which("cdb.exe")
    if not path:
        path = next((p for p in _KNOWN_CDB if os.path.isfile(p)), None)
    if not path:
        raise DebuggerError(
            "cdb.exe was not found. Install 'Debugging Tools for Windows' from the Windows SDK, "
            "or set CRASHDUMP_MCP_CDB to the full path of cdb.exe."
        )
    return path


def _hex(text: str | None) -> int | None:
    if not text:
        return None
    text = text.strip().replace("`", "")
    if text.lower().startswith("0x"):
        text = text[2:]
    try:
        return int(text, 16)
    except ValueError:
        return None


def _short(text: str) -> str:
    return text if len(text) <= MAX_VALUE_CHARS else text[:MAX_VALUE_CHARS] + "..."


# --- Running cdb -------------------------------------------------------------

def _cmdline(dump: str, commands: list[str], symbol_path: str | None, image_path: str | None,
             source_path: str | None) -> list[str]:
    cmd = [cdb_path(), "-z", dump, "-noshell", "-lines", "-snul"]
    sym = symbol_path or os.environ.get("CRASHDUMP_MCP_SYMPATH")
    if sym:
        cmd += ["-y", sym]
    if image_path:
        cmd += ["-i", image_path]
    if source_path:
        cmd += ["-srcpath", source_path]
    cmd += ["-c", "; ".join(commands + ["q"])]
    return cmd


def _run(cmd: list[str], timeout: int) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise DebuggerError(f"cdb timed out after {timeout}s") from exc
    except OSError as exc:
        raise DebuggerError(f"could not start cdb: {exc}") from exc
    return proc.stdout + proc.stderr


def _sections(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    current = None
    buf: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(MARK) and stripped.endswith("=="):
            if current:
                out[current] = "\n".join(buf)
            current = stripped[len(MARK):-2]
            buf = []
        elif current:
            buf.append(line)
    if current:
        out[current] = "\n".join(buf)
    return out


def _echo(name: str) -> str:
    return f".echo {MARK}{name}=="


# --- Parsers (pure functions, unit-tested with sample cdb output) -----------

_FRAME = re.compile(
    r"^\s*(?P<idx>[0-9a-f]{2,})\s+(?P<sp>[0-9a-f`]+|\(Inline(?: Function)?\))\s+(?P<ret>[0-9a-f`-]+)\s+(?P<site>.+?)\s*$",
    re.I,
)
_SITE = re.compile(
    r"^(?P<mod>[\w.\-]+)!(?P<func>.+?)(?:\+0x(?P<off>[0-9a-f]+))?(?:\s+\[(?P<file>.+?) @ (?P<line>\d+)\])?$",
    re.I,
)
_SITE_NOSYM = re.compile(r"^(?P<mod>[\w.\-]+)\+0x(?P<off>[0-9a-f]+)$", re.I)


def parse_stack(text: str, read_source: bool = True) -> list[dict]:
    frames: list[dict] = []
    for line in text.splitlines():
        if "Inline Function" in line:
            line = line.replace("(Inline Function)", "(Inline)")
        m = _FRAME.match(line)
        if not m:
            continue
        site = m.group("site").strip()
        frame: dict = {"level": int(m.group("idx"), 16), "args": []}
        if m.group("sp").startswith("(Inline"):
            frame["inline"] = True
        else:
            frame["sp"] = "0x" + m.group("sp").replace("`", "")
        s = _SITE.match(site)
        if s:
            frame["module"] = s.group("mod")
            frame["function"] = s.group("func")
            if s.group("file"):
                frame["file"] = s.group("file")
                frame["fullname"] = s.group("file")
                frame["line"] = int(s.group("line"))
                if read_source:
                    text_line = read_line(frame["file"], frame["line"])
                    if text_line is not None:
                        frame["line_text"] = text_line
        else:
            n = _SITE_NOSYM.match(site)
            if n:
                frame["module"] = n.group("mod")
                frame["function"] = None
            else:
                frame["function"] = None
                frame["raw"] = site
        frames.append(frame)
    return frames


_FILE_CACHE: dict[str, list[str] | None] = {}


def read_line(path: str, line: int) -> str | None:
    lines = _read_file(path)
    if not lines or line < 1 or line > len(lines):
        return None
    return _short(lines[line - 1].strip())


def _read_file(path: str) -> list[str] | None:
    if path not in _FILE_CACHE:
        try:
            with open(path, "r", errors="replace") as handle:
                _FILE_CACHE[path] = handle.readlines()
        except OSError:
            _FILE_CACHE[path] = None
    return _FILE_CACHE[path]


def source_context(path: str | None, line: int | None, context: int) -> list[dict] | None:
    if not path or not line:
        return None
    lines = _read_file(path)
    if not lines:
        return None
    start, end = max(1, line - context), min(len(lines), line + context)
    return [{"line": n, "text": lines[n - 1].rstrip("\n"), "current": n == line} for n in range(start, end + 1)]


EXCEPTION_NAMES = {
    0xC0000005: "Access violation",
    0xC00000FD: "Stack overflow",
    0xC0000374: "Heap corruption",
    0xC0000409: "Stack buffer overrun / fail fast",
    0xE06D7363: "C++ exception",
    0xC0000094: "Integer divide by zero",
    0xC0000095: "Integer overflow",
    0xC000008E: "Floating-point divide by zero",
    0xC000001D: "Illegal instruction",
    0xC0000096: "Privileged instruction",
    0x80000003: "Breakpoint",
    0x40000015: "Fatal app exit (abort)",
    0xC0000420: "Assertion failure",
    0xC0000602: "Fail fast exception",
    0xC0000006: "In-page I/O error",
    0x80000002: "Datatype misalignment",
    0xC0000017: "Out of memory (no memory)",
}


def parse_exr(text: str) -> dict:
    out: dict = {}
    m = re.search(r"ExceptionAddress:\s*([0-9a-f`]+)(?:\s*\((.+?)\))?", text, re.I)
    if m:
        out["address"] = "0x" + m.group(1).replace("`", "")
        if m.group(2):
            out["address_symbol"] = m.group(2).strip()
    m = re.search(r"ExceptionCode:\s*([0-9a-f]+)(?:\s*\((.+?)\))?", text, re.I)
    if m:
        code = int(m.group(1), 16)
        out["code"] = code
        out["code_hex"] = f"0x{code:08X}"
        out["name"] = EXCEPTION_NAMES.get(code) or (m.group(2) or "").strip() or "Unknown exception"
    params = re.findall(r"Parameter\[(\d+)\]:\s*([0-9a-f`]+)", text, re.I)
    if params:
        out["params"] = [_hex(v) for _, v in sorted(params, key=lambda p: int(p[0]))]
    m = re.search(r"Attempt to (read from|write to|execute) address\s+([0-9a-f`]+)", text, re.I)
    if m:
        out["access"] = {"read from": "read", "write to": "write", "execute": "execute"}[m.group(1).lower()]
        out["access_address"] = "0x" + m.group(2).replace("`", "")
    m = re.search(r"Subcode:\s*0x([0-9a-f]+)\s*(\S+)?", text, re.I)
    if m:
        out["subcode"] = int(m.group(1), 16)
        if m.group(2):
            out["subcode_name"] = m.group(2)
    if "access" not in out and out.get("code") == 0xC0000005 and len(out.get("params", [])) >= 2:
        kind = out["params"][0]
        out["access"] = {0: "read", 1: "write", 8: "execute"}.get(kind, "unknown")
        out["access_address"] = hex(out["params"][1])
    return out


def parse_lastevent(text: str) -> dict:
    m = re.search(r"Last event:\s*([0-9a-f]+)\.([0-9a-f]+):\s*(.+)", text, re.I)
    if not m:
        return {}
    return {"pid": int(m.group(1), 16), "tid": int(m.group(2), 16), "text": m.group(3).strip()}


_THREAD_HDR = re.compile(r"^\s*[.#]?\s*(\d+)\s+Id:\s*([0-9a-f]+)\.([0-9a-f]+)", re.I)


def parse_current_thread(text: str) -> dict:
    for line in text.splitlines():
        m = _THREAD_HDR.match(line)
        if m:
            return {"num": int(m.group(1)), "tid": int(m.group(3), 16)}
    return {}


def parse_thread_list(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = _THREAD_HDR.match(line)
        if m:
            out.append({"num": int(m.group(1)), "tid": int(m.group(3), 16)})
    return out


def parse_all_stacks(text: str) -> list[dict]:
    threads: list[dict] = []
    current: dict | None = None
    body: list[str] = []
    for line in text.splitlines():
        m = _THREAD_HDR.match(line)
        if m:
            if current is not None:
                current["frames"] = parse_stack("\n".join(body))
                threads.append(current)
            current = {"num": int(m.group(1)), "tid": int(m.group(3), 16)}
            body = []
        else:
            body.append(line)
    if current is not None:
        current["frames"] = parse_stack("\n".join(body))
        threads.append(current)
    return threads


def parse_registers(text: str) -> dict:
    regs: dict = {}
    for name, val in re.findall(r"\b([re]?ip|[re]?sp|[re]bp|pc|sp|fp|lr)=([0-9a-f`]+)", text, re.I):
        key = {"rip": "pc", "eip": "pc", "ip": "pc", "pc": "pc", "rsp": "sp", "esp": "sp", "sp": "sp",
               "rbp": "fp", "ebp": "fp", "fp": "fp", "lr": "lr"}.get(name.lower())
        if key and key not in regs:
            regs[key] = "0x" + val.replace("`", "").lstrip("0").rjust(1, "0")
    return regs


def parse_effmach(text: str) -> str | None:
    m = re.search(r"Effective machine:\s*(.+)", text)
    return m.group(1).strip() if m else None


_DV = re.compile(
    r"^\s*(?:\S+\s+)?(?P<kind>param|local)\s+(?:[0-9a-f`]{8,}\s+(?:@\S+\s+)?)?(?P<decl>.+?)\s+=\s+(?P<value>.*)$",
    re.I,
)


def parse_dv(text: str) -> tuple[list[dict], list[dict]]:
    args, local_vars = [], []
    for line in text.splitlines():
        m = _DV.match(line)
        if not m:
            continue
        decl = m.group("decl").strip()
        name = re.split(r"[\s*&]+", decl)[-1] or decl
        item = {"name": name, "type": decl[: len(decl) - len(name)].strip() or None,
                "value": _short(m.group("value").strip())}
        (args if m.group("kind").lower() == "param" else local_vars).append(item)
    return args, local_vars


_DISASM = re.compile(r"^\s*([0-9a-f`]{8,})\s+([0-9a-f]+)\s+(.+?)\s*$", re.I)


def parse_disasm(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = _DISASM.match(line)
        if m:
            out.append({"addr": "0x" + m.group(1).replace("`", ""), "bytes": m.group(2), "asm": m.group(3)})
    if out:
        out[0]["current"] = True
    return out


_ANALYZE_KEYS = (
    "FAILURE_BUCKET_ID", "SYMBOL_NAME", "MODULE_NAME", "IMAGE_NAME", "PROCESS_NAME", "ERROR_CODE",
    "EXCEPTION_CODE_STR", "EXCEPTION_PARAMETER1", "EXCEPTION_PARAMETER2", "READ_ADDRESS", "WRITE_ADDRESS",
    "FAULTING_SOURCE_FILE", "FAULTING_SOURCE_LINE_NUMBER", "PRIMARY_PROBLEM_CLASS", "BUGCHECK_STR",
    "FAILURE_ID_HASH", "OS_VERSION", "EXCEPTION_STR",
)


def parse_analyze(text: str) -> dict:
    fields = {}
    for key in _ANALYZE_KEYS:
        m = re.search(rf"^{key}:\s*(.+)$", text, re.M)
        if m:
            fields[key.lower()] = _short(m.group(1).strip())
    return fields


def parse_modules(text: str) -> list[dict]:
    mods = []
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-f`]+)\s+([0-9a-f`]+)\s+(\S+)\s+(.*)$", line, re.I)
        if m and not line.lower().startswith("start"):
            mods.append({"start": "0x" + m.group(1).replace("`", ""), "name": m.group(3),
                         "symbols": m.group(4).strip()})
    return mods


# --- Public entry points -----------------------------------------------------

def collect(
    dump: str,
    executable: str | None = None,
    *,
    max_frames: int = 64,
    all_threads: bool = False,
    include_locals: bool = True,
    focus_thread: int | None = None,
    focus_frame: int | None = None,
    source_context_lines: int = 5,
    disasm_count: int = 8,
    symbol_path: str | None = None,
    image_path: str | None = None,
    source_path: str | None = None,
    analyze: bool = True,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    dump = check_file(dump, "Dump file")
    if executable:
        executable = check_file(executable, "Executable")
        image_path = image_path or str(Path(executable).parent)
    n = max(1, min(int(max_frames), 5000))
    cmds = [_echo("LASTEVENT"), ".lastevent", _echo("EXR"), ".exr -1", _echo("ECXR"), ".ecxr"]
    if focus_thread is not None:
        cmds += [f"~{int(focus_thread)}s"]
    cmds += [_echo("THREAD"), "~.", _echo("THREADS"), "~", _echo("REGS"), "r", _echo("EFFMACH"), ".effmach", _echo("STACK"), f"kn {n}"]
    if focus_frame is not None:
        cmds += [f".frame {int(focus_frame)}", _echo("DV"), "dv /i /t",
                 _echo("DISASM"), f"u @$scopeip L{max(1, min(int(disasm_count), 64))}",
                 _echo("FRAMEREGS"), "r"]
    if all_threads:
        cmds += [_echo("ALLSTACKS"), f"~*kn {n}"]
    cmds += [_echo("MODULES"), "lm"]
    if analyze:
        cmds += [_echo("ANALYZE"), "!analyze -v"]
    cmds += [_echo("END")]
    text = _run(_cmdline(dump, cmds, symbol_path, image_path, source_path), timeout)
    sec = _sections(text)
    if "STACK" not in sec:
        raise DebuggerError("cdb did not return crash data. cdb said:\n" + text[-2000:])

    exc = parse_exr(sec.get("EXR", ""))
    last = parse_lastevent(sec.get("LASTEVENT", ""))
    current = parse_current_thread(sec.get("THREAD", ""))
    frames = parse_stack(sec.get("STACK", ""))
    truncated = len(frames) >= n
    crashing = current.get("num", 0) if focus_thread is None else None

    data: dict = {
        "ok": True,
        "platform": "windows",
        "exception": exc,
        "last_event": last,
        "arch": parse_effmach(sec.get("EFFMACH", "")),
        "registers": parse_registers(sec.get("REGS", "")),
        "modules": parse_modules(sec.get("MODULES", ""))[:200],
    }
    focus = {"num": current.get("num", focus_thread or 0), "tid": current.get("tid"),
             "frames": frames, "truncated": truncated}
    if truncated:
        focus["total_frames"] = f">= {n}"
    if all_threads and "ALLSTACKS" in sec:
        threads = parse_all_stacks(sec["ALLSTACKS"])
        for t in threads:
            if t["num"] == focus["num"]:
                t.update(focus)  # keep the exception-context stack for the crashing thread
        data["threads"] = threads or [focus]
    else:
        data["threads"] = [focus]
    listed = parse_thread_list(sec.get("THREADS", ""))
    data["thread_count"] = len(listed) or (len(data["threads"]) if all_threads else None)
    if crashing is None and last.get("tid") is not None:
        data["crashing_thread_tid"] = last["tid"]
    data["crashing_thread"] = crashing if crashing is not None else focus["num"]
    mods = data["modules"]
    data["executable"] = executable or (mods[0]["name"] if mods else None)

    if focus_frame is not None:
        frame = next((f for f in frames if f["level"] == int(focus_frame)), {"level": int(focus_frame)})
        args, local_vars = parse_dv(sec.get("DV", ""))
        info = dict(frame)
        info["args"], info["locals"] = args, local_vars
        info["disassembly"] = parse_disasm(sec.get("DISASM", ""))
        info["source"] = source_context(frame.get("file"), frame.get("line"), source_context_lines)
        info["registers"] = parse_registers(sec.get("FRAMEREGS", ""))
        data["focus_frame"] = info
    if analyze and "ANALYZE" in sec:
        data["analyze"] = parse_analyze(sec["ANALYZE"])
    return data


# --- Read-only cdb commands --------------------------------------------------

_CDB_HEADS = {
    "k", "kb", "kc", "kd", "kn", "kp", "kP", "kv", "kbn", "kpn", "kvn", "kcn",
    ".frame", ".ecxr", ".exr", ".cxr", ".lastevent", ".effmach", ".exptr", ".time", "vertarget",
    "r", "dv", "dt", "d", "da", "db", "dc", "dd", "dD", "df", "dp", "dq", "du", "dw", "dW", "dyb", "dyd",
    "dps", "dqs", "dds", "u", "ub", "uf", "lm", "lmv", "lmf", "lml", "lmm", "x", "ln", "?", "??",
    "!analyze", "!teb", "!peb", "!heap", "!address", "!error", "!gle", "!locks", "!cs", "!handle",
    "!runaway", "!uniqstack", "!findstack",
}
_CDB_HEADS_LOWER = {h.lower() for h in _CDB_HEADS}
_TILDE = re.compile(r"^~(?:\.|\*|#|\d+)?(?:s|k[a-z]*)?$", re.I)
_CDB_FORBIDDEN = re.compile(
    r"[;|]|\$\$|\$<|\$>|\$\{|\.shell|\.load|\.unload|\.create|\.attach|\.detach|"
    r"\.kill|\.restart|\.dump|\.writemem|\.log|\.sympath|\.symfix|\.srcpath|\.exepath|"
    r"\.foreach|\.block|\.if|\.while|\.call|\.dvalloc|\.script|\.cmdtree|\.settings|"
    r"\.extmatch|\.chain|\.reload",
    re.I,
)


def validate_cdb_command(command: str) -> str:
    """Accept only read-only inspection commands. Raises DebuggerError otherwise."""
    command = command.strip()
    if not command or "\n" in command or "\r" in command:
        raise DebuggerError("Each command must be a single non-empty line.")
    if _CDB_FORBIDDEN.search(command):
        raise DebuggerError(f"Command not allowed: {command}")
    # "~* kn 20" -> "~*kn 20", "~3 s" -> "~3s"
    norm = re.sub(r"^(~(?:\*|\.|#|\d+))\s+(?=[a-z])", r"\1", command, flags=re.I)
    head = norm.split()[0]
    if head.startswith("~"):
        ok = bool(_TILDE.match(head))
    else:
        ok = head.lower() in _CDB_HEADS_LOWER
    if not ok:
        raise DebuggerError(f"Command not allowed (read-only inspection commands only): {head}")
    return norm


def run_commands(
    dump: str,
    commands: list[str],
    *,
    executable: str | None = None,
    thread: int | None = None,
    frame: int | None = None,
    symbol_path: str | None = None,
    image_path: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    max_output: int = 20000,
) -> str:
    dump = check_file(dump, "Dump file")
    if executable:
        executable = check_file(executable, "Executable")
        image_path = image_path or str(Path(executable).parent)
    if not commands:
        raise DebuggerError("No commands given.")
    if len(commands) > 20:
        raise DebuggerError("At most 20 commands per call.")
    checked = [validate_cdb_command(c) for c in commands]
    cmds = [".ecxr"]
    if thread is not None:
        cmds.append(f"~{int(thread)}s")
    if frame is not None:
        cmds.append(f".frame {int(frame)}")
    for c in checked:
        cmds += [f".echo >>> {re.sub(r'[^\w ./@$!~*?:+-]', '', c)}", c]
    text = _run(_cmdline(dump, cmds, symbol_path, image_path, None), timeout)
    if len(text) > max_output:
        text = text[:max_output] + f"\n... [truncated at {max_output} characters]"
    return text
