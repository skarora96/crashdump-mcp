"""Runs inside GDB's embedded Python. Collects crash facts from a loaded core
file and prints them as one JSON document between two marker lines.

Options come from the CRASHDUMP_MCP_OPTS environment variable (JSON):
  max_frames      int   frames per thread (default 64)
  all_threads     bool  walk every thread, not only the crashing one
  include_locals  bool  read locals as well as arguments
  focus_thread    int   gdb thread number to treat as "selected" (optional)
  focus_frame     int   frame level to inspect in detail (optional)
  source_context  int   lines of source either side of the focus line
  disasm_count    int   instructions to disassemble at the focus pc
"""

import json
import os

import gdb  # type: ignore  # provided by GDB at runtime

BEGIN = "=====CRASHDUMP_MCP_JSON_BEGIN====="
END = "=====CRASHDUMP_MCP_JSON_END====="
MAX_VALUE_CHARS = 200


def _opts():
    try:
        return json.loads(os.environ.get("CRASHDUMP_MCP_OPTS", "{}"))
    except ValueError:
        return {}


def _short(text):
    text = str(text)
    if len(text) > MAX_VALUE_CHARS:
        return text[:MAX_VALUE_CHARS] + "..."
    return text


def _value_str(value):
    try:
        return _short(value.format_string(max_elements=200, max_depth=2))
    except Exception:
        try:
            return _short(str(value))
        except Exception as exc:  # memory not in the core, optimized out, ...
            return "<unavailable: %s>" % _short(exc)


def _symbols(frame, want_args, want_locals):
    args, local_vars = [], []
    try:
        block = frame.block()
    except RuntimeError:
        return args, local_vars
    seen = set()
    while block is not None:
        for sym in block:
            if sym.name in seen:
                continue
            if sym.is_argument and want_args:
                seen.add(sym.name)
                args.append({"name": sym.name, "value": _read(sym, frame)})
            elif sym.is_variable and not sym.is_argument and want_locals:
                seen.add(sym.name)
                local_vars.append({"name": sym.name, "value": _read(sym, frame)})
        if block.function is not None:
            break
        block = block.superblock
    return args, local_vars


def _read(sym, frame):
    try:
        return _value_str(sym.value(frame))
    except Exception as exc:
        return "<unavailable: %s>" % _short(exc)


def _objfile_for(pc):
    try:
        lib = gdb.solib_name(pc)
    except Exception:
        lib = None
    if lib:
        return lib
    try:
        return gdb.current_progspace().filename
    except Exception:
        return None


_FILE_CACHE = {}


def _line_text(path, line):
    if not path or not line:
        return None
    if path not in _FILE_CACHE:
        try:
            with open(path, "r", errors="replace") as handle:
                _FILE_CACHE[path] = handle.readlines()
        except OSError:
            _FILE_CACHE[path] = None
    lines = _FILE_CACHE[path]
    if not lines or line > len(lines):
        return None
    return _short(lines[line - 1].strip())


def _frame_info(frame, level, want_locals):
    info = {"level": level}
    try:
        pc = frame.pc()
        info["pc"] = hex(pc)
        info["module"] = _objfile_for(pc)
    except Exception:
        pc = None
    try:
        info["function"] = frame.name()
    except Exception:
        info["function"] = None
    try:
        sal = frame.find_sal()
        if sal.symtab is not None:
            info["file"] = sal.symtab.filename
            info["fullname"] = sal.symtab.fullname()
            info["line"] = sal.line
            text = _line_text(info["fullname"], sal.line)
            if text is not None:
                info["line_text"] = text
    except Exception:
        pass
    args, local_vars = _symbols(frame, True, want_locals)
    info["args"] = args
    if want_locals:
        info["locals"] = local_vars
    return info


def _walk(thread, max_frames, want_locals):
    thread.switch()
    frames = []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return frames, False
    level = 0
    truncated = False
    while frame is not None:
        if level >= max_frames:
            truncated = True
            break
        frames.append(_frame_info(frame, level, want_locals))
        try:
            frame = frame.older()
        except gdb.error:
            break
        level += 1
    return frames, truncated


def _count_frames(thread, limit=200000):
    thread.switch()
    count = 0
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return 0
    while frame is not None and count < limit:
        count += 1
        try:
            frame = frame.older()
        except gdb.error:
            break
    return count


def _siginfo():
    out = {}
    try:
        si = gdb.parse_and_eval("$_siginfo")
        out["signo"] = int(si["si_signo"])
        out["code"] = int(si["si_code"])
        try:
            out["addr"] = hex(int(si["_sifields"]["_sigfault"]["si_addr"]))
        except Exception:
            pass
    except Exception as exc:
        out["error"] = _short(exc)
    return out


def _registers(frame):
    regs = {}
    for name in ("pc", "sp", "fp"):
        try:
            regs[name] = hex(int(frame.read_register(name)))
        except Exception:
            pass
    return regs


def _source(path, line, context):
    if not path or not line or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return None
    start = max(1, line - context)
    end = min(len(lines), line + context)
    return [
        {"line": n, "text": lines[n - 1].rstrip("\n"), "current": n == line}
        for n in range(start, end + 1)
    ]


def _disassemble(frame, count):
    try:
        arch = frame.architecture()
        pc = frame.pc()
        return [
            {"addr": hex(ins["addr"]), "asm": ins["asm"], "current": ins["addr"] == pc}
            for ins in arch.disassemble(pc, count=count)
        ]
    except Exception as exc:
        return [{"error": _short(exc)}]


def main():
    opts = _opts()
    max_frames = int(opts.get("max_frames", 64))
    want_locals = bool(opts.get("include_locals", True))
    context = int(opts.get("source_context", 5))
    disasm_count = int(opts.get("disasm_count", 8))

    result = {"ok": True}
    inferior = gdb.selected_inferior()
    try:
        crashing = gdb.selected_thread()
    except Exception:
        crashing = None
    if crashing is None:
        result = {"ok": False, "error": "No thread found. Is this a valid core for this executable?"}
        print(BEGIN)
        print(json.dumps(result))
        print(END)
        return

    result["executable"] = gdb.current_progspace().filename
    result["signal"] = _siginfo()
    try:
        result["arch"] = gdb.newest_frame().architecture().name()
    except Exception:
        result["arch"] = None

    threads = sorted(inferior.threads(), key=lambda t: t.num)
    result["thread_count"] = len(threads)
    result["crashing_thread"] = crashing.num

    focus_num = opts.get("focus_thread") or crashing.num
    focus = next((t for t in threads if t.num == int(focus_num)), crashing)

    walk = threads if opts.get("all_threads") else [focus]
    result["threads"] = []
    for thread in walk:
        frames, truncated = _walk(thread, max_frames, want_locals)
        entry = {
            "num": thread.num,
            "lwp": thread.ptid[1],
            "name": thread.name,
            "frames": frames,
            "truncated": truncated,
        }
        if truncated:
            entry["total_frames"] = _count_frames(thread)
        result["threads"].append(entry)

    focus.switch()
    try:
        frame = gdb.newest_frame()
        result["registers"] = _registers(frame)
        level = opts.get("focus_frame")
        if level is not None:
            for _ in range(int(level)):
                older = frame.older()
                if older is None:
                    break
                frame = older
            info = _frame_info(frame, int(level), True)
            info["disassembly"] = _disassemble(frame, disasm_count)
            info["source"] = _source(info.get("fullname"), info.get("line"), context)
            info["registers"] = _registers(frame)
            result["focus_frame"] = info
    except Exception as exc:
        result["focus_error"] = _short(exc)

    print(BEGIN)
    print(json.dumps(result))
    print(END)


main()
