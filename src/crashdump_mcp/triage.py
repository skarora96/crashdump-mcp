"""Turns raw GDB crash facts into a classified, explainable triage result."""

from __future__ import annotations

import hashlib
import re

SIGNALS = {
    4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE",
    9: "SIGKILL", 11: "SIGSEGV", 13: "SIGPIPE", 15: "SIGTERM", 31: "SIGSYS",
}
SEGV_CODES = {1: "SEGV_MAPERR (address not mapped)", 2: "SEGV_ACCERR (no permission for that address)"}
FPE_CODES = {1: "FPE_INTDIV (integer divide by zero)", 2: "FPE_INTOVF (integer overflow)",
             3: "FPE_FLTDIV (float divide by zero)"}

_SYSTEM_MODULE = re.compile(
    r"(/|^)(libc|libstdc\+\+|libgcc_s|libpthread|ld-linux[^/]*|libm|libdl|librt|libasan|libubsan|libtsan|"
    r"linux-vdso|libc\+\+|libc\+\+abi|libunwind)[.-]"
)
_SYSTEM_FUNC = re.compile(
    r"^(__GI_|__libc_|__pthread_kill|pthread_kill|raise|abort|__assert|__cxa_|__gxx_|"
    r"std::terminate|__gnu_cxx::__verbose_terminate|_Unwind_|malloc_printerr|__malloc|_int_free|_int_malloc|"
    r"__stack_chk_fail|__fortify_fail|__chk_fail|__sanitizer|__asan|__ubsan|__tsan|_start$|__libc_start)"
)


def signal_name(signo: int | None) -> str:
    if signo is None:
        return "unknown"
    return SIGNALS.get(signo, f"signal {signo}")


def is_system_frame(frame: dict) -> bool:
    module = frame.get("module") or ""
    func = frame.get("function") or ""
    if _SYSTEM_MODULE.search(module):
        return True
    if func and _SYSTEM_FUNC.match(func):
        return True
    return False


def first_user_frame(frames: list[dict]) -> dict | None:
    for frame in frames:
        if not is_system_frame(frame) and frame.get("function"):
            return frame
    return None


def _funcs(frames: list[dict]) -> list[str]:
    return [f.get("function") or "??" for f in frames]


def _arg(frame: dict, name: str) -> str | None:
    for a in frame.get("args", []):
        if a.get("name") == name:
            return a.get("value")
    return None


def _quoted(value: str | None) -> str | None:
    if not value:
        return None
    m = re.search(r'"((?:[^"\\]|\\.)*)"', value)
    if not m:
        return None
    return re.sub(r'\\(["\\])', r'\1', m.group(1))


def _find(frames: list[dict], pattern: str) -> dict | None:
    rx = re.compile(pattern)
    for f in frames:
        if f.get("function") and rx.search(f["function"]):
            return f
    return None


def _recursion(frames: list[dict]) -> tuple[str, int] | None:
    counts: dict[str, int] = {}
    for name in _funcs(frames):
        counts[name] = counts.get(name, 0) + 1
    if not counts:
        return None
    name, n = max(counts.items(), key=lambda kv: kv[1])
    return (name, n) if n >= 20 else None


def classify(data: dict) -> dict:
    """Return {category, title, confidence, evidence[], next_steps[]}."""
    if data.get("platform") == "windows":
        from .triage_windows import classify_windows
        return classify_windows(data)
    sig = data.get("signal", {})
    signo = sig.get("signo")
    code = sig.get("code")
    addr_text = sig.get("addr")
    addr = int(addr_text, 16) if addr_text else None
    thread = next((t for t in data.get("threads", []) if t["num"] == data.get("crashing_thread")),
                  (data.get("threads") or [{}])[0])
    frames = thread.get("frames", [])
    total_frames = thread.get("total_frames", len(frames))
    user = first_user_frame(frames)
    regs = data.get("registers", {})
    sp = int(regs["sp"], 16) if regs.get("sp") else None

    ev: list[str] = [f"Signal {signal_name(signo)}" + (f", code {code}" if code is not None else "")]
    steps: list[str] = []
    category, title, confidence = "unknown", "Crash with no recognised pattern", "low"

    if signo in (11, 7):
        if signo == 11 and code in SEGV_CODES:
            ev.append(SEGV_CODES[code])
        if addr_text:
            ev.append(f"Faulting address {addr_text}")
        rec = _recursion(frames)
        near_stack = addr is not None and sp is not None and abs(addr - sp) < 64 * 1024
        if total_frames > 2000 or (rec and (near_stack or total_frames >= 500)):
            category, title, confidence = "stack_overflow", "Stack overflow (likely runaway recursion)", "high"
            if rec:
                ev.append(f"{rec[0]} appears {rec[1]} times in the first {len(frames)} frames")
            ev.append(f"Crashing thread has about {total_frames} frames")
            steps += ["Find the recursion's exit condition in the repeated function.",
                      "Check thread stack size (ulimit -s, pthread_attr_setstacksize) if the depth is legitimate."]
        elif addr is not None and addr < 4096:
            category, title, confidence = "null_pointer_dereference", "Null pointer dereference", "high"
            if addr:
                ev.append(f"Address is {addr} bytes past NULL, so likely a member at offset {addr} of a null object")
            steps += ["Inspect the arguments and locals of the first user frame for a null pointer.",
                      "Trace back where that pointer was set or freed."]
        elif signo == 11 and code == 2:
            category, title, confidence = "write_to_protected_memory", "Write to read-only or non-executable memory", "medium"
            steps += ["Check for writes to string literals or const data, or a call through a bad function pointer.",
                      "Run 'info proc mappings' to see which mapping the address falls in."]
        elif addr is not None and (addr >> 47) not in (0, 0x1FFFF) and data.get("arch", "").startswith("i386:x86-64"):
            category, title, confidence = "wild_pointer", "Wild or corrupted pointer (non-canonical address)", "medium"
            steps += ["Look for use-after-free, uninitialised pointers or memory overwritten by a buffer overflow.",
                      "Re-run under AddressSanitizer (-fsanitize=address) to catch the first bad write."]
        else:
            category, title, confidence = "invalid_memory_access", "Invalid memory access", "medium"
            steps += ["Check the pointer values in the first user frame against 'info proc mappings'.",
                      "Common causes: use-after-free, out-of-bounds index, dangling reference."]
        if user and not user.get("file"):
            steps.append("No line info in your frame: rebuild with -g to get file and line numbers.")

    elif signo == 6:
        assert_f = _find(frames, r"^__assert_fail|^__assert_fail_base|^__assert_rtn")
        heap_f = _find(frames, r"^malloc_printerr|^__libc_message|^_int_free|^__libc_free|^_int_malloc")
        stack_f = _find(frames, r"^__stack_chk_fail|^__fortify_fail|^__chk_fail")
        throw_f = _find(frames, r"^__cxa_throw|^__cxa_rethrow|^std::terminate|^__gnu_cxx::__verbose_terminate_handler|__cxxabiv1::__terminate")
        if assert_f:
            category, title, confidence = "assertion_failure", "Assertion failed", "high"
            text = _quoted(_arg(assert_f, "assertion"))
            if text:
                title = f"Assertion failed: {text}"
                ev.append(f"Assertion: {text}")
            func = _quoted(_arg(assert_f, "function"))
            if func:
                ev.append(f"In function: {func}")
            steps.append("Check why the asserted condition was false at the call site in the first user frame.")
        elif heap_f:
            category, title, confidence = "heap_corruption", "Heap corruption detected by glibc", "high"
            printerr = _find(frames, r"^malloc_printerr")
            msg = _quoted(_arg(printerr, "str")) if printerr else None
            if msg:
                title = f"Heap corruption: {msg}"
                ev.append(f"glibc message: {msg}")
            steps += ["Typical causes: double free, freeing a pointer not from malloc, or a buffer overrun into heap metadata.",
                      "The crash site is often not the bug. Re-run under AddressSanitizer or Valgrind to find the first bad write."]
        elif stack_f:
            category, title, confidence = "stack_buffer_overflow", "Stack buffer overflow detected (stack protector or fortify)", "high"
            steps.append("Check fixed-size local arrays in the first user frame for out-of-bounds writes (strcpy, sprintf, memcpy).")
        elif throw_f:
            category, title, confidence = "uncaught_exception", "Uncaught C++ exception (std::terminate)", "high"
            cxa = _find(frames, r"^__cxa_throw")
            tinfo = _arg(cxa, "tinfo") if cxa else None
            m = re.search(r"typeinfo for ([^>]+)>", tinfo or "")
            exc_type = m.group(1).strip() if m else None
            if not exc_type and cxa:
                # No libstdc++ debug info: read the type from the throw statement.
                idx = frames.index(cxa)
                site = next((f for f in frames[idx + 1:] if not is_system_frame(f)), None)
                t = re.search(r"\bthrow\s+([A-Za-z_][\w:]*)", (site or {}).get("line_text", ""))
                if t:
                    exc_type = t.group(1)
                    ev.append(f"Throw site: {site['line_text']}")
            if exc_type:
                title = f"Uncaught C++ exception: {exc_type}"
                ev.append(f"Exception type: {exc_type}")
            steps += ["Find the throw site in the first user frame and the missing catch above it.",
                      "Also check for exceptions escaping destructors or noexcept functions."]
        else:
            category, title, confidence = "abort", "Program called abort()", "medium"
            steps.append("Look at the first user frame for the reason abort() was called.")

    elif signo == 8:
        if code in FPE_CODES:
            ev.append(FPE_CODES[code])
        category, title, confidence = "arithmetic_error", "Arithmetic error (divide by zero or overflow)", "high"
        steps.append("Check divisors and the operands in the first user frame.")

    elif signo == 4:
        category, title, confidence = "illegal_instruction", "Illegal instruction", "medium"
        steps += ["Often __builtin_trap / __builtin_unreachable reached (undefined behaviour), or a CPU feature missing on this machine.",
                  "Disassemble at the crash pc to see the instruction."]

    elif signo == 5:
        category, title, confidence = "trap", "Trace/breakpoint trap", "medium"
        steps.append("Check for a debugger breakpoint, int3, or a sanitizer trap.")

    elif signo in (9, 15):
        category, title, confidence = "killed", f"Process was killed by {signal_name(signo)}", "medium"
        steps.append("Usually external: OOM killer, a supervisor timeout, or an operator. Check system logs.")

    if user:
        where = user.get("function")
        if user.get("file"):
            where += f" at {user['file']}:{user.get('line')}"
        ev.append(f"First frame in your code: #{user['level']} {where}")
    if data.get("thread_count", 1) > 1:
        ev.append(f"{data['thread_count']} threads; crash in thread {data.get('crashing_thread')}")
    if user:
        steps.append(f"Call inspect_frame with frame={user['level']} to see locals, source and disassembly.")
    return {"category": category, "title": title, "confidence": confidence,
            "evidence": ev, "next_steps": steps, "first_user_frame": user}


def signature(data: dict, depth: int = 5) -> str:
    """Stable crash signature for grouping dumps of the same bug."""
    thread = next((t for t in data.get("threads", []) if t["num"] == data.get("crashing_thread")), None)
    frames = thread["frames"] if thread else []
    if data.get("platform") == "windows":
        from .triage_windows import is_system_frame as win_system
        user = [f.get("function") or "??" for f in frames if not win_system(f)][:depth]
        code = (data.get("exception") or {}).get("code")
        head = f"win:{code:08X}" if code is not None else "win:none"
    else:
        user = [f.get("function") or "??" for f in frames if not is_system_frame(f)][:depth]
        head = signal_name(data.get("signal", {}).get("signo"))
    key = head + "|" + "|".join(user)
    return hashlib.sha1(key.encode()).hexdigest()[:12]


def format_frame(f: dict) -> str:
    if "pc" not in f:  # Windows (cdb) frame
        name = f"{f.get('module') or '?'}!{f.get('function') or '??'}" if f.get("function") else (f.get("module") or f.get("raw") or "??")
        text = f"#{f['level']:<3} {'(inline)' if f.get('inline') else f.get('sp', ''):>18}  {name}"
        if f.get("file"):
            text += f"  at {f['file']}:{f.get('line')}"
        return text
    text = f"#{f['level']:<3} {f.get('pc', '?'):>18}  {f.get('function') or '??'}"
    if f.get("args"):
        text += "(" + ", ".join(f"{a['name']}={a['value']}" for a in f["args"]) + ")"
    if f.get("file"):
        text += f"  at {f['file']}:{f.get('line')}"
    elif f.get("module"):
        text += f"  from {f['module']}"
    return text


def report(data: dict, result: dict, sig: str) -> str:
    lines = [f"# {result['title']}", "",
             f"- **Category:** {result['category']} (confidence: {result['confidence']})",
             f"- **Signature:** {sig}",
             f"- **Executable:** {data.get('executable')}",
             f"- **Architecture:** {data.get('arch')}",
             f"- **Platform:** {data.get('platform', 'linux')}", "",
             "## Evidence"]
    lines += [f"- {e}" for e in result["evidence"]]
    for t in data.get("threads", []):
        marker = " (crashing)" if t["num"] == data.get("crashing_thread") else ""
        lines += ["", f"## Backtrace, thread {t['num']}{marker}", "```"]
        lines += [format_frame(f) for f in t["frames"]]
        if t.get("truncated"):
            lines.append(f"... {t.get('total_frames', '?')} frames in total")
        lines.append("```")
    lines += ["", "## Suggested next steps"]
    lines += [f"{i}. {s}" for i, s in enumerate(result["next_steps"], 1)]
    return "\n".join(lines)
