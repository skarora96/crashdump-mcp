"""Classifies Windows crashes from cdb data (exception record, stack, !analyze)."""

from __future__ import annotations

import re

WIN_SYSTEM_MODULES = {
    "ntdll", "kernelbase", "kernel32", "ucrtbase", "ucrtbased", "vcruntime140", "vcruntime140d",
    "vcruntime140_1", "vcruntime140_1d", "msvcp140", "msvcp140d", "msvcrt", "win32u", "user32",
    "combase", "rpcrt4", "sechost", "gdi32", "gdi32full", "wow64", "wow64cpu", "wow64win",
}
_WIN_CRT_FUNC = re.compile(
    r"^(abort|_invoke_watson|_invalid_parameter|__scrt_|_CxxThrowException|__CxxFrameHandler|"
    r"common_assert|_?w?assert(?=$|<)|get_wpgmptr|_free_base|_free_dbg|free|_free_dbg_nolock|__report_gsfailure|"
    r"__GSHandlerCheck|_RTC_|invoke_main|mainCRTStartup|wmainCRTStartup|WinMainCRTStartup|__tmainCRTStartup|"
    r"std::terminate|terminate|_CallSettingFrame|RtlUserThreadStart|BaseThreadInitThunk|"
    r"_call_reportfault|raise|_aligned_free|operator delete|std::_Xout_of_range|std::_Xlength_error|"
    r"std::_Throw_)"
)

AV_KIND = {0: "read", 1: "write", 8: "execute"}
FAST_FAIL = {
    2: "FAST_FAIL_STACK_COOKIE_CHECK_FAILURE (stack buffer overrun: /GS cookie was overwritten)",
    3: "FAST_FAIL_CORRUPT_LIST_ENTRY (linked list or heap metadata corruption)",
    4: "FAST_FAIL_INCORRECT_STACK",
    5: "FAST_FAIL_INVALID_ARG (a CRT function got an invalid parameter)",
    6: "FAST_FAIL_GS_COOKIE_INIT",
    7: "FAST_FAIL_FATAL_APP_EXIT (abort(), a failed assert, or std::terminate)",
    10: "FAST_FAIL_GUARD_ICALL_CHECK_FAILURE (Control Flow Guard: bad indirect call target)",
    13: "FAST_FAIL_INVALID_BUFFER_ACCESS",
    23: "FAST_FAIL_INVALID_FILE_OPERATION",
    50: "FAST_FAIL_RANGE_CHECK_FAILURE",
}


def is_system_frame(frame: dict) -> bool:
    module = (frame.get("module") or "").lower()
    if module.endswith((".dll", ".exe")):
        module = module.rsplit(".", 1)[0]
    if module in WIN_SYSTEM_MODULES:
        return True
    func = frame.get("function") or ""
    return bool(func and _WIN_CRT_FUNC.match(func))


def first_user_frame(frames: list[dict]) -> dict | None:
    for frame in frames:
        if not is_system_frame(frame) and frame.get("function"):
            return frame
    return None


def _find(frames: list[dict], pattern: str) -> dict | None:
    rx = re.compile(pattern)
    return next((f for f in frames if f.get("function") and rx.search(f["function"])), None)


def _recursion(frames: list[dict]) -> tuple[str, int] | None:
    counts: dict[str, int] = {}
    for f in frames:
        name = f.get("function") or "??"
        counts[name] = counts.get(name, 0) + 1
    if not counts:
        return None
    name, n = max(counts.items(), key=lambda kv: kv[1])
    return (name, n) if n >= 20 else None


def _after(frames: list[dict], frame: dict) -> dict | None:
    idx = frames.index(frame)
    return next((f for f in frames[idx + 1:] if not is_system_frame(f) and f.get("function")), None)


def _crash_thread(data: dict) -> dict:
    threads = data.get("threads") or [{}]
    return next((t for t in threads if t.get("num") == data.get("crashing_thread")), threads[0])


def exception_code(data: dict) -> int | None:
    return (data.get("exception") or {}).get("code")


def classify_windows(data: dict) -> dict:
    exc = data.get("exception") or {}
    code = exc.get("code")
    params = exc.get("params") or []
    thread = _crash_thread(data)
    frames = thread.get("frames", [])
    user = first_user_frame(frames)
    analyze = data.get("analyze") or {}

    ev: list[str] = []
    if code is not None:
        ev.append(f"Exception {exc.get('code_hex', hex(code))}: {exc.get('name', 'unknown')}")
    else:
        ev.append("No exception record in the dump (it may be a hang dump or a manual snapshot)")
    steps: list[str] = []
    category, title, confidence = "unknown", "Crash with no recognised pattern", "low"

    if code == 0xC0000005:
        kind = exc.get("access") or AV_KIND.get(params[0] if params else -1, "unknown")
        addr_text = exc.get("access_address") or (hex(params[1]) if len(params) > 1 else None)
        addr = int(addr_text, 16) if addr_text else None
        if addr_text:
            verb = {"read": "read from", "write": "write to", "execute": "execute code at"}.get(kind, "access")
            ev.append(f"Attempted to {verb} address {addr_text}")
        rec = _recursion(frames)
        if rec and len(frames) >= 200:
            category, title, confidence = "stack_overflow", "Stack overflow (likely runaway recursion)", "medium"
            ev.append(f"{rec[0]} appears {rec[1]} times")
        elif addr is not None and addr < 0x10000:
            category, title, confidence = "null_pointer_dereference", "Null pointer dereference", "high"
            if addr:
                ev.append(f"Address is {addr} bytes past NULL, so likely a member at offset {addr} of a null object")
            steps += ["Inspect the arguments and locals of the first user frame for a null pointer.",
                      "Trace back where that pointer was set or freed."]
        elif kind == "execute":
            category, title, confidence = "bad_call_target", "Jump or call to non-executable memory", "medium"
            steps += ["Look for a corrupted function pointer or vtable, or a call through a freed object.",
                      "A smashed return address from a stack buffer overrun also lands here."]
        elif addr is not None and addr >= 0x0000800000000000 and addr < 0xFFFF800000000000:
            category, title, confidence = "wild_pointer", "Wild or corrupted pointer (non-canonical address)", "medium"
            steps += ["Look for use-after-free, uninitialised pointers or memory overwritten by a buffer overflow.",
                      "Re-run with AddressSanitizer (/fsanitize=address) or PageHeap (gflags /p /enable app.exe /full)."]
        elif kind == "write":
            category, title, confidence = "access_violation_write", "Access violation writing memory", "medium"
            steps += ["Check the pointer being written in the first user frame. Common causes: freed or uninitialised pointers, writes to const data.",
                      "Enable PageHeap (gflags /p /enable app.exe /full) to catch the first bad write."]
        else:
            category, title, confidence = "invalid_memory_access", "Invalid memory access", "medium"
            steps += ["Check pointer values in the first user frame with !address <addr>.",
                      "Common causes: use-after-free, out-of-bounds index, dangling reference."]

    elif code == 0xC00000FD:
        category, title, confidence = "stack_overflow", "Stack overflow (likely runaway recursion)", "high"
        rec = _recursion(frames)
        if rec:
            ev.append(f"{rec[0]} appears {rec[1]} times in the first {len(frames)} frames")
        steps += ["Find the recursion's exit condition in the repeated function.",
                  "If the depth is legitimate, raise the stack size (/STACK linker option or the CreateThread stack size)."]

    elif code in (0xC0000374, 0xC0000008):
        category, title, confidence = "heap_corruption", "Heap corruption detected by the Windows heap", "high"
        steps += ["Typical causes: double free, freeing memory from another heap or CRT, or a buffer overrun into heap metadata.",
                  "The crash site is often not the bug. Enable PageHeap (gflags /p /enable app.exe /full) or ASan to find the first bad write."]

    elif code in (0xC0000409, 0xC0000602):
        sub = exc.get("subcode", params[0] if params else None)
        if sub is not None:
            ev.append(f"Fail-fast code {sub}: {FAST_FAIL.get(sub, 'unknown')}")
        assert_f = _find(frames, r"^(common_assert|_?wassert|_?assert)(<|$)")
        throw_f = _find(frames, r"^(_CxxThrowException|std::terminate|terminate)")
        if sub == 2:
            category, title, confidence = "stack_buffer_overflow", "Stack buffer overrun (/GS security cookie)", "high"
            steps.append("Check fixed-size local arrays in the first user frame for out-of-bounds writes (strcpy, sprintf, memcpy).")
        elif sub == 3:
            category, title, confidence = "heap_corruption", "Heap or list corruption (fail-fast)", "high"
            steps.append("Enable PageHeap (gflags /p /enable app.exe /full) or ASan to find the first bad write.")
        elif sub == 10:
            category, title, confidence = "bad_call_target", "Control Flow Guard stopped a bad indirect call", "high"
            steps.append("Look for a corrupted function pointer or vtable, or a call through a freed object.")
        elif sub == 5:
            category, title, confidence = "invalid_parameter", "CRT invalid parameter", "high"
            steps.append("A CRT function (printf, strcpy_s, a file function, ...) got a bad argument. Check the call in the first user frame.")
        elif assert_f:
            return _assertion(frames, assert_f, ev, user, data)
        elif throw_f:
            return _uncaught(frames, throw_f, ev, user, data)
        elif sub == 7:
            category, title, confidence = "abort", "Program called abort() or std::terminate", "medium"
            steps.append("Look at the first user frame for the reason abort() was called.")
        else:
            category, title, confidence = "fail_fast", "Fail-fast exception", "medium"
            steps.append("Run !analyze -v through run_cdb for the fail-fast reason.")

    elif code == 0xE06D7363:
        throw_f = _find(frames, r"^_CxxThrowException") or (frames[0] if frames else {})
        return _uncaught(frames, throw_f, ev, user, data)

    elif code in (0xC0000420,):
        assert_f = _find(frames, r"^(common_assert|_?wassert|_?assert)(<|$)")
        return _assertion(frames, assert_f, ev, user, data)

    elif code in (0x40000015,):
        assert_f = _find(frames, r"^(common_assert|_?wassert|_?assert)(<|$)")
        if assert_f:
            return _assertion(frames, assert_f, ev, user, data)
        category, title, confidence = "abort", "Program called abort()", "medium"
        steps.append("Look at the first user frame for the reason abort() was called.")

    elif code in (0xC0000094, 0xC0000095, 0xC000008E, 0xC0000091, 0xC0000090):
        category, title, confidence = "arithmetic_error", "Arithmetic error (divide by zero or overflow)", "high"
        steps.append("Check divisors and the operands in the first user frame.")

    elif code in (0xC000001D, 0xC0000096):
        category, title, confidence = "illegal_instruction", "Illegal or privileged instruction", "medium"
        steps += ["Often __debugbreak/__fastfail misuse, a CPU feature missing on this machine, or a jump into data.",
                  "Disassemble at the crash address to see the instruction."]

    elif code == 0x80000003:
        category, title, confidence = "trap", "Breakpoint exception", "medium"
        steps.append("Check for __debugbreak(), DebugBreak(), or a dump taken by attaching a debugger.")

    elif code == 0xC0000017:
        category, title, confidence = "out_of_memory", "Out of memory", "medium"
        steps.append("Check memory use in the process and the size of the failed allocation.")

    return _finish(category, title, confidence, ev, steps, user, data)


def _assertion(frames, assert_f, ev, user, data) -> dict:
    title = "Assertion failed"
    site = _after(frames, assert_f) if assert_f else user
    text = None
    if site:
        m = re.search(r"\bassert\s*\((.*)\)\s*;", site.get("line_text", ""))
        if m:
            text = m.group(1).strip()
    if text:
        title = f"Assertion failed: {text}"
        ev.append(f"Assertion: {text}")
    steps = ["Check why the asserted condition was false at the call site in the first user frame."]
    return _finish("assertion_failure", title, "high", ev, steps, user, data)


def _uncaught(frames, throw_f, ev, user, data) -> dict:
    title = "Uncaught C++ exception"
    site = _after(frames, throw_f) if throw_f in frames else user
    exc_type = None
    t = re.search(r"\bthrow\s+([A-Za-z_][\w:]*)", (site or {}).get("line_text", ""))
    if t:
        exc_type = t.group(1)
        ev.append(f"Throw site: {site['line_text']}")
    if not exc_type:
        bucket = (data.get("analyze") or {}).get("exception_str") or ""
        if bucket:
            exc_type = bucket
    if exc_type:
        title = f"Uncaught C++ exception: {exc_type}"
        ev.append(f"Exception type: {exc_type}")
    steps = ["Find the throw site in the first user frame and the missing catch above it.",
             "Also check for exceptions escaping destructors or noexcept functions."]
    return _finish("uncaught_exception", title, "high", ev, steps, user, data)


def _finish(category, title, confidence, ev, steps, user, data) -> dict:
    analyze = data.get("analyze") or {}
    if analyze.get("failure_bucket_id"):
        ev.append(f"!analyze bucket: {analyze['failure_bucket_id']}")
    if user:
        where = f"{user.get('module')}!{user.get('function')}"
        if user.get("file"):
            where += f" at {user['file']}:{user.get('line')}"
        ev.append(f"First frame in your code: #{user['level']} {where}")
        if not user.get("file"):
            steps.append("No line info in your frame: pass symbol_path with the folder holding the .pdb, or build with /Zi.")
    elif data.get("threads"):
        steps.append("No frame in your code was found: check that symbol_path points at your .pdb files.")
    if (data.get("thread_count") or 1) > 1:
        ev.append(f"{data['thread_count']} threads; crash in thread {data.get('crashing_thread')}")
    if user:
        steps.append(f"Call inspect_frame with frame={user['level']} to see locals, source and disassembly.")
    return {"category": category, "title": title, "confidence": confidence,
            "evidence": ev, "next_steps": steps, "first_user_frame": user}
