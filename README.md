# crashdump-mcp

An MCP server that lets Claude (or any MCP client) triage crash dumps:
Linux core files through GDB, and Windows minidumps (`.dmp`) through cdb, the
console WinDbg. Point it at a dump, and it tells the agent what kind of crash
it is, where it happened in your code, the evidence, and what to look at next.
The dump type is detected from the file itself.

```
# Null pointer dereference

- Category: null_pointer_dereference (confidence: high)
- Signature: 2dd4decfcba4

## Evidence
- Signal SIGSEGV, code 1
- SEGV_MAPERR (address not mapped)
- Faulting address 0x8
- Address is 8 bytes past NULL, so likely a member at offset 8 of a null object
- First frame in your code: #0 read_balance at null_deref.c:3
```

## What it recognises

| Category | How it is detected |
| --- | --- |
| `null_pointer_dereference` | SIGSEGV/SIGBUS with a fault address below 4 KiB, with the member offset |
| `stack_overflow` | Deep or repeating stack, fault near the stack pointer |
| `write_to_protected_memory` | SIGSEGV with SEGV_ACCERR |
| `wild_pointer` | Non-canonical x86-64 fault address |
| `invalid_memory_access` | Any other SIGSEGV/SIGBUS |
| `assertion_failure` | `__assert_fail` on the stack, with the assertion text |
| `heap_corruption` | glibc `malloc_printerr`, with its message (double free, invalid pointer, ...) |
| `stack_buffer_overflow` | `__stack_chk_fail` / `__fortify_fail` |
| `uncaught_exception` | `std::terminate` from `__cxa_throw`, with the exception type |
| `arithmetic_error` | SIGFPE, with the FPE code |
| `illegal_instruction`, `trap`, `killed`, `abort` | SIGILL, SIGTRAP, SIGKILL/SIGTERM, other SIGABRT |

### Windows minidumps

| Category | How it is detected |
| --- | --- |
| `null_pointer_dereference` | Access violation (0xC0000005) below 0x10000, with read/write and the member offset |
| `access_violation_write`, `invalid_memory_access` | Other access violations |
| `wild_pointer` | Access violation at a non-canonical x64 address |
| `bad_call_target` | Execute access violation, or a Control Flow Guard fail-fast |
| `stack_overflow` | 0xC00000FD, with the repeating function |
| `heap_corruption` | 0xC0000374, or fail-fast 3 (corrupt list entry) |
| `stack_buffer_overflow` | /GS cookie failure (0xC0000409, fail-fast 2) |
| `assertion_failure` | CRT `_wassert` / `common_assert` on the stack, with the text from the source line |
| `uncaught_exception` | 0xE06D7363, or `terminate` above `_CxxThrowException`, with the thrown type from the source line |
| `invalid_parameter` | CRT invalid parameter fail-fast |
| `arithmetic_error`, `illegal_instruction`, `trap`, `out_of_memory`, `abort` | The matching exception codes |

`!analyze -v` also runs, and its failure bucket is added to the evidence.

Each result also has a **signature**: a short hash of the signal and the top
frames in your own code, so dumps of the same bug group together.

## Tools

| Tool | What it does |
| --- | --- |
| `analyze_core` | Classify the crash, list evidence, signature, backtrace and next steps, plus a Markdown report |
| `get_backtrace` | Structured frames (function, file, line, module, args, optional locals) for one thread or all |
| `inspect_frame` | Args, locals, source around the line, disassembly at the pc and registers for one frame |
| `run_gdb` | Linux: up to 20 read-only GDB commands (bt, print, x, info ..., disassemble, ptype, ...) |
| `run_cdb` | Windows: up to 20 read-only cdb commands (kn, ~*kn, .frame, dv, dt, dq, u, lm, !analyze, !heap, ...) |

On Windows, `executable_path` is optional; pass `symbol_path` with the folder(s)
holding your `.pdb` files.

There is also a `triage_crash` prompt that walks the agent through a full
root-cause analysis.

## Install

Needs Python 3.10+, plus `gdb` for Linux cores, or cdb for Windows minidumps.
cdb comes with "Debugging Tools for Windows" in the Windows SDK installer; the
server finds it on PATH or in the default Windows Kits folder.

```
pip install .
```

Add it to Claude Code:

```
claude mcp add crashdump -- crashdump-mcp
```

Or to any MCP client config:

```json
{
  "mcpServers": {
    "crashdump": {
      "command": "crashdump-mcp",
      "env": { "CRASHDUMP_MCP_ROOTS": "/var/crash:/home/me/dumps" }
    }
  }
}
```

Then ask: *"Triage /var/crash/core.1234 from ./build/server and tell me the root cause."*

Without an MCP client:

```
crashdump-triage core ./myprogram
crashdump-triage --all-threads --json core ./myprogram
crashdump-triage app.dmp --symbol-path "C:\build\out;srv*C:\symcache*https://msdl.microsoft.com/download/symbols"
```

## Settings

| Variable | Meaning |
| --- | --- |
| `CRASHDUMP_MCP_ROOTS` | Folders (separated by `:` on Linux, `;` on Windows) that dumps and binaries must be inside. Recommended. |
| `CRASHDUMP_MCP_GDB` | Path to the gdb binary, if not on PATH |
| `CRASHDUMP_MCP_CDB` | Path to cdb.exe, if not on PATH or in the Windows Kits folder |
| `CRASHDUMP_MCP_SYMPATH` | Default cdb symbol path when a call doesn't pass `symbol_path` |
| `CRASHDUMP_MCP_TIMEOUT` | Seconds before a debugger run is stopped (default 120) |

## Safety

- GDB runs with `-nx`, auto-load off and debuginfod off, so nothing shipped next
  to a core or binary is executed, and nothing is fetched from the network.
- Every call is stateless and read-only. `run_gdb` takes an allowlist of
  inspection commands and refuses `shell`, `python`, `pipe`, `$_shell`, `call`,
  `set`, `dump`, `source`, `run` and similar.
- cdb runs with `-noshell`, so its shell commands are disabled. `run_cdb` takes
  an allowlist of inspection commands and refuses command chaining (`;`),
  scripts (`$$<`, `.foreach`, `.if`), `.shell`, extension loading, `.create`,
  `.attach`, `.dump`, `.writemem`, logging, symbol and source path changes,
  `dx`, stepping and memory edits.
- Symbols are fetched from the network only if your `symbol_path` includes a
  `srv*` entry.
- Values are truncated, and output is capped, so one call can't flood the agent.

## Tips for good results

- Use the exact binary that crashed, built with `-g`. Stripped binaries still
  work but lose file and line numbers.
- For cores from another machine, pass `sysroot` or `solib_search_paths` to
  `analyze_core` so GDB finds the same shared libraries.
- Heap corruption and wild pointers are usually caused earlier than the crash.
  The server says so; confirm with AddressSanitizer or Valgrind.

## Tests

```
pip install .[test]
pytest
```

The tests build seven small programs (null dereference, assertion, double free,
stack overflow, uncaught exception, divide by zero, multithreaded crash), let
them crash to produce real core files, and check the triage. They need gcc,
g++ and a kernel `core_pattern` that writes core files to disk.

The Windows parsing and classification are tested on any OS with a fake cdb
that replays hand-written cdb output. To test against real dumps, on Windows
from an elevated Developer PowerShell:

```
.\tests\windows\make_dumps.ps1
$env:CRASHDUMP_MCP_WINDOWS_DUMPS = "$PWD\windows-dumps"
pytest tests\test_windows_real.py -v
```

The script builds eight samples with MSVC, turns on Windows Error Reporting
local dumps for those programs only, runs them, and puts the settings back.

## Roadmap

- Grouping many dumps by signature, with counts and first/last seen
- Hosted report pages and CI integration
- More patterns: deadlocks across threads, use-after-free hints, sanitizer reports

## License

crashdump-mcp is free software under the GNU Affero General Public License v3.0
(AGPL-3.0-only). See [LICENSE](LICENSE). If you change it and offer it to others,
including as a hosted service, you must share your changes under the same license.

A commercial license is available for companies that want to use or ship
crashdump-mcp without the AGPL's terms. Contact the author for details.

Copyright (C) 2026 Shri Krishna
