"""Builders for hand-written cdb output used by the Windows parser tests.

Everything here imitates cdb's text format from documentation and experience.
None of it was captured from a real cdb run, so a real-dump run on Windows
(tests/windows/make_dumps.ps1 plus test_windows_real.py) is still needed.
"""
from __future__ import annotations

HDR = " # Child-SP          RetAddr               Call Site"


def addr(n: int) -> str:
    h = f"{n:016x}"
    return f"{h[:8]}`{h[8:]}"


def frame(idx, module, func=None, off=0x10, file=None, line=None, inline=False, sp=0xA12F8FF6F0):
    site = f"{module}!{func}+0x{off:x}" if func else f"{module}+0x{off:x}"
    if file:
        site += f" [{file} @ {line}]"
    if inline:
        return f"{idx:02x} (Inline Function) --------`--------     {site} "
    return f"{idx:02x} {addr(sp + idx * 0x30)} {addr(0x7FF61A2B1000 + idx)}     {site} "


def stack(frames: list[str]) -> str:
    return "\n".join([HDR] + frames)


def exr(code: int, name: str, params: list[int], address=0x7FF61A2B1019, symbol="app!crash+0x19", extra=""):
    lines = [f"ExceptionAddress: {address:016x} ({symbol})",
             f"   ExceptionCode: {code:08x} ({name})",
             "  ExceptionFlags: 00000001",
             f"NumberParameters: {len(params)}"]
    lines += [f"   Parameter[{i}]: {p:016x}" for i, p in enumerate(params)]
    if extra:
        lines.append(extra)
    return "\n".join(lines)


REGS = """rax=0000000000000000 rbx=0000000000000000 rcx=0000000000000000
rdx=0000000000000000 rsi=0000000000000000 rdi=0000000000000000
rip=00007ff61a2b1019 rsp=000000a12f8ff6f0 rbp=0000000000000000
 r8=0000000000000000  r9=0000000000000000 r10=0000000000000000
iopl=0         nv up ei pl zr na po nc
cs=0033  ss=002b  ds=002b  es=002b  fs=0053  gs=002b             efl=00010246"""

LM = """start             end                 module name
00007ff6`1a2b0000 00007ff6`1a2d0000   app        C (private pdb symbols)  C:\\src\\app.pdb
00007ffe`8c3d0000 00007ffe`8c492000   KERNEL32   (pdb symbols)          c:\\symbols\\kernel32.pdb
00007ffe`8d630000 00007ffe`8d848000   ntdll      (pdb symbols)          c:\\symbols\\ntdll.pdb"""


def threads_list(n: int) -> str:
    lines = [".  0  Id: 1a2c.3f4 Suspend: 0 Teb: 000000a1`2f9f0000 Unfrozen"]
    for i in range(1, n):
        lines.append(f"   {i}  Id: 1a2c.{0x400 + i:x} Suspend: 0 Teb: 000000a1`2f9f{i:x}000 Unfrozen")
    return "\n".join(lines)


def scenario(exr_text: str, frames: list[str], last="Access violation - code c0000005 (first/second chance not available)",
             bucket="NULL_CLASS_PTR_WRITE_c0000005_app.exe!crash", nthreads=1, all_stacks=None,
             dv="", disasm=None) -> dict:
    return {
        ".lastevent": f"Last event: 1a2c.3f4: {last}\n  debugger time: Sat Dec 12 21:15:02.123 2026",
        ".exr": exr_text,
        ".ecxr": REGS,
        "~.": ".  0  Id: 1a2c.3f4 Suspend: 0 Teb: 000000a1`2f9f0000 Unfrozen\n      Start: app!mainCRTStartup (00007ff6`1a2b1340)",
        "~": threads_list(nthreads),
        "r": REGS,
        ".effmach": "Effective machine: x64 (AMD64)",
        "kn": stack(frames),
        "~*kn": all_stacks or "",
        "lm": LM,
        "!analyze": f"*** analysis ***\n\nFAILURE_BUCKET_ID:  {bucket}\n\nSYMBOL_NAME:  app!crash+19\n\nMODULE_NAME: app\n",
        "dv": dv,
        "u": disasm or "app!crash+0x19:\n00007ff6`1a2b1019 c7400807000000  mov     dword ptr [rax+8],7\n00007ff6`1a2b1020 4883c428        add     rsp,28h",
        ".frame": "00 000000a1`2f8ff6f0 00007ff6`1a2b1045     app!crash+0x19",
    }
