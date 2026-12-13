"""Command-line triage without an MCP client: crashdump-triage DUMP [EXE]."""

from __future__ import annotations

import argparse
import json
import sys

from . import cdb_runner
from .dumpformat import detect_format
from .gdb_runner import GdbError, collect
from .triage import classify, report, signature


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Triage a Linux core dump (GDB) or a Windows minidump (cdb).")
    parser.add_argument("core", help="core file or .dmp minidump")
    parser.add_argument("executable", nargs="?", help="the crashing program (required for Linux cores)")
    parser.add_argument("--symbol-path", help="Windows: cdb symbol path with your .pdb folders")
    parser.add_argument("--all-threads", action="store_true")
    parser.add_argument("--max-frames", type=int, default=64)
    parser.add_argument("--json", action="store_true", help="print JSON instead of a report")
    args = parser.parse_args(argv)
    try:
        if detect_format(args.core) == "minidump":
            data = cdb_runner.collect(args.core, args.executable, max_frames=args.max_frames,
                                      all_threads=args.all_threads, symbol_path=args.symbol_path)
        else:
            if not args.executable:
                parser.error("the executable is required for Linux core files")
            data = collect(args.core, args.executable, max_frames=args.max_frames,
                           all_threads=args.all_threads, include_locals=False)
    except GdbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not data.get("ok"):
        print(f"error: {data.get('error')}", file=sys.stderr)
        return 2
    result = classify(data)
    sig = signature(data)
    if args.json:
        print(json.dumps({"signature": sig, **result}, indent=2))
    else:
        print(report(data, result, sig))
    return 0


if __name__ == "__main__":
    sys.exit(main())
