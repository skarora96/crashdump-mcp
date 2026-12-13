#!/usr/bin/env python3
"""Stand-in for cdb.exe used by the Linux test suite.

It answers each command in the -c list from a JSON scenario file named by the
FAKE_CDB_SCENARIO environment variable. The outputs in the scenarios are
hand-written to follow cdb's text format; they were NOT captured from a real
cdb run. The Windows integration test (test_windows_real.py) is the check
against the real debugger.
"""
import json
import os
import sys

argv = sys.argv[1:]
log = os.environ.get("FAKE_CDB_ARGV_LOG")
if log:
    with open(log, "w") as handle:
        json.dump(argv, handle)
with open(os.environ["FAKE_CDB_SCENARIO"]) as handle:
    scenario = json.load(handle)
print("Microsoft (R) Windows Debugger Version 10.0.26100.1 AMD64 (fake for tests)")
print("Loading Dump File [%s]" % argv[argv.index("-z") + 1])
commands = argv[argv.index("-c") + 1].split("; ")
for cmd in commands:
    if cmd == "q":
        print("quit:")
        break
    if cmd.startswith(".echo "):
        print(cmd[6:])
        continue
    key = cmd.split()[0]
    print(scenario.get(cmd, scenario.get(key, "")))
