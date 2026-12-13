"""Builds the sample programs and lets them crash to produce real core files.

Needs gcc/g++, gdb and a kernel core_pattern that writes a plain file into the
working directory (the default "core" pattern). Tests are skipped otherwise.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import resource  # Unix only; the Linux core-dump tests need it
except ImportError:
    resource = None

import pytest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

SAMPLES = {
    "null_deref": ("null_deref.c", "gcc"),
    "assert_fail": ("assert_fail.c", "gcc"),
    "double_free": ("double_free.c", "gcc"),
    "stack_overflow": ("stack_overflow.c", "gcc"),
    "uncaught": ("uncaught.cpp", "g++"),
    "div_zero": ("div_zero.c", "gcc"),
    "threads": ("threads.cpp", "g++"),
}


def _core_pattern_ok() -> bool:
    try:
        pattern = Path("/proc/sys/kernel/core_pattern").read_text().strip()
    except OSError:
        return False
    return bool(pattern) and not pattern.startswith("|")


def _limits():
    resource.setrlimit(resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    resource.setrlimit(resource.RLIMIT_STACK, (8 * 1024 * 1024, resource.RLIM_INFINITY))


@pytest.fixture(scope="session")
def crashes(tmp_path_factory):
    if resource is None:
        pytest.skip("Linux core-dump tests run only on Linux")
    if not (shutil.which("gdb") and shutil.which("gcc") and shutil.which("g++")):
        pytest.skip("gdb, gcc and g++ are needed")
    if not _core_pattern_ok():
        pytest.skip("kernel core_pattern does not write core files to disk")
    base = tmp_path_factory.mktemp("crashes")
    out = {}
    for name, (src, compiler) in SAMPLES.items():
        work = base / name
        work.mkdir()
        exe = work / name
        flags = ["-g", "-O0", "-fno-omit-frame-pointer"]
        if compiler == "g++":
            flags.append("-pthread")
        subprocess.run([compiler, *flags, "-o", str(exe), str(ROOT / "samples" / src)], check=True)
        subprocess.run([str(exe)], cwd=work, preexec_fn=_limits,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        cores = sorted(work.glob("core*"), key=os.path.getmtime)
        if not cores:
            pytest.skip(f"no core produced for {name}")
        out[name] = (str(cores[-1]), str(exe))
    return out
