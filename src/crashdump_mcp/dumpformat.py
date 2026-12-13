"""Detects whether a dump is a Windows minidump or a Linux ELF core."""

from __future__ import annotations


def detect_format(path: str) -> str:
    """Return "minidump", "elf" or "unknown" from the file's magic bytes."""
    try:
        with open(path, "rb") as handle:
            magic = handle.read(4)
    except OSError:
        return "unknown"
    if magic == b"MDMP":
        return "minidump"
    if magic == b"\x7fELF":
        return "elf"
    return "unknown"
