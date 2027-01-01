"""Fixed, isolated Python launch settings for the deny-only prototype.

This removes environment and search-path influence. It does not make a
same-account writable checkout an integrity-protected installation.
"""

import ctypes
from ctypes import wintypes
from pathlib import Path
import sys

ROOT = str(Path(__file__).resolve().parents[2])
MODULES = frozenset({"authority", "broker", "child", "attacker"})


def python_command(module, *arguments):
    if module not in MODULES:
        raise ValueError("untrusted Python module")
    code = ("import sys;sys.path.insert(0," + repr(ROOT) + ");"
            "from safety.authority_proto." + module +
            " import main;raise SystemExit(main())")
    return [sys._base_executable, "-I", "-S", "-B", "-c", code,
            *map(str, arguments)]


def clean_environment():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel.GetWindowsDirectoryW.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(32768)
    length = kernel.GetWindowsDirectoryW(buffer, len(buffer))
    if not length or length >= len(buffer):
        raise ctypes.WinError(ctypes.get_last_error())
    windows = buffer.value
    return {"SystemRoot": windows, "WINDIR": windows,
            "PATH": windows + "\\System32"}
