"""Runs a command in this process's own console and, when told, presses Ctrl-C there (spec 09 VWT-61). Test helper only.

    python viewer_console.py <command ...>        (started with CREATE_NO_WINDOW, so the console is its own)

It passes on what the command prints. A line on stdin makes it send a real Ctrl-C to every process of the console, as
a key press does; it ignores that itself. It ends with the command's exit code.
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
import threading


def main() -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetConsoleCtrlHandler(None, False)            # a parent may have switched Ctrl-C off for its children
    child = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL)

    def press() -> None:
        if sys.stdin.readline():
            kernel32.SetConsoleCtrlHandler(None, True)
            kernel32.GenerateConsoleCtrlEvent(0, 0)

    threading.Thread(target=press, daemon=True).start()
    while True:
        try:
            return child.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            pass


if __name__ == "__main__":
    sys.exit(main())
