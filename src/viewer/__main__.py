"""The launcher (spec 09_viewer sections 4.1 and 5.2):  python -m viewer [--port 8501]

It deletes what dead launchers left behind, makes the session folder in the system temp folder, starts the Streamlit
server on 127.0.0.1 and nowhere else, and on Ctrl-C stops everything and deletes the folder (VW-03, VW-05, VW-06).
"""
from __future__ import annotations

import argparse
import ctypes
import http.client
import msvcrt
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from importlib.util import find_spec
from pathlib import Path
from typing import IO, Sequence

from run_trial.dryrun import delete_tree, leftover_dirs, make_scratch
from run_trial.execute import child_env, kill_tree
from run_trial.params import REPO

from . import params
from .messages import message

__all__ = ["main", "command", "clear_leftovers", "make_lock", "LOCK_NAME"]

ADDRESS = "127.0.0.1"
LOCK_NAME = "owner.lock"
START_TIMEOUT_S = 60


def command(port: int) -> list[str]:
    """The server's command line (section 5.2). The address is fixed here and no option changes it (VW-03)."""
    return [sys.executable, "-m", "streamlit", "run", str(Path(__file__).with_name("app.py")),
            "--server.address", ADDRESS, "--server.port", str(port), "--server.allowedHosts", ADDRESS,
            "--server.headless", "true", "--server.maxUploadSize", str(params.MAX_ZIP_MB),
            "--server.fileWatcherType", "none", "--browser.gatherUsageStats", "false",
            "--client.showErrorDetails", "none", "--client.toolbarMode", "minimal"]


# ---------------------------------------------------------------- owner.lock and leftovers

def take_lock(path: Path) -> IO[bytes] | None:
    """Open an existing lock file and lock its first byte; None when another process holds it. Windows gives the lock
    back when the holder ends, also after a hard kill."""
    fh = open(path, "r+b")
    try:
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        fh.close()
        return None
    return fh


def make_lock(session: Path) -> IO[bytes]:
    """VW-05: the lock that says this session folder is in use."""
    path = session / LOCK_NAME
    path.write_bytes(b"\0")
    fh = take_lock(path)
    if fh is None:
        raise RuntimeError("the new lock file is already locked")
    return fh


def clear_leftovers(temp_dir: str) -> None:
    """VW-06: delete the session folders of dead launchers; leave a locked one, and one without a lock, alone."""
    for folder in map(Path, leftover_dirs(temp_dir, params.SESSION_PREFIX)):
        path = folder / LOCK_NAME
        if not path.is_file():
            print(f"Left alone, no {LOCK_NAME} in it: {folder}. If no viewer uses it, delete it by hand.")
            continue
        try:
            fh = take_lock(path)
        except OSError:                                    # deleted or closed to us in this moment
            fh = None
        if fh is None:
            print(f"Left alone, in use by another viewer: {folder}")
            continue
        fh.close()                                         # Windows deletes no open file
        print(f"Not deleted: {folder}. Delete it by hand." if delete_tree(folder) else
              f"Deleted a leftover of an earlier run: {folder}")


# ---------------------------------------------------------------- the server process

def stop_with_this_process() -> None:
    """Put this process in a Windows job that ends all its processes when the launcher ends in any way.

    WHY: a hard kill runs no ``finally``. The server would go on, keep the port and use a folder that the next start
    deletes. The handle is never closed here on purpose: Windows closes it when the launcher is gone."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, args in (("CreateJobObjectW", (ctypes.c_void_p, ctypes.c_wchar_p)), ("GetCurrentProcess", ()),
                       ("AssignProcessToJobObject", (ctypes.c_void_p, ctypes.c_void_p)),
                       ("SetInformationJobObject", (ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32))):
        function = getattr(kernel32, name)
        function.argtypes = args
        function.restype = ctypes.c_int if name.startswith(("Assign", "Set")) else ctypes.c_void_p
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, 144 bytes on 64-bit Windows; LimitFlags is at byte 16.
    info = bytearray(144)
    struct.pack_into("<I", info, 16, 0x2000)               # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    job = kernel32.CreateJobObjectW(None, None)
    if not (job and kernel32.SetInformationJobObject(job, 9, bytes(info), len(info))
            and kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess())):
        print("Note: after a hard kill of this window, the server may have to be stopped by hand.")


def port_is_free(port: int) -> bool:
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind((ADDRESS, port))
        except OSError:
            return False
    return True


def wait_ready(port: int, server: subprocess.Popen) -> bool:
    """True when the server answers; False when it ended or did not answer in time."""
    end = time.monotonic() + START_TIMEOUT_S
    while server.poll() is None and time.monotonic() < end:
        connection = http.client.HTTPConnection(ADDRESS, port, timeout=2)
        try:
            connection.request("GET", "/_stcore/health")
            if connection.getresponse().status == 200:
                return True
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(0.2)
    return False


def _interrupt(_signal: int, _frame: object) -> None:
    raise KeyboardInterrupt


def serve(session: Path, port: int) -> int:
    """Run the server until it ends or Ctrl-C; the launcher's exit code.

    Its output is dropped: an error text there could quote a log (VW-14). It gets its own process group, so that Ctrl-C
    reaches only the launcher, which then stops the server and a running worker together."""
    server = subprocess.Popen(command(port), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                              env={**child_env(os.environ), "APVIEWER_SESSION": str(session)})
    try:
        if wait_ready(port, server):
            print(f"Open http://{ADDRESS}:{port} in a browser. Press Ctrl-C here to stop and delete the uploads.",
                  flush=True)
            while server.poll() is None:                   # not wait(): on Windows Ctrl-C does not interrupt it
                time.sleep(0.2)
        code = server.poll()
        print("The server did not answer in time." if code is None else f"The server ended with exit code {code}.")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for s in (signal.SIGINT, signal.SIGBREAK):         # a second Ctrl-C must not stop the clean-up
            signal.signal(s, signal.SIG_IGN)
        kill_tree(server)


def _port(text: str) -> int:
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError
    return port


def main(argv: Sequence[str] | None = None) -> int:
    """Exit codes: 0 stopped by the user, 1 the server ended or files are left, 2 not started."""
    ap = argparse.ArgumentParser(prog="viewer", description="Starts the viewer on this computer only.")
    ap.add_argument("--port", type=_port, default=8501, help="port on 127.0.0.1 (default 8501)")
    port = ap.parse_args(argv).port
    if find_spec("streamlit") is None:
        print('Streamlit is not installed. Run: pip install -e ".[viewer]"')
        return 2
    clear_leftovers(tempfile.gettempdir())
    if not port_is_free(port):
        print(f"Port {port} is already in use. Close the other viewer, or choose another port with --port.")
        return 2
    try:
        session = make_scratch(REPO, prefix=params.SESSION_PREFIX)
    except RuntimeError:
        print(message("F-REPO", {}))
        return 2
    lock = make_lock(session)
    signal.signal(signal.SIGBREAK, _interrupt)             # Ctrl-Break cleans up like Ctrl-C
    stop_with_this_process()
    try:
        code = serve(session, port)
    except KeyboardInterrupt:                              # pressed before the server was started
        code = 0
    finally:
        lock.close()
        left = delete_tree(session)
        print(f"Not deleted: {session}. Close programs that use it, then delete it by hand." if left else
              "Stopped. All uploads and results of this session are deleted.", flush=True)
    return 1 if left else code


if __name__ == "__main__":
    sys.exit(main())
