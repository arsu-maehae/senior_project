"""The launcher ``python -m viewer`` (spec 09_viewer sections 4.1 and 5.2): VWT-60 and VWT-61. No log is read.

The tests that start a real server are marked slow. Each gets a temp folder of its own, so that a launcher under test
never sees, and never deletes, a session folder of the person who runs the tests.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from viewer import __main__ as launcher                                    # noqa: E402

KEY = "dGhlIHNhbXBsZSBub25jZQ=="


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- without a server

def test_vwt60_the_command_is_the_spec():
    got = " ".join(launcher.command(8501)[1:])
    spec = (vf.REPO / "docs/specs/09_viewer.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    block = spec.split("`python -m viewer [--port 8501]` starts", 1)[1].split("```")[1]
    want = " ".join(block.split()).replace("<src/viewer/app.py>", str(vf.APP)).replace("<port>", "8501")
    assert got == want and "--server.address 127.0.0.1" in got


@pytest.mark.parametrize("args", [["--address", "0.0.0.0"], ["--server.address", "0.0.0.0"], ["--host", "x"], ["x"],
                                  ["--port", "0"], ["--port", "65536"], ["--port", "x"]])
def test_vwt60_no_option_changes_the_address(args, capsys):
    with pytest.raises(SystemExit) as stop:
        launcher.main(args)
    assert stop.value.code == 2 and capsys.readouterr().out == ""


def test_the_launcher_does_not_import_streamlit():
    code = "import sys, viewer.__main__; sys.exit('streamlit' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_vwt61_leftovers(tmp_path, capsys):
    """A dead launcher's folder goes; a locked one and one without owner.lock stay and are named."""
    dead, live, unknown, other = (tmp_path / n for n in ("apviewer_a", "apviewer_b", "apviewer_c", "other_d"))
    for d in (dead, live, unknown, other):
        (d / "up_0123456789ab").mkdir(parents=True)
    (dead / launcher.LOCK_NAME).write_bytes(b"\0")
    held = launcher.make_lock(live)
    try:
        launcher.clear_leftovers(str(tmp_path))
    finally:
        held.close()
    out = capsys.readouterr().out.splitlines()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["apviewer_b", "apviewer_c", "other_d"]
    assert len(out) == 3 and [str(p) in line for p, line in zip((dead, live, unknown), out)] == [True] * 3
    assert out[0].startswith("Deleted") and not any(x.startswith("Deleted") for x in out[1:])


def test_a_port_in_use_is_told_before_anything_is_made(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(launcher.tempfile, "tempdir", str(tmp_path))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert launcher.main(["--port", str(port)]) == 2
    assert f"Port {port} is already in use" in capsys.readouterr().out and list(tmp_path.iterdir()) == []


def test_a_temp_folder_inside_the_repository_is_refused(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(launcher.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(launcher, "REPO", tmp_path)
    assert launcher.main(["--port", str(free_port())]) == 2
    assert "[F-REPO]" in capsys.readouterr().out and list(tmp_path.iterdir()) == []


def test_a_server_that_does_not_start_leaves_nothing(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(launcher.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(launcher, "command", lambda _port: [sys.executable, "-c", "raise SystemExit(7)"])
    monkeypatch.setattr(launcher, "stop_with_this_process", lambda: None)
    assert launcher.main(["--port", str(free_port())]) == 1
    assert "exit code 7" in capsys.readouterr().out and list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------- with a server

class Running:
    """A launcher in its own hidden console and its own temp folder; ``lines`` holds what it printed so far."""

    def __init__(self, temp: Path, port: int) -> None:
        self.temp, self.port, self.lines = temp, port, []
        env = {**vf.child_env(), **{k: str(temp) for k in ("TEMP", "TMP", "TMPDIR")}, "PYTHONUNBUFFERED": "1"}
        self.process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("viewer_console.py")), sys.executable, "-m", "viewer",
             "--port", str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", env=env, cwd=str(temp.parent), creationflags=subprocess.CREATE_NO_WINDOW)
        for line in self.process.stdout:
            self.lines.append(line.rstrip())
            if line.startswith("Open http"):
                break

    def folders(self) -> list[Path]:
        return sorted(self.temp.glob("apviewer_*"))

    def ctrl_c(self) -> int:
        rest, _ = self.process.communicate("stop\n", timeout=90)
        self.lines += rest.splitlines()
        return self.process.returncode


@pytest.fixture()
def start(tmp_path):
    made = []

    def make(port: int | None = None) -> Running:
        (tmp_path / "temp").mkdir(exist_ok=True)
        made.append(Running(tmp_path / "temp", port or free_port()))
        return made[-1]
    yield make
    for r in made:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(r.process.pid)], capture_output=True)
        r.process.stdout.close()


def handshake(port: int, host: str, origin: str) -> int:
    """The HTTP status of a WebSocket request to the app: 101 = accepted."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall((f"GET /_stcore/stream HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nOrigin: {origin}\r\n\r\n").encode())
        return int(re.match(rb"HTTP/1\.1 (\d{3})", s.recv(200))[1])


def listeners(port: int) -> set[str]:
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True).stdout
    out += subprocess.run(["netstat", "-ano", "-p", "TCPv6"], capture_output=True, text=True).stdout
    return {x.split()[1].rsplit(":", 1)[0] for x in out.splitlines() if "LISTENING" in x and x.split()[1].endswith(
        f":{port}")}


def pids(port: int) -> set[str]:
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True).stdout
    return {x.split()[-1] for x in out.splitlines() if "LISTENING" in x and x.split()[1].endswith(f":{port}")}


@pytest.mark.slow
def test_vwt60_vwt61_a_normal_run(start):
    r = start()
    assert listeners(r.port) == {"127.0.0.1"}
    ours, foreign = f"127.0.0.1:{r.port}", f"evil.example:{r.port}"
    assert handshake(r.port, ours, f"http://{ours}") == 101
    assert handshake(r.port, foreign, f"http://{foreign}") == 403
    assert handshake(r.port, f"localhost:{r.port}", f"http://localhost:{r.port}") == 403
    folders = r.folders()
    assert len(folders) == 1 and [p.name for p in folders[0].iterdir()] == [launcher.LOCK_NAME]
    assert f"Open http://127.0.0.1:{r.port}" in r.lines[-1]
    assert r.ctrl_c() == 0 and r.folders() == [] and listeners(r.port) == set()
    assert "deleted" in r.lines[-1] and not any("Traceback" in x for x in r.lines)


@pytest.mark.slow
def test_vwt61_hard_kill_then_the_next_start_cleans_up_and_a_running_one_is_kept(start):
    first = start()
    (old,) = first.folders()
    server = pids(first.port)
    launcher_pid = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"(Get-CimInstance Win32_Process -Filter 'ProcessId={min(server)}')"
         ".ParentProcessId"], capture_output=True, text=True).stdout.strip()
    # The server's parent is the venv's python.exe, whose parent is the launcher; kill only the launcher.
    launcher_pid = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"$p = Get-CimInstance Win32_Process -Filter 'ProcessId={launcher_pid}'"
         "; if ($p.CommandLine -match 'streamlit') { $p.ParentProcessId } else { $p.ProcessId }"],
        capture_output=True, text=True).stdout.strip()
    subprocess.run(["taskkill", "/F", "/PID", launcher_pid], capture_output=True, check=True)       # no /T
    end = time.monotonic() + 20
    while listeners(first.port) and time.monotonic() < end:
        time.sleep(0.2)
    assert listeners(first.port) == set() and old.exists()                 # the server ended with its launcher
    second = start(first.port)
    (kept,) = second.folders()
    assert not old.exists() and any(x.startswith("Deleted") and str(old) in x for x in second.lines)
    third = start()
    assert kept in third.folders() and any(str(kept) in x and "in use" in x for x in third.lines)
    assert third.ctrl_c() == 0 and second.folders() == [kept] and second.ctrl_c() == 0 and second.folders() == []


@pytest.mark.slow
def test_vwt61_a_running_worker_ends_with_the_launcher(start, tmp_path):
    """A process below the server (as the worker is) ends at Ctrl-C and its open files do not keep the folder."""
    code = ("import ctypes, os, subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import os, time; "
            "f = open(os.path.join(os.environ[\"APVIEWER_SESSION\"], \"held\"), \"w\"); time.sleep(120)']); "
            "time.sleep(120)")
    run = ("import sys, viewer.__main__ as m; "
           f"m.command = lambda port: [sys.executable, '-c', {code!r}]; m.wait_ready = lambda *a: True; "
           "sys.exit(m.main(['--port', sys.argv[1]]))")
    temp = tmp_path / "temp2"
    temp.mkdir()
    env = {**vf.child_env(), **{k: str(temp) for k in ("TEMP", "TMP", "TMPDIR")}, "PYTHONUNBUFFERED": "1"}
    p = subprocess.Popen([sys.executable, str(Path(__file__).with_name("viewer_console.py")), sys.executable, "-c", run,
                          str(free_port())], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, encoding="utf-8", env=env, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        end = time.monotonic() + 30
        while not list(temp.glob("apviewer_*/held")) and time.monotonic() < end:
            time.sleep(0.1)
        assert len(list(temp.glob("apviewer_*/held"))) == 1
        p.communicate("stop\n", timeout=60)
        assert p.returncode == 0 and list(temp.iterdir()) == []
    finally:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
    assert os.environ.get("APVIEWER_SESSION") is None
