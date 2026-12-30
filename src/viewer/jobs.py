"""The worker process as the page sees it: start, watch, stop, delete (spec 09_viewer sections 3.2, 4.1). No Streamlit.

One ``Jobs`` lives in the server process, not in a browser session, so a reload or a second tab finds the same worker
(VW-17: one at a time). ``status.json`` says how far the worker is. This module adds what the file cannot say: that the
process ended without a final state, ran too long, or gave one of the two exit codes that leave no file (VW-07).
"""
from __future__ import annotations

import errno
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from run_trial.execute import child_env, kill_tree

from . import engine, params
from .messages import EXIT_CLEAN, EXIT_REPO, Stop

__all__ = ["Jobs", "newest_upload"]

WORKER: tuple[str, ...] = (sys.executable, "-m", "viewer.worker")
END_WAIT_S = 30                                # a worker that wrote its last state needs a moment to end


@dataclass(frozen=True)
class Job:
    ws: Path
    process: subprocess.Popen
    deadline: float                            # on time.monotonic()


def _uploads(session: Path) -> list[Path]:
    """The upload folders of a session, newest first."""
    found = []
    for p in session.iterdir():
        try:
            if engine.UPLOAD_ID.fullmatch(p.name) and p.is_dir() and not engine.repo_problem(p):
                found.append((p.stat().st_ctime_ns, p))    # on Windows this is the creation time
        except OSError:
            continue                                       # deleted in this moment
    return [p for _t, p in sorted(found, reverse=True)]


def newest_upload(session: Path) -> Path | None:
    return next(iter(_uploads(session)), None)


def is_result(status: dict[str, Any] | None) -> bool:
    return status is not None and (status["phase"], status["state"]) == ("run", "done")


class Jobs:
    """At most one worker. ``notice`` keeps the code of an upload whose folder is gone (F-CLEAN, F-REPO)."""

    def __init__(self, timeout_s: float = params.WORKER_TIMEOUT_S) -> None:
        self._lock = threading.RLock()         # every browser session is a thread of its own
        self._job: Job | None = None
        self._timeout_s = timeout_s
        self.notice: str | None = None

    # ------------------------------------------------------------ start

    def busy(self) -> bool:
        with self._lock:
            self._settle()
            return self._job is not None

    def upload(self, session: Path, data: bytes | memoryview,
               max_bytes: int = params.MAX_ZIP_MB * params.MB) -> Path:
        """Store a zip in a new workspace and start ``prepare``. Older uploads without a result are deleted: nothing
        shows them any more, and they can hold the decoded logs."""
        with self._lock:
            if self.busy():
                raise Stop("U-BUSY")
            if len(data) > max_bytes:
                raise Stop("U-ZIP-SIZE", {"limit": max_bytes // params.MB})
            self.notice = None
            for old in _uploads(session):
                if not is_result(engine.read_status(old)):
                    engine.discard(old)
            ws = engine.new_workspace(session)
            try:
                (ws / "upload.zip").write_bytes(data)
            except OSError as exc:
                engine.discard(ws)
                raise Stop("F-DISK" if exc.errno == errno.ENOSPC else "F-UNEXPECTED") from exc
            self._start(ws, "prepare", engine.new_status(ws.name, "prepare"))
            return ws

    def run(self, ws: Path, start: str | None = None, end: str | None = None) -> None:
        """Start ``run`` for an upload whose pre-check is done; both times None = the whole range."""
        with self._lock:
            if self.busy():
                raise Stop("U-BUSY")
            status = engine.read_status(ws)
            if status is None or (status["phase"], status["state"]) != ("prepare", "done"):
                return                                     # a second click, or the upload was deleted
            self._start(ws, "run", status, *(() if start is None else ("--start", start, "--end", end)))

    def _start(self, ws: Path, phase: str, status: dict[str, Any], *extra: str) -> None:
        """WHY the status is written first: the worker needs a second to import, and the page must not wait for it."""
        engine.write_status(ws, {**status, "phase": phase, "state": "running"})
        try:
            process = subprocess.Popen([*WORKER, phase, "--workspace", str(ws), "--id", ws.name, *extra],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       env=child_env(os.environ), cwd=str(engine.REPO))
        except OSError:
            self._close(ws, "F-UNEXPECTED")
            return
        self._job = Job(ws, process, time.monotonic() + self._timeout_s)

    # ------------------------------------------------------------ watch

    def status(self, ws: Path) -> dict[str, Any] | None:
        """The upload's status, with a worker that is gone already closed; None when the upload is gone."""
        with self._lock:
            self._settle()
            status = engine.read_status(ws)
            if (status is None or status["state"] == "running") and (self._job is None or self._job.ws != ws):
                if ws.is_dir():
                    self._close(ws, "F-UNEXPECTED")
                status = engine.read_status(ws)
            return status

    def _settle(self) -> None:
        """Take note of a worker that ended, ended its phase, or ran out of time."""
        job = self._job
        if job is None:
            return
        code = None
        if job.process.poll() is None:
            status = engine.read_status(job.ws)
            if status is not None and status["state"] == "running":
                if time.monotonic() < job.deadline:
                    return
                code = "F-TIMEOUT"
            else:
                try:
                    job.process.wait(END_WAIT_S)
                except subprocess.TimeoutExpired:
                    pass
            kill_tree(job.process)
        self._job = None
        self._close(job.ws, code or {EXIT_CLEAN: "F-CLEAN", EXIT_REPO: "F-REPO"}.get(job.process.returncode,
                                                                                    "F-UNEXPECTED"))

    def _close(self, ws: Path, code: str) -> None:
        """VW-07, the page's part, after the process is gone. A final state the worker wrote itself stays."""
        if code in ("F-CLEAN", "F-REPO"):
            engine.discard(ws)
            self.notice = code
            return
        status = engine.read_status(ws)
        if status is None:
            engine.discard(ws)
            self.notice = "F-CLEAN"
        elif status["state"] == "running" and engine.close_stopped(ws, ws.name, code) == "F-CLEAN":
            self.notice = "F-CLEAN"

    # ------------------------------------------------------------ stop and delete

    def stop(self) -> None:
        """Stop the running worker, if any."""
        with self._lock:
            if self._job is not None:
                kill_tree(self._job.process)
                self._job = None

    def delete(self, ws: Path) -> bool:
        """**Delete this upload**: stop its worker and delete its folder; False when something is left."""
        with self._lock:
            if self._job is not None and self._job.ws == ws:
                self.stop()
            engine.discard(ws)
            gone = not ws.exists()
            self.notice = None if gone else "F-CLEAN"
            return gone
