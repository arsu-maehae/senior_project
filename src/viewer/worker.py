"""The worker process of one upload (spec 09_viewer sections 3.2, 4.1, 4.2):

    python -m viewer.worker prepare --workspace <ws> --id <up_hex>
    python -m viewer.worker run --workspace <ws> --id <up_hex> [--start <utc> --end <utc>]

It runs the steps of one phase, writes ``viewer/status.json`` and one line per step to ``viewer.log``, and on any
refusal or failure deletes every file that can hold command text (VW-07). It prints only the id, the phase and the
state or code. This process, and no other, opens the stitcher's and the scorer's allowlist for the one upload id
(VW-04, decision 079).
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import time
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import TracebackType
from typing import Any, Sequence

import score.inputs
import stitch.inputs

from . import engine, params, zipcheck
from .messages import (EXIT_CLEAN, EXIT_FAILED, EXIT_OK, EXIT_REFUSED, EXIT_REPO, PREPARE, RUN, Stop, match_exception,
                       state_of)

__all__ = ["main", "allow_upload"]


def allow_upload(ws: Path, upload_id: str) -> None:
    """VW-04: let the unchanged stages accept this one upload, in this process only, after VW-08 has passed."""
    if engine.repo_problem(ws) or not engine.UPLOAD_ID.fullmatch(upload_id):
        raise Stop("F-REPO")
    stitch.inputs.ALLOWED_TRIALS = (upload_id,)
    score.inputs.ALLOWED_TRIALS = (upload_id,)


def _log(ws: Path, upload_id: str, step: str, state: str, seconds: float, code: str | None, where: str = "") -> None:
    """VW-15: one line with time, id, step, state, seconds and code; for an unexpected error its type and place."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{now} {upload_id} {step} {state} {seconds:.1f} {code or '-'} {where}".rstrip()
    with open(ws.parent / "viewer.log", "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")


def _where(exc: BaseException) -> str:
    """``<type> <module>:<line>`` of the raising frame, never the text."""
    tb: TracebackType | None = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    place = f"{tb.tb_frame.f_globals.get('__name__', '?')}:{tb.tb_lineno}" if tb else "?:0"
    return f"{type(exc).__name__} {place}"


def _run_step(ctx: engine.Context, step: str) -> tuple[Stop | None, str]:
    """Run one step with everything it prints caught and dropped; (None, "") or the stop and its place."""
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            if step == "R4":
                allow_upload(ctx.ws, ctx.upload_id)
            engine.STEP_FUNCS[step](ctx)
    except Stop as stop:
        return stop, ""
    except BaseException as exc:                    # also Ctrl-C and a parser panic: the files must still be deleted
        code = match_exception(step, exc)
        return Stop(code), _where(exc) if code == "F-UNEXPECTED" else ""
    return None, ""


def _finish(ctx: engine.Context, status: dict[str, Any], entry: dict[str, Any], stop: Stop, where: str) -> int:
    """VW-07 after a refusal or failure: delete the private files, then write the final state."""
    code = stop.code
    if code == "F-CLEAN" or not engine.clean_private(ctx.ws, ctx.upload_id):
        code = "F-CLEAN"
    state = state_of(code)
    _log(ctx.ws, ctx.upload_id, entry["id"], state, entry["seconds"], code, where)
    if code == "F-CLEAN":
        engine.discard(ctx.ws)
        return EXIT_CLEAN
    entry["state"] = state
    status.update(state=state, code=code, args=stop.args_, warnings=ctx.warnings)
    engine.write_status(ctx.ws, status)
    return EXIT_REFUSED if state == "refused" else EXIT_FAILED


def run_phase(ctx: engine.Context, phase: str) -> tuple[int, str]:
    """Run the steps of a phase; (exit code, final state or code). The status of ``prepare`` is kept for ``run``."""
    status = (engine.read_status(ctx.ws) if phase == "run" else None) or engine.new_status(ctx.upload_id, phase)
    status.update(phase=phase, state="running", code=None, args={})
    ctx.warnings = list(status["warnings"])
    ctx.seconds = {s["id"]: s["seconds"] for s in status["steps"] if s["state"] == "done"}
    entries = {s["id"]: s for s in status["steps"]}
    for step in PREPARE if phase == "prepare" else RUN:
        entry = entries[step]
        entry["state"] = "running"
        engine.write_status(ctx.ws, status)
        t0 = time.perf_counter()
        stop, where = _run_step(ctx, step)
        entry["seconds"] = ctx.seconds[step] = round(time.perf_counter() - t0, 1)
        if stop is not None:
            rc = _finish(ctx, status, entry, stop, where)
            return rc, "F-CLEAN" if rc == EXIT_CLEAN else stop.code
        entry["state"] = "done"
        status["warnings"] = ctx.warnings
        _log(ctx.ws, ctx.upload_id, step, "done", entry["seconds"], None)
    status["state"] = "done"
    engine.write_status(ctx.ws, status)
    return EXIT_OK, "done"


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="viewer.worker", description="Worker of the viewer (spec 09_viewer).")
    sub = ap.add_subparsers(dest="phase", required=True)
    for phase in ("prepare", "run"):
        p = sub.add_parser(phase)
        p.add_argument("--workspace", type=Path, required=True)
        p.add_argument("--id", required=True)
        if phase == "run":
            p.add_argument("--start", help="start of the range, UTC; leave both out for the whole range")
            p.add_argument("--end", help="end of the range, UTC")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    """Run one phase. Exit codes: see ``viewer.messages``."""
    ap = _parser()
    a = ap.parse_args(argv)
    ws = Path(os.path.realpath(a.workspace))
    start, end = getattr(a, "start", None), getattr(a, "end", None)
    if not engine.UPLOAD_ID.fullmatch(a.id) or ws.name != a.id:
        ap.error("--id must be up_ and 12 hex digits, and the name of the workspace folder")
    if (start is None) != (end is None):
        ap.error("give both --start and --end, or neither")
    if engine.repo_problem(ws):                     # VW-08: before any file is opened, and nothing is written
        print(a.id, a.phase, "F-REPO")
        return EXIT_REPO
    approved = zipcheck.load_approved() if params.STUDY_LOCK else None
    rc, result = run_phase(engine.Context(ws, a.id, start, end, approved=approved), a.phase)
    print(a.id, a.phase, result)
    return rc


if __name__ == "__main__":
    # A native library writes past ``sys.stderr``; its text could quote a log, so it goes nowhere (VW-14).
    if len(sys.argv) > 1 and sys.argv[1] in ("prepare", "run") and "-h" not in sys.argv and "--help" not in sys.argv:
        keep = os.dup(2)
        os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
        sys.stderr = os.fdopen(keep, "w", encoding="utf-8")     # argparse's usage errors still show
    sys.exit(main())
