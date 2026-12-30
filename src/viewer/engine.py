"""Workspace, steps P1-R7 and clean-up of one upload (spec 09_viewer sections 3.1-3.5, 4.1, 4.2). No Streamlit here.

Each step is a small function of a ``Context``; ``viewer.worker`` runs them in its own process, writes the status and
owns the two allowlists (VW-04). The study stages are called, never copied or edited (VW-01). The three places where a
stage's own entry point cannot take an upload (spec 0.2 point 2) call the functions underneath it instead.
"""
from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import time
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from clock_offset import outputs as coo
from clock_offset import params as cp
from clock_offset import run as co
from clock_offset import scan as cs
from clock_offset.correct import offsets_from_rows
from data_layout import layout as L
from evtx_pipeline.decoder import convert
from evtx_pipeline.trial_import import HOSTS, run_trial_import
from gate.__main__ import main as gate_main
from gate.timeutil import to_us
from lab_common.manifest import read_manifest_rows, read_manifest_span
from label.__main__ import main as label_main
from run_trial.checks import is_under, repo_refusal
from run_trial.dryrun import delete_tree
from run_trial.params import REPO
from score.__main__ import main as score_main
from stitch.__main__ import main as stitch_main
from trial_window import window as w

from . import params, results, zipcheck
from .messages import CHANNEL_NAMES, STEPS, Stop, match

__all__ = ["REPO", "Context", "Identified", "STEP_FUNCS", "new_workspace", "touches_repo", "repo_problem",
           "private_paths", "clean_private", "discard", "close_stopped", "new_status", "read_status", "write_status",
           "identify_logs",
           "log_warnings", "clock_warnings", "clock_facts", "check_range", "clock_step", "window_step"]

UPLOAD_ID = re.compile(r"up_[0-9a-f]{12}")
CLOCK_WARNINGS = ("W-CLOCK", "W-CLOCK-WIDE")


@dataclass
class Context:
    """What the steps of one phase share. ``start``/``end`` are None for the whole range."""
    ws: Path
    upload_id: str
    start: str | None = None
    end: str | None = None
    limits: zipcheck.Limits = field(default_factory=zipcheck.Limits)
    approved: frozenset[str] | None = None                 # None only when the study lock is off (VW-09)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    seconds: dict[str, float] = field(default_factory=dict)
    checked: zipcheck.Checked | None = None
    identified: "Identified | None" = None
    clock_rows: list[dict[str, Any]] = field(default_factory=list)
    db_sha: str = ""
    window_row: dict[str, Any] = field(default_factory=dict)

    @property
    def hex(self) -> str:
        return self.upload_id.split("_", 1)[1]


def warning(code: str, **args: Any) -> dict[str, Any]:
    return {"code": code, "args": args}


# ---------------------------------------------------------------- workspace and clean-up

def new_workspace(session: Path, upload_id: str | None = None) -> Path:
    """``<session>/up_<hex>`` with empty ``data/``, ``out/`` and ``viewer/`` (VW-08: made before the worker starts)."""
    ws = Path(session) / (upload_id or f"up_{secrets.token_hex(6)}")
    ws.mkdir()
    for name in ("data", "out", "viewer"):
        (ws / name).mkdir()
    return ws


def touches_repo(folder: Path) -> bool:
    """True when the folder lies in the repository or the repository in it."""
    return is_under(folder, REPO) or is_under(REPO, folder)


def repo_problem(ws: Path) -> bool:
    """VW-08: the workspace and the repository must lie apart, and ``data/`` and ``out/`` must not lead into it."""
    return touches_repo(ws) or repo_refusal(ws, REPO) is not None


def private_paths(ws: Path, upload_id: str) -> list[Path]:
    """Everything that can hold command text: the files marked "deleted" in section 3.1, with the database's own
    side files (the import writes ``.tmp`` first)."""
    db = co.db_path(ws, upload_id)
    return [ws / "upload.zip", ws / "staged", ws / "data/raw", ws / "data/processed/jsonl",
            *(db.with_name(db.name + mid + end) for mid in ("", ".tmp") for end in ("", "-wal", "-shm", "-journal"))]


def _remove(path: Path) -> bool:
    """Delete a file or folder; False when it is still there after some retries (Windows may hold a file)."""
    if path.is_dir():
        return delete_tree(path) is None
    for attempt in range(6):
        try:
            path.unlink(missing_ok=True)
            return True
        except OSError:
            time.sleep(0.5 * (attempt + 1))
    return False


def remove(path: Path) -> None:
    """Delete one private file or folder at the end of its step; ``F-CLEAN`` when it cannot be deleted."""
    if not _remove(path):
        raise Stop("F-CLEAN")


def clean_private(ws: Path, upload_id: str) -> bool:
    """VW-07: delete all private files; True when none is left. Never touches a workspace that leads into the
    repository: deleting ``data/raw`` there would delete study data."""
    if repo_problem(ws):
        return False
    return all([_remove(p) for p in private_paths(ws, upload_id)])


def discard(ws: Path) -> None:
    """Delete the whole upload folder (``F-CLEAN``)."""
    if not repo_problem(ws):
        delete_tree(ws)


def close_stopped(ws: Path, upload_id: str, code: str) -> str:
    """VW-07 for a worker that ended or was stopped without a final state; the page calls this after the process is
    gone. ``code`` is ``F-UNEXPECTED`` or ``F-TIMEOUT``; the code to show comes back (``F-CLEAN`` when files stay)."""
    if not clean_private(ws, upload_id):
        discard(ws)
        return "F-CLEAN"
    status = read_status(ws) or new_status(upload_id, "prepare")
    for step in status["steps"]:
        if step["state"] == "running":
            step["state"] = "failed"
    status.update(state="failed", code=code, args={})
    write_status(ws, status)
    return code


# ---------------------------------------------------------------- status.json (section 3.2)

def new_status(upload_id: str, phase: str) -> dict[str, Any]:
    return {"upload_id": upload_id, "phase": phase, "state": "running",
            "steps": [{"id": s, "state": "waiting", "seconds": 0.0} for s in STEPS],
            "code": None, "args": {}, "warnings": []}


def read_status(ws: Path) -> dict[str, Any] | None:
    """The status, or None when there is none. Retried: Windows refuses while the worker replaces the file."""
    path = ws / "viewer/status.json"
    for attempt in range(20):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.05)
    return None


def _write_json(path: Path, obj: Any) -> None:
    """Write to a temp file, then ``os.replace``. Retried: Windows refuses while the page has the old file open."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for attempt in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.05)


def write_status(ws: Path, status: Mapping[str, Any]) -> None:
    _write_json(ws / "viewer/status.json", status)


# ---------------------------------------------------------------- warnings (section 6.3)

def log_warnings(present: Mapping[str, set[str]]) -> list[dict[str, Any]]:
    """W-HOST-MISSING and W-LOG-MISSING from host -> channels of the usable logs. "Windows PowerShell" gives none."""
    out = [warning("W-HOST-MISSING", host=h) for h in HOSTS if h != "dc01" and h not in present]
    return out + [warning("W-LOG-MISSING", host=h, channel=c) for h in HOSTS if h in present
                  for c in CHANNEL_NAMES if c not in present[h]]


def clock_warnings(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """W-CLOCK for none/stale and W-CLOCK-WIDE for wide, only for hosts with events."""
    codes = {cp.STATUS_NONE: "W-CLOCK", cp.STATUS_STALE: "W-CLOCK", cp.STATUS_WIDE: "W-CLOCK-WIDE"}
    return [warning(codes[r["offset_status"]], host=r["host"]) for r in rows
            if r["offset_status"] in codes and r["host_has_events"]]


def clock_facts(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The ``clock`` list of precheck.json and run_summary.json (section 3.3)."""
    return [{"host": r["host"], "status": r["offset_status"], "offset_ms": r["offset_ms"],
             "offset_unc_ms": r["offset_unc_ms"], "n_pairs": r["n_pairs"], "host_has_events": r["host_has_events"]}
            for r in rows]


# ---------------------------------------------------------------- phase prepare

def step_p1(c: Context) -> None:
    c.checked = zipcheck.check_zip(c.ws / "upload.zip", c.limits, shutil.disk_usage(c.ws).free)


def step_p2(c: Context) -> None:
    hashes = zipcheck.unpack(c.ws / "upload.zip", c.checked, c.ws / "staged", c.limits)
    zipcheck.check_lock(hashes, c.approved)
    remove(c.ws / "upload.zip")


@dataclass(frozen=True)
class Identified:
    """The mapping rows of the staged logs, and what was ignored after check 10."""
    rows: list[L.MapRow]
    unknown_channel: int
    empty_hosts: list[str]


def identify_logs(staged: Path, trial: str) -> Identified:
    """Checks 9-12 of section 4.3, in that order, on ``build_mapping`` of the staged logs."""
    try:
        rows = L.build_mapping(staged, trial, "up")
    except ValueError as exc:
        if "dest_path collision" in str(exc):
            raise Stop("U-DUPLICATE") from exc
        raise
    ignored = [r for r in rows if r.action != "copy"]
    for r in ignored:
        if r.reason.startswith("unreadable EVTX"):
            raise Stop("U-UNREADABLE", {"host": r.host})
    for r in rows:
        if r.action == "copy" and r.reason.startswith("Computer"):
            raise Stop("U-HOST-MISMATCH", {"host": r.host})
    if not any(r.action == "copy" and r.host == "dc01" for r in rows):
        raise Stop("U-NO-DC")
    empty = [r.host for r in ignored if r.reason.startswith("no records")]
    return Identified(rows, len(ignored) - len(empty), empty)


def step_p3(c: Context) -> None:
    got = c.identified = identify_logs(c.ws / "staged", c.hex)
    present: dict[str, set[str]] = {}
    for r in got.rows:
        if r.action == "copy":
            present.setdefault(r.host, set()).add(r.channel)
    other = c.checked.ignored + got.unknown_channel
    c.warnings += [warning("W-IGNORED", count=other)] if other else []
    c.warnings += [warning("W-EMPTY", host=h) for h in got.empty_hosts] + log_warnings(present)


def step_p4(c: Context) -> None:
    raw, rows = c.ws / "data/raw", c.identified.rows
    if L.copy_all(c.ws / "staged", rows, raw)[2]:
        raise Stop("P-COPY")
    L.append_manifest(raw, rows, c.ws / "data/manifest.csv")
    remove(c.ws / "staged")


def _jsonl(c: Context) -> Path:
    return c.ws / "data/processed/jsonl" / c.upload_id


def step_p5(c: Context) -> None:
    convert(c.ws / "data/raw/up" / c.hex, _jsonl(c), command="viewer")


def step_p6(c: Context) -> None:
    run_trial_import(_jsonl(c), "up", c.hex, co.db_path(c.ws, c.upload_id), c.ws / "out/normalise")


def clock_step(ws: Path, upload_id: str, start: str | None = None,
               end: str | None = None) -> tuple[list[dict[str, Any]], str]:
    """Measure the clock offsets over a range (None = the whole export range) and write the clock files (section 4.2,
    "Clock call"). Returns the offsets rows and the database's SHA-256.

    WHY not ``clock_offset.run.run``: it takes the range from the Caldera agent and refuses logs without one."""
    db = co.db_path(ws, upload_id)
    co.require_dbs(ws, [upload_id])
    events, sha, sha_after = co.load_trial(db)
    if sha != sha_after:
        raise co.ClockOffsetError("DB changed while read")
    span = read_manifest_span(ws, upload_id)
    win = w.operator_window(start or span["start_utc"], end or span["end_utc"], span, 0, 0)
    sp = cs.span_from_window(win.start_utc, win.end_utc, None)
    hits = cs.collect_export(ws, upload_id, sp["lo_us"], sp["hi_us"])
    res = co.compute_trial(upload_id, events, span, sha, co.display_path(db, ws), sha_after,
                           shifts=cs.resolve_db_shifts(ws, upload_id, events), export=hits, win=win)
    coo.write_text(co.offsets_path(ws, upload_id), coo.csv_text(res["rows"], cp.OFFSETS_COLUMNS))
    coo.write_text(co.changes_path(ws, upload_id), res["changes_text"])
    coo.write_outputs(co.out_dir(ws, upload_id), co.trial_files(res))
    return res["rows"], sha


def step_p7(c: Context) -> None:
    c.clock_rows, c.db_sha = clock_step(c.ws, c.upload_id)
    remove(c.ws / "data/raw")


def _host_logs(rows: Sequence[Mapping[str, str]]) -> list[dict[str, Any]]:
    """The ``hosts`` list of precheck.json from the upload's manifest rows."""
    return [{"host": h, "logs": [{"channel": r["channel"], "records": int(r["records"]),
                                  "first_utc": r["first_event_utc"], "last_utc": r["last_event_utc"],
                                  "size_bytes": int(r["size"])} for r in rows if r["host"] == h]}
            for h in HOSTS if any(r["host"] == h for r in rows)]


def step_p8(c: Context) -> None:
    rows = read_manifest_rows(c.ws, c.upload_id)
    span = w.corrected_manifest_span(rows, offsets_from_rows(c.clock_rows))
    c.warnings += clock_warnings(c.clock_rows)
    got = c.identified
    _write_json(c.ws / "viewer/precheck.json", {
        "hosts": _host_logs(rows),
        "ignored": {"not_an_event_log": c.checked.ignored, "unknown_channel": got.unknown_channel,
                    "no_records": len(got.empty_hosts)},
        "span_utc": {"start_utc": span["start_utc"], "end_utc": span["end_utc"]}, "clock": clock_facts(c.clock_rows)})


# ---------------------------------------------------------------- phase run

def check_range(start: str, end: str, span: Mapping[str, str]) -> None:
    """``U-RANGE`` when the range is unreadable, empty, or does not overlap the logs."""
    try:
        lo, hi = to_us(start), to_us(end)
    except (TypeError, ValueError) as exc:
        raise Stop("U-RANGE") from exc
    if max(lo, to_us(span["start_utc"])) >= min(hi, to_us(span["end_utc"])):
        raise Stop("U-RANGE")


def _corrected_span(ws: Path, upload_id: str) -> tuple[w.ClockFiles, dict[str, Any]]:
    """The clock files on disk and the logs' range on the corrected clock."""
    clock = w.load_clock_files(w.offsets_path(ws, upload_id), w.clock_changes_path(ws, upload_id))
    if clock.offsets is None or clock.changes is None:
        raise Stop("P-CLOCK")
    return clock, w.corrected_manifest_span(read_manifest_rows(ws, upload_id), clock.offsets)


def step_r1(c: Context) -> None:
    """VW-13: the whole range keeps the files of P7; a chosen range is measured again and replaces them."""
    if c.start is None:
        co.require_dbs(c.ws, [c.upload_id])
        c.db_sha = co.load_trial(co.db_path(c.ws, c.upload_id))[1]
        return
    check_range(c.start, c.end, _corrected_span(c.ws, c.upload_id)[1])
    c.clock_rows, c.db_sha = clock_step(c.ws, c.upload_id, c.start, c.end)
    c.warnings = [x for x in c.warnings if x["code"] not in CLOCK_WARNINGS] + clock_warnings(c.clock_rows)


def window_step(ws: Path, upload_id: str, start: str | None, end: str | None, db_sha: str) -> dict[str, Any]:
    """Write ``data/trial_windows.csv`` (section 4.2, "Window call"); the row comes back.

    WHY not ``trial_window.run``: it always takes the agent's window. The margins are set by hand because
    ``window_row`` writes the study's 60 and 300."""
    clock, span = _corrected_span(ws, upload_id)
    source = "viewer_whole_range" if start is None else "viewer_user_range"
    if start is None:
        start, end = span["start_utc"], span["end_utc"]
    check_range(start, end, span)
    final = w.operator_window(start, end, span, 0, 0)
    reason = w.refusal(upload_id, final.start_utc, clock=clock, db_sha256=db_sha)
    if reason:
        raise Stop(match("R2", reason))
    row = w.window_row(upload_id, final, source, "viewer range, no margin", db_sha, clock=w.clock_columns(clock))
    row["margin_start_s"] = row["margin_end_s"] = 0
    w.write_csv([row], ws / "data/trial_windows.csv")
    return row


def step_r2(c: Context) -> None:
    c.window_row = window_step(c.ws, c.upload_id, c.start, c.end, c.db_sha)


def _stage(step: str, main: Callable[[list[str]], int], c: Context) -> None:
    """Run a study stage in this process. Its text is caught in memory, matched to a code and dropped (VW-14)."""
    err = io.StringIO()
    with redirect_stdout(io.StringIO()), redirect_stderr(err):
        code = main(["--trial", c.upload_id, "--repo", str(c.ws)])
    if code != 0:
        raise Stop(match(step, err.getvalue()) if code == 2 else "F-UNEXPECTED")


def step_r3(c: Context) -> None:
    _stage("R3", gate_main, c)


def step_r4(c: Context) -> None:
    """The worker opens the allowlists for this upload right before this step (VW-04)."""
    _stage("R4", stitch_main, c)
    if _count(c, "stitch", "hops.csv") == 0:
        c.warnings.append(warning("W-NO-HOPS"))


def step_r5(c: Context) -> None:
    _stage("R5", label_main, c)


def step_r6(c: Context) -> None:
    _stage("R6", score_main, c)


def _count(c: Context, stage: str, name: str, **where: str) -> int:
    """Rows of one stage file, optionally only those with the given cells."""
    rows = results.read_rows(c.ws / "out" / stage / c.upload_id / name)
    return sum(all(r[k] == v for k, v in where.items()) for r in rows)


def run_summary(c: Context) -> dict[str, Any]:
    """``run_summary.json`` (section 3.5). Step R7 is still running here, so ``seconds`` ends at R6."""
    events = json.loads((c.ws / "out/gate" / c.upload_id / "stats.json").read_text(encoding="utf-8"))["events"]
    row = c.window_row
    return {
        "upload_id": c.upload_id,
        "window": {"start_utc": row["start_utc"], "end_utc": row["end_utc"], "source": row["window_source"]},
        "clock": clock_facts(c.clock_rows) if c.start else json.loads(
            (c.ws / "viewer/precheck.json").read_text(encoding="utf-8"))["clock"],
        "counts": {"events_loaded": events["loaded_total"], "events_in_window": events["in_window_total"],
                   "hops": _count(c, "stitch", "hops.csv"), "paths": _count(c, "score", "ranked_paths.csv",
                                                                           variant="full")},
        "seconds": dict(c.seconds), "warnings": list(c.warnings), "lock_on": params.STUDY_LOCK}


def step_r7(c: Context) -> None:
    results.collect(c.ws, c.upload_id, run_summary(c))
    if not clean_private(c.ws, c.upload_id):
        raise Stop("F-CLEAN")


STEP_FUNCS: dict[str, Callable[[Context], None]] = {
    "P1": step_p1, "P2": step_p2, "P3": step_p3, "P4": step_p4, "P5": step_p5, "P6": step_p6, "P7": step_p7,
    "P8": step_p8, "R1": step_r1, "R2": step_r2, "R3": step_r3, "R4": step_r4, "R5": step_r5, "R6": step_r6,
    "R7": step_r7,
}
