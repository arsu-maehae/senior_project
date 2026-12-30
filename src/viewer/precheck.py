"""What pages 1 and 2 show, as plain texts and table rows (spec 09_viewer sections 3.3, 3.6, 3.7). No Streamlit.

Only ``status.json`` and ``precheck.json`` are read, plus the number of files of step P5, never their content.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping

from evtx_pipeline.trial_import import HOSTS

from .messages import CHANNEL_NAMES, PREPARE, RUN, STEPS

__all__ = ["read", "log_rows", "clock_text", "step_rows", "seconds_text", "stopped_step", "default_range", "utc_text",
           "RANGE_HINT"]

Row = dict[str, Any]
RANGE_HINT = ("The whole range includes everyday activity, so expect more paths. Choose a shorter range if you know "
              "when the activity happened.")
_CLOCK = {
    "reference": "reference clock",
    "ok": "corrected by {x} ms (± {y} ms)",
    "wide": "corrected by {x} ms, but the evidence disagrees by more than usual (± {y} ms)",
    "stale": "not corrected: the clock changed or the machine restarted after the last usable evidence",
    "none": "not corrected: fewer than 2 matching Kerberos logons",
}


def read(ws: Path) -> dict[str, Any] | None:
    """``precheck.json``, or None before step P8 is done."""
    path = ws / "viewer/precheck.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def log_rows(precheck: Mapping[str, Any]) -> list[Row]:
    """One row per host, one column per channel of section 2.2: the record count or "missing". "Logs" counts every log
    of the host, so also "Windows PowerShell", which has no column."""
    logs = {h["host"]: {x["channel"]: x["records"] for x in h["logs"]} for h in precheck["hosts"]}
    return [{"Host": h, **{name: str(logs.get(h, {}).get(c, "missing")) for c, name in CHANNEL_NAMES.items()},
             "Logs": len(logs.get(h, {}))} for h in HOSTS]


def clock_text(fact: Mapping[str, Any]) -> str:
    """The clock line of one host (section 3.7)."""
    if fact["status"] == "none" and not fact["host_has_events"]:
        return f"{fact['host']}: no events"
    return f"{fact['host']}: {_CLOCK[fact['status']].format(x=fact['offset_ms'], y=fact['offset_unc_ms'])}"


# ---------------------------------------------------------------- the step list

def _decoding(ws: Path) -> str:
    """Step P5: "file n of m"; m = copied logs, n = files the decoder has begun."""
    copied = sum(1 for _ in (ws / "data/raw/up").rglob("*.evtx"))
    begun = sum(1 for _ in (ws / "data/processed/jsonl" / ws.name / "per_file").rglob("*.jsonl"))
    return f", file {min(max(begun, 1), copied)} of {copied}" if copied else ""


def step_rows(ws: Path, status: Mapping[str, Any]) -> list[Row]:
    """The steps up to the end of the current phase. The running step counts from the moment ``status.json`` was
    written, because the worker writes it when a step begins."""
    shown = PREPARE if status["phase"] == "prepare" else PREPARE + RUN
    rows = []
    for s in (s for s in status["steps"] if s["id"] in shown):
        state, seconds = s["state"], "" if s["state"] == "waiting" else f"{s['seconds']:.1f}"
        if state == "running":
            try:
                seconds = f"{max(0.0, time.time() - (ws / 'viewer/status.json').stat().st_mtime):.1f}"
                state += _decoding(ws) if s["id"] == "P5" else ""
            except OSError:
                pass                                       # the worker changed the folder in this moment
        rows.append({"Step": STEPS[s["id"]], "State": state, "Seconds": seconds})
    return rows


def seconds_text(status: Mapping[str, Any]) -> str:
    """The seconds of both phases so far."""
    total = {name: sum(s["seconds"] for s in status["steps"] if s["id"] in steps)
             for name, steps in (("Pre-check", PREPARE), ("run", RUN))}
    return ", ".join(f"{name} {t:.0f} s" for name, t in total.items() if name != "run" or status["phase"] == "run") + "."


def stopped_step(status: Mapping[str, Any]) -> str:
    """The id of the step that was refused or failed; the first one that did not finish when none is marked."""
    marked = [s["id"] for s in status["steps"] if s["state"] in ("refused", "failed")]
    return next(iter(marked + [s["id"] for s in status["steps"] if s["state"] != "done"]), "R7")


# ---------------------------------------------------------------- the range choice

def default_range(span: Mapping[str, str]) -> tuple[datetime, datetime]:
    """The logs' range in whole seconds, never shorter than the logs. The times are UTC without a zone, because the
    input fields show no zone."""
    start, end = (datetime.fromisoformat(span[k]).replace(tzinfo=None) for k in ("start_utc", "end_utc"))
    return start.replace(microsecond=0), end.replace(microsecond=0) + timedelta(seconds=1 if end.microsecond else 0)


def utc_text(value: datetime | None) -> str:
    """A chosen time as the worker takes it; empty when the field is empty."""
    return "" if value is None else value.strftime("%Y-%m-%dT%H:%M:%SZ")
