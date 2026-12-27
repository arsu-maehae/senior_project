"""The result folder of one upload: eight files with only the columns the pages show (spec 09_viewer section 3.8).

``collect`` runs in step R7, while the upload's database still exists: ``event_refs.csv`` turns every event uid named
in the stage outputs into host, channel, event id, record id and time (section 3.4). Opening a saved result is not
part of this step.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from answer_key.db import open_ro
from clock_offset.run import db_path
from lab_common.manifest import read_manifest_rows
from score.params import ScoreParams

from . import params

__all__ = ["FORMAT", "RESULT_FILES", "RESULT_COLUMNS", "clean_names", "event_refs", "named_uids", "read_rows", "collect"]

FORMAT = "apviewer-result-1"
STAGES = ("gate", "stitch", "label", "score")
HIDDEN_NAME = "(name hidden)"

# Section 3.8: file -> kept columns, in order.
RESULT_COLUMNS: dict[str, tuple[str, ...]] = {
    "ranked_paths.csv": (
        "path_id", "rank", "tie_size", "score", "length_score", "node_score", "identity_coherence", "identity_low",
        "identity_high", "n_hops", "hop_ids", "hosts", "technique_sequence", "best_tier_min", "clock_unreliable"),
    "hops.csv": ("hop_id", "source_host", "target_host", "source_ip", "first_utc_corrected", "protocol",
                 "member_accounts", "member_logon_uids"),
    "links.csv": ("hop_id", "link_rank", "method", "confidence_tier", "candidate_count", "time_delta_ms",
                  "account_match", "source_session_account", "supporting_event_uids"),
    "hop_artefacts.csv": ("hop_id", "names", "event_uids"),
    "hop_identity_values.csv": ("hop_id", "account", "value", "identity_status", "deciding_dump_event_uids",
                                "open_session_uids"),
}
REF_COLUMNS = ("event_uid", "host", "channel", "event_id", "record_id", "event_utc")
RESULT_FILES = ("result.json", "run_summary.json", "event_refs.csv", *RESULT_COLUMNS)
_SOURCE = {"ranked_paths.csv": "score", "hops.csv": "stitch", "links.csv": "stitch", "hop_artefacts.csv": "stitch",
           "hop_identity_values.csv": "score"}

_NAME = re.compile(r"[\w .()+-]{1,64}")


def clean_names(cell: str) -> str:
    """The ``names`` cell with every name that is not a plain service or file name hidden (section 3.8)."""
    return ";".join(n if _NAME.fullmatch(n) else HIDDEN_NAME for n in cell.split(";")) if cell else ""


def read_rows(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def named_uids(folders: Iterable[Path]) -> set[str]:
    """Every uid in a ``*_uid`` or ``*_uids`` column of the CSV files in ``folders``."""
    out: set[str] = set()
    for path in (p for d in folders for p in sorted(d.glob("*.csv"))):
        for row in read_rows(path):
            for column, cell in row.items():
                if column.endswith(("_uid", "_uids")):
                    out.update(u for u in re.split(r"[;|]", cell) if u)
    return out


def event_refs(con: sqlite3.Connection, uids: set[str]) -> list[dict[str, Any]]:
    """One row per uid, by uid. KeyError when the database does not hold one: a hop would lose its evidence.

    WHY table ``events`` and not ``events_dedup``: a cell may name a hidden duplicate (section 3.4)."""
    wanted, found = sorted(uids), {}
    for i in range(0, len(wanted), 500):
        part = wanted[i:i + 500]
        sql = f"SELECT {', '.join(REF_COLUMNS)} FROM events WHERE event_uid IN ({','.join('?' * len(part))})"
        found.update((r[0], dict(zip(REF_COLUMNS, tuple(r)))) for r in con.execute(sql, part))
    return [found[u] for u in wanted]


def _csv_text(rows: Iterable[Mapping[str, Any]], columns: Sequence[str]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, list(columns), lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def _json_text(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def _table(ws: Path, upload_id: str, name: str) -> str:
    """One reduced stage file."""
    rows = read_rows(ws / "out" / _SOURCE[name] / upload_id / name)
    if name == "ranked_paths.csv":
        rows = [r for r in rows if r["variant"] == "full"]
    if name == "hop_artefacts.csv":
        rows = [{**r, "names": clean_names(r["names"])} for r in rows]
    return _csv_text(rows, RESULT_COLUMNS[name])


def _head(ws: Path, upload_id: str, files: Mapping[str, str]) -> dict[str, Any]:
    """``result.json``: what the result was made from and the hash of every other file."""
    weights = ScoreParams()
    return {
        "format": FORMAT, "upload_id": upload_id,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "lock_on": params.STUDY_LOCK,
        "inputs_sha256": sorted(r["sha256"] for r in read_manifest_rows(ws, upload_id)),
        "weights": {"w1": weights.w1, "w2": weights.w2, "w3": weights.w3},
        "files": {n: hashlib.sha256(t.encode("utf-8")).hexdigest() for n, t in sorted(files.items())},
    }


def collect(ws: Path, upload_id: str, summary: Mapping[str, Any]) -> None:
    """Write ``viewer/result/`` (eight files). ``summary`` is the content of ``run_summary.json`` (section 3.5)."""
    con = open_ro(db_path(ws, upload_id))
    try:
        refs = event_refs(con, named_uids(ws / "out" / s / upload_id for s in STAGES))
    finally:
        con.close()
    files = {"run_summary.json": _json_text(summary), "event_refs.csv": _csv_text(refs, REF_COLUMNS),
             **{name: _table(ws, upload_id, name) for name in RESULT_COLUMNS}}
    files["result.json"] = _json_text(_head(ws, upload_id, files))
    folder = ws / "viewer/result"
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
