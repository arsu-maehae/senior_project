"""The result folder of one upload: eight files with only the columns the pages show (spec 09_viewer section 3.8).

``collect`` runs in step R7, while the upload's database still exists: ``event_refs.csv`` turns every event uid named
in the stage outputs into host, channel, event id, record id and time (section 3.4). ``read`` turns the eight files
into a checked ``Result`` for the page, ``save`` packs them into a zip, and ``open_saved`` unpacks such a zip after the
checks of section 3.8. No Streamlit here.
"""
from __future__ import annotations

import csv
import errno
import hashlib
import io
import json
import math
import re
import secrets
import sqlite3
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from answer_key.db import open_ro
from clock_offset.run import db_path
from lab_common.manifest import read_manifest_rows
from run_trial.dryrun import delete_tree
from score.params import ScoreParams

from . import params, zipcheck
from .messages import Stop, message

__all__ = ["FORMAT", "RESULT_FILES", "RESULT_COLUMNS", "clean_names", "event_refs", "named_uids", "read_rows", "collect",
           "Result", "parse", "read", "save", "open_saved", "score_parts", "hop_events", "time_key",
           "OPEN_ID"]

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
    _write_files(ws / "viewer/result", files)


def _write_files(folder: Path, files: Mapping[str, str]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- read

Row = dict[str, str]
OPEN_ID = re.compile(r"open_[0-9a-f]{12}")
TIERS = "ABCD"                                 # link tiers, strongest first
_COUNTS = ("events_loaded", "events_in_window", "hops", "paths")
_CLOCK = ("host", "status", "offset_ms", "offset_unc_ms", "n_pairs", "host_has_events")
_SUMMARY = {"upload_id": str, "window": dict, "clock": list, "counts": dict, "seconds": dict, "warnings": list,
            "lock_on": bool}
_NUMBERS = ("score", "length_score", "node_score", "identity_coherence", "identity_low", "identity_high")
# Section 3.6, "Event IDs": what an event is used for -> file and column.
_USES = (("Remote logon", "hops.csv", "member_logon_uids"),
         ("Link to the source session", "links.csv", "supporting_event_uids"),
         ("Service or file", "hop_artefacts.csv", "event_uids"),
         ("LSASS read", "hop_identity_values.csv", "deciding_dump_event_uids"),
         ("Open session", "hop_identity_values.csv", "open_session_uids"))


@dataclass(frozen=True)
class Result:
    """One result folder: paths in file order, hops and event references by id, the other tables by hop id."""
    head: dict[str, Any]
    summary: dict[str, Any]
    paths: list[Row]
    hops: dict[str, Row]
    links: dict[str, list[Row]]                # by link_rank; rows without a session come last
    artefacts: dict[str, list[Row]]
    identities: dict[str, list[Row]]
    refs: dict[str, Row]

    def path_hops(self, path: Row) -> list[Row]:
        return [self.hops[h] for h in split(path["hop_ids"])]

    def tier(self, hop_id: str) -> str:
        """The best link tier of a hop; D when it has no source session, as in the stitcher."""
        return min((r["confidence_tier"] for r in self.links.get(hop_id, ())), key=TIERS.index, default="D")

    def lacks_log(self, host: str, channel: str) -> bool:
        """Whether the upload had logs of this host but none of this channel: its ``W-LOG-MISSING`` warning."""
        return any(w["code"] == "W-LOG-MISSING" and (w["args"]["host"], w["args"]["channel"]) == (host, channel)
                   for w in self.summary["warnings"])


def split(cell: str) -> list[str]:
    """The items of a list cell, without empty ones."""
    return [x for x in re.split(r"[;|]", cell) if x]


def distinct(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _need(ok: bool, what: str) -> None:
    """ValueError for a result that is not whole. ``what`` names a file or field, never a value."""
    if not ok:
        raise ValueError(what)


def _object(text: str, name: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
    except RecursionError as exc:
        raise ValueError(name) from exc
    _need(isinstance(obj, dict), name)
    return obj


def _rows(text: str, columns: Sequence[str], name: str) -> list[Row]:
    """The rows of a CSV that has exactly these columns, in this order."""
    try:
        header, *rows = csv.reader(io.StringIO(text, newline=""), strict=True)
    except csv.Error as exc:
        raise ValueError(name) from exc
    _need(header == list(columns) and all(len(r) == len(header) for r in rows), name)
    return [dict(zip(header, r)) for r in rows]


def _by_hop(rows: Iterable[Row], hops: Mapping[str, Row], name: str) -> dict[str, list[Row]]:
    out: dict[str, list[Row]] = {}
    for r in rows:
        _need(r["hop_id"] in hops, name)
        out.setdefault(r["hop_id"], []).append(r)
    return out


def _keyed(rows: Sequence[Row], key: str, name: str) -> dict[str, Row]:
    out = {r[key]: r for r in rows}
    _need(len(out) == len(rows), name)
    return out


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _check_summary(s: Mapping[str, Any]) -> None:
    """The fields of section 3.5, with the kinds of value the page formats."""
    _need(all(isinstance(s.get(k), kind) for k, kind in _SUMMARY.items()), "run_summary.json")
    _need(all(isinstance(s["window"].get(k), str) for k in ("start_utc", "end_utc", "source")), "window")
    _need(all(isinstance(c, dict) and all(k in c for k in _CLOCK) for c in s["clock"]), "clock")
    _need(all(type(s["counts"].get(k)) is int for k in _COUNTS), "counts")
    for w in s["warnings"]:
        try:
            _need(w["code"].startswith("W-") and "[" in message(w["code"], w["args"]), "warnings")
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("warnings") from exc


def _check_head(head: Mapping[str, Any]) -> None:
    weights, hashes = head.get("weights"), head.get("inputs_sha256")
    _need(isinstance(weights, dict) and all(_number(weights.get(k)) for k in ("w1", "w2", "w3")), "weights")
    _need(isinstance(hashes, list) and all(isinstance(h, str) for h in hashes), "inputs_sha256")
    _need(isinstance(head.get("created_utc"), str), "created_utc")
    datetime.strptime(head["created_utc"], "%Y-%m-%dT%H:%M:%SZ")


def _check_paths(paths: Sequence[Row], hops: Mapping[str, Row]) -> None:
    for p in paths:
        ids = split(p["hop_ids"])
        _need(bool(ids) and all(h in hops for h in ids) and int(p["n_hops"]) == len(ids), "hop_ids")
        _need(int(p["rank"]) >= 1 and int(p["tie_size"]) >= 1, "rank")
        _need(all(math.isfinite(float(p[c])) for c in _NUMBERS), "score")


def parse(files: Mapping[str, str]) -> Result:
    """The texts of the eight files as a ``Result``. ValueError when a field or column is missing or the tables do not
    fit together. WHY so strict: a saved result comes from outside, and the page must not fail in the middle."""
    head, summary = (_object(files[n], n) for n in ("result.json", "run_summary.json"))
    _check_head(head)
    _check_summary(summary)
    t = {n: _rows(files[n], c, n) for n, c in {**RESULT_COLUMNS, "event_refs.csv": REF_COLUMNS}.items()}
    hops = _keyed(t["hops.csv"], "hop_id", "hops.csv")
    refs = _keyed(t["event_refs.csv"], "event_uid", "event_refs.csv")
    _check_paths(t["ranked_paths.csv"], hops)
    _need(all(r["confidence_tier"] in tuple(TIERS) for r in t["links.csv"]), "confidence_tier")
    _need(all(u in refs for _use, n, c in _USES for r in t[n] for u in split(r[c])), "event_refs.csv")
    ranked = sorted(t["links.csv"], key=lambda r: int(r["link_rank"]) if r["link_rank"] else math.inf)
    return Result(head, summary, t["ranked_paths.csv"], hops, _by_hop(ranked, hops, "links.csv"),
                  _by_hop(t["hop_artefacts.csv"], hops, "hop_artefacts.csv"),
                  _by_hop(t["hop_identity_values.csv"], hops, "hop_identity_values.csv"), refs)


def read(folder: Path) -> Result:
    """The result in a folder, fresh or opened."""
    return parse({n: (folder / n).read_bytes().decode("utf-8") for n in RESULT_FILES})


def score_parts(result: Result, path: Row) -> list[tuple[str, float, float, float]]:
    """(part, value, weight, value x weight); the products add up to the path's score."""
    w = result.head["weights"]
    parts = (("LengthScore", "length_score", "w1"), ("NodeScore", "node_score", "w2"),
             ("IdentityCoherence", "identity_coherence", "w3"))
    return [(name, float(path[c]), float(w[k]), float(path[c]) * float(w[k])) for name, c, k in parts]


def time_key(utc: str) -> tuple[bool, str, str]:
    """Sort key of a UTC text by time, whatever its number of decimals; an empty text comes last."""
    seconds, _dot, decimals = utc.rstrip("Z").partition(".")
    return not utc, seconds, decimals.ljust(9, "0")


def hop_events(result: Result, hop_id: str) -> list[tuple[str, Row]]:
    """(use, event reference) of every event uid of a hop, each use and event once, by time within a use."""
    rows = {"hops.csv": [result.hops[hop_id]], "links.csv": result.links.get(hop_id, []),
            "hop_artefacts.csv": result.artefacts.get(hop_id, []),
            "hop_identity_values.csv": result.identities.get(hop_id, [])}
    return [(use, ref) for use, name, column in _USES
            for ref in sorted((result.refs[u] for u in distinct(u for r in rows[name] for u in split(r[column]))),
                              key=lambda ref: time_key(ref["event_utc"]))]


# ---------------------------------------------------------------- save and open (section 3.8)

def save(folder: Path) -> bytes:
    """A zip of exactly the eight files, with no folder."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in RESULT_FILES:
            zf.writestr(name, (folder / name).read_bytes())
    return buf.getvalue()


def _unzip(data: bytes, max_zip: int, max_unpacked: int) -> dict[str, bytes]:
    """Check 1: a readable zip with exactly the eight names, each once, within the limits, counted while reading."""
    _need(len(data) <= max_zip, "size")
    out: dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        _need(sorted(i.orig_filename for i in infos) == sorted(RESULT_FILES), "names")
        _need(all(not i.flag_bits & 0x1 and i.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                  for i in infos), "entries")
        left = max_unpacked
        for info in infos:
            with zipcheck.open_entry(zf, info) as fh:
                out[info.orig_filename] = fh.read(left + 1)
            left -= len(out[info.orig_filename])
            _need(left >= 0, "size")
    return out


def _checked(data: bytes, max_zip: int, max_unpacked: int) -> tuple[dict[str, str], Result]:
    """Checks 1-3 of section 3.8."""
    raw = _unzip(data, max_zip, max_unpacked)
    files = {n: b.decode("utf-8") for n, b in raw.items()}
    head = _object(files["result.json"], "result.json")
    form = head.get("format")
    if form != FORMAT:
        old = isinstance(form, str) and form.startswith("apviewer-result-")
        raise Stop("S-VERSION" if old else "S-FILE")
    hashes = {n: hashlib.sha256(b).hexdigest() for n, b in raw.items() if n != "result.json"}
    _need(head.get("files") == hashes, "files")
    return files, parse(files)


def open_saved(data: bytes, session: Path, approved: frozenset[str] | None, *,
               max_zip: int = params.MAX_SAVED_MB * params.MB,
               max_unpacked: int = params.MAX_SAVED_UNPACKED_MB * params.MB) -> Path:
    """Open a saved result: the four checks of section 3.8, then ``<session>/open_<hex>/result/``. ``approved`` is None
    only when the study lock is off. The files are written after the last check, so a refusal leaves nothing."""
    try:
        files, result = _checked(data, max_zip, max_unpacked)
    except zipcheck.BAD_ZIP as exc:                # ValueError included: text that is no UTF-8, JSON or number
        raise Stop("S-FILE") from exc
    hashes = result.head["inputs_sha256"]
    if approved is not None and not (hashes and all(h in approved for h in hashes)):
        raise Stop("S-LOCK")
    folder = session / f"open_{secrets.token_hex(6)}"
    try:
        _write_files(folder / "result", files)
    except OSError as exc:
        delete_tree(folder)
        if exc.errno == errno.ENOSPC:
            raise Stop("F-DISK") from exc
        raise
    return folder / "result"
