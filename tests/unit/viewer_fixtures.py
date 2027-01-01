"""Helpers for the viewer tests (spec 09_viewer section 7). Test helper only.

No helper prints log content (spec 09 section 0.1): failures name counts, codes, file names, column names and ids.
Zips and workspaces are made in pytest temp folders and deleted by the caller in teardown.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Iterable, Mapping, Sequence

REPO = Path(__file__).resolve().parents[2]
CHILD = Path(__file__).resolve().parent / "viewer_child.py"
MAGIC = b"ElfFile\x00"
STAGES = ("gate", "stitch", "label", "score")


def fake_evtx(body: bytes = b"") -> bytes:
    """Bytes that start like an EVTX file and hold no event."""
    return MAGIC + body.ljust(200, b"\0")


def write_zip(path: Path, entries: Iterable[tuple[str, bytes]]) -> Path:
    """A normal deflate zip of made-up entries."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


def zip_trial(raw: Path, dest: Path, *, hosts: Sequence[str] | None = None, top: str = "upload") -> Path:
    """Zip a trial's raw logs as ``<top>/<host>/<file>``; ``hosts`` keeps only those hosts."""
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for p in sorted(raw.rglob("*.evtx")):
            rel = p.relative_to(raw)
            if hosts is None or rel.parts[0] in hosts:
                z.write(p, f"{top}/{rel.as_posix()}")
    return dest


def child_env() -> dict[str, str]:
    """The environment of a worker process started by a test."""
    return {**os.environ, "PYTHONIOENCODING": "utf-8"}


def run_worker(args: Sequence[str], *, child: Mapping[str, str] | None = None,
               timeout: float = 600) -> subprocess.CompletedProcess:
    """Run ``python -m viewer.worker`` or, with ``child`` options, the same worker through ``viewer_child.py``."""
    head = [sys.executable, "-m", "viewer.worker"] if child is None else [
        sys.executable, str(CHILD), json.dumps(dict(child))]
    return subprocess.run([*head, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=child_env(), cwd=str(REPO), timeout=timeout, stdin=subprocess.DEVNULL)


def read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def remove(path: Path) -> None:
    """Teardown: delete a folder with log content (Windows may hold a file for a moment)."""
    from run_trial.dryrun import delete_tree
    delete_tree(Path(path))


def repo_listing() -> dict[str, tuple[int, int]]:
    """VWT-06: size and mtime of every file in the listed places, without ``__pycache__``. Nothing is opened."""
    files: list[Path] = []
    for top in ("src", "tests", "docs", "out", "ground_truth", "data/processed"):
        for folder, dirs, names in os.walk(REPO / top):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            files += [Path(folder) / n for n in names]
    files += list((REPO / "data").glob("*.csv"))
    return {f.relative_to(REPO).as_posix(): (f.stat().st_size, f.stat().st_mtime_ns) for f in files}


def git_status() -> str:
    return subprocess.run(["git", "status", "--porcelain", "-uall"], cwd=REPO, capture_output=True, text=True,
                          check=True).stdout


def split_cell(text: str) -> tuple[str, ...]:
    """Section 7.1 item 5: a cell split at ``;`` and ``|``, parts sorted."""
    return tuple(sorted(re.split(r"[;|]", text)))


def copy_file(src: Path, dest: Path) -> None:
    shutil.copyfile(src, dest)


# ---------------------------------------------------------------- made-up result folder (section 3.8)

HASH = "a" * 64                                       # the one input of a made-up result
MADE_WEIGHTS = {"w1": 0.5, "w2": 0.25, "w3": 0.25}


def uid(n: int) -> str:
    return f"{n:064x}"


def seal(files: dict[str, str], /, **head) -> dict[str, str]:
    """Put a ``result.json`` with the right hashes on the seven other files; ``head`` overrides its fields."""
    rest = {n: t for n, t in files.items() if n != "result.json"}
    body = {"format": "apviewer-result-1", "upload_id": "up_0123456789ab", "created_utc": "2026-12-28T10:15:00Z",
            "lock_on": True, "inputs_sha256": [HASH], "weights": MADE_WEIGHTS,
            "files": {n: hashlib.sha256(t.encode("utf-8")).hexdigest() for n, t in rest.items()}}
    return {**rest, "result.json": json.dumps({**body, **head})}


def made_result(ranks: Sequence[tuple[int, int]] = ((1, 1), (2, 1)), *, account: str = "svc_made",
                source: str = "ep-01", names: str = "made.exe", low: float = 1.0, high: float = 1.0,
                warnings: Sequence[Mapping] = (), zero_from: int = 10 ** 6) -> dict[str, str]:
    """The eight files of a made-up result: one path per (rank, tie_size); path 1 has two hops, the others one. Each
    hop has two events, and the second was logged a day earlier. Paths from rank ``zero_from`` on score 0."""
    from viewer import results
    rows: dict[str, list[dict]] = {n: [] for n in results.RESULT_COLUMNS}
    refs, hop_no = [], 0
    for n, (rank, tie) in enumerate(ranks, start=1):
        hops = []
        for k in range(2 if n == 1 else 1):
            hop_no += 1
            hop, first, second = f"H{hop_no:03d}", uid(2 * hop_no), uid(2 * hop_no + 1)
            hops.append(hop)
            rows["hops.csv"].append({
                "hop_id": hop, "source_host": source if k == 0 else "ep-02", "target_host": f"ep-0{k + 2}",
                "source_ip": "192.0.2.1", "first_utc_corrected": f"2026-09-24T05:{hop_no:02d}:45.911549Z",
                "protocol": "smb", "member_accounts": f"{account};{account}", "member_logon_uids": f"{first}|{second}"})
            rows["links.csv"] += [
                {"hop_id": hop, "link_rank": "", "method": "target_only", "confidence_tier": "D", "candidate_count": "0",
                 "time_delta_ms": "", "account_match": "none", "source_session_account": "",
                 "supporting_event_uids": ""}] if k else [
                {"hop_id": hop, "link_rank": r, "method": "source_4648", "confidence_tier": t, "candidate_count": "2",
                 "time_delta_ms": "12", "account_match": "direct", "source_session_account": account,
                 "supporting_event_uids": second} for r, t in (("2", "C"), ("1", "B"))]
            rows["hop_artefacts.csv"].append({"hop_id": hop, "names": names, "event_uids": first})
            rows["hop_identity_values.csv"].append(
                {"hop_id": hop, "account": account, "value": "1", "identity_status": "exposed",
                 "deciding_dump_event_uids": second, "open_session_uids": first})
            refs += [{"event_uid": u, "host": "ep-02", "channel": "Security", "event_id": "4624",
                      "record_id": 100 * hop_no + k, "event_utc": t} for k, (u, t) in enumerate([
                          (first, "2026-09-24T05:42:45.911549Z"), (second, "2026-09-23T23:59:59.5Z")])]
        length, found = 1 / rank, rank < zero_from
        rows["ranked_paths.csv"].append({
            "path_id": f"P{n:03d}", "rank": rank, "tie_size": tie, "score": f"{found * (0.5 * length + 0.25 * 0.5 + 0.25):.12f}",
            "length_score": f"{found * length:.12f}", "node_score": f"{found * 0.5:.12f}",
            "identity_coherence": f"{found * 1:.12f}",
            "identity_low": f"{low:.12f}", "identity_high": f"{high:.12f}", "n_hops": len(hops),
            "hop_ids": ";".join(hops), "hosts": ";".join(f"{source}>ep-0{k + 2}" for k in range(len(hops))),
            "technique_sequence": "T1021.002>T1569.002" if found else "", "best_tier_min": "D" if n == 1 else "B",
            "clock_unreliable": "1" if n == 2 else "0"})
    clock = [{"host": h, "status": "ok", "offset_ms": 1, "offset_unc_ms": 2, "n_pairs": 3, "host_has_events": True}
             for h in ("dc01", "ep-01")]
    summary = {"upload_id": "up_0123456789ab",
               "window": {"start_utc": "2026-09-24T05:00:00.000000Z", "end_utc": "2026-09-24T06:00:00.000000Z",
                          "source": "viewer_whole_range"},
               "clock": clock, "counts": {"events_loaded": 50, "events_in_window": 40, "hops": hop_no,
                                          "paths": len(ranks)},
               "seconds": {"P1": 0.1}, "warnings": list(warnings), "lock_on": True}
    return seal({"run_summary.json": json.dumps(summary),
                 "event_refs.csv": results._csv_text(refs, results.REF_COLUMNS),
                 **{n: results._csv_text(r, results.RESULT_COLUMNS[n]) for n, r in rows.items()}})


def write_result(folder: Path, files: Mapping[str, str]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return folder


def zip_result(files: Mapping[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def finished_upload(session: Path, files: Mapping[str, str]) -> Path:
    """A session folder with one finished upload that holds the given result."""
    from viewer import engine
    ws = engine.new_workspace(session)
    status = engine.new_status(ws.name, "run")
    status.update(state="done")
    engine.write_status(ws, status)
    write_result(ws / "viewer/result", files)
    return ws


# ---------------------------------------------------------------- pages (AppTest)

APP = REPO / "src/viewer/app.py"


def open_page(monkeypatch, session: Path, page: str | None = "Result"):
    """The viewer on a session folder, run once. No server and no browser. ``page`` None = the page the app picks."""
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("APVIEWER_SESSION", str(session))
    at = AppTest.from_file(str(APP), default_timeout=60)
    if page is not None:
        at.session_state["page"] = page
    return at.run()


def button(at, label: str):
    return next(b for b in at.button if b.label == label)


def go(at, page: str):
    """Pick a page in the sidebar."""
    return at.sidebar.radio(key="page").set_value(page).run()


# Workers of the page tests: they get the same arguments as ``viewer.worker`` and read no file.
def fake_worker(code: str) -> tuple[str, ...]:
    return (sys.executable, "-c", code)


SLEEPER = fake_worker("import time; time.sleep(120)")


def prepared_upload(session: Path, *, warnings: Sequence[Mapping] = (), state: str = "done", phase: str = "prepare",
                    code: str | None = None, args: Mapping | None = None, stopped_at: str | None = None) -> Path:
    """An upload with a made-up pre-check: dc01 and ep-01 with logs, the other two hosts without."""
    from viewer import engine
    ws = engine.new_workspace(session)
    status = engine.new_status(ws.name, phase)
    steps = [s["id"] for s in status["steps"]]
    last = steps.index(stopped_at) if stopped_at else (len(steps) if phase == "run" else steps.index("R1"))
    for s in status["steps"][:last]:
        s.update(state="done", seconds=1.5)
    if stopped_at:
        status["steps"][last].update(state=state, seconds=0.0 if state == "running" else 2.0)
    status.update(state=state, code=code, args=dict(args or {}), warnings=list(warnings))
    engine.write_status(ws, status)

    def log(channel: str, records: int) -> dict:
        return {"channel": channel, "records": records, "first_utc": "2026-09-24T05:00:00Z",
                "last_utc": "2026-09-24T06:00:00Z", "size_bytes": 69632}
    clock = [("dc01", "reference", 0, 0, True), ("ep-01", "ok", 1676, 125, True), ("ep-02", "none", None, None, False),
             ("ep-03", "stale", None, None, True)]
    engine._write_json(ws / "viewer/precheck.json", {
        "hosts": [{"host": "dc01", "logs": [log("security", 40), log("system", 7)]},
                  {"host": "ep-01", "logs": [log(c, 10 + n) for n, c in enumerate(
                      ("security", "sysmon", "system", "winrm", "powershell", "psclassic"))]}],
        "ignored": {"not_an_event_log": 0, "unknown_channel": 0, "no_records": 0},
        "span_utc": {"start_utc": "2026-09-24T05:00:00.250000Z", "end_utc": "2026-09-24T06:00:00.750000Z"},
        "clock": [{"host": h, "status": s, "offset_ms": o, "offset_unc_ms": u, "n_pairs": 3, "host_has_events": e}
                  for h, s, o, u, e in clock]})
    return ws


def planned_result(name: str) -> dict[str, str]:
    """A made-up result with the hops of one scenario's case (VWT-35): S03 other source host, S04 tie of an attack and
    a benign hop, S06 benign hops only, S07 one planned hop missing, S05 both planned hops in one path."""
    from viewer import results
    hops, ties = {
        "S03": ([("ep-01", "ep-03", "admin_it", "winrm")], [(1, 1)]),
        "S04": ([("ep-01", "ep-02", "admin_it", "smb"), ("ep-01", "ep-02", "svc_backup", "smb")], [(1, 2), (1, 2)]),
        "S05": ([("ep-01", "ep-02", "svc_backup", "smb"), ("ep-02", "ep-03", "admin_it", "winrm")], [(1, 1)]),
        "S06": ([("ep-01", "ep-03", "admin_it", "winrm"), ("ep-01", "ep-02", "admin_it", "smb_service")], [(1, 1), (2, 1)]),
        "S07": ([("ep-01", "ep-02", "svc_backup", "smb"), ("ep-01", "ep-02", "admin_it", "smb")], [(1, 2), (1, 2)]),
    }[name]
    files = made_result([*ties, (9, 1), (10, 1)])                       # the last paths only keep the hop ids in use
    tables = {n: list(csv.DictReader(io.StringIO(files[n], newline=""))) for n in ("hops.csv", "ranked_paths.csv")}
    for row, (source, target, account, protocol) in zip(tables["hops.csv"], hops):
        row.update(source_host=source, target_host=target, member_accounts=account, protocol=protocol)
    for row in tables["hops.csv"][len(hops):]:
        row.update(member_accounts="other", source_host="dc01")
    used = [r["hop_id"] for r in tables["hops.csv"]]
    groups = [used[:2], used[2:3], used[3:4]] if name == "S05" else [[u] for u in used]
    for row, ids in zip(tables["ranked_paths.csv"], groups):
        row.update(hop_ids=";".join(ids), n_hops=str(len(ids)))
    tables["ranked_paths.csv"] = tables["ranked_paths.csv"][:len(groups)]
    return seal({**files, **{n: results._csv_text(r, results.RESULT_COLUMNS[n]) for n, r in tables.items()}})


def pick_scenario(at, name: str):
    """Press a scenario's button on page 4."""
    return next(b for b in at.main.button if b.label == name).click().run()


def table(at, column: str):
    """The first table on the page that has this column."""
    return next(d for d in at.dataframe if column in d.value.columns)


def select_path(at, row: int):
    """Select a row of the path table, as a click does."""
    at.session_state[table(at, "Rank").key] = {"selection": {"rows": [row], "columns": [], "cells": []}}
    return at.run()


def shown(at) -> list[str]:
    """What the page's main part shows: texts, tables, graph, switches and expanders, in page order per kind."""
    main = at.main
    kinds = ("title", "subheader", "text", "caption", "markdown", "error", "info", "warning")
    return [str(e.value) for k in kinds for e in getattr(main, k)] + [
        d.value.to_csv(index=False) for d in main.dataframe] + [
        g.proto.spec for g in main.get("graphviz_chart")] + [t.label for t in main.toggle] + [
        e.label for e in main.expander]


def page_order(at) -> list[str]:
    """The section titles of the main part and its graph and path table, top to bottom."""
    out = []
    for node in at.main:
        kind = getattr(node, "type", "")
        if kind == "subheader":
            out.append(node.value)
        elif kind == "graphviz_chart":
            out.append("(graph)")
        elif kind == "dataframe" and "Rank" in node.value.columns:
            out.append("(paths)")
    return out


def _strings(node) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif hasattr(node, "ListFields"):
        for _field, value in node.ListFields():
            yield from _strings(value)
    elif isinstance(node, Mapping):
        for k, v in node.items():
            yield from _strings(k)
            yield from _strings(v)
    elif not isinstance(node, (bytes, int, float)) and hasattr(node, "__iter__"):
        for v in node:
            yield from _strings(v)


def page_strings(at) -> list[str]:
    """Every text of every element that is sent to the browser, sidebar included, and every table cell."""
    out = [s for node in at._tree if getattr(node, "proto", None) is not None for s in _strings(node.proto)]
    for d in at.dataframe:
        out += [*map(str, d.value.columns), *(str(c) for row in d.value.itertuples(index=False) for c in row)]
    return out


FORBIDDEN = re.compile(r"detect|stolen|attacker|probability|reduces false positives|evaluation|accuracy|precision|"
                       r"recall|\bF1\b", re.I)
ALLOWED = ("Exposed does not mean stolen", "It is not a probability", "it is not a probability")


def forbidden_words(at) -> list[str]:
    """VWT-34: the words of sections 3.6 (page 4) and 3.7 found on the page."""
    found = []
    for text in page_strings(at):
        for ok in ALLOWED:
            text = text.replace(ok, "")
        found += FORBIDDEN.findall(text)
    return sorted(set(found))
