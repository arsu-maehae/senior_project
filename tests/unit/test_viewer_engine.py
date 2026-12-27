"""Engine, worker and study lock of the viewer without real logs (spec 09_viewer): VWT-05, VWT-28, VWT-40..46,
VWT-62, VWT-63, and the worker's behaviour on an unexpected error, a full disk and a file that cannot be deleted."""
from __future__ import annotations

import csv
import errno
import re
import subprocess
import sys
from pathlib import Path

import pytest

import clock_fixtures as cf
import real_data
import viewer_fixtures as vf
from archive_fixtures import make_link
from clock_offset.params import DEVELOPMENT_TRIALS
from viewer import engine, messages, params, results, worker, zipcheck
from viewer.messages import Stop

UP = "up_0123456789ab"
VIEWER = vf.REPO / "src/viewer"


# ---------------------------------------------------------------- static checks

def test_vwt05_forbidden_words_in_the_source():
    words = ("SELECT *", "command_line", "raw_event", "field_values_json", "unsafe_allow_html", "print(exc")
    hits = [(f.name, w) for f in VIEWER.glob("*.py") for w in words if w.lower() in f.read_text("utf-8").lower()]
    assert hits == []


def test_vw02_streamlit_is_not_imported_by_the_engine():
    code = "import sys, viewer.engine, viewer.worker, viewer.results; print('streamlit' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=vf.child_env())
    assert done.stdout.strip() == "False"
    assert [f.name for f in VIEWER.glob("*.py") if f.name != "app.py"
            and re.search(r"^\s*(import|from) streamlit", f.read_text("utf-8"), re.M)] == []


def test_section_51_values():
    got = {n: getattr(params, n) for n in ("MAX_ZIP_MB", "MAX_FILE_MB", "MAX_TOTAL_MB", "MAX_ENTRIES", "DISK_FACTOR",
                                           "WORKER_TIMEOUT_S", "MAX_SAVED_MB", "MAX_SAVED_UNPACKED_MB", "TOP_PATHS",
                                           "SESSION_PREFIX")}
    assert got == {"MAX_ZIP_MB": 100, "MAX_FILE_MB": 1024, "MAX_TOTAL_MB": 1536, "MAX_ENTRIES": 200, "DISK_FACTOR": 6,
                   "WORKER_TIMEOUT_S": 1800, "MAX_SAVED_MB": 20, "MAX_SAVED_UNPACKED_MB": 50, "TOP_PATHS": 5,
                   "SESSION_PREFIX": "apviewer_"}


# ---------------------------------------------------------------- VWT-62 study lock

def approved_rows() -> list[dict[str, str]]:
    return vf.read_csv(VIEWER / "approved_files.csv")


def test_vwt62_approved_list():
    rows = approved_rows()
    assert list(rows[0]) == ["sha256", "trial_id", "host", "channel"]
    assert len(rows) == 126 and len({r["sha256"] for r in rows}) == 126
    assert {r["trial_id"] for r in rows} == set(DEVELOPMENT_TRIALS)
    assert zipcheck.load_approved() == frozenset(r["sha256"] for r in rows)


def test_vwt62_approved_list_equals_the_manifest():
    manifest = vf.REPO / "data/manifest.csv"
    if not manifest.exists():
        real_data.missing_input("data/manifest.csv")
    want = sorted((r["sha256"], f"{r['scenario']}_{r['trial']}", r["host"], r["channel"])
                  for r in vf.read_csv(manifest) if f"{r['scenario']}_{r['trial']}" in DEVELOPMENT_TRIALS)
    same = want == [tuple(r.values()) for r in approved_rows()]
    assert same


def test_vwt62_lock_flag_and_decision_file_agree():
    if params.STUDY_LOCK:
        assert params.STUDY_LOCK_DECISION == ""
    else:
        assert re.fullmatch(r"\d{3}", params.STUDY_LOCK_DECISION)
        assert list((vf.REPO / "docs/decisions").glob(f"{params.STUDY_LOCK_DECISION}-*.md"))


# ---------------------------------------------------------------- warnings (VWT-40, 41, 44, 45)

ALL = {"security", "sysmon", "system", "winrm", "powershell"}


def test_vwt40_vwt41_missing_hosts_and_logs():
    got = engine.log_warnings({"dc01": ALL - {"sysmon"}, "ep-01": ALL | {"psclassic"}, "ep-03": {"security", "system"}})
    assert got == [{"code": "W-HOST-MISSING", "args": {"host": "ep-02"}},
                   {"code": "W-LOG-MISSING", "args": {"host": "dc01", "channel": "sysmon"}},
                   {"code": "W-LOG-MISSING", "args": {"host": "ep-03", "channel": "sysmon"}},
                   {"code": "W-LOG-MISSING", "args": {"host": "ep-03", "channel": "winrm"}},
                   {"code": "W-LOG-MISSING", "args": {"host": "ep-03", "channel": "powershell"}}]


def clock_row(host: str, status: str, events: bool = True) -> dict:
    return {"host": host, "offset_status": status, "offset_ms": 1, "offset_unc_ms": 2, "n_pairs": 3,
            "host_has_events": events}


def test_vwt44_vwt45_clock_warnings():
    rows = [clock_row("dc01", "reference"), clock_row("ep-01", "none"), clock_row("ep-02", "stale"),
            clock_row("ep-03", "wide")]
    assert [(w["code"], w["args"]["host"]) for w in engine.clock_warnings(rows)] == [
        ("W-CLOCK", "ep-01"), ("W-CLOCK", "ep-02"), ("W-CLOCK-WIDE", "ep-03")]
    assert engine.clock_warnings([clock_row("ep-01", "none", False), clock_row("ep-02", "ok")]) == []


SPAN = {"start_utc": "2026-10-20T00:00:00.000000Z", "end_utc": "2026-11-05T00:00:00.000000Z"}


def window_ws(tmp_path: Path) -> Path:
    """A workspace with clock files where ep-01 has events and no offset."""
    ws = engine.new_workspace(tmp_path, UP)
    sha = cf.write_changes(cf.changes_path(ws, UP))
    cf.write_offsets(cf.offsets_path(ws, UP), UP, "a" * 64, cf.offsets_spec(ep_01=(None, "none", True)),
                     changes_sha=sha)
    (ws / "data/manifest.csv").write_text(
        "scenario,trial,host,first_event_utc,last_event_utc\n"
        f"up,{UP[3:]},dc01,{SPAN['start_utc']},{SPAN['end_utc']}\n", encoding="utf-8")
    return ws


def test_vwt44_a_range_that_starts_before_the_date_runs_with_an_uncorrected_host(tmp_path):
    ws = window_ws(tmp_path)
    row = engine.window_step(ws, UP, None, None, "a" * 64)
    assert (row["window_source"], row["margin_start_s"], row["margin_end_s"]) == ("viewer_whole_range", 0, 0)
    assert vf.read_csv(ws / "data/trial_windows.csv")[0]["start_utc"] == "2026-10-20T00:00:00.000Z"


def test_a_range_that_starts_after_the_date_is_refused_with_an_uncorrected_host(tmp_path):
    ws = window_ws(tmp_path)
    with pytest.raises(Stop) as e:
        engine.window_step(ws, UP, "2026-10-27T00:00:00Z", "2026-10-28T00:00:00Z", "a" * 64)
    assert e.value.code == "P-CLOCK-LATE" and not (ws / "data/trial_windows.csv").exists()


# ---------------------------------------------------------------- VWT-28 range

@pytest.mark.parametrize("lo,hi", [("2026-10-21T00:00:00Z", "2026-10-21T00:00:00Z"),
                                   ("2026-10-22T00:00:00Z", "2026-10-21T00:00:00Z"),
                                   ("2026-11-05T00:00:00Z", "2026-11-06T00:00:00Z"),
                                   ("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z"), ("yesterday", "today"), ("", "")])
def test_vwt28_empty_or_outside_range(tmp_path, lo, hi):
    with pytest.raises(Stop) as e:
        engine.check_range(lo, hi, SPAN)
    assert e.value.code == "U-RANGE"
    with pytest.raises(Stop) as e:
        engine.window_step(window_ws(tmp_path), UP, lo, hi, "a" * 64)
    assert e.value.code == "U-RANGE"


def test_vwt28_overlapping_range_is_accepted():
    engine.check_range("2026-10-01T00:00:00Z", "2026-10-20T00:00:01Z", SPAN)


# ---------------------------------------------------------------- VWT-63 F-REPO

def prepare(ws: Path) -> int:
    return worker.main(["prepare", "--workspace", str(ws), "--id", ws.name])


def test_vwt63_workspace_inside_the_repo(monkeypatch, tmp_path):
    """The repo is a stand-in, so a fault in the check could not touch the real one."""
    fake = tmp_path / "repo"
    fake.mkdir()
    monkeypatch.setattr(engine, "REPO", fake)
    ws = engine.new_workspace(fake, UP)
    (ws / "upload.zip").write_bytes(b"x")
    assert prepare(ws) == messages.EXIT_REPO
    assert (ws / "upload.zip").exists() and not (ws / "viewer/status.json").exists()       # nothing written or deleted
    assert not (fake / "viewer.log").exists()


@pytest.mark.parametrize("name", ["out", "data"])
def test_vwt63_junction_into_the_repo(tmp_path, name):
    ws = engine.new_workspace(tmp_path, UP)
    (ws / name).rmdir()
    target = vf.REPO / "docs"                                       # any folder of the repo; it must stay untouched
    before = sorted(p.name for p in target.iterdir())
    if not make_link(ws / name, target):
        pytest.skip("neither a symlink nor a junction can be created here")
    try:
        assert prepare(ws) == messages.EXIT_REPO
        assert engine.clean_private(ws, UP) is False                # a clean-up must never follow the link
        assert not (ws / "viewer/status.json").exists()
    finally:
        (ws / name).rmdir() if not (ws / name).is_symlink() else (ws / name).unlink()
    assert sorted(p.name for p in target.iterdir()) == before


def test_worker_id_must_have_the_shape_and_name_the_folder(tmp_path):
    ws = engine.new_workspace(tmp_path, UP)
    for bad in ("s02_t02", "up_0123456789AB", "up_00", "up_ffffffffffff"):
        with pytest.raises(SystemExit):
            worker.main(["prepare", "--workspace", str(ws), "--id", bad])
    with pytest.raises(SystemExit):
        worker.main(["run", "--workspace", str(ws), "--id", UP, "--start", "2026-10-21T00:00:00Z"])


# ---------------------------------------------------------------- worker: failures

SECRET = "net use secret words"


def failing(monkeypatch, tmp_path: Path, exc: BaseException) -> tuple[Path, int]:
    def step(_ctx):
        raise exc
    ws = engine.new_workspace(tmp_path, UP)
    (ws / "upload.zip").write_bytes(b"x")
    monkeypatch.setitem(engine.STEP_FUNCS, "P1", step)
    return ws, prepare(ws)


def test_unexpected_error_logs_type_and_place_but_never_the_text(monkeypatch, tmp_path, capfd):
    ws, rc = failing(monkeypatch, tmp_path, KeyError(SECRET))
    status, log = vf.read_json(ws / "viewer/status.json"), (tmp_path / "viewer.log").read_text("utf-8")
    assert rc == messages.EXIT_FAILED
    assert (status["state"], status["code"]) == ("failed", "F-UNEXPECTED")
    assert re.search(r"up_0123456789ab P1 failed \d+\.\d F-UNEXPECTED KeyError test_viewer_engine:\d+$", log.strip())
    out = capfd.readouterr()
    clean = [SECRET in t for t in (log, out.out, out.err, (ws / "viewer/status.json").read_text("utf-8"))]
    assert clean == [False] * 4
    assert not (ws / "upload.zip").exists()                                                # VW-07


def test_full_disk(monkeypatch, tmp_path):
    ws, rc = failing(monkeypatch, tmp_path, OSError(errno.ENOSPC, "x"))
    assert rc == messages.EXIT_FAILED and vf.read_json(ws / "viewer/status.json")["code"] == "F-DISK"


def test_a_private_file_that_stays_removes_the_whole_upload(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "clean_private", lambda ws, uid: False)
    ws, rc = failing(monkeypatch, tmp_path, KeyError("x"))
    assert rc == messages.EXIT_CLEAN and not ws.exists()
    assert "F-CLEAN" in (tmp_path / "viewer.log").read_text("utf-8")


def test_status_file_shape(monkeypatch, tmp_path):
    ws, _ = failing(monkeypatch, tmp_path, Stop("U-ZIP-SIZE", {"limit": 100}))
    s = vf.read_json(ws / "viewer/status.json")
    assert list(s) == ["upload_id", "phase", "state", "steps", "code", "args", "warnings"]
    assert [x["id"] for x in s["steps"]] == [f"P{i}" for i in range(1, 9)] + [f"R{i}" for i in range(1, 8)]
    assert s["steps"][0]["state"] == "refused" and {x["state"] for x in s["steps"][1:]} == {"waiting"}
    assert (s["phase"], s["state"], s["code"], s["args"]) == ("prepare", "refused", "U-ZIP-SIZE", {"limit": 100})


def test_close_stopped_worker(tmp_path):
    """What the page calls when a worker ended without a final state (VW-07)."""
    ws = engine.new_workspace(tmp_path, UP)
    for rel in engine.private_paths(ws, UP):
        rel.parent.mkdir(parents=True, exist_ok=True)
        rel.write_bytes(b"x")
    assert engine.close_stopped(ws, UP, "F-TIMEOUT") == "F-TIMEOUT"
    assert [p.name for p in engine.private_paths(ws, UP) if p.exists()] == []
    s = vf.read_json(ws / "viewer/status.json")
    assert (s["state"], s["code"]) == ("failed", "F-TIMEOUT")


# ---------------------------------------------------------------- results

def test_result_names_are_cleaned():
    assert results.clean_names("svc.exe;a b;C:\\x\\y.exe;" + "n" * 65) == "svc.exe;a b;(name hidden);(name hidden)"
    assert results.clean_names("") == "" and results.clean_names("ok\n") == "(name hidden)"


def test_event_refs_fail_on_an_uid_the_database_does_not_hold():
    import sqlite3
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE events (event_uid, host, channel, event_id, record_id, event_utc)")
    con.execute("INSERT INTO events VALUES ('a', 'ep-01', 'Security', 4624, 7, 't')")
    assert results.event_refs(con, {"a"}) == [{"event_uid": "a", "host": "ep-01", "channel": "Security",
                                               "event_id": 4624, "record_id": 7, "event_utc": "t"}]
    with pytest.raises(KeyError):
        results.event_refs(con, {"a", "b"})


def test_result_columns_are_the_spec_table():
    spec = (vf.REPO / "docs/specs/09_viewer.md").read_text(encoding="utf-8")
    for name, columns in results.RESULT_COLUMNS.items():
        line = next(x for x in spec.splitlines() if x.startswith(f"| `{name}` |"))
        assert ", ".join(f"`{c}`" for c in columns) in line, name
