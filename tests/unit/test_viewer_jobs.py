"""The page's side of the worker (spec 09_viewer sections 3.2, 4.1: VW-07, VW-17), without Streamlit and without real
logs: VWT-19 and VWT-71. The workers here are small stand-ins that read nothing.
"""
from __future__ import annotations

import errno
import os
import time
from pathlib import Path

import pytest

import viewer_fixtures as vf
from viewer import engine, jobs, params
from viewer.messages import EXIT_CLEAN, EXIT_REPO, Stop

QUICK = vf.fake_worker("pass")
# Writes the final state of its phase with the worker's own function: argv = phase --workspace <ws> --id <id> ...
# WHY not a plain write: the page reads the file at the same time and could see it half-written.
FINISH = vf.fake_worker("import sys, pathlib; from viewer import engine; ws = pathlib.Path(sys.argv[3]); "
                        "s = engine.read_status(ws); s['state'] = 'done'; s['args'] = {'argv': sys.argv[1:]}; "
                        "engine.write_status(ws, s)")


@pytest.fixture()
def made(monkeypatch):
    """Jobs with a given worker command; its processes are stopped at the end."""
    all_jobs = []

    def make(command, **kw) -> jobs.Jobs:
        monkeypatch.setattr(jobs, "WORKER", command)
        all_jobs.append(jobs.Jobs(**kw))
        return all_jobs[-1]
    yield make
    for j in all_jobs:
        j.stop()


def settled(j: jobs.Jobs, ws: Path) -> dict | None:
    end = time.monotonic() + 20
    while time.monotonic() < end:
        status = j.status(ws)
        if status is None or status["state"] != "running":
            return status
        time.sleep(0.05)
    raise AssertionError("the worker did not end")


def alive(pid: int) -> bool:
    import subprocess
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    return str(pid) in out


def private(ws: Path) -> list[str]:
    return [p.name for p in engine.private_paths(ws, ws.name) if p.exists()]


# ---------------------------------------------------------------- VWT-19

def test_vwt19_a_second_upload_is_refused_while_one_runs(made, tmp_path):
    j = made(vf.SLEEPER)
    first = j.upload(tmp_path, b"zip")
    assert j.status(first)["state"] == "running" and j.busy()
    with pytest.raises(Stop) as stop:
        j.upload(tmp_path, b"zip")
    assert stop.value.code == "U-BUSY" and [p.name for p in tmp_path.iterdir()] == [first.name]
    with pytest.raises(Stop) as stop:
        j.run(first)
    assert stop.value.code == "U-BUSY"
    assert j.delete(first) and not first.exists() and not j.busy()
    assert j.upload(tmp_path, b"zip").exists()


def test_a_zip_over_the_limit_starts_nothing(made, tmp_path):
    j = made(vf.SLEEPER)
    with pytest.raises(Stop) as stop:
        j.upload(tmp_path, b"x" * (params.MB + 1), max_bytes=params.MB)
    assert (stop.value.code, stop.value.args_) == ("U-ZIP-SIZE", {"limit": 1})
    assert list(tmp_path.iterdir()) == [] and not j.busy()


def test_the_limit_itself_is_accepted(made, tmp_path):
    ws = made(vf.SLEEPER).upload(tmp_path, b"x" * params.MB, max_bytes=params.MB)
    assert (ws / "upload.zip").stat().st_size == params.MB


@pytest.mark.parametrize("number,code", [(errno.ENOSPC, "F-DISK"), (errno.EACCES, "F-UNEXPECTED")])
def test_a_zip_that_cannot_be_written(made, monkeypatch, tmp_path, number, code):
    j = made(vf.SLEEPER)

    def fail(self, _data):
        raise OSError(number, "x")
    monkeypatch.setattr(Path, "write_bytes", fail)
    with pytest.raises(Stop) as stop:
        j.upload(tmp_path, b"zip")
    assert stop.value.code == code and list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------- VWT-71: how a worker can end

def test_vwt71_both_phases_and_the_range(made, tmp_path):
    j = made(FINISH)
    ws = j.upload(tmp_path, b"zip")
    s = settled(j, ws)
    assert (s["phase"], s["state"]) == ("prepare", "done")
    assert s["args"]["argv"] == ["prepare", "--workspace", str(ws), "--id", ws.name]
    j.run(ws, "2026-09-24T05:00:00Z", "2026-09-24T06:00:00Z")              # right after "done": the process may still end
    s = settled(j, ws)
    assert (s["phase"], s["state"]) == ("run", "done")
    assert s["args"]["argv"][5:] == ["--start", "2026-09-24T05:00:00Z", "--end", "2026-09-24T06:00:00Z"]
    j.run(ws)                                                              # a finished upload is never run again
    assert not j.busy()


def test_vwt71_a_worker_that_ends_without_a_state(made, tmp_path):
    j = made(QUICK)
    ws = j.upload(tmp_path, b"zip")
    s = settled(j, ws)
    assert (s["state"], s["code"], private(ws)) == ("failed", "F-UNEXPECTED", [])


def test_vwt71_a_running_state_without_a_process(made, tmp_path):
    ws = vf.prepared_upload(tmp_path, state="running", stopped_at="P5")
    (ws / "upload.zip").write_bytes(b"x")
    s = made(QUICK).status(ws)
    assert (s["state"], s["code"], s["steps"][4]["state"], private(ws)) == ("failed", "F-UNEXPECTED", "failed", [])


def test_vwt71_timeout_stops_the_worker(made, tmp_path):
    j = made(vf.SLEEPER, timeout_s=0.5)
    ws = j.upload(tmp_path, b"zip")
    pid = j._job.process.pid
    s = settled(j, ws)
    assert (s["state"], s["code"], private(ws)) == ("failed", "F-TIMEOUT", []) and not alive(pid)


@pytest.mark.parametrize("rc,code", [(EXIT_CLEAN, "F-CLEAN"), (EXIT_REPO, "F-REPO")])
def test_vwt71_the_two_codes_known_only_from_the_exit_code(made, tmp_path, rc, code):
    j = made(vf.fake_worker(f"raise SystemExit({rc})"))
    ws = j.upload(tmp_path, b"zip")
    assert settled(j, ws) is None and j.notice == code and not ws.exists()


def test_vwt71_a_worker_that_deleted_its_folder(made, tmp_path):
    """Deleted with the worker's own function, which tries again while the page has a file open."""
    j = made(vf.fake_worker("import pathlib, sys, time; from viewer import engine; "
                            "engine.discard(pathlib.Path(sys.argv[3])); time.sleep(0.5); "
                            f"raise SystemExit({EXIT_CLEAN})"))
    ws = j.upload(tmp_path, b"zip")
    assert settled(j, ws) is None and j.notice == "F-CLEAN"


def test_vwt71_private_files_that_stay_remove_the_upload(made, monkeypatch, tmp_path):
    j = made(QUICK)
    monkeypatch.setattr(engine, "clean_private", lambda *_a: False)
    ws = j.upload(tmp_path, b"zip")
    assert settled(j, ws) is None and j.notice == "F-CLEAN" and not ws.exists()


def test_a_worker_that_cannot_be_started(made, tmp_path):
    j = made((str(tmp_path / "missing.exe"),))
    (tmp_path / "s").mkdir()
    ws = j.upload(tmp_path / "s", b"zip")
    s = j.status(ws)
    assert (s["state"], s["code"], private(ws)) == ("failed", "F-UNEXPECTED", [])


# ---------------------------------------------------------------- VWT-72: delete, and which upload is shown

def test_vwt72_delete_stops_a_running_worker(made, tmp_path):
    j = made(vf.SLEEPER)
    ws = j.upload(tmp_path, b"zip")
    pid = j._job.process.pid
    assert j.delete(ws) and not alive(pid) and list(tmp_path.iterdir()) == [] and j.notice is None


def test_vwt72_delete_that_fails_is_told(made, monkeypatch, tmp_path):
    j = made(vf.SLEEPER)
    ws = vf.prepared_upload(tmp_path)
    monkeypatch.setattr(engine, "discard", lambda _ws: None)
    assert not j.delete(ws) and j.notice == "F-CLEAN"


def test_vwt72_a_new_upload_keeps_results_and_drops_the_rest(made, tmp_path):
    done = vf.finished_upload(tmp_path, vf.made_result())
    waiting, refused = vf.prepared_upload(tmp_path), vf.prepared_upload(tmp_path, state="refused", code="U-ZIP",
                                                                       stopped_at="P1")
    new = made(vf.SLEEPER).upload(tmp_path, b"zip")
    assert done.exists() and new.exists() and not waiting.exists() and not refused.exists()
    assert jobs.newest_upload(tmp_path) == new


def test_newest_upload_ignores_other_folders(tmp_path):
    assert jobs.newest_upload(tmp_path) is None
    (tmp_path / "open_0123456789ab").mkdir()
    (tmp_path / "up_x").mkdir()
    (tmp_path / "up_0123456789ab").write_text("a file")
    assert jobs.newest_upload(tmp_path) is None
    a = vf.prepared_upload(tmp_path)
    time.sleep(0.05)
    b = vf.prepared_upload(tmp_path)
    os.utime(a)
    assert jobs.newest_upload(tmp_path) == b


def test_reading_the_status_survives_a_locked_moment(monkeypatch, tmp_path):
    """Windows refuses to open the file in the moment the worker replaces it."""
    ws, real, calls = vf.prepared_upload(tmp_path), Path.read_text, []

    def busy(self, *a, **kw):
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError
        return real(self, *a, **kw)
    monkeypatch.setattr(Path, "read_text", busy)
    assert engine.read_status(ws)["state"] == "done" and len(calls) == 3
