"""Real development logs through pages 1, 2 and 3 with the real worker (spec 09_viewer section 11 step 3): VWT-03 for
the pages, VWT-76. The browser itself is not used here; VWT-65 does that by hand.

A failure names counts, codes and ids only, never a cell (section 0.1). Uploads are deleted in teardown.
"""
from __future__ import annotations

import shutil
import time
import zipfile
from datetime import datetime

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from clock_offset.run import db_path                                       # noqa: E402
from test_viewer_real import forms, need, private_texts, study_window      # noqa: E402
from viewer import engine, jobs                                            # noqa: E402

pytestmark = pytest.mark.slow


@pytest.fixture()
def session(tmp_path):
    folder = tmp_path / "session"
    folder.mkdir()
    yield folder
    vf.remove(tmp_path)


def zipped(trial: str, tmp_path, extra: str | None = None) -> tuple[str, bytes, str]:
    path = vf.zip_trial(need(trial), tmp_path / f"{trial}.zip")
    if extra:
        with zipfile.ZipFile(path, "a", zipfile.ZIP_DEFLATED) as z:
            source = next(i for i in z.infolist() if "/dc01/" in i.filename)
            z.writestr(extra, z.read(source))
    return path.name, path.read_bytes(), "application/zip"


def clicked(at, label: str):
    vf.button(at, label).click().run()
    return at


def wait(at, session, seen: list[str]):
    """Let the page poll until the worker's phase ends; every text it shows on the way is collected."""
    end = time.monotonic() + 180
    while time.monotonic() < end:
        at.run()
        seen += vf.page_strings(at)
        ws = jobs.newest_upload(session)
        if len(at.exception) or ws is None or engine.read_status(ws)["state"] != "running":
            break
        time.sleep(0.3)
    at.run()
    seen += vf.page_strings(at)
    assert len(at.exception) == 0
    return engine.read_status(jobs.newest_upload(session))


def outcome(status) -> tuple:
    return status["phase"], status["state"], status["code"]


def test_vwt76_vwt03_s02_from_upload_to_result(monkeypatch, tmp_path, session):
    data = zipped("s02_t00", tmp_path)
    seen: list[str] = []
    at = vf.open_page(monkeypatch, session, None)
    at.file_uploader[0].set_value(data).run()
    assert outcome(wait(at, session, seen)) == ("prepare", "done", None)
    ws = jobs.newest_upload(session)
    rows = vf.table(at, "Host").value
    assert int(rows["Logs"].sum()) == 9 and not vf.button(at, "Run").disabled
    shutil.copyfile(db_path(ws, ws.name), tmp_path / "copy.sqlite3")
    assert outcome(wait(clicked(at, "Run"), session, seen)) == ("run", "done", None)
    assert at.title[0].value == "Run" and list(vf.table(at, "Step").value["State"]) == ["done"] * 15
    seen += vf.page_strings(vf.go(at, "Upload"))
    clicked(vf.go(at, "Run"), "Show the result")
    listed = vf.table(at, "Rank").value
    assert (at.title[0].value, len(listed), "Showing 5 of 5 paths" in vf.shown(at)) == ("Result", 5, True)
    for n in range(len(listed)):
        seen += vf.page_strings(vf.select_path(at, n))
    texts = private_texts(tmp_path / "copy.sqlite3")
    wanted = set().union(*(forms(t) for t in texts))
    places = {"pages": "\n".join(set(seen)), "viewer.log": (session / "viewer.log").read_text(encoding="utf-8")}
    hits = {name: k for name, body in places.items() if (k := sum(w in body for w in wanted))}
    print(f"s02_t00: {len(texts)} private texts, {len(set(seen))} page texts")
    assert len(texts) > 200 and len(set(seen)) > 100 and hits == {}
    assert vf.forbidden_words(at) == []
    clicked(at, "Delete this upload")
    assert [p.name for p in session.iterdir()] == ["viewer.log"]


def test_vwt76_a_chosen_range_on_s04(monkeypatch, tmp_path, session):
    start, end = (datetime.fromisoformat(t).replace(tzinfo=None, microsecond=0) for t in study_window("s04_t00"))
    at = vf.open_page(monkeypatch, session, None)
    at.file_uploader[0].set_value(zipped("s04_t00", tmp_path)).run()
    assert outcome(wait(at, session, [])) == ("prepare", "done", None)
    at.main.radio[0].set_value("Choose a range").run()
    a, b = at.main.datetime_input
    a.set_value(start)
    b.set_value(end)
    at.run()
    assert outcome(wait(clicked(at, "Run"), session, [])) == ("run", "done", None)
    summary = vf.read_json(jobs.newest_upload(session) / "viewer/result/run_summary.json")
    assert (summary["window"]["source"], summary["counts"]["hops"], summary["counts"]["paths"]) == (
        "viewer_user_range", 25, 5)


def test_vwt76_an_extra_host_folder_is_refused(monkeypatch, tmp_path, session):
    at = vf.open_page(monkeypatch, session, None)
    at.file_uploader[0].set_value(zipped("s02_t00", tmp_path, "upload/SRV01/Security.evtx")).run()
    status = wait(at, session, [])
    assert outcome(status) == ("prepare", "refused", "U-HOST") and status["args"] == {"folder": "SRV01"}
    assert any('"SRV01" is not one of the four lab hosts.' in t for t in vf.shown(at))
    assert [p.name for p in engine.private_paths(jobs.newest_upload(session), jobs.newest_upload(session).name)
            if p.exists()] == []


def test_vwt39_a_saved_result_given_to_the_upload_page(monkeypatch, session):
    at = vf.open_page(monkeypatch, session, None)
    at.file_uploader[0].set_value(("saved.zip", vf.zip_result(vf.made_result()), "application/zip")).run()
    assert outcome(wait(at, session, [])) == ("prepare", "refused", "U-NO-EVTX")
