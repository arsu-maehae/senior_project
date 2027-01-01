"""Pages 1 and 2 on made-up uploads (spec 09_viewer section 3.6), through Streamlit's AppTest: VWT-19 and VWT-34 on
the page, VWT-73 (pre-check), VWT-74 (range), VWT-75 (run page, reload, delete). No real log is read.
"""
from __future__ import annotations

import sys
from datetime import datetime

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from viewer import engine, jobs                                            # noqa: E402

ZIP = ("logs.zip", b"made up", "application/zip")


@pytest.fixture()
def sleeper(monkeypatch):
    """Every worker the page starts only sleeps; all are stopped at the end."""
    started, real = [], jobs.subprocess.Popen

    def popen(command, **kw):
        process = real(command, **kw)
        if tuple(command[:3]) == vf.SLEEPER:               # not the taskkill of a stop
            started.append((command, process))
        return process
    monkeypatch.setattr(jobs, "WORKER", vf.SLEEPER)
    monkeypatch.setattr(jobs.subprocess, "Popen", popen)
    yield started
    for _c, p in started:
        jobs.kill_tree(p)


def text(at) -> str:
    return "\n".join(vf.shown(at))


def pick_zip(at, name_bytes=ZIP):
    at.file_uploader[0].set_value(name_bytes).run()
    assert len(at.exception) == 0
    return at


def steps(at):
    return vf.table(at, "Step").value


# ---------------------------------------------------------------- upload

def test_the_app_starts_on_the_upload_page(monkeypatch, tmp_path):
    at = vf.open_page(monkeypatch, tmp_path, None)
    assert len(at.exception) == 0 and at.title[0].value == "Upload"
    assert at.sidebar.radio(key="page").options == ["Upload", "Run", "Result", "Scenario check"]
    assert len(at.file_uploader) == 1 and len(at.dataframe) == 0
    assert vf.button(at, "Delete this upload").disabled


def test_an_upload_starts_one_worker_and_frees_the_widget(monkeypatch, tmp_path, sleeper):
    at = vf.open_page(monkeypatch, tmp_path, None)
    key = at.file_uploader[0].key
    pick_zip(at)
    ws = jobs.newest_upload(tmp_path)
    assert (ws / "upload.zip").read_bytes() == ZIP[1] and len(sleeper) == 1
    assert at.file_uploader[0].key != key and at.file_uploader[0].value is None
    assert list(steps(at)["Step"])[:2] == ["Check the zip", "Unpack"] and len(steps(at)) == 8
    assert not vf.button(at, "Delete this upload").disabled


def test_vwt19_busy_on_the_page(monkeypatch, tmp_path, sleeper):
    at = pick_zip(vf.open_page(monkeypatch, tmp_path, None))
    pick_zip(at)
    assert "[U-BUSY]" in text(at) and len(sleeper) == 1 and len(list(tmp_path.iterdir())) == 1
    other = vf.open_page(monkeypatch, tmp_path, None)                      # a reload, or a second tab
    assert other.title[0].value == "Upload" and len(steps(other)) == 8 and len(sleeper) == 1
    assert "[U-BUSY]" in text(pick_zip(other)) and len(sleeper) == 1


def test_a_running_step_shows_time_and_files(monkeypatch, tmp_path, sleeper):
    at = pick_zip(vf.open_page(monkeypatch, tmp_path, None))
    ws = jobs.newest_upload(tmp_path)
    status = engine.read_status(ws)
    for s in status["steps"][:4]:
        s.update(state="done", seconds=1.25)
    status["steps"][4]["state"] = "running"
    engine.write_status(ws, status)
    raw, out = ws / "data/raw/up" / ws.name[3:] / "dc01", ws / "data/processed/jsonl" / ws.name / "per_file/dc01"
    for folder, names in ((raw, ("a.evtx", "b.evtx", "c.evtx")), (out, ("a.jsonl",))):
        folder.mkdir(parents=True)
        for n in names:
            (folder / n).write_bytes(b"")
    rows = steps(at.run())
    assert list(rows["State"])[:6] == ["done"] * 4 + ["running, file 1 of 3", "waiting"]
    assert rows["Seconds"][0] == "1.2" and float(rows["Seconds"][4]) >= 0 and rows["Seconds"][5] == ""


def test_a_refused_upload_shows_its_message_as_plain_text(monkeypatch, tmp_path):
    folder = "**SRV01** [x](http://y)"
    vf.prepared_upload(tmp_path, state="refused", code="U-HOST", args={"folder": folder}, stopped_at="P1")
    for name in ("Upload", "Run"):
        at = vf.open_page(monkeypatch, tmp_path, name)
        assert any(t.value.startswith(f'"{folder}" is not one of') and t.value.endswith("[U-HOST]") for t in at.main.text)
        assert [e for k in ("error", "markdown", "caption", "info") for e in at.get(k) if "SRV01" in str(e.value)] == []
        assert len(at.main.radio) == 0 and len(at.exception) == 0


def test_the_notice_of_a_worker_without_a_folder(monkeypatch, tmp_path):
    from viewer.messages import EXIT_CLEAN
    monkeypatch.setattr(jobs, "WORKER", vf.fake_worker(f"raise SystemExit({EXIT_CLEAN})"))
    at = pick_zip(vf.open_page(monkeypatch, tmp_path, None))
    for _ in range(100):
        if "[F-CLEAN]" in text(at):
            break
        jobs.time.sleep(0.05)
        at.run()
    assert "[F-CLEAN]" in text(at) and list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------- VWT-73: the pre-check

def test_vwt73_logs_times_warnings_clocks(monkeypatch, tmp_path):
    vf.prepared_upload(tmp_path, warnings=[{"code": "W-LOG-MISSING", "args": {"host": "dc01", "channel": "sysmon"}}])
    at = vf.open_page(monkeypatch, tmp_path, None)
    assert at.title[0].value == "Upload" and len(at.exception) == 0
    rows = vf.table(at, "Host").value
    assert list(rows.columns) == ["Host", "Security", "Sysmon", "System", "WinRM", "PowerShell", "Logs"]
    assert list(rows.iloc[0]) == ["dc01", "40", "missing", "7", "missing", "missing", 2]
    assert list(rows.iloc[1]) == ["ep-01", "10", "11", "12", "13", "14", 6]
    assert list(rows["Host"]) == ["dc01", "ep-01", "ep-02", "ep-03"] and list(rows.iloc[2])[1:] == ["missing"] * 5 + [0]
    got = text(at)
    assert "8 logs" in got and "2026-09-24 05:00:00.250 UTC to 2026-09-24 06:00:00.750 UTC" in got
    assert "dc01 has no Sysmon log. LSASS reads on this host cannot be seen" in got
    for line in ("dc01: reference clock", "ep-01: corrected by 1676 ms (± 125 ms)", "ep-02: no events",
                 "ep-03: not corrected: the clock changed or the machine restarted after the last usable evidence"):
        assert line in got
    assert "The whole range includes everyday activity, so expect more paths." in got


def test_clock_texts_are_the_spec():
    from viewer.precheck import clock_text
    spec = (vf.REPO / "docs/specs/09_viewer.md").read_text(encoding="utf-8")

    def fact(status, events=True):
        return {"host": "ep-01", "status": status, "offset_ms": -3, "offset_unc_ms": 4, "host_has_events": events}
    for f in (fact("wide"), fact("ok"), fact("stale"), fact("none"), fact("none", False)):
        line = clock_text(f)
        assert line.startswith("ep-01: ")
        assert f'"{line[7:].replace("-3", "x").replace("± 4", "± y")}"' in spec, f["status"]
    assert clock_text({**fact("reference"), "host": "dc01"}) == "dc01: reference clock"


# ---------------------------------------------------------------- VWT-74: the range

def test_vwt74_the_whole_range_is_the_default(monkeypatch, tmp_path, sleeper):
    ws = vf.prepared_upload(tmp_path)
    at = vf.open_page(monkeypatch, tmp_path, None)
    assert at.main.radio[0].value == "Whole range" and not vf.button(at, "Run").disabled
    vf.button(at, "Run").click().run()
    command = sleeper[0][0]
    assert list(command[len(vf.SLEEPER):]) == ["run", "--workspace", str(ws), "--id", ws.name]
    assert at.title[0].value == "Run" and len(steps(at)) == 15 and len(at.exception) == 0


def choose(at, start: datetime, end: datetime):
    at.main.radio[0].set_value("Choose a range").run()
    a, b = at.main.datetime_input
    a.set_value(start)
    b.set_value(end)
    at.run()
    assert len(at.exception) == 0
    return at


def test_vwt74_a_chosen_range_starts_as_the_logs_range(monkeypatch, tmp_path):
    vf.prepared_upload(tmp_path)
    at = vf.open_page(monkeypatch, tmp_path, None)
    at.main.radio[0].set_value("Choose a range").run()
    assert [d.value for d in at.main.datetime_input] == [datetime(2026, 9, 24, 5), datetime(2026, 9, 24, 6, 0, 1)]
    assert not vf.button(at, "Run").disabled


@pytest.mark.parametrize("start,end", [((5, 30), (5, 30)), ((5, 30), (5, 10)), ((6, 1), (7, 0)), ((4, 0), (5, 0))])
def test_vwt74_a_bad_range_blocks_the_run(monkeypatch, tmp_path, start, end):
    vf.prepared_upload(tmp_path)
    at = choose(vf.open_page(monkeypatch, tmp_path, None),
                *(datetime(2026, 9, 24, *x) for x in (start, end)))
    assert vf.button(at, "Run").disabled and "[U-RANGE]" in text(at)


def test_vwt74_an_empty_field_is_a_bad_range():
    from viewer.messages import Stop
    from viewer.precheck import utc_text
    span = {"start_utc": "2026-09-24T05:00:00Z", "end_utc": "2026-09-24T06:00:00Z"}
    for pair in ((None, datetime(2026, 9, 24, 6)), (datetime(2026, 9, 24, 5), None)):
        with pytest.raises(Stop) as stop:
            engine.check_range(*map(utc_text, pair), span)
        assert stop.value.code == "U-RANGE"


def test_vwt74_a_good_range_reaches_the_worker(monkeypatch, tmp_path, sleeper):
    vf.prepared_upload(tmp_path)
    at = choose(vf.open_page(monkeypatch, tmp_path, None), datetime(2026, 9, 24, 5, 10, 9), datetime(2026, 9, 24, 7))
    vf.button(at, "Run").click().run()
    assert list(sleeper[0][0])[-4:] == ["--start", "2026-09-24T05:10:09Z", "--end", "2026-09-24T07:00:00Z"]


# ---------------------------------------------------------------- VWT-75: run page, reload, delete

@pytest.mark.parametrize("make,title", [
    (lambda p: vf.prepared_upload(p), "Upload"),
    (lambda p: vf.prepared_upload(p, state="refused", code="U-ZIP", stopped_at="P1"), "Upload"),
    (lambda p: vf.prepared_upload(p, phase="run", state="failed", code="F-DISK", stopped_at="R4"), "Run"),
    (lambda p: vf.finished_upload(p, vf.made_result()), "Result")])
def test_vwt75_a_reload_shows_the_upload_again(monkeypatch, tmp_path, sleeper, make, title):
    make(tmp_path)
    at = vf.open_page(monkeypatch, tmp_path, None)
    assert at.title[0].value == title and sleeper == [] and len(at.exception) == 0


def test_vwt75_a_reload_during_a_run(monkeypatch, tmp_path, sleeper):
    vf.prepared_upload(tmp_path)
    at = vf.open_page(monkeypatch, tmp_path, None)
    vf.button(at, "Run").click().run()
    again = vf.open_page(monkeypatch, tmp_path, None)
    assert again.title[0].value == "Run" and len(steps(again)) == 15 and len(sleeper) == 1
    assert not any(b.label == "Run" for b in vf.go(again, "Upload").button)


def test_vwt75_success_links_to_the_result(monkeypatch, tmp_path):
    vf.finished_upload(tmp_path, vf.made_result())
    at = vf.open_page(monkeypatch, tmp_path, "Run")
    vf.button(at, "Show the result").click().run()
    assert at.title[0].value == "Result" and len(at.dataframe) > 0


def test_vwt75_show_the_result_closes_an_opened_one(monkeypatch, tmp_path):
    from viewer import zipcheck
    monkeypatch.setattr(zipcheck, "load_approved", lambda *_a: frozenset({vf.HASH}))
    vf.finished_upload(tmp_path, vf.made_result())
    at = vf.open_page(monkeypatch, tmp_path)
    pick_zip(at, ("saved.zip", vf.zip_result(vf.made_result([(1, 1)])), "application/zip"))
    assert "Saved result from" in text(at) and vf.button(at, "Close this result")
    vf.go(at, "Run")
    assert vf.button(at, "Delete this upload")
    vf.button(at, "Show the result").click().run()
    assert "Saved result from" not in text(at) and "Showing 2 of 2 paths" in text(at)


def test_vwt75_a_failure_shows_the_step_and_can_be_deleted(monkeypatch, tmp_path):
    vf.prepared_upload(tmp_path, phase="run", state="failed", code="F-UNEXPECTED", stopped_at="R4")
    at = vf.open_page(monkeypatch, tmp_path, None)
    assert 'Step "Stitch" stopped because an internal check failed.' in text(at)
    assert list(steps(at)["State"])[11:13] == ["failed", "waiting"]
    main = next(b for b in at.main.button if b.label == "Delete this upload")
    main.click().run()
    assert list(tmp_path.iterdir()) == [] and at.title[0].value == "Upload" and len(at.exception) == 0


def test_vwt75_delete_while_running(monkeypatch, tmp_path, sleeper):
    at = pick_zip(vf.open_page(monkeypatch, tmp_path, None))
    vf.button(at, "Delete this upload").click().run()
    assert list(tmp_path.iterdir()) == [] and sleeper[0][1].poll() is not None and len(at.exception) == 0
    pick_zip(at)
    assert len(sleeper) == 2


def test_the_seconds_are_added_up(monkeypatch, tmp_path):
    vf.prepared_upload(tmp_path, phase="run")
    assert "Pre-check 12 s, run 10 s." in text(vf.open_page(monkeypatch, tmp_path, "Run"))


def test_vwt34_forbidden_words_on_pages_1_and_2(monkeypatch, tmp_path):
    from viewer import messages
    warn = [{"code": c, "args": {"host": "ep-01", "channel": "sysmon", "count": 2}} for c in messages.MESSAGES
            if c.startswith("W-")]
    vf.prepared_upload(tmp_path, warnings=warn)
    for name in ("Upload", "Run"):
        at = vf.open_page(monkeypatch, tmp_path, name)
        assert vf.forbidden_words(at) == [] and [s for s in vf.page_strings(at) if "attack" in s.lower()] == []
    assert sys.modules["viewer.jobs"].WORKER[-1] == "viewer.worker"
