"""Page 3 on made-up results (spec 09_viewer section 3.6), through Streamlit's AppTest: VWT-30, VWT-31, VWT-33, VWT-34,
VWT-36, VWT-37 and VWT-39 on the page. The same checks on real logs are in ``test_viewer_page_real.py``."""
from __future__ import annotations

import subprocess

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from viewer import engine, params, zipcheck                                # noqa: E402

TIES = [(1, 2), (1, 2), (3, 1), *[(4, 4)] * 4, (8, 1)]                     # 8 paths; the cut after 5 is inside a tie


@pytest.fixture()
def approved(monkeypatch):
    """Let the made-up input hash pass the study lock, which stays on."""
    monkeypatch.setattr(zipcheck, "load_approved", lambda *_a: frozenset({vf.HASH}))


def page(monkeypatch, tmp_path, files):
    vf.finished_upload(tmp_path, files)
    at = vf.open_page(monkeypatch, tmp_path)
    assert len(at.exception) == 0
    return at


def upload_saved(at, data: bytes):
    at.file_uploader[0].set_value(("saved.zip", data, "application/zip")).run()
    assert len(at.exception) == 0
    return at


def text(at) -> str:
    return "\n".join(vf.shown(at))


# ---------------------------------------------------------------- nothing loaded, summary

def test_nothing_loaded_shows_only_the_uploader(monkeypatch, tmp_path):
    at = vf.open_page(monkeypatch, tmp_path)
    assert (len(at.exception), len(at.file_uploader), len(at.dataframe), len(at.download_button)) == (0, 1, 0, 0)
    assert at.file_uploader[0].label == "Open saved result" and len(at.main.expander) == 0
    assert any("Study lock: on" in s for s in vf.page_strings(at))


def test_an_unfinished_upload_is_not_a_result(monkeypatch, tmp_path):
    ws = vf.finished_upload(tmp_path, vf.made_result())
    status = engine.read_status(ws)
    engine.write_status(ws, {**status, "state": "running"})
    assert len(vf.open_page(monkeypatch, tmp_path).dataframe) == 0


def test_no_session_folder_or_one_in_the_repository_stops_the_page(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "REPO", tmp_path)
    at = vf.open_page(monkeypatch, tmp_path)
    assert (len(at.exception), len(at.error), len(at.file_uploader)) == (0, 1, 0) and "[F-REPO]" in at.error[0].value
    at = vf.open_page(monkeypatch, tmp_path / "missing")
    assert (len(at.exception), len(at.error), len(at.file_uploader)) == (0, 1, 0)


def test_summary_line_warnings_and_fixed_texts(monkeypatch, tmp_path):
    warn = [{"code": "W-CLOCK", "args": {"host": "ep-03"}}, {"code": "W-LOG-MISSING",
                                                            "args": {"host": "dc01", "channel": "sysmon"}}]
    got = text(page(monkeypatch, tmp_path, vf.made_result(warnings=warn)))
    assert "2026-09-24 05:00:00 to 2026-09-24 06:00:00 UTC (whole range) · 40 events · 3 hops · 2 paths · 2 warnings" in got
    assert "The score orders the paths. It is not a probability." in got
    assert "The clock of ep-03 is not corrected." in got and "[W-LOG-MISSING]" in got
    assert "Keep it private and outside the project folder." in got and "Nothing was run again" not in got


def test_no_path_at_all(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result([], warnings=[{"code": "W-NO-HOPS", "args": {}}]))
    assert len(at.dataframe) == 0 and len(at.toggle) == 0 and len(at.download_button) == 1
    assert "[W-NO-HOPS]" in text(at)


# ---------------------------------------------------------------- VWT-30, 31, 36

def test_vwt36_top_five_tie_sentence_and_show_all(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(TIES))
    assert len(vf.table(at, "Rank").value) == params.TOP_PATHS == 5
    assert "Showing 5 of 8 paths" in text(at) and "2 more paths share rank 4 with the last path shown." in text(at)
    assert at.toggle[0].label == "Show all 8 paths"
    at.toggle[0].set_value(True).run()
    rows = vf.table(at, "Rank").value
    assert list(rows["Rank"]) == ["1 (tied, 2 paths)"] * 2 + ["3"] + ["4 (tied, 4 paths)"] * 4 + ["8"]      # VWT-30, 31
    assert "Showing 8 of 8 paths" in text(at) and "more path" not in text(at)


@pytest.mark.parametrize("ranks,sentence", [([(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1)], None),
                                            ([(1, 1), (2, 1), (3, 1), (4, 1), (5, 2), (5, 2)],
                                             "1 more path shares rank 5 with the last path shown.")])
def test_vwt36_the_sentence_only_inside_a_tie(monkeypatch, tmp_path, ranks, sentence):
    got = text(page(monkeypatch, tmp_path, vf.made_result(ranks)))
    assert (sentence in got) if sentence else ("more path" not in got)


def test_vwt36_no_switch_with_five_paths(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result([(n, 1) for n in range(1, 6)]))
    assert [t.label for t in at.toggle] == ["Draw all listed paths"] and "Showing 5 of 5 paths" in text(at)


def test_path_table_columns(monkeypatch, tmp_path):
    rows = vf.table(page(monkeypatch, tmp_path, vf.made_result()), "Rank").value
    assert list(rows.columns) == ["Rank", "Score", "Hosts", "Hops", "Accounts", "Techniques", "Weakest link tier", "Clock"]
    assert list(rows.iloc[0]) == ["1", "0.8750", "ep-01>ep-02, ep-01>ep-03", 2, "svc_made", "T1021.002>T1569.002", "D", ""]
    assert rows.iloc[1]["Clock"] == "check clock"


def test_vwt31_score_parts_table(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(low=0.5, high=1.0))
    parts = vf.table(at, "Weight").value
    assert list(parts["Part"]) == ["LengthScore", "NodeScore", "IdentityCoherence", "Score"]
    assert abs(parts["Value × weight"][:3].sum() - 0.875) < 1e-9 and abs(parts["Value × weight"][3] - 0.875) < 1e-9
    assert "between 0.5000 and 1.0000, because some hops are unknown" in text(at)


# ---------------------------------------------------------------- selection

def path_line(at) -> str:
    return next(t.value for t in at.text if t.value.startswith("Selected path: "))


def test_selecting_a_row_and_switching_show_all(monkeypatch, tmp_path):
    ranks = [(n, 1) for n in range(1, 9)]
    at = page(monkeypatch, tmp_path, vf.made_result(ranks))
    assert path_line(at).startswith("Selected path: rank 1 ")
    vf.select_path(at, 3)
    assert path_line(at).startswith("Selected path: rank 4 ")
    at.toggle[0].set_value(True).run()
    assert path_line(at).startswith("Selected path: rank 4 ")                  # a listed row stays selected
    vf.select_path(at, 6)
    assert path_line(at).startswith("Selected path: rank 7 ")
    at.toggle[0].set_value(False).run()
    assert path_line(at).startswith("Selected path: rank 1 ")                  # row 7 is no longer listed
    assert len(at.exception) == 0


def test_graph_switch_draws_all_listed_paths(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result([(1, 1), (2, 2), (2, 2)]))
    first = at.get("graphviz_chart")[0].proto.spec
    at.toggle[0].set_value(True).run()
    second = at.get("graphviz_chart")[0].proto.spec
    assert "1. smb" in first and "3 hops" in second and "1. smb" not in second


# ---------------------------------------------------------------- evidence

def test_evidence_of_a_hop(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(account="PC$"))
    got = text(at)
    assert "Time: 2026-09-24 05:01:45.911 UTC, on dc01's clock" in got
    assert "Source → target: ep-01 → ep-02 (source address 192.0.2.1)" in got
    assert "Account: PC$ (machine account)" in got and "Service or file: made.exe" in got
    assert "PC$: Exposed: this account had an open session on the source host when LSASS was read there" in got
    assert "ep-02 · Security · 4624 · record 1 · 05:42:45.911Z" in got
    methods = [list(d.value["Method"]) for d in at.dataframe if "Method" in d.value.columns]
    assert methods == [["source_4648", "source_4648"], ["no source session found"]]


@pytest.mark.parametrize("status,shown", [
    ("not_exposed", "Not exposed: no LSASS read on the source host"), ("unknown:machine_account",
                                                                      "Not judged: machine account."),
    ("unknown:source_host_unknown", "Not judged: the source host is not known."),
    ("unknown:end_unknown_session", "svc_made: Not judged.")])
def test_identity_texts(monkeypatch, tmp_path, status, shown):
    files = vf.made_result()
    files["hop_identity_values.csv"] = files["hop_identity_values.csv"].replace(",exposed,", f",{status},")
    assert shown in text(page(monkeypatch, tmp_path, vf.seal(files)))


def test_vwt33_log_text_is_never_markdown(monkeypatch, tmp_path):
    bad = '<script>x</script> **b** "q" \\'
    at = page(monkeypatch, tmp_path, vf.made_result(account=bad, source='ep"\\'))
    loose = [e for k in ("markdown", "caption", "title", "subheader", "error", "info", "warning") for e in at.get(k)
             if "script" in str(e.value)]
    assert loose == [] and [e.label for e in at.toggle if "script" in e.label] == []
    assert bad in text(at) and all("allow_html: true" not in str(getattr(n, "proto", "")) for n in at._tree)


def test_vwt34_forbidden_words(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(TIES, low=0.5))
    at.toggle[0].set_value(True).run()
    assert vf.forbidden_words(at) == []
    assert "attack" not in " ".join(e.value for e in at.main.title).lower()


# ---------------------------------------------------------------- VWT-37, VWT-39 on the page

def test_vwt37_save_delete_open_close(monkeypatch, tmp_path, approved):
    import streamlit
    saved, started, real = {}, [], streamlit.download_button

    def catch(label, data, file_name=None, **kw):
        saved.update(label=label, data=data, name=file_name)
        return real(label, data, file_name, **kw)

    monkeypatch.setattr(streamlit, "download_button", catch)
    ws = vf.finished_upload(tmp_path, vf.made_result(TIES))
    at = vf.open_page(monkeypatch, tmp_path)
    before = vf.shown(at)
    assert (saved["label"], saved["name"]) == ("Save result", "apviewer_result_20261228_1015.zip")
    engine.discard(ws)
    at.run()
    assert len(at.dataframe) == 0
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a))
    upload_saved(at, saved["data"])
    line = "Saved result from 2026-12-28 10:15:00 UTC. Nothing was run again."
    after = vf.shown(at)
    assert line in after and [x for x in after if x != line] == before and started == []
    folders = [p.name for p in tmp_path.iterdir()]
    assert len(folders) == 1 and folders[0].startswith("open_")
    next(b for b in at.button if b.label == "Close this result").click().run()
    assert list(tmp_path.iterdir()) == [] and len(at.dataframe) == 0


def test_vwt39_a_refused_file_shows_its_message_and_keeps_the_page(monkeypatch, tmp_path, approved):
    vf.finished_upload(tmp_path, vf.made_result())
    at = vf.open_page(monkeypatch, tmp_path)
    upload_saved(at, b"no zip")
    assert "[S-FILE]" in at.error[0].value and len(at.dataframe) > 0
    upload_saved(at, vf.zip_result(vf.seal(vf.made_result(), inputs_sha256=["b" * 64])))
    assert "[S-LOCK]" in at.error[0].value and len(list(tmp_path.iterdir())) == 1
    upload_saved(at, vf.zip_result(vf.made_result()))
    assert len(at.error) == 0


def test_opening_a_second_result_replaces_the_first(monkeypatch, tmp_path, approved):
    at = vf.open_page(monkeypatch, tmp_path)
    upload_saved(at, vf.zip_result(vf.made_result()))
    upload_saved(at, vf.zip_result(vf.made_result(TIES)))
    assert len(list(tmp_path.iterdir())) == 1 and "Showing 5 of 8 paths" in text(at)


def test_a_fresh_result_that_cannot_be_read_shows_a_code(monkeypatch, tmp_path):
    ws = vf.finished_upload(tmp_path, vf.made_result())
    (ws / "viewer/result/hops.csv").write_text("x", encoding="utf-8")
    at = vf.open_page(monkeypatch, tmp_path)
    assert len(at.exception) == 0 and "[F-UNEXPECTED]" in at.error[0].value
