"""Page 3 on made-up results (spec 09_viewer section 3.6), through Streamlit's AppTest: VWT-30, VWT-31, VWT-33, VWT-34,
VWT-36, VWT-37, VWT-39, VWT-66 to VWT-70 and VWT-77 on the page. The same checks on real logs are in
``test_viewer_page_real.py``."""
from __future__ import annotations

import subprocess

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from viewer import engine, graph, params, zipcheck                         # noqa: E402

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
    engine.write_status(ws, {**status, "state": "failed", "code": "F-UNEXPECTED"})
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
    assert "2026-09-24 05:00:00 to 2026-09-24 06:00:00 UTC (whole range) · 40 events · 3 hops · 2 paths\n" in got
    assert "The score orders the paths. It is not a probability." in got
    assert "The clock of ep-03 is not corrected." in got and "[W-LOG-MISSING]" in got
    assert "Keep it private and outside the project folder." in got and "Nothing was run again" not in got


def warnings_of(at) -> tuple[list[str], list[str]]:
    """The codes always visible, and the codes in the expander."""
    box = next(e for e in at.main.expander if "warning" in e.label)
    inside = [t.value for t in box.text]
    every = [t.value for t in at.main.text if t.value.startswith("Warning: ")]
    code = [[t.rsplit("[", 1)[1].rstrip("]") for t in ts] for ts in (every, inside)]
    return code[0][:len(every) - len(inside)], code[1]


def test_vwt66_warnings_are_one_line_and_two_codes_stay_visible(monkeypatch, tmp_path):
    warn = [{"code": "W-HOST-MISSING", "args": {"host": "ep-03"}}, {"code": "W-CLOCK", "args": {"host": "ep-01"}},
            {"code": "W-CLOCK-WIDE", "args": {"host": "ep-02"}}, {"code": "W-IGNORED", "args": {"count": 2}},
            {"code": "W-NO-HOPS", "args": {}}]
    at = page(monkeypatch, tmp_path, vf.made_result(warnings=warn))
    box = at.main.expander[0]
    assert box.label == "5 warnings" and box.proto.expanded is False
    assert warnings_of(at) == (["W-CLOCK", "W-NO-HOPS"], [w["code"] for w in warn])


def test_vwt66_one_warning_and_none(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    at = page(monkeypatch, tmp_path / "a", vf.made_result(warnings=[{"code": "W-IGNORED", "args": {"count": 2}}]))
    assert at.main.expander[0].label == "1 warning" and warnings_of(at) == ([], ["W-IGNORED"])
    at = page(monkeypatch, tmp_path / "b", vf.made_result())
    assert [e.label for e in at.main.expander] == ["Open another saved result"] and "No warnings" in vf.shown(at)


def test_order_of_the_page(monkeypatch, tmp_path):
    assert vf.page_order(page(monkeypatch, tmp_path, vf.made_result())) == [
        "Host graph", "(graph)", "Ranked paths", "(paths)", "Evidence per hop", "Score parts"]


def switch(at, label: str):
    return next(t for t in at.toggle if t.label.startswith(label))


def test_no_path_at_all(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result([], warnings=[{"code": "W-NO-HOPS", "args": {}}]))
    assert len(at.dataframe) == 0 and len(at.toggle) == 0 and len(at.download_button) == 1
    assert "[W-NO-HOPS]" in text(at)


# ---------------------------------------------------------------- VWT-30, 31, 36

def test_vwt36_top_five_tie_sentence_and_show_all(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(TIES))
    assert len(vf.table(at, "Rank").value) == params.TOP_PATHS == 5
    assert "Showing 5 of 8 paths" in text(at) and "2 more paths share rank 4 with the last path shown." in text(at)
    assert [t.label for t in at.toggle] == ["Draw all listed paths", "Show all 8 paths"]
    switch(at, "Show all").set_value(True).run()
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
    assert list(rows.iloc[0]) == ["1", "0.8750", "ep-01>ep-02, ep-01>ep-03", 2, "svc_made",
                                  "T1021.002 SMB/Windows Admin Shares > T1569.002 Service Execution", "D", ""]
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
    switch(at, "Show all").set_value(True).run()
    assert path_line(at).startswith("Selected path: rank 4 ")                  # a listed row stays selected
    vf.select_path(at, 6)
    assert path_line(at).startswith("Selected path: rank 7 ")
    switch(at, "Show all").set_value(False).run()
    assert path_line(at).startswith("Selected path: rank 1 ")                  # row 7 is no longer listed
    assert len(at.exception) == 0


def test_vwt67_graph_follows_the_selection_and_draws_the_others_in_grey(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result([(1, 1), (2, 2), (2, 2)]))

    def counts() -> tuple[int, int]:
        dot = at.get("graphviz_chart")[0].proto.spec
        return tuple(sum("->" in x and f'color="{c}"' in x for x in dot.splitlines()) for c in (graph.SELECTED,
                                                                                               graph.OTHER))
    assert counts() == (2, 0)
    vf.select_path(at, 1)
    assert counts() == (1, 0)
    switch(at, "Draw all").set_value(True).run()
    assert counts() == (1, 2) and "2 hops" in at.get("graphviz_chart")[0].proto.spec
    vf.select_path(at, 0)
    assert counts() == (2, 1) and "2 hops" in at.get("graphviz_chart")[0].proto.spec


def test_vwt67_the_graph_uses_the_full_width(monkeypatch, tmp_path):
    import streamlit
    used, real = [], streamlit.graphviz_chart
    monkeypatch.setattr(streamlit, "graphviz_chart", lambda dot, **kw: used.append(kw) or real(dot, **kw))
    page(monkeypatch, tmp_path, vf.made_result())
    assert [kw.get("width") for kw in used] == ["stretch"]


def test_vwt67_nothing_is_called_an_attack(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(TIES))
    switch(at, "Draw all").set_value(True).run()
    assert [s for s in vf.page_strings(at) if "attack" in s.lower()] == []


# ---------------------------------------------------------------- VWT-70

ZERO = ("A score of 0 means that none of the three score parts found evidence that counts. The path is still listed.")


def test_vwt70_sentence_only_when_a_path_scores_0(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert ZERO in vf.shown(page(monkeypatch, tmp_path / "a", vf.made_result(TIES, zero_from=8)))    # also when hidden
    assert ZERO not in vf.shown(page(monkeypatch, tmp_path / "b", vf.made_result(TIES)))


# ---------------------------------------------------------------- evidence

def test_evidence_of_a_hop(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(account="PC$"))
    got = text(at)
    assert "Time: 2026-09-24 05:01:45.911 UTC, on dc01's clock" in got
    assert "Source → target: ep-01 → ep-02 (source address 192.0.2.1)" in got
    assert "Account: PC$ (machine account)" in got and "Service or file: made.exe" in got
    assert "PC$: Exposed: this account had an open session on the source host when LSASS was read there" in got
    assert "Protocol: SMB (smb)" in got
    events = next(d.value for d in at.dataframe if "Event" in d.value.columns)                      # VWT-68
    assert list(events["Event"][events["Used for"] == "Remote logon"]) == [
        "ep-02 · Security · 4624 · record 101 · 2026-09-23 23:59:59.5Z",
        "ep-02 · Security · 4624 · record 100 · 2026-09-24 05:42:45.911Z"]
    methods = [list(d.value["Method"]) for d in at.dataframe if "Method" in d.value.columns]        # VWT-69
    named = "Logon with explicit credentials on the source host names the target (source_4648)"
    assert methods == [[named, named], ["No source session found (target_only)"]]


@pytest.mark.parametrize("status,shown", [
    ("not_exposed", "Not exposed: no LSASS read on the source host"), ("unknown:machine_account",
                                                                      "Not judged: machine account."),
    ("unknown:source_host_unknown", "Not judged: the source host is not known."),
    ("unknown:end_unknown_session", "svc_made: Not judged.")])
def test_identity_texts(monkeypatch, tmp_path, status, shown):
    files = vf.made_result()
    files["hop_identity_values.csv"] = files["hop_identity_values.csv"].replace(",exposed,", f",{status},")
    assert shown in text(page(monkeypatch, tmp_path, vf.seal(files)))


# ---------------------------------------------------------------- VWT-77: no Sysmon log on the source host (B2)

NOT_EXPOSED = "svc_made: Not exposed: no LSASS read on the source host while this account was logged on, before the move."
NOT_SEEN = "svc_made: Not judged: ep-01 has no Sysmon log, so an LSASS read there could not be seen."


def no_log(host: str, channel: str = "sysmon") -> dict:
    return {"code": "W-LOG-MISSING", "args": {"host": host, "channel": channel}}


def with_status(status: str, warnings) -> dict[str, str]:
    """A made-up result whose two hops, from ep-01 and from ep-02, have this identity status."""
    files = vf.made_result(warnings=warnings)
    files["hop_identity_values.csv"] = files["hop_identity_values.csv"].replace(",exposed,", f",{status},")
    return vf.seal(files)


def identity_lines(at) -> list[str]:
    """The identity line of each hop of the selected path."""
    return [e.value.split("Identity:\n")[1].strip() for e in at.main.text if "Identity:\n" in e.value]


def test_vwt77_not_exposed_without_a_sysmon_log_is_not_judged(monkeypatch, tmp_path):
    """Only the hop from ep-01 changes; ep-02 has Sysmon and keeps its text."""
    at = page(monkeypatch, tmp_path, with_status("not_exposed", [no_log("dc01"), no_log("ep-01")]))
    assert identity_lines(at) == [NOT_SEEN, NOT_EXPOSED]


@pytest.mark.parametrize("warnings", [[], [no_log("dc01")], [no_log("ep-01", "winrm"), no_log("ep-01", "powershell")],
                                      [{"code": "W-HOST-MISSING", "args": {"host": "ep-01"}}]])
def test_vwt77_other_warnings_change_nothing(monkeypatch, tmp_path, warnings):
    at = page(monkeypatch, tmp_path, with_status("not_exposed", warnings))
    assert identity_lines(at) == [NOT_EXPOSED] * 2


@pytest.mark.parametrize("status", ["exposed", "unknown:machine_account", "unknown:source_host_unknown",
                                    "unknown:end_unknown_session"])
def test_vwt77_other_statuses_keep_their_text(monkeypatch, tmp_path, status):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    plain = identity_lines(page(monkeypatch, tmp_path / "a", with_status(status, [])))
    missing = identity_lines(page(monkeypatch, tmp_path / "b", with_status(status, [no_log("ep-01"), no_log("ep-02")])))
    assert missing == plain and len(plain) == 2 and "Sysmon" not in "".join(missing)


def test_vwt77_an_opened_saved_result_shows_it_too(monkeypatch, tmp_path, approved):
    """A result in the unchanged format, as saved before this text existed."""
    at = vf.open_page(monkeypatch, tmp_path)
    upload_saved(at, vf.zip_result(with_status("not_exposed", [no_log("ep-01")])))
    assert any(t.startswith("Saved result from") for t in vf.shown(at))
    assert identity_lines(at) == [NOT_SEEN, NOT_EXPOSED]


def test_vwt77_the_score_is_shown_as_it_is_in_the_file(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a, b = (page(monkeypatch, tmp_path / d, with_status("not_exposed", w)) for d, w in (("a", []), ("b", [no_log("ep-01")])))
    for column in ("Rank", "Weight"):
        assert vf.table(a, column).value.equals(vf.table(b, column).value)


def test_vwt33_log_text_is_never_markdown(monkeypatch, tmp_path):
    bad = '<script>x</script> **b** "q" \\'
    at = page(monkeypatch, tmp_path, vf.made_result(account=bad, source='ep"\\'))
    loose = [e for k in ("markdown", "caption", "title", "subheader", "error", "info", "warning") for e in at.get(k)
             if "script" in str(e.value)]
    assert loose == [] and [e.label for e in at.toggle if "script" in e.label] == []
    assert bad in text(at) and all("allow_html: true" not in str(getattr(n, "proto", "")) for n in at._tree)


def test_vwt34_forbidden_words(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(TIES, low=0.5))
    switch(at, "Show all").set_value(True).run()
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
