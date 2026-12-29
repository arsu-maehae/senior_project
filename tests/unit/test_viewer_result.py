"""Reading, saving and opening a result, and the graph text (spec 09_viewer sections 3.6, 3.8): VWT-31, VWT-32,
VWT-33, VWT-38, VWT-39, VWT-67, VWT-68, VWT-69. Every result here is made up; real ones are in ``test_viewer_page_real.py``."""
from __future__ import annotations

import io
import json
import re
import shutil
import warnings
import zipfile

import pytest

import viewer_fixtures as vf
from viewer import graph, messages, params, results, zipcheck
from viewer.messages import Stop

OK = frozenset({vf.HASH})


def opened(tmp_path, data: bytes, **options) -> str:
    """The code of a refused opening; checks that no ``open_*`` folder is left."""
    with pytest.raises(Stop) as e:
        results.open_saved(data, tmp_path, options.pop("approved", OK), **options)
    assert list(tmp_path.iterdir()) == []
    assert e.value.code in messages.message(e.value.code, e.value.args_)
    return e.value.code


# ---------------------------------------------------------------- VWT-38, VWT-37 (files)

def test_vwt38_save_and_open_give_the_same_eight_files(tmp_path):
    files = vf.made_result()
    data = results.save(vf.write_result(tmp_path / "fresh", files))
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert sorted(z.namelist()) == sorted(results.RESULT_FILES) and z.testzip() is None
    folder = results.open_saved(data, tmp_path, OK)
    assert folder.name == "result" and results.OPEN_ID.fullmatch(folder.parent.name) and folder.parent.parent == tmp_path
    assert {p.name: p.read_bytes().decode("utf-8") for p in folder.iterdir()} == files
    a, b = results.read(tmp_path / "fresh"), results.read(folder)
    assert (a.head, a.summary, a.paths, a.hops, a.links, a.refs) == (b.head, b.summary, b.paths, b.hops, b.links, b.refs)


def test_the_real_approved_list_is_a_valid_argument(tmp_path):
    approved = zipcheck.load_approved()
    files = vf.seal(vf.made_result(), inputs_sha256=sorted(approved)[:3])
    assert results.open_saved(vf.zip_result(files), tmp_path, approved).is_dir()


# ---------------------------------------------------------------- VWT-39

def test_vwt39_not_a_zip_and_a_log_zip(tmp_path):
    log_zip = vf.write_zip(tmp_path / "logs.zip", [("dc01/a.evtx", vf.fake_evtx())])
    data = log_zip.read_bytes()
    log_zip.unlink()
    assert opened(tmp_path, b"no zip") == opened(tmp_path, b"") == opened(tmp_path, data) == "S-FILE"


@pytest.mark.parametrize("change", ["missing", "extra", "path", "folder", "twice"])
def test_vwt39_entry_names(tmp_path, change):
    files = vf.made_result()
    if change == "missing":
        del files["links.csv"]
    if change == "extra":
        files["notes.txt"] = "x"
    if change in ("path", "folder"):
        files[{"path": "../links.csv", "folder": "result/links.csv"}[change]] = files.pop("links.csv")
    data = vf.zip_result(files)
    if change == "twice":
        buf = io.BytesIO(data)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(buf, "a") as z:
                z.writestr("links.csv", files["links.csv"])
        data = buf.getvalue()
    assert opened(tmp_path, data) == "S-FILE"


def test_vwt39_one_changed_byte_in_every_file(tmp_path):
    files = vf.made_result()
    codes = {n: opened(tmp_path, vf.zip_result({**files, n: files[n][:-2] + "~" + files[n][-1]})) for n in files}
    assert codes == dict.fromkeys(files, "S-FILE")


def test_vwt39_damaged_zip_data(tmp_path):
    data = bytearray(vf.zip_result(vf.made_result()))
    data[60] ^= 0xFF                                                       # inside the first compressed entry
    assert opened(tmp_path, bytes(data)) == "S-FILE"


@pytest.mark.parametrize("name", list(results.RESULT_COLUMNS) + ["event_refs.csv"])
def test_vwt39_one_column_added(tmp_path, name):
    files = vf.made_result()
    lines = files[name].splitlines()
    files[name] = "\n".join([lines[0] + ",command", *(x + ",x" for x in lines[1:])]) + "\n"
    assert opened(tmp_path, vf.zip_result(vf.seal(files))) == "S-FILE"


def summary_with(**change) -> dict[str, str]:
    files = vf.made_result()
    files["run_summary.json"] = json.dumps({**json.loads(files["run_summary.json"]), **change})
    return vf.seal(files)


BAD = {
    "summary field missing": lambda: vf.seal({**vf.made_result(), "run_summary.json": "{}"}),
    "summary no object": lambda: vf.seal({**vf.made_result(), "run_summary.json": "[]"}),
    "unknown warning": lambda: summary_with(warnings=[{"code": "W-OTHER", "args": {}}]),
    "warning without its value": lambda: summary_with(warnings=[{"code": "W-CLOCK", "args": {}}]),
    "count is text": lambda: summary_with(counts={"events_loaded": "x", "events_in_window": 1, "hops": 1, "paths": 1}),
    "result no object": lambda: {**vf.made_result(), "result.json": "[]"},
    "result no json": lambda: {**vf.made_result(), "result.json": "{"},
    "very deep json": lambda: {**vf.made_result(), "result.json": "[" * 200_000},
    "no format": lambda: vf.seal(vf.made_result(), format=None),
    "other format": lambda: vf.seal(vf.made_result(), format="something"),
    "weights missing": lambda: vf.seal(vf.made_result(), weights={"w1": 1}),
    "weight is no number": lambda: vf.seal(vf.made_result(), weights={"w1": 1, "w2": 1, "w3": float("nan")}),
    "hash list no list": lambda: vf.seal(vf.made_result(), inputs_sha256="a"),
    "created no time": lambda: vf.seal(vf.made_result(), created_utc="yesterday"),
    "file hash missing": lambda: vf.seal(vf.made_result(), files={}),
}


@pytest.mark.parametrize("case", list(BAD))
def test_s_file_when_a_field_is_missing_or_of_the_wrong_kind(tmp_path, case):
    assert opened(tmp_path, vf.zip_result(BAD[case]())) == "S-FILE"


@pytest.mark.parametrize("name,old,new", [
    ("ranked_paths.csv", "P001,1,", "P001,first,"), ("ranked_paths.csv", "H001;H002", "H001;H099"),
    ("ranked_paths.csv", "0.500000000000", "nan"), ("event_refs.csv", vf.uid(2), vf.uid(999)),
    ("links.csv", "H001,1,", "H099,1,"), ("hops.csv", "H002,", "H001,")])
def test_s_file_when_the_tables_do_not_fit_together(tmp_path, name, old, new):
    files = vf.made_result()
    assert old in files[name]
    files[name] = files[name].replace(old, new, 1)
    assert opened(tmp_path, vf.zip_result(vf.seal(files))) == "S-FILE"


def test_vwt39_encrypted_and_size_limits(tmp_path):
    data = vf.zip_result(vf.made_result())
    flagged = bytearray(data)
    flagged[data.rindex(b"PK\x01\x02") + 8] |= 1
    assert opened(tmp_path, bytes(flagged)) == "S-FILE"
    assert opened(tmp_path, data, max_zip=len(data) - 1) == "S-FILE"
    total = sum(len(t.encode()) for t in vf.made_result().values())
    assert opened(tmp_path, data, max_unpacked=total - 1) == "S-FILE"
    assert results.open_saved(data, tmp_path, OK, max_zip=len(data), max_unpacked=total).is_dir()


def test_vwt39_a_false_declared_size_is_counted_while_reading(tmp_path):
    files = vf.made_result()
    files["links.csv"] += "x" * 300_000
    data = bytearray(vf.zip_result(vf.seal(files)))
    at = next(i for i in range(len(data)) if data[i:i + 4] == b"PK\x01\x02"
              and data[i + 46:i + 46 + 9] == b"links.csv")
    data[at + 24:at + 28] = (10).to_bytes(4, "little")
    assert opened(tmp_path, bytes(data), max_unpacked=100_000) == "S-FILE"


def test_vwt39_version_and_lock(tmp_path):
    made = vf.made_result()
    assert opened(tmp_path, vf.zip_result(vf.seal(made, format="apviewer-result-2"))) == "S-VERSION"
    good = vf.zip_result(made)
    assert opened(tmp_path, good, approved=frozenset()) == "S-LOCK"
    assert opened(tmp_path, vf.zip_result(vf.seal(made, inputs_sha256=[vf.HASH, "b" * 64]))) == "S-LOCK"
    assert opened(tmp_path, vf.zip_result(vf.seal(made, inputs_sha256=[]))) == "S-LOCK"
    assert results.open_saved(good, tmp_path, None).is_dir()                       # None = the lock is off
    assert params.STUDY_LOCK is True


def test_vwt39_a_saved_result_given_to_upload(tmp_path):
    path = tmp_path / "upload.zip"
    path.write_bytes(vf.zip_result(vf.made_result()))
    with pytest.raises(Stop) as e:
        zipcheck.check_zip(path, zipcheck.Limits(), 1 << 40)
    assert e.value.code == "U-NO-EVTX"


def test_a_full_disk_leaves_no_open_folder(tmp_path, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "x")
    monkeypatch.setattr(results, "_write_files", full)
    assert opened(tmp_path, vf.zip_result(vf.made_result())) == "F-DISK"


# ---------------------------------------------------------------- VWT-31, VWT-32 on a made-up result

def test_vwt31_parts_times_weights_give_the_score(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result([(1, 2), (1, 2), (3, 1)])))
    for path in r.paths:
        parts = results.score_parts(r, path)
        assert [p[0] for p in parts] == ["LengthScore", "NodeScore", "IdentityCoherence"]
        assert abs(sum(p[3] for p in parts) - float(path["score"])) < 1e-9


def test_vwt32_events_of_a_hop_by_use(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result()))
    got = results.hop_events(r, "H001")
    assert [(use, ref["event_uid"]) for use, ref in got] == [
        ("Remote logon", vf.uid(3)), ("Remote logon", vf.uid(2)), ("Link to the source session", vf.uid(3)),
        ("Service or file", vf.uid(2)), ("LSASS read", vf.uid(3)), ("Open session", vf.uid(2))]


def test_links_come_in_rank_order_with_blank_ranks_last_and_the_best_tier_counts(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result()))
    assert [x["link_rank"] for x in r.links["H001"]] == ["1", "2"]
    assert (r.tier("H001"), r.tier("H002")) == ("B", "D")


# ---------------------------------------------------------------- VWT-33 and the graph

NASTY = ('a"b', "a\\", 'x" -> "y', "two\r\nlines", "<b>bold</b>", "a\x00b", "a\\n;{}[]")


@pytest.mark.parametrize("name", NASTY)
def test_vwt33_dot_escaping(tmp_path, name):
    quoted = graph.quote(name)
    body = quoted[1:-1]
    assert quoted[0] == quoted[-1] == '"' and not any(c in body for c in "\r\n\x00")
    assert body.replace("\\\\", "").replace('\\"', "").count('"') == 0
    assert body.replace("\\\\", "").replace('\\"', "").count("\\") == 0
    clean = name.replace("\r\n", " ").replace("\x00", " ")
    assert body.replace("\\\\", "\0").replace('\\"', '"').replace("\0", "\\") == clean


def test_graph_of_one_path(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result(account='ma"de')))
    dot = graph.path_dot(r, r.paths[0])
    assert dot.count("->") == 2 and dot.count("{") == dot.count("}") == 1
    assert 'label="1. SMB (smb)\\nma\\"de · tier B"' in dot and 'label="2. SMB (smb)\\nma\\"de · tier D"' in dot
    assert "dashed" not in dot and graph.OTHER not in dot


def test_graph_unknown_source_is_a_dashed_node(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result(source="")))
    dot = graph.path_dot(r, r.paths[0])
    assert dot.count('label="unknown source"') == 1 and dot.count("dashed") == 1


def edges(dot: str, colour: str) -> list[str]:
    return [line for line in dot.splitlines() if "->" in line and f'color="{colour}"' in line]


def test_vwt67_all_paths_the_selected_one_in_colour_the_others_grey(tmp_path):
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result([(1, 1), (2, 3), (2, 3), (2, 3)])))
    dot = graph.paths_dot(r, r.paths, r.paths[0])
    assert (len(edges(dot, graph.SELECTED)), len(edges(dot, graph.OTHER)), dot.count("->")) == (2, 1, 3)
    assert 'label="1. SMB (smb)\\nsvc_made · tier B"' in dot and 'label="SMB (smb)\\nsvc_made · tier B · 3 hops"' in dot
    dot = graph.paths_dot(r, r.paths, r.paths[1])
    assert (len(edges(dot, graph.SELECTED)), len(edges(dot, graph.OTHER))) == (1, 2)
    node = {n: next(x for x in dot.splitlines() if x.strip().startswith(f'"host {n}" [')) for n in ("ep-02", "ep-03")}
    assert graph.SELECTED in node["ep-02"] and graph.OTHER in node["ep-03"]             # ep-03 is not on path 2


def contrast(a: str, b: str) -> float:
    """WCAG contrast ratio of two #rrggbb colours."""
    def light(colour: str) -> float:
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b_ = (p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b_
    high, low = sorted((light(a), light(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("page", ["#ffffff", "#0e1117"])                      # Streamlit's light and dark pages
def test_vwt67_graph_colours_are_readable_in_both_modes(tmp_path, page):
    assert min(contrast(c, page) for c in (graph.SELECTED, graph.OTHER)) >= 4
    r = results.read(vf.write_result(tmp_path / "r", vf.made_result([(1, 1), (2, 2), (2, 2)])))
    dot = graph.paths_dot(r, r.paths, r.paths[0])
    assert 'bgcolor="transparent"' in dot and set(re.findall(r"#[0-9a-f]{6}", dot)) == {graph.SELECTED, graph.OTHER}
    assert set(re.findall(r"fontsize=(\d+)", dot)) == {"10"}      # Streamlit's fixed size: compact is what makes it large


def test_vwt68_events_are_sorted_by_time_and_unknown_times_come_last(tmp_path):
    files = vf.made_result()
    files["event_refs.csv"] = files["event_refs.csv"].replace("2026-09-23T23:59:59.5Z", "")
    r = results.read(vf.write_result(tmp_path / "r", vf.seal(files)))
    assert [ref["event_uid"] for use, ref in results.hop_events(r, "H001") if use == "Remote logon"] == [vf.uid(2),
                                                                                                        vf.uid(3)]
    order = sorted(("2026-09-24T05:00:00.10Z", "2026-09-24T05:00:00Z", "", "2026-09-24T05:00:00.0999999Z"),
                   key=results.time_key)
    assert order == ["2026-09-24T05:00:00Z", "2026-09-24T05:00:00.0999999Z", "2026-09-24T05:00:00.10Z", ""]


# ---------------------------------------------------------------- VWT-69, VWT-70: names and the zero sentence

def test_vwt69_every_value_the_study_can_write_has_a_name():
    from stitch.hops import PROTOCOL_NONE, PROTOCOL_ORDER
    from stitch.params import METHODS
    assert set(messages.METHOD_NAMES) == set(METHODS)
    assert set(messages.PROTOCOL_NAMES) == {p for _rule, p in PROTOCOL_ORDER} | {PROTOCOL_NONE}
    rules = vf.read_csv(vf.REPO / "src/label/rules/manifest.csv")
    assert {t for r in rules for t in r["techniques"].split(";")} | {r["technique"] for r in rules} <= set(
        messages.TECHNIQUE_NAMES)


def test_vwt69_names_keep_the_code():
    assert messages.method_name("cmdline_target") == "Command on the source host names the target (cmdline_target)"
    assert messages.technique_name("T1021.002") == "T1021.002 SMB/Windows Admin Shares"
    assert [messages.protocol_name(p) for p in ("smb", "smb_service", "winrm", "rdp")] == [
        "SMB (smb)", "SMB (smb_service)", "WinRM (winrm)", "RDP (rdp)"]
    assert (messages.method_name("new"), messages.technique_name("T9999"), messages.protocol_name("new")) == (
        "new", "T9999", "new")


def test_vwt70_a_score_of_0_means_that_no_part_has_a_value():
    """The facts the sentence rests on: positive weights, no part below 0, and a matched rule always scores."""
    from score.nodes import Unit, node_score
    from score.params import ScoreParams
    weights, rules = ScoreParams(), vf.read_csv(vf.REPO / "src/label/rules/manifest.csv")
    from label.params import LEVEL_VALUE
    assert min(weights.w1, weights.w2, weights.w3) > 0 and min(LEVEL_VALUE[r["level"]] for r in rules) >= 1
    assert node_score([]) == 0 < node_score([Unit("k", ("u",), ("h",), ("T1",), 1)])


def test_vwt70_an_uncertain_read_scores_0_although_it_was_found():
    """WHY the sentence says "evidence that counts": an LSASS read whose order the clocks cannot settle has value 0."""
    from score.identity import account_identity, hop_identities, path_identity
    row = {"not_applicable": "", "clock_unreliable": "0", "dump_event_uid": "u", "dump_source_image": "x.exe",
           "dump_account": "someone", "order_ok": "0", "open_session_uids": "s", "end_unknown_session_uids": "",
           "dump_utc_corrected": "", "gap_ms": "", "order_within_uncertainty": "1", "session_open_before_window": "0"}
    got = path_identity(["H"], hop_identities([account_identity("H", "a", [row])]))
    assert (got.coherence, got.high) == (0.0, 1.0)


def test_reading_a_folder_with_a_missing_file_is_an_error(tmp_path):
    folder = vf.write_result(tmp_path / "r", vf.made_result())
    shutil.copy(folder / "hops.csv", tmp_path / "x")
    (folder / "hops.csv").unlink()
    with pytest.raises((OSError, ValueError)):
        results.read(folder)
