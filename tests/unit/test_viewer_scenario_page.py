"""Page 4 "Scenario check" on made-up results (spec 09_viewer section 3.6), through Streamlit's AppTest: VWT-34, VWT-35
and VWT-37 on the page. The same checks on real logs are in ``test_viewer_page_real.py``."""
from __future__ import annotations

import subprocess

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from viewer import engine, zipcheck                                        # noqa: E402

PAGE = "Scenario check"
NOTE = "This checks one upload against the lab plan. It is not a result of the study."
HINT = ("Pick the scenario these logs were recorded for. The page cannot tell if the choice is wrong. Hops are matched by "
        "target host, protocol and account, not by time. If matches come only from another source host, the result is "
        '"found, other source host".')
NAMES = ["S01", "S02", "S03", "S04", "S05", "S06", "S07"]


def page(monkeypatch, tmp_path, files, name: str | None = None):
    vf.finished_upload(tmp_path, files)
    at = vf.open_page(monkeypatch, tmp_path, PAGE)
    if name:
        vf.pick_scenario(at, name)
    assert len(at.exception) == 0
    return at


def rows(at) -> list[tuple]:
    t = vf.table(at, "Result").value
    return list(zip(t["Planned"], t["Result"], t["Planned source"], t["Source in the logs"]))


def hop_tables(at) -> list[list[str]]:
    """The hops shown per planned hop, as "source → target account"."""
    return [[f"{a} {b}" for a, b in zip(d.value["Source → target"], d.value["Account"])] for d in at.dataframe
            if "Source → target" in d.value.columns]


def best(at) -> list[str]:
    return [t for t in vf.shown(at) if t.startswith("Best path") or t.startswith("No path")]


def test_without_a_result(monkeypatch, tmp_path):
    at = vf.open_page(monkeypatch, tmp_path, PAGE)
    assert len(at.exception) == 0 and len(at.main.button) == 0 and len(at.dataframe) == 0
    assert at.title[0].value == "Compare with the planned hops" and NOTE in vf.shown(at)
    assert any(t.startswith("There is no result yet.") for t in vf.shown(at))


def test_a_result_that_cannot_be_read_shows_a_code(monkeypatch, tmp_path):
    ws = vf.finished_upload(tmp_path, vf.made_result())
    (ws / "viewer/result/hops.csv").write_text("x", encoding="utf-8")
    at = vf.open_page(monkeypatch, tmp_path, PAGE)
    assert len(at.exception) == 0 and "[F-UNEXPECTED]" in at.error[0].value and len(at.main.button) == 0


def test_s01_is_listed_but_disabled_and_nothing_is_picked_at_first(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S04"))
    assert [b.label for b in at.main.button] == NAMES
    assert [b.label for b in at.main.button if b.disabled] == ["S01"]
    assert "not available: S01 is not in the plan file" in vf.shown(at)
    assert len(at.dataframe) == 0 and best(at) == []


def test_the_hint_is_plain_text_and_always_visible(monkeypatch, tmp_path):
    """Above the buttons, before and after a scenario is picked, not inside an expander, and never as Markdown."""
    at = page(monkeypatch, tmp_path, vf.planned_result("S04"))
    for name in (None, *NAMES[1:]):
        if name:
            vf.pick_scenario(at, name)
        assert [t.value for t in at.main.text].count(HINT) == 1 and len(at.main.expander) == 0
        kinds = [getattr(n, "value", None) if n.type == "text" else n.type for n in at.main if hasattr(n, "type")]
        assert kinds.index(HINT) < kinds.index("button")


def test_s03_shows_both_source_hosts(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S03"), "S03")
    assert rows(at) == [("planned attack hop", "found, other source host", "ep-02", "ep-01")]
    assert hop_tables(at) == [["ep-01 → ep-03 admin_it"]]
    assert best(at) == ["Best path: rank 1, contains 1 of 1 planned attack hop"]


def test_s04_a_tie_is_shown_as_a_tie(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S04"), "S04")
    assert rows(at) == [("planned attack hop", "found", "ep-01", "ep-01"), ("planned benign hop", "found", "ep-01", "ep-01")]
    assert best(at) == ["Best path: rank 1 (tied, 2 paths), contains 1 of 1 planned attack hop"]


def test_s05_both_planned_hops(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S05"), "S05")
    assert [r[1] for r in rows(at)] == ["found"] * 2
    assert best(at) == ["Best path: rank 1, contains 2 of 2 planned attack hops"]


def test_s06_no_attack_was_planned(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S06"), "S06")
    assert "No attack was planned." in vf.shown(at) and best(at) == []
    assert [r[:2] for r in rows(at)] == [("planned benign hop", "found")] * 2
    assert list(vf.table(at, "Result").value["Planned target"]) == ["any host"] * 2
    assert hop_tables(at) == [["ep-01 → ep-03 admin_it"], ["ep-01 → ep-02 admin_it"]]
    assert [s for s in vf.page_strings(at) if "planned attack" in s] == []


def test_s07_a_planned_hop_is_missing(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S07"), "S07")
    assert [r[1:] for r in rows(at)] == [("found", "ep-01", "ep-01"), ("not found", "ep-03", "–")]
    assert best(at) == ["Best path: rank 1 (tied, 2 paths), contains 1 of 2 planned attack hops"]


def test_no_path_contains_a_planned_hop(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.made_result(), "S02")
    assert best(at) == ["No path contains a planned attack hop"] and hop_tables(at) == []


def test_an_unknown_source_host_has_a_name(monkeypatch, tmp_path):
    files = vf.planned_result("S03")
    assert files["hops.csv"].count(",ep-01,ep-03,") == 1
    files["hops.csv"] = files["hops.csv"].replace(",ep-01,ep-03,", ",,ep-03,")
    at = page(monkeypatch, tmp_path, vf.seal(files), "S03")
    assert rows(at)[0][3] == "unknown source" and hop_tables(at) == [["unknown source → ep-03 admin_it"]]


def test_the_choice_stays_and_belongs_to_one_result(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S04"), "S04")
    vf.go(at, "Result")
    assert len(rows(vf.go(at, PAGE))) == 2
    vf.finished_upload(tmp_path, vf.planned_result("S07"))
    assert best(at.run()) == [] and len(at.dataframe) == 0


def test_vwt34_forbidden_words(monkeypatch, tmp_path):
    at = page(monkeypatch, tmp_path, vf.planned_result("S04"))
    assert vf.forbidden_words(at) == []
    assert [n for n in NAMES[1:] if vf.forbidden_words(vf.pick_scenario(at, n))] == []


def test_vw16_log_text_is_never_markdown(monkeypatch, tmp_path):
    files = vf.planned_result("S04")
    files["hops.csv"] = files["hops.csv"].replace("svc_backup", "svc_backup;**b**<i>")
    at = page(monkeypatch, tmp_path, vf.seal(files), "S04")
    loose = [e for k in ("markdown", "caption", "title", "subheader", "error", "info", "warning") for e in at.get(k)
             if "**b**" in str(e.value)]
    assert loose == [] and any("**b**<i>" in s for s in vf.page_strings(at))


def test_vwt37_a_saved_result_shows_the_same_without_a_worker(monkeypatch, tmp_path):
    monkeypatch.setattr(zipcheck, "load_approved", lambda *_a: frozenset({vf.HASH}))
    files = vf.planned_result("S04")
    ws = vf.finished_upload(tmp_path, files)
    at = vf.pick_scenario(vf.open_page(monkeypatch, tmp_path, PAGE), "S04")
    before = vf.shown(at)
    engine.discard(ws)
    started: list = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(a))
    vf.go(at, "Result").file_uploader[0].set_value(("saved.zip", vf.zip_result(files), "application/zip")).run()
    after = vf.shown(vf.pick_scenario(vf.go(at, PAGE), "S04"))
    line = "Saved result from 2026-12-28 10:15:00 UTC. Nothing was run again."
    assert line in after and [t for t in after if t != line] == before and started == []
    vf.button(at, "Close this result").click().run()
    assert list(tmp_path.iterdir()) == [] and len(at.main.button) == 0
