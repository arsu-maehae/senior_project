"""Page 3 on finished uploads of real development logs, whole range (spec 09_viewer sections 7.2, 7.4, 7.6): VWT-03
(result page and saved result), VWT-30, VWT-31, VWT-32, VWT-34, VWT-36, VWT-37, VWT-38, VWT-66 to VWT-70, VWT-77; page 4: VWT-03, VWT-34, VWT-35, VWT-37.

A failure names counts and column names only, never a cell (section 0.1): values are compared before an assert sees
them. Uploads and saved results are deleted in teardown.
"""
from __future__ import annotations

import io
import json
import re
import subprocess
import zipfile
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("streamlit")

import viewer_fixtures as vf                                               # noqa: E402
from test_viewer_real import forms, need, private_texts, upload            # noqa: E402
from viewer import engine, graph, messages, results                        # noqa: E402

pytestmark = pytest.mark.slow
TRIALS = ("s02_t00", "s04_t00")


@pytest.fixture(scope="module")
def uploads(tmp_path_factory):
    raws = {t: need(t) for t in TRIALS}
    base = tmp_path_factory.mktemp("viewer_page")
    try:
        with ThreadPoolExecutor(2) as pool:
            futures = {t: pool.submit(upload, base, t, raws[t]) for t in TRIALS}
        errors = {t: type(f.exception()).__name__ for t, f in futures.items() if f.exception()}
        if errors:                                      # no traceback: it would print arguments (section 0.1)
            pytest.fail(f"uploads that did not run: {errors}", pytrace=False)
        yield {t: f.result() for t, f in futures.items()}
    finally:
        vf.remove(base)


def page(monkeypatch, up):
    at = vf.open_page(monkeypatch, up.ws.parent)
    assert len(at.exception) == 0 and len(at.error) == 0
    return at


def show_all(at):
    for t in at.toggle:
        if t.label.startswith("Show all"):
            t.set_value(True).run()
            break
    assert len(at.exception) == 0
    return at


def full_paths(up) -> list[dict[str, str]]:
    return [r for r in up.csv("score", "ranked_paths.csv") if r["variant"] == "full"]


def wrong(pairs) -> int:
    """How many pairs differ. The pairs themselves never reach an assert."""
    return sum(a != b for a, b in pairs)


@pytest.mark.parametrize("trial,paths", [("s02_t00", 5), ("s04_t00", 13)])
def test_vwt30_every_path_is_listed_in_file_order(monkeypatch, uploads, trial, paths):
    up = uploads[trial]
    rows, want = vf.table(show_all(page(monkeypatch, up)), "Rank").value, full_paths(up)
    assert len(rows) == len(want) == paths
    keys = [(r["rank"], f"{float(r['score']):.4f}", r["hosts"].replace(";", ", "), int(r["n_hops"]),
             r["technique_sequence"], r["best_tier_min"]) for r in want]
    codes = [">".join(t.split(" ")[0] for t in cell.split(" > ")) for cell in rows["Techniques"]]
    cols = zip(rows["Rank"], rows["Score"], rows["Hosts"], rows["Hops"], codes, rows["Weakest link tier"])
    assert wrong(zip([(c[0].split(" ")[0], *c[1:]) for c in cols], keys)) == 0


def test_vwt31_tied_ranks_on_s04(monkeypatch, uploads):
    rows = vf.table(page(monkeypatch, uploads["s04_t00"]), "Rank").value
    assert [r.split(" ")[0] for r in rows["Rank"]][:3] == ["1", "1", "3"]
    assert list(rows["Rank"])[:2] == ["1 (tied, 2 paths)"] * 2


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt31_vwt32_every_path_adds_up_and_every_event_resolves(monkeypatch, uploads, trial):
    """Select each listed path in turn: score parts, one evidence block per hop, and all of its event uids."""
    up = uploads[trial]
    at = show_all(page(monkeypatch, up))
    folder = up.ws / "viewer/result"
    refs = {r["event_uid"] for r in vf.read_csv(folder / "event_refs.csv")}
    named: dict[str, list[str]] = {}
    for name in ("hops.csv", "links.csv", "hop_artefacts.csv", "hop_identity_values.csv"):
        for row in vf.read_csv(folder / name):
            named.setdefault(row["hop_id"], []).extend(
                u for c, v in row.items() if c.endswith("_uids") for u in re.split(r"[;|]", v) if u)
    off, blocks, missing, too_few = [], [], [], []
    for n, path in enumerate(full_paths(up)):
        vf.select_path(at, n)
        parts = vf.table(at, "Weight").value
        off.append(abs(parts["Value × weight"][:3].sum() - float(path["score"])) >= 1e-9)
        hops = path["hop_ids"].split(";")
        tables = [d.value for d in at.dataframe if "Event" in d.value.columns]
        blocks.append(len([d for d in at.dataframe if "Method" in d.value.columns]) != len(hops))
        missing.append(sum(u not in refs for h in hops for u in named[h]))
        too_few.append([len(set(t["Event"])) for t in tables] != [len(set(named[h])) for h in hops])
    assert len(at.exception) == 0
    assert (sum(off), sum(blocks), sum(missing), sum(too_few)) == (0, 0, 0, 0) and len(off) == len(full_paths(up))


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt66_to_vwt70_display_on_real_logs(monkeypatch, uploads, trial):
    """Counts only: hidden warnings, unnamed codes, unsorted or undated events, and zero scores that have a part."""
    up = uploads[trial]
    at = show_all(page(monkeypatch, up))
    warnings = up.json("result/run_summary.json")["warnings"]
    boxes = [e.label for e in at.main.expander if "warning" in e.label]
    assert boxes == ([f"{len(warnings)} warning{'' if len(warnings) == 1 else 's'}"] if warnings else [])
    assert vf.page_order(at) == ["Host graph", "(graph)", "Ranked paths", "(paths)", "Evidence per hop", "Score parts"]
    unnamed, undated, unsorted_, loud, colours = 0, 0, 0, 0, []
    for n in range(len(full_paths(up))):
        vf.select_path(at, n)
        dot = at.get("graphviz_chart")[0].proto.spec
        loud += "attack" in dot.lower()
        colours.append(graph.OTHER not in dot and graph.SELECTED in dot)
        for d in at.dataframe:
            t = d.value
            if "Method" in t.columns:
                unnamed += sum(not c.endswith(")") for c in t["Method"])
            if "Event" in t.columns:
                times = [(use, e.rsplit(" · ", 1)[1]) for use, e in zip(t["Used for"], t["Event"])]
                undated += sum(not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?Z", w) for _u, w in times)
                unsorted_ += sum(a[0] == b[0] and a[1] > b[1] for a, b in zip(times, times[1:]))
    assert (unnamed, undated, unsorted_, loud, all(colours), len(at.exception)) == (0, 0, 0, 0, True, 0)
    zero = [r for r in full_paths(up) if float(r["score"]) == 0]
    parts = sum(float(r[c]) != 0 for r in zero for c in ("length_score", "node_score", "identity_coherence"))
    assert (parts, sum(r["technique_sequence"] != "" for r in zero)) == (0, 0)
    assert (messages.ZERO_SCORE in vf.shown(at)) == bool(zero)


PICKED = ("S02", "S03", "S04", "S05", "S06", "S07")


@pytest.mark.parametrize("trial,results_,best", [
    ("s02_t00", ["found"], "Best path: rank 1, contains 1 of 1 planned attack hop"),
    ("s04_t00", ["found", "found"], "Best path: rank 1 (tied, 2 paths), contains 1 of 1 planned attack hop")])
def test_vwt35_vwt34_vwt03_page_4(monkeypatch, uploads, trial, results_, best):
    """The whole-range uploads (section 7.2), then every scenario: no command text and no forbidden word."""
    up = uploads[trial]
    at = vf.pick_scenario(vf.go(page(monkeypatch, up), "Scenario check"), trial[:3].upper())
    assert list(vf.table(at, "Result").value["Result"]) == results_ and best in vf.shown(at)
    wanted = set().union(*(forms(t) for t in private_texts(up.db)))
    hits, words = {}, set()
    for name in PICKED:
        body = "\n".join(vf.page_strings(vf.pick_scenario(at, name)))
        hits[name] = sum(w in body for w in wanted)
        words |= set(vf.forbidden_words(at))
        shown = [len(d.value) for d in at.dataframe if "Source → target" in d.value.columns]
        days = {c[:10] for d in at.dataframe if "Source → target" in d.value.columns for c in d.value["Time (dc01's clock)"]}
        print(f"{trial} as {name}: {list(vf.table(at, 'Result').value['Result'])}, hops {shown}, {len(days)} days")
    assert len(at.exception) == 0 and len(wanted) > 200 and set(hits.values()) == {0} and words == set()


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt37_page_4_of_a_saved_result(monkeypatch, uploads, tmp_path, trial):
    up = uploads[trial]

    def views(at) -> list[list[str]]:
        vf.go(at, "Scenario check")
        return [[t for t in vf.shown(vf.pick_scenario(at, n)) if "Nothing was run again" not in t] for n in PICKED]
    try:
        fresh = views(page(monkeypatch, up))
        started: list = []
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(1))
        at = vf.open_page(monkeypatch, tmp_path)
        at.file_uploader[0].set_value(("saved.zip", results.save(up.ws / "viewer/result"), "application/zip")).run()
        same = [a == b for a, b in zip(fresh, views(at))]
        assert (len(at.exception), started, same) == (0, [], [True] * len(PICKED))
    finally:
        vf.remove(tmp_path)


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt77_not_exposed_without_sysmon_on_real_logs(monkeypatch, uploads, trial):
    """Counts only, over every path: hops whose source host has no Sysmon log in precheck.json say so, others do not."""
    up = uploads[trial]
    folder = up.ws / "viewer/result"
    have = {h["host"] for h in up.json("precheck.json")["hosts"] if any(x["channel"] == "sysmon" for x in h["logs"])}
    source = {h["hop_id"]: h["source_host"] for h in vf.read_csv(folder / "hops.csv")}
    status: dict[str, list[str]] = {}
    for r in vf.read_csv(folder / "hop_identity_values.csv"):
        status.setdefault(r["hop_id"], []).append(r["identity_status"])
    at = show_all(page(monkeypatch, up))
    off = changed = kept = 0
    for n, path in enumerate(full_paths(up)):
        text = "\n".join(e.value for e in vf.select_path(at, n).main.text)
        hops = [h for h in path["hop_ids"].split(";") for s in status.get(h, []) if s == "not_exposed"]
        unseen = sum(source[h] not in have for h in hops)
        off += (text.count("has no Sysmon log, so an LSASS read there could not be seen."),
                text.count("Not exposed: ")) != (unseen, len(hops) - unseen)
        changed, kept = changed + unseen, kept + len(hops) - unseen
    print(f"{trial}: {changed} changed, {kept} kept")
    assert (off, len(at.exception)) == (0, 0) and changed + kept > 0


@pytest.mark.parametrize("trial", TRIALS)
def test_hop_tiers_are_the_stitchers(uploads, trial):
    up = uploads[trial]
    r = results.read(up.ws / "viewer/result")
    hops = up.csv("stitch", "hops.csv")
    assert len(hops) > 0 and wrong((r.tier(h["hop_id"]), h["best_tier"]) for h in hops) == 0


def test_vwt36_top_five_of_s04(monkeypatch, uploads):
    at = page(monkeypatch, uploads["s04_t00"])
    texts = vf.shown(at)
    assert len(vf.table(at, "Rank").value) == 5
    assert "Showing 5 of 13 paths" in texts and "8 more paths share rank 3 with the last path shown." in texts
    assert len(vf.table(show_all(at), "Rank").value) == 13


def test_vwt36_no_switch_on_s02(monkeypatch, uploads):
    at = page(monkeypatch, uploads["s02_t00"])
    assert [t.label for t in at.toggle] == ["Draw all listed paths"] and "Showing 5 of 5 paths" in vf.shown(at)


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt34_forbidden_words(monkeypatch, uploads, trial):
    at = show_all(page(monkeypatch, uploads[trial]))
    found = set()
    for n in range(len(full_paths(uploads[trial]))):
        found |= set(vf.forbidden_words(vf.select_path(at, n)))
    assert found == set()


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt38_vwt03_the_saved_result_and_the_page_hold_no_command_text(monkeypatch, uploads, trial):
    up = uploads[trial]
    texts = private_texts(up.db)
    print(f"{trial}: {len(texts)} private texts")
    wanted = set().union(*(forms(t) for t in texts))
    data = results.save(up.ws / "viewer/result")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        places = {n: z.read(n).decode("utf-8") for n in names}
    assert sorted(names) == sorted(results.RESULT_FILES)
    heads = {n: places[n].split("\n", 1)[0].split(",") for n in results.RESULT_COLUMNS}
    assert [n for n, h in heads.items() if h != list(results.RESULT_COLUMNS[n])] == []
    at = show_all(page(monkeypatch, up))
    for n in range(len(full_paths(up))):
        places[f"page, path {n + 1}"] = "\n".join(vf.page_strings(vf.select_path(at, n)))
    hits = {name: k for name, body in places.items() if (k := sum(w in body for w in wanted))}
    assert len(texts) > 200 and hits == {}


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt37_a_saved_result_shows_the_same_page_without_a_worker(monkeypatch, uploads, tmp_path, trial):
    """The upload is copied (its two kept parts) to a session of its own, so that this test can delete it."""
    up = uploads[trial]
    try:
        ws = vf.finished_upload(tmp_path, {p.name: p.read_text(encoding="utf-8")
                                           for p in (up.ws / "viewer/result").iterdir()})
        at = vf.open_page(monkeypatch, tmp_path)
        fresh = [vf.shown(at), vf.shown(vf.select_path(at, 1))]
        data = results.save(ws / "viewer/result")
        engine.discard(ws)
        started: list = []
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(1))
        at = vf.open_page(monkeypatch, tmp_path)
        empty = len(at.dataframe)
        at.file_uploader[0].set_value(("saved.zip", data, "application/zip")).run()
        again = [vf.shown(at), vf.shown(vf.select_path(at, 1))]
        again = [[t for t in page_ if "Nothing was run again" not in t] for page_ in again]
        same = [a == b for a, b in zip(fresh, again)]
        assert (len(at.exception), len(at.error), empty, started, same) == (0, 0, 0, [], [True, True])
        created = json.loads((up.ws / "viewer/result/result.json").read_text(encoding="utf-8"))["created_utc"]
        assert len(created) == 20
    finally:
        vf.remove(tmp_path)
