"""Page 4, the comparison with the planned hops (spec 09_viewer section 3.6): VWT-35, without Streamlit.

The made-up tables cover every case on any PC. The last test reads the saved ``out/`` of single development trials and
names only trial ids, step ids, result words and counts when it fails (section 0.1).
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

import real_data
import viewer_fixtures as vf
from viewer import scenario

PLAN = scenario.load_plan()
FOUND, OTHER, MISSING = scenario.FOUND, scenario.OTHER_SOURCE, scenario.NOT_FOUND


def hop(hop_id: str, source: str, target: str, account: str, protocol: str = "smb") -> dict[str, str]:
    return {"hop_id": hop_id, "source_host": source, "target_host": target, "member_accounts": account,
            "protocol": protocol}


def path(path_id: str, rank: int, tie: int, *hop_ids: str) -> dict[str, str]:
    return {"path_id": path_id, "rank": str(rank), "tie_size": str(tie), "hop_ids": ";".join(hop_ids)}


def results_of(got) -> dict[str, str]:
    return {c.step.id: c.result for c in got.checks}


def best_of(got):
    return got.best and (got.best["path_id"], got.covered, got.planned_attacks)


# ---------------------------------------------------------------- the plan file

def test_the_plan_gives_the_moves_only():
    raw = json.loads((vf.REPO / "src/answer_key/intended_steps.json").read_text(encoding="utf-8"))["scenarios"]
    assert scenario.SCENARIOS == ("S01", "S02", "S03", "S04", "S05", "S06", "S07") and "S01" not in PLAN
    assert {n: [s.id for s in steps] for n, steps in PLAN.items()} == {
        n.upper(): [s["id"] for s in body["steps"] if s["kind"] == "move"] for n, body in raw.items()}
    assert sum(len(s) for s in PLAN.values()) == 10
    assert {s.id for steps in PLAN.values() for s in steps if not s.is_attack} == {"s04-A-h1", "s06-winrm", "s06-smb"}
    assert all(s.source_host for steps in PLAN.values() for s in steps)
    assert [s.id for steps in PLAN.values() for s in steps if s.target_host is None] == ["s06-winrm", "s06-smb"]


def test_vw18_only_the_plan_file_is_read():
    """An audit hook in a process of its own sees every file that is opened. No answer key, no data, no out."""
    code = ("import sys, os; seen = []\n"
            "sys.addaudithook(lambda e, a: seen.append(str(a[0])) if e == 'open' else None)\n"
            "from viewer import scenario\n"
            "p = scenario.load_plan(); [scenario.compare(s, [], []) for s in p.values()]\n"
            "root = os.path.abspath('.') + os.sep\n"
            "own = {os.path.abspath(f)[len(root):].replace(os.sep, '/') for f in seen if os.path.abspath(f).startswith(root)}\n"
            "print(sorted(f for f in own if not f.endswith(('.py', '.pyc')) and not f.startswith('.venv')"
            " and '__pycache__' not in f))\n"
            "print('streamlit' in sys.modules)")
    got = subprocess.run([sys.executable, "-c", code], cwd=vf.REPO, capture_output=True, text=True, timeout=120)
    assert got.stdout.splitlines() == ["['src/answer_key/intended_steps.json']", "False"]


# ---------------------------------------------------------------- the three results

def test_matching_needs_target_protocol_and_account():
    step = PLAN["S02"][0]                                            # SMB ep-01 > ep-02, svc_backup
    good = [hop("a", "ep-01", "ep-02", "svc_backup"), hop("b", "ep-01", "ep-02", "x;svc_backup", "smb_service")]
    bad = [hop("c", "ep-01", "ep-03", "svc_backup"), hop("d", "ep-01", "ep-02", "svc_backup", "winrm"),
           hop("e", "ep-01", "ep-02", "svc_backup2"), hop("f", "ep-01", "ep-02", "admin_it"),
           hop("g", "ep-01", "ep-02", "svc_backup", "none")]
    got = scenario.check(step, [*bad, *good])
    assert (got.result, [h["hop_id"] for h in got.hops]) == (FOUND, ["a", "b"])
    assert (scenario.check(step, bad).result, scenario.check(step, bad).hops) == (MISSING, [])


def test_the_hint_of_page_4_is_true():
    """Target host, protocol and account decide a match; the time does not; the source host only names the result."""
    step = PLAN["S02"][0]
    good = {**hop("a", "ep-01", "ep-02", "svc_backup"), "first_utc_corrected": "2026-09-24T05:00:00Z"}
    for change, want in (({}, FOUND), ({"first_utc_corrected": "2020-01-01T00:00:00Z"}, FOUND),
                         ({"first_utc_corrected": ""}, FOUND), ({"source_host": "ep-03"}, OTHER),
                         ({"target_host": "ep-03"}, MISSING), ({"protocol": "rdp"}, MISSING),
                         ({"member_accounts": "admin_it"}, MISSING)):
        assert (scenario.check(step, [{**good, **change}]).result, change) == (want, change)


def test_with_found_only_the_same_source_is_shown():
    hops = [hop("a", "ep-03", "ep-02", "svc_backup"), hop("b", "ep-01", "ep-02", "svc_backup")]
    got = scenario.check(PLAN["S02"][0], hops)
    assert (got.result, [h["hop_id"] for h in got.hops]) == (FOUND, ["b"])


def test_s03_found_with_another_source_host():
    """The plan names ep-02, the logs show ep-01. It counts for the best path."""
    hops = [hop("a", "ep-01", "ep-03", "admin_it", "winrm"), hop("b", "ep-01", "ep-02", "svc_backup")]
    got = scenario.compare(PLAN["S03"], hops, [path("P1", 1, 1, "a"), path("P2", 2, 1, "b")])
    assert results_of(got) == {"s03-h1": OTHER}
    assert got.checks[0].step.source_host == "ep-02" and got.checks[0].seen_sources == ["ep-01"]
    assert best_of(got) == ("P1", 1, 1)


def test_an_unknown_source_host_is_another_source_host():
    got = scenario.check(PLAN["S03"][0], [hop("a", "", "ep-03", "admin_it", "winrm")])
    assert (got.result, got.seen_sources) == (OTHER, [""])


def test_s04_benign_hop_and_tie():
    hops = [hop("a", "ep-01", "ep-02", "svc_backup"), hop("b", "ep-01", "ep-02", "admin_it")]
    got = scenario.compare(PLAN["S04"], hops, [path("P1", 1, 2, "b"), path("P2", 1, 2, "a")])
    assert results_of(got) == {"s04-B-h1": FOUND, "s04-A-h1": FOUND}
    assert best_of(got) == ("P2", 1, 1) and got.best["tie_size"] == "2"       # the benign hop does not count


def test_s05_the_path_with_most_planned_hops_wins_over_rank():
    hops = [hop("a", "ep-01", "ep-02", "svc_backup"), hop("b", "ep-02", "ep-03", "admin_it", "winrm"),
            hop("a2", "ep-01", "ep-02", "svc_backup")]
    paths = [path("P1", 1, 1, "a", "a2"), path("P2", 2, 2, "a", "b"), path("P3", 2, 2, "a2", "b")]
    assert best_of(scenario.compare(PLAN["S05"], hops, paths)) == ("P2", 2, 2)       # two hops of one step count once
    assert best_of(scenario.compare(PLAN["S05"], hops, paths[:1])) == ("P1", 1, 2)
    assert best_of(scenario.compare(PLAN["S05"], hops, [path("P9", 3, 1, "a"), path("P8", 1, 1, "b")])) == ("P8", 1, 2)


def test_s06_no_attack_was_planned():
    hops = [hop("a", "ep-01", "ep-03", "admin_it", "winrm"), hop("b", "ep-01", "ep-02", "admin_it")]
    got = scenario.compare(PLAN["S06"], hops, [path("P1", 1, 1, "a", "b")])
    assert results_of(got) == {"s06-winrm": FOUND, "s06-smb": FOUND}
    assert (got.planned_attacks, got.best, {c.step.role_name for c in got.checks}) == (0, None, {"planned benign hop"})


def test_s07_a_missing_planned_hop():
    hops = [hop("a", "ep-01", "ep-02", "svc_backup"), hop("b", "ep-01", "ep-02", "admin_it")]
    got = scenario.compare(PLAN["S07"], hops, [path("P1", 1, 2, "a"), path("P2", 1, 2, "b")])
    assert results_of(got) == {"s07-h-x": FOUND, "s07-h-y": MISSING}
    assert best_of(got) == ("P1", 1, 2) and got.best["tie_size"] == "2"


def test_no_path_contains_a_planned_hop():
    assert best_of(scenario.compare(PLAN["S02"], [], [])) is None
    other = scenario.compare(PLAN["S02"], [hop("b", "ep-01", "ep-02", "admin_it")], [path("P1", 1, 1, "b")])
    assert (best_of(other), other.planned_attacks) == (None, 1)


# ---------------------------------------------------------------- VWT-35: the saved out/ of single trials

@pytest.mark.slow
@pytest.mark.parametrize("trial,want,best", [
    ("s02_t00", {"s02-h1": FOUND}, (1, 1, 1, 1)),
    ("s04_t00", {"s04-B-h1": FOUND, "s04-A-h1": FOUND}, (1, 2, 1, 1)),
    ("s05_t00", {"s05-h1": FOUND, "s05-h2": FOUND}, (1, 1, 2, 2)),
    ("s02_t01", {"s02-h1": FOUND}, (1, None, 1, 1)),                       # the spec does not name the tie size
    ("s03_t00", {"s03-h1": OTHER}, (1, None, 1, 1)),
    ("s03_t01", {"s03-h1": OTHER}, (1, None, 1, 1)),
    ("s07_t00", {"s07-h-x": FOUND, "s07-h-y": MISSING}, (1, 2, 1, 2)),
    ("s06_t00", {"s06-winrm": FOUND, "s06-smb": FOUND}, None),
    ("s06_t01", {"s06-winrm": FOUND, "s06-smb": FOUND}, None)])
def test_vwt35_saved_out(trial, want, best):
    """(rank, tie size, planned attack hops in the path, planned attack hops) of the best path."""
    files = [vf.REPO / "out/stitch" / trial / "hops.csv", vf.REPO / "out/score" / trial / "ranked_paths.csv"]
    for f in files:
        if not f.is_file():
            real_data.missing_input(f.relative_to(vf.REPO).as_posix())
    hops, paths = (vf.read_csv(f) for f in files)
    got = scenario.compare(PLAN[trial[:3].upper()], hops, [p for p in paths if p["variant"] == "full"])
    words, seen = results_of(got), got.best and (int(got.best["rank"]), int(got.best["tie_size"]), got.covered,
                                                 got.planned_attacks)
    if best and best[1] is None and seen:
        seen = (seen[0], None, *seen[2:])
    other = [(c.step.source_host, c.seen_sources) for c in got.checks if c.result == OTHER]
    del hops, paths, got
    assert words == want and seen == best
    assert other == ([("ep-02", ["ep-01"])] if trial.startswith("s03") else [])
