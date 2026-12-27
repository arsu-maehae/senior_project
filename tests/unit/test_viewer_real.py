"""Uploads of real development logs through the viewer worker (spec 09_viewer section 7): VWT-01..04, VWT-06, VWT-24,
VWT-41, VWT-46, VWT-50, VWT-51, VWT-64.

Every upload runs as ``python -m viewer.worker`` in processes of its own. A failure names counts, file names, column
names and ids only, never a cell (section 0.1), so comparisons are reduced to counts before an assert sees them.
Zips, workspaces and databases are deleted in teardown.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import pytest

import real_data
import viewer_fixtures as vf
from answer_key.db import open_ro
from evtx_pipeline.decoder import convert
from evtx_pipeline.trial_import import run_trial_import
from score import inputs as score_inputs
from stitch import inputs as stitch_inputs
from viewer import engine, messages, results

pytestmark = pytest.mark.slow

TRIALS = ("s02_t00", "s04_t00")
EVENTS = {"s02_t00": 4661, "s04_t00": 4332}


@dataclass
class Upload:
    ws: Path
    db: Path                       # copy of the upload's database, taken right before R7 deletes it
    output: str                    # everything both worker processes printed
    codes: tuple[int, int]

    @property
    def id(self) -> str:
        return self.ws.name

    def csv(self, stage: str, name: str) -> list[dict[str, str]]:
        return vf.read_csv(self.ws / "out" / stage / self.id / name)

    def json(self, name: str) -> dict:
        return vf.read_json(self.ws / "viewer" / name)


def need(trial: str) -> Path:
    raw = vf.REPO / "data/raw" / trial.replace("_", "/")
    for p in (raw, *(vf.REPO / "out" / s / trial for s in vf.STAGES)):
        if not p.is_dir():
            real_data.missing_input(p.relative_to(vf.REPO).as_posix())
    return raw


def study_window(trial: str) -> tuple[str, str]:
    row = vf.read_json(vf.REPO / "out/gate" / trial / "stats.json")["window"]["row"]
    return row["start_utc"], row["end_utc"]


def upload(base: Path, name: str, raw: Path, hosts=None, window=None) -> Upload:
    session = base / name
    session.mkdir()
    ws = engine.new_workspace(session)
    vf.zip_trial(raw, ws / "upload.zip", hosts=hosts)
    args = ["--workspace", str(ws), "--id", ws.name]
    first = vf.run_worker(["prepare", *args])
    extra = [] if window is None else ["--start", window[0], "--end", window[1]]
    db = session / "copy.sqlite3"
    second = vf.run_worker(["run", *args, *extra], child={"keep_db": str(db)})
    return Upload(ws, db, first.stdout + first.stderr + second.stdout + second.stderr,
                  (first.returncode, second.returncode))


def reference(base: Path, trial: str, raw: Path) -> Path:
    """Section 7.1 item 1: the study's database rebuilt from the raw logs under the study's trial id."""
    s, t = trial.split("_")
    root = base / f"ref_{trial}"
    convert(raw, root / trial, command="viewer")
    run_trial_import(root / trial, s, t, root / "ref.sqlite3", root / "report")
    return root / "ref.sqlite3"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    raws = {t: need(t) for t in TRIALS}
    base = tmp_path_factory.mktemp("viewer")
    before = (vf.repo_listing(), vf.git_status(), stitch_inputs.ALLOWED_TRIALS, score_inputs.ALLOWED_TRIALS)
    jobs = {("window", t): (upload, base, f"w{t}", raws[t], None, study_window(t)) for t in TRIALS}
    jobs |= {("whole", t): (upload, base, f"a{t}", raws[t]) for t in TRIALS}
    jobs |= {("ref", t): (reference, base, t, raws[t]) for t in TRIALS}
    jobs[("only", "dc01")] = (upload, base, "dc", raws["s02_t00"], ("dc01",))
    jobs[("without", "ep-01")] = (upload, base, "no1", raws["s02_t00"], ("dc01", "ep-02", "ep-03"))
    try:
        with ThreadPoolExecutor(6) as pool:             # each worker is one process of about 250 MiB (spec 5.1)
            futures = {k: pool.submit(f, *a) for k, (f, *a) in jobs.items()}
            errors = {k: type(f.exception()).__name__ for k, f in futures.items() if f.exception()}
        if errors:                                      # no traceback: it would print arguments (section 0.1)
            pytest.fail(f"uploads that did not run: {errors}", pytrace=False)
        got = {k: f.result() for k, f in futures.items()}
        got["before"] = before
        got["after"] = (vf.repo_listing(), vf.git_status(), stitch_inputs.ALLOWED_TRIALS, score_inputs.ALLOWED_TRIALS)
        yield got
    finally:
        vf.remove(base)


UPLOADS = [("window", "s02_t00"), ("window", "s04_t00"), ("whole", "s02_t00"), ("whole", "s04_t00"), ("only", "dc01"),
           ("without", "ep-01")]


@pytest.mark.parametrize("key", UPLOADS)
def test_both_phases_finish(world, key):
    up = world[key]
    status = up.json("status.json")
    assert up.codes == (0, 0) and (status["phase"], status["state"], status["code"]) == ("run", "done", None)
    assert {s["state"] for s in status["steps"]} == {"done"}


# ---------------------------------------------------------------- VWT-01

def uid_map(ref: Path, up: Path) -> tuple[dict[str, str], int, bool]:
    """uid of the upload -> uid of the reference, by (source_relative_path, source_line)."""
    sides = []
    for db in (ref, up):
        con = open_ro(db)
        try:
            rows = con.execute("SELECT source_relative_path, source_line, event_uid FROM events").fetchall()
        finally:
            con.close()
        sides.append({(r[0], r[1]): r[2] for r in rows})
    return {sides[1][k]: sides[0][k] for k in sides[1] if k in sides[0]}, len(sides[0]), set(sides[0]) == set(sides[1])


def normal_rows(path: Path, names: dict[str, str], ignore: tuple[str, ...], pattern: re.Pattern) -> Counter:
    """Rows as a multiset after the mapping. A hash that is no event uid (a rule file's) must be equal as it is."""
    out: Counter = Counter()
    for row in vf.read_csv(path):
        out[tuple((c, vf.split_cell(pattern.sub(lambda m: names.get(m.group(), m.group()), v)))
                  for c, v in row.items() if c not in ignore)] += 1
    return out


@pytest.mark.parametrize("trial,hops,paths,top,at_rank_1", [("s02_t00", 27, 4, "0.583333333333", 1),
                                                            ("s04_t00", 25, 5, "0.666666666667", 2)])
def test_vwt01_same_result_as_the_study(world, trial, hops, paths, top, at_rank_1):
    up = world[("window", trial)]
    mapping, n, same_keys = uid_map(world[("ref", trial)], up.db)
    assert n == EVENTS[trial] and same_keys and len(mapping) == n
    names = {**mapping, up.id: trial}
    pattern = re.compile(rf"[0-9a-f]{{64}}|{up.id}")
    different, files = [], 0
    for stage in vf.STAGES:
        want, got = vf.REPO / "out" / stage / trial, up.ws / "out" / stage / up.id
        assert sorted(p.name for p in want.glob("*.csv")) == sorted(p.name for p in got.glob("*.csv"))
        for p in sorted(want.glob("*.csv")):
            files += 1
            ignore = ("window_source",) if p.name in ("triggers.csv", "unmatched_remote.csv") else ()
            a = normal_rows(p, {}, ignore, pattern)
            b = normal_rows(got / p.name, names, ignore, pattern)
            if a != b:
                different.append((stage, p.name, sum((a - b).values()), sum((b - a).values())))
    assert files == 20 and different == []
    full = [r for r in up.csv("score", "ranked_paths.csv") if r["variant"] == "full"]
    assert (len(up.csv("stitch", "hops.csv")), len(full)) == (hops, paths)
    assert [r["score"] for r in full if r["rank"] == "1"] == [top] * at_rank_1


# ---------------------------------------------------------------- VWT-02

def attack_paths(up: Upload, scenario: str) -> list[dict[str, str]]:
    """The ``full`` paths that hold the planned attack move (spec 3.6: host, protocol, account, source host)."""
    plan = json.loads((vf.REPO / "src/answer_key/intended_steps.json").read_text(encoding="utf-8"))
    step = next(s for s in plan["scenarios"][scenario]["steps"]
                if s["kind"] == "move" and s["role"] in ("attack", "attack_pair"))
    hops = {h["hop_id"] for h in up.csv("stitch", "hops.csv")
            if h["target_host"] == step["target_host"] and h["source_host"] == step["source_host"]
            and h["protocol"].startswith(step["protocol"].lower())
            and step["account"] in h["member_accounts"].split(";")}
    return [r for r in up.csv("score", "ranked_paths.csv")
            if r["variant"] == "full" and hops & set(r["hop_ids"].split(";"))]


@pytest.mark.parametrize("trial,hops,paths,tie,score", [("s02_t00", 31, 5, "1", "0.583333333333"),
                                                        ("s04_t00", 61, 13, "2", "0.666666666667")])
def test_vwt02_whole_range(world, trial, hops, paths, tie, score):
    up = world[("whole", trial)]
    best = attack_paths(up, trial[:3])[0]
    print(f"{trial}: attack path at rank {best['rank']}, tie of {best['tie_size']}")
    summary = up.json("result/run_summary.json")
    assert (summary["counts"]["hops"], summary["counts"]["paths"]) == (hops, paths)
    assert (best["rank"], best["tie_size"], best["score"]) == ("1", tie, score)
    assert summary["window"]["source"] == "viewer_whole_range"
    assert summary["counts"]["events_loaded"] == summary["counts"]["events_in_window"] == EVENTS[trial]


# ---------------------------------------------------------------- VWT-03

TEXT_KEYS = ("CommandLine", "ScriptBlock", "Payload", "ContextInfo")


def private_texts(db: Path) -> set[str]:
    """Section 7.4: command and script texts of the upload, longer than 15 characters and with a space."""
    found: set[str] = set()

    def walk(node, key: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and any(t in key for t in TEXT_KEYS):
            found.add(node)

    con = open_ro(db)
    try:
        for command, fields in con.execute("SELECT command_line, field_values_json FROM events"):
            if command:
                found.add(command)
            walk(json.loads(fields) if fields else {})
    finally:
        con.close()
    return {t for t in found if len(t) > 15 and " " in t}


def forms(text: str) -> set[str]:
    """Plain, JSON-escaped (with and without ASCII escapes) and CSV-escaped."""
    return {text, json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1], text.replace('"', '""')}


@pytest.mark.parametrize("trial", TRIALS)
def test_vwt03_no_command_text_is_left(world, trial):
    up = world[("window", trial)]
    texts = private_texts(up.db)
    print(f"{trial}: {len(texts)} private texts")
    assert len(texts) > 200
    wanted = set().union(*(forms(t) for t in texts))
    places = {p.relative_to(up.ws.parent).as_posix(): p.read_text(encoding="utf-8", errors="replace")
              for p in up.ws.rglob("*") if p.is_file()}
    places["viewer.log"] = (up.ws.parent / "viewer.log").read_text(encoding="utf-8")
    places["worker output"] = up.output
    hits = {name: n for name, body in places.items() if (n := sum(w in body for w in wanted))}
    assert len(places) > 40 and hits == {}


def test_log_and_output_hold_only_the_allowed_fields(world):
    line = re.compile(r"\S+Z up_[0-9a-f]{12} [PR]\d (running|done) \d+\.\d -")
    for key in UPLOADS:
        up = world[key]
        log = (up.ws.parent / "viewer.log").read_text(encoding="utf-8").splitlines()
        odd = [i for i, text in enumerate(log) if not line.fullmatch(text)]
        assert (len(log), odd) == (15, [])                     # P1-P8 and R1-R7
        assert up.output.split() == [up.id, "prepare", "done", up.id, "run", "done"]


# ---------------------------------------------------------------- VWT-04

def left(ws: Path) -> list[str]:
    return [p.relative_to(ws).as_posix() for p in engine.private_paths(ws, ws.name) if p.exists()]


def test_vwt04_after_a_success(world):
    for key in UPLOADS:
        assert left(world[key].ws) == []
        assert not [p for p in world[key].ws.rglob("*") if p.suffix in (".zip", ".evtx", ".jsonl", ".sqlite3", ".tmp")]


@pytest.fixture()
def small(tmp_path):
    """A workspace with only dc01 of s02_t00, prepared as far as the upload."""
    raw = need("s02_t00")
    ws = engine.new_workspace(tmp_path)
    vf.zip_trial(raw, ws / "upload.zip", hosts=("dc01",))
    yield ws
    vf.remove(tmp_path)


def test_vwt04_after_a_refusal_in_p6(small):
    done = vf.run_worker(["prepare", "--workspace", str(small), "--id", small.name], child={"break_decode": "1"})
    status = vf.read_json(small / "viewer/status.json")
    assert (done.returncode, status["state"], status["code"]) == (messages.EXIT_REFUSED, "refused", "P-DECODE")
    assert next(s["id"] for s in status["steps"] if s["state"] == "refused") == "P6"
    assert left(small) == []


def test_vwt04_after_a_kill_in_r4(small, tmp_path):
    from run_trial.execute import kill_tree
    args = ["--workspace", str(small), "--id", small.name]
    assert vf.run_worker(["prepare", *args]).returncode == 0
    marker = tmp_path / "marker"
    child = subprocess.Popen([sys.executable, str(vf.CHILD), json.dumps({"hang_after": "R4", "marker": str(marker)}),
                              "run", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=vf.child_env(), cwd=str(vf.REPO))
    try:
        end = time.monotonic() + 90
        while not marker.exists() and child.poll() is None and time.monotonic() < end:
            time.sleep(0.1)
        assert marker.exists() and vf.read_json(small / "viewer/status.json")["steps"][11]["state"] == "running"
        assert left(small) != []
    finally:
        kill_tree(child)
    assert engine.close_stopped(small, small.name, "F-UNEXPECTED") == "F-UNEXPECTED"          # the page's part of VW-07
    status = vf.read_json(small / "viewer/status.json")
    assert (left(small), status["state"], status["code"]) == ([], "failed", "F-UNEXPECTED")
    assert status["steps"][11] == {**status["steps"][11], "id": "R4", "state": "failed"}


# ---------------------------------------------------------------- VWT-06, VWT-64

def test_vwt06_repository_unchanged(world):
    (files_a, git_a, *_), (files_b, git_b, *_) = world["before"], world["after"]
    changed = sorted(k for k in files_a.keys() | files_b.keys() if files_a.get(k) != files_b.get(k))
    assert len(files_a) > 500 and changed == [] and git_a == git_b


def test_vwt64_allowlists_unchanged_in_this_process(world):
    assert world["before"][2:] == world["after"][2:]
    assert "s02_t00" in stitch_inputs.ALLOWED_TRIALS and "s02_t00" in score_inputs.ALLOWED_TRIALS


# ---------------------------------------------------------------- VWT-24 with a real log

def test_vwt24_one_changed_byte_is_refused(small, tmp_path):
    raw = need("s02_t00")
    logs = sorted(raw.rglob("*.evtx"), key=lambda p: p.stat().st_size)
    data = bytearray(logs[0].read_bytes())
    data[-1] ^= 1
    vf.write_zip(small / "upload.zip", [("dc01/a.evtx", logs[1].read_bytes()), ("dc01/b.evtx", bytes(data))])
    done = vf.run_worker(["prepare", "--workspace", str(small), "--id", small.name])
    status = vf.read_json(small / "viewer/status.json")
    assert (done.returncode, status["code"], status["args"]) == (messages.EXIT_REFUSED, "U-LOCK", {"count": 1})
    assert status["steps"][1]["state"] == "refused" and status["steps"][2]["state"] == "waiting"
    assert left(small) == [] and not (small / "data/processed").exists()


# ---------------------------------------------------------------- VWT-41, 46, 50, 51 and the kept files

def codes(up: Upload) -> list[tuple]:
    return [(w["code"], *w["args"].values()) for w in up.json("status.json")["warnings"]]


def test_vwt41_dc01_without_sysmon(world):
    assert ("W-LOG-MISSING", "dc01", "sysmon") in codes(world[("whole", "s04_t00")])


def test_vwt50_only_dc01(world):
    up = world[("only", "dc01")]
    full = [r for r in up.csv("score", "ranked_paths.csv") if r["variant"] == "full"]
    assert (len(up.csv("stitch", "hops.csv")), len(full), {float(r["score"]) for r in full}) == (28, 4, {0.0})
    assert [c for c in codes(up) if c[0] == "W-HOST-MISSING"] == [("W-HOST-MISSING", h)
                                                                 for h in ("ep-01", "ep-02", "ep-03")]


def test_vwt51_without_ep01(world):
    up = world[("without", "ep-01")]
    full = [r for r in up.csv("score", "ranked_paths.csv") if r["variant"] == "full"]
    assert (len(up.csv("stitch", "hops.csv")), len(full)) == (30, 5)
    assert (full[0]["rank"], full[0]["hosts"].replace(";", ">"), float(full[0]["score"])) == ("1", "ep-01>ep-02", 0.25)


def test_vwt46_no_hops(tmp_path):
    """A one-second range at the start of the logs, before any remote logon."""
    raw = need("s02_t00")
    try:
        ws = engine.new_workspace(tmp_path)
        vf.zip_trial(raw, ws / "upload.zip", hosts=("dc01",))
        args = ["--workspace", str(ws), "--id", ws.name]
        assert vf.run_worker(["prepare", *args]).returncode == 0
        start = vf.read_json(ws / "viewer/precheck.json")["span_utc"]["start_utc"]
        from gate.timeutil import fmt_us, to_us
        done = vf.run_worker(["run", *args, "--start", start, "--end", fmt_us(to_us(start) + 1_000_000)])
        status = vf.read_json(ws / "viewer/status.json")
        summary = vf.read_json(ws / "viewer/result/run_summary.json")
        assert (done.returncode, status["code"], summary["counts"]["hops"]) == (0, None, 0)
        assert {"code": "W-NO-HOPS", "args": {}} in status["warnings"]
    finally:
        vf.remove(tmp_path)


@pytest.mark.parametrize("key", UPLOADS)
def test_the_result_folder_holds_the_eight_files_and_columns(world, key):
    up = world[key]
    folder = up.ws / "viewer/result"
    assert sorted(p.name for p in folder.iterdir()) == sorted(results.RESULT_FILES) and len(results.RESULT_FILES) == 8
    for name, columns in results.RESULT_COLUMNS.items():
        header = (folder / name).read_text(encoding="utf-8").split("\n", 1)[0]
        assert header == ",".join(columns), name
    head = up.json("result/result.json")
    assert list(head) == ["format", "upload_id", "created_utc", "lock_on", "inputs_sha256", "weights", "files"]
    assert head["lock_on"] is True and head["inputs_sha256"] == sorted(head["inputs_sha256"])
    import hashlib
    bad = [n for n, h in head["files"].items() if hashlib.sha256((folder / n).read_bytes()).hexdigest() != h]
    assert bad == [] and set(head["files"]) == set(results.RESULT_FILES) - {"result.json"}
    refs = {r["event_uid"] for r in vf.read_csv(folder / "event_refs.csv")}
    named = {u for n in results.RESULT_COLUMNS for r in vf.read_csv(folder / n) for c, v in r.items()
             if c.endswith(("_uid", "_uids")) for u in re.split(r"[;|]", v) if u}
    assert len(named - refs) == 0 and os.path.getsize(folder / "ranked_paths.csv") > 0


def test_precheck_file(world):
    pre = world[("whole", "s02_t00")].json("precheck.json")
    assert list(pre) == ["hosts", "ignored", "span_utc", "clock"]
    assert sum(len(h["logs"]) for h in pre["hosts"]) == 9
    clock = {c["host"]: (c["status"], c["offset_ms"], c["offset_unc_ms"]) for c in pre["clock"]}
    assert clock["dc01"][0] == "reference" and clock["ep-01"][:2] == ("ok", 1676) and clock["ep-02"][:2] == ("ok", 247)
