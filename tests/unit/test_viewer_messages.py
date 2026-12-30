"""Codes and messages of the viewer (spec 09_viewer section 6): VWT-29.

Where a small input can cause it, the text comes from the exception the study code raises, so a changed text in a
stage breaks this test. Texts that need a broken run are typed in and marked ``TYPED``.
"""
from __future__ import annotations

import errno
import sqlite3
from pathlib import Path

import pytest

import clock_fixtures as cf
from clock_offset import run as co
from data_layout import layout as L
from evtx_pipeline import trial_import as ti
from evtx_pipeline.trial_normalize import host_from_relative_path
from gate import inputs as gi
from label import inputs as li
from label import rules as lr
from label.errors import LabelError
from score import inputs as si
from stitch import inputs as st
from stitch.errors import StitchError
from trial_window import window as w
from viewer import messages as m

UP = "up_0123456789ab"
SHA = "a" * 64


def text_of(fn, *args, **kw) -> str:
    """The text of the exception the study code raises."""
    with pytest.raises(Exception) as e:
        fn(*args, **kw)
    return str(e.value)


def expect(step: str, text: str, code: str) -> None:
    assert m.match(step, text) == code


# ---------------------------------------------------------------- P4, P6

def test_p6_manifest_texts(tmp_path):
    errors = tmp_path / "parse_errors.jsonl"
    full = {"run_mode": "full"}
    expect("P6", text_of(ti.check_manifest, {**full, "failures": ["x"]}, errors), "P-DECODE")
    expect("P6", text_of(ti.check_manifest, full, errors), "P-DECODE")
    errors.write_text("")
    bad = {**full, "selected_inputs": [{"relative_path": "dc01/a.evtx", "status": "failed"}]}
    expect("P6", text_of(ti.check_manifest, bad, errors), "P-DECODE")
    srv = {**full, "selected_inputs": [{"relative_path": "srv01/a.evtx", "status": "ok"}]}
    expect("P6", text_of(ti.check_manifest, srv, errors), "P-HOST")
    expect("P6", text_of(host_from_relative_path, "srv01/a.evtx"), "P-HOST")
    expect("P6", text_of(ti.check_manifest, {"run_mode": "smoke"}, errors), "P-IMPORT")
    expect("P6", text_of(ti.check_manifest, full, errors), "P-IMPORT")


def test_p6_other_import_texts(tmp_path):
    expect("P6", text_of(ti.check_trial_args, Path("x"), {}, "up", "0"), "P-IMPORT")
    expect("P6", text_of(ti.check_trial_args, Path("up_0"), {"input_root": "a/b"}, "up", "0"), "P-IMPORT")
    expect("P6", text_of(ti.check_accounting, "f", {**ti.new_counters(), "lines_read": 1}, 0), "P-IMPORT")
    expect("P6", text_of(ti.check_accounting, "f", ti.new_counters(), 1), "P-IMPORT")
    expect("P6", text_of(ti.row_values, {"nope": 1}), "P-IMPORT")
    (tmp_path / "db").write_text("")
    expect("P6", text_of(ti.run_trial_import, tmp_path, "up", "0", tmp_path / "db"), "P-IMPORT")
    for typed in ("published database journal_mode is 'wal'", "validation failed: ['x']",         # TYPED
                  "database appeared during import: x"):
        expect("P6", typed, "P-IMPORT")
    expect("P6", "NULL timestamp_utc at line 3 (Security 4624)", "P-NOTIME")                       # TYPED


def test_p4_manifest_texts():
    for data in (b"\xef\xbb\xbfx\n", b"", b"no newline"):
        expect("P4", text_of(L.check_manifest_appendable, data), "P-COPY")


# ---------------------------------------------------------------- clock texts (P7, R1, R2, R3)

def clock_files(tmp_path: Path, spec=None, trial: str = UP, **kw) -> w.ClockFiles:
    off, chg = w.offsets_path(tmp_path, UP), w.clock_changes_path(tmp_path, UP)
    changes_sha = cf.write_changes(chg)
    cf.write_offsets(off, trial, SHA, spec, **{"changes_sha": changes_sha, **kw})
    return w.load_clock_files(off, chg)


LATE = "2026-10-26T00:00:00.000Z"


def test_p7_texts(tmp_path):
    for step in ("P7", "R1"):
        expect(step, text_of(co.require_dbs, tmp_path, [UP]), "P-CLOCK")
        expect(step, text_of(co.with_instants, [{"event_uid": "u", "event_utc": None}]), "P-CLOCK")
        expect(step, "DB changed while read: x", "P-CLOCK")                                        # TYPED


def test_r2_refusals(tmp_path):
    missing = w.ClockFiles(tmp_path / "o.csv", tmp_path / "c.csv", None, None)
    ok = clock_files(tmp_path)
    cases = [w.refusal(UP, clock=missing), w.refusal(UP, clock=w.ClockFiles(ok.offsets_path, ok.changes_path,
                                                                           ok.offsets, None)),
             w.refusal("up_other", clock=ok), w.refusal(UP, clock=ok, db_sha256="b" * 64),
             w.refusal(UP, clock=clock_files(tmp_path, changes_sha="c" * 64)),
             w.refusal(UP, clock=clock_files(tmp_path, clock_scan="incomplete")),
             w.refusal(UP, clock=clock_files(tmp_path, {"ep-01": (None, "ok", True)}))]
    for text in cases:
        for step in ("R2", "R3", "R4", "R5"):
            expect(step, text, "P-CLOCK")


def test_late_uncorrected_clock_comes_before_the_other_clock_code(tmp_path):
    clock = clock_files(tmp_path, {"dc01": (0, "reference", True), "ep-01": (None, "none", True)})
    text = w.refusal(UP, LATE, clock=clock)
    for step in ("R2", "R3", "R4", "R5"):
        expect(step, text, "P-CLOCK-LATE")
    assert w.refusal(UP, "2026-10-25T23:59:59.999Z", clock=clock) is None


def test_unreadable_clock_cells(tmp_path):
    off, chg = tmp_path / "o.csv", tmp_path / "c.csv"
    cf.write_changes(chg)
    off.write_text("a,b\n1,2\n")
    expect("R2", text_of(w.load_clock_files, off, chg), "P-CLOCK")
    expect("R3", text_of(gi.load_clock, off, chg), "P-CLOCK")
    cf.write_offsets(off, UP, SHA, {"ep-01": (1, "odd", True)})
    expect("R2", text_of(w.load_clock_files, off, chg), "P-CLOCK")
    expect("R3", "error: refused: window offsets_sha256 'a' differs from the SHA-256 of x 'b'", "P-CLOCK")   # TYPED


# ---------------------------------------------------------------- gate, stitch, label, score

def windows(path: Path, *rows: str) -> Path:
    path.write_text("trial_id,start_utc,end_utc\n" + "".join(r + "\n" for r in rows), encoding="utf-8")
    return path


def test_window_texts(tmp_path):
    p = tmp_path / "trial_windows.csv"
    texts = [text_of(gi.read_window_row, p, UP), text_of(gi.read_window_row, windows(p), UP),
             text_of(gi.read_window_row, windows(p, f"{UP},a,b", f"{UP},a,b"), UP),
             text_of(gi.read_window_row, windows(p, f"{UP},,b"), UP),
             text_of(gi.window_edges_us, {"start_utc": "x", "end_utc": "y"}),
             text_of(gi.window_edges_us, {"start_utc": "2026-01-02T00:00:00Z", "end_utc": "2026-01-01T00:00:00Z"}),
             text_of(st.check_time_basis, {"time_basis": "raw"}),
             text_of(st.check_window_row, {"window": {"row": 1}}, p, UP),
             text_of(st.check_window_row, {"window": {"row": {}}}, windows(p, f"{UP},a,b"), UP)]
    for t in texts:
        for step in ("R3", "R4"):
            expect(step, t, "P-WINDOW")


def test_id_texts():
    expect("R3", text_of(gi.check_trial_id, "../x"), "P-ID")
    expect("R4", text_of(st.check_allowlist, UP), "P-ID")
    expect("R6", text_of(si.check_allowlist, UP), "P-ID")
    expect("R3", "refused: quarantined trial or DB path (x, y; decision 030)", "P-ID")               # TYPED


def test_db_texts():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE VIEW events_dedup AS SELECT 1 AS x")
    texts = [text_of(st.check_db_columns, con), "refused: trial DB not found: x",                     # rest TYPED
             "trial DB changed while open: x", "refused: DB SHA-256 'a' differs from gate stats.json db.sha256_after",
             "refused: window db_sha256 'a' differs from the SHA-256 of x 'b'", "cannot read events_dedup from x: y"]
    for t in texts:
        for step in ("R3", "R4", "R5"):
            expect(step, t, "P-DB")


def test_gate_output_texts(tmp_path):
    p = tmp_path / "stats.json"
    texts = [text_of(st.read_gate_stats, p)]
    p.write_text("[]")
    texts += [text_of(st.read_gate_stats, p), text_of(st._stats_value, {}, "db", "sha256_after"),
              text_of(st.read_gate_csv, tmp_path / "none.csv"),
              "refused: gate output(s) missing in x: a", "gate flag value 'x' is not 0/1",             # TYPED
              "refused: gate stats.json clock.offsets_sha256 'a' differs from the SHA-256 of x 'b'",
              "refused: gate stats.json clock.clock_changes_sha256 'a' differs from the SHA-256 of x 'b'",
              "gate row 'x': logon ID differs from the 4624's", "gate unmatched row 'x' names no logon uid",
              "gate logon uid x ('t') is not an in-window 4624 of the scan", "supporting row x: host 'a' differs",
              "supporting R1 rows of event x disagree on account_name",
              "supporting R1 uid x is not an in-window Sysmon 10 row of the scan"]
    for t in texts:
        expect("R4", t, "P-GATE-OUT")


def test_stitch_texts():
    for t in ("STA-01 broken: 1 remote logon(s) not in exactly one hop", "hop x has no links entry (T7.3)",  # TYPED
              "refused: --disable-method accepts only x"):
        expect("R4", t, "P-STITCH")


def test_stitch_output_texts(tmp_path):
    texts = [text_of(li.load_stitch, tmp_path),
             "refused: stitch run_info.json records no SHA-256 for x",                                  # TYPED
             "refused: stitch hops.csv SHA-256 a differs from stitch run_info.json b",
             "refused: hops.csv data row 1 has a field count that differs from the header",
             "refused: cannot read hops.csv: x",
             "refused: stitch run_info.json records disabled_methods ['x'] in the real repository"]
    for t in texts:
        expect("R5", t, "P-STITCH-OUT")


def test_rule_texts():
    texts = [text_of(lr.parse_logsource, {"product": "linux"}), text_of(lr.technique_tags, 5),
             "refused: rule file a.yml is not valid YAML", "refused: rule LB-1 has no file a.yml",          # TYPED
             "refused: manifest rule ids differ from the locked list"]
    for t in texts:
        expect("R5", t, "P-RULES")


def test_score_texts(tmp_path):
    expect("R6", text_of(si.read_bytes, tmp_path / "x.csv"), "P-SCORE")
    expect("R6", text_of(si.parse_json, "x", b"["), "P-SCORE")
    expect("R6", "refused: paths.csv repeats a path_id", "P-SCORE")                                  # TYPED


def test_a_text_that_matches_nothing_is_unexpected():
    for step in ("P4", "P5", "P6", "P7", "R1", "R2", "R3", "R4", "R5", "R7"):
        expect(step, "something new", "F-UNEXPECTED")


# ---------------------------------------------------------------- exceptions

def test_exceptions_to_codes():
    full = OSError(errno.ENOSPC, "No space left on device")
    outer = ValueError("wrapped")
    outer.__cause__ = full
    for step in m.STEPS:
        assert m.match_exception(step, full) == "F-DISK" and m.match_exception(step, outer) == "F-DISK"
    assert m.match_exception("P6", ti.TrialImportError("manifest lists failures: x")) == "P-DECODE"
    assert m.match_exception("P7", co.ClockOffsetError("DB changed while read: x")) == "P-CLOCK"
    # a stage error that escapes its own main is a bug, whatever it says; so is any other type
    for exc in (StitchError("trial DB not found"), LabelError("logsource"), KeyError("has status"), SystemExit(2)):
        assert m.match_exception("R4", exc) == "F-UNEXPECTED"


# ---------------------------------------------------------------- messages

P_AND_F = ("P-DECODE P-NOTIME P-HOST P-IMPORT P-COPY P-CLOCK-LATE P-CLOCK P-WINDOW P-ID P-DB P-GATE-OUT P-STITCH "
           "P-STITCH-OUT P-RULES P-SCORE F-TIMEOUT F-REPO F-CLEAN F-DISK F-UNEXPECTED").split()
OWN = {"P-DECODE", "P-NOTIME", "P-CLOCK-LATE", "F-TIMEOUT", "F-REPO", "F-CLEAN", "F-DISK"}
UPLOAD = ("U-BUSY U-ZIP U-ZIP-SIZE U-ENTRIES U-ENCRYPTED U-PATH U-FILE-SIZE U-TOTAL-SIZE U-DISK U-NO-EVTX U-HOST "
          "U-NO-DC U-LOCK U-DUPLICATE U-UNREADABLE U-HOST-MISMATCH U-RANGE S-FILE S-VERSION S-LOCK").split()
WARN = "W-HOST-MISSING W-LOG-MISSING W-IGNORED W-EMPTY W-CLOCK W-CLOCK-WIDE W-NO-HOPS".split()
ARGS = {"limit": 5, "need": 3, "folder": "SRV01", "count": 2, "host": "ep-01", "channel": "sysmon"}


@pytest.mark.parametrize("code", P_AND_F)
def test_vwt29_p_and_f_messages(code):
    text = m.message(code, {}, "R4")
    assert text.endswith(f" [{code}]")
    internal = 'Step "Stitch" stopped because an internal check failed. Your logs were deleted.'
    assert text.startswith(internal) == (code not in OWN)


@pytest.mark.parametrize("code", UPLOAD + WARN)
def test_every_other_code_has_a_message_with_its_values(code):
    text = m.message(code, ARGS)
    assert text.endswith(f" [{code}]") and "{" not in text


def test_message_texts_of_the_spec():
    """Every message is in the spec file word for word (section 6), values left as ``{...}``."""
    spec = (Path(__file__).resolve().parents[2] / "docs/specs/09_viewer.md").read_text(encoding="utf-8")
    missing = [c for c, t in m.MESSAGES.items() if c != "W-LOG-MISSING" and t not in spec]
    assert missing == []
    assert all(lost in spec for lost in m.LOST.values())
    assert m.message("U-HOST", ARGS).startswith('"SRV01" is not one of the four lab hosts.')
    assert m.message("W-LOG-MISSING", ARGS) == (
        "ep-01 has no Sysmon log. LSASS reads on this host cannot be seen, and there may be fewer links from it. "
        "[W-LOG-MISSING]")


@pytest.mark.parametrize("code,args", [(c, ARGS) for c in WARN] + [
    ("W-LOG-MISSING", {"host": "dc01", "channel": c}) for c in m.CHANNEL_NAMES])
def test_every_warning_ends_with_a_full_stop(code, args):
    assert m.message(code, args).endswith(f". [{code}]") and ".." not in m.message(code, args)


def test_the_sysmon_warning_is_true():
    """LSASS reads are only in Sysmon 10 of the host itself; one of the three link methods needs Sysmon there."""
    from label import rules
    from stitch import params as sp
    assert rules.LOGSOURCES["category:process_access"] == (("Sysmon", 10),)
    assert "sysmon3_port" in sp.METHODS and {"source_4648", "cmdline_target"} < set(sp.METHODS)


def test_state_of_a_code():
    assert {m.state_of(c) for c in ("U-ZIP", "P-CLOCK")} == {"refused"} and m.state_of("F-DISK") == "failed"
