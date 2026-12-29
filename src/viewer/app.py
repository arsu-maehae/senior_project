"""The viewer's web page (spec 09_viewer section 3.6): page 3, "Result". The only file that imports Streamlit (VW-02).

Streamlit runs this script again on every click. The page reads only a result folder of section 3.8, of the newest
finished upload or of an opened saved result. It shows no exception text and no path (VW-14). Text from the logs goes
only into ``st.text``, ``st.dataframe`` and the escaped graph, never into Markdown (VW-16).
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable

import streamlit as st

from run_trial.dryrun import delete_tree
from viewer import engine, graph, params, results, zipcheck
from viewer.messages import ZERO_SCORE, Stop, message, method_name, protocol_name, technique_name
from viewer.results import Result, Row, distinct, split

SESSION_VARIABLE = "APVIEWER_SESSION"

# Section 3.7.
IDENTITY_TEXTS = {
    "exposed": "Exposed: this account had an open session on the source host when LSASS was read there, before the "
               "move. Exposed does not mean stolen.",
    "not_exposed": "Not exposed: no LSASS read on the source host while this account was logged on, before the move.",
    "unknown:machine_account": "Not judged: machine account.",
    "unknown:source_host_unknown": "Not judged: the source host is not known.",
}
NOT_JUDGED = "Not judged."
WRAPPED_ROW = 70                               # row height in pixels; Streamlit wraps text only above 64
ALWAYS_VISIBLE = ("W-CLOCK", "W-NO-HOPS")       # warnings that are never only in the closed list (section 3.6)
RANGE_NAMES = {"viewer_whole_range": "whole range", "viewer_user_range": "chosen range"}


# ---------------------------------------------------------------- small texts

def show_time(utc: str) -> str:
    """``2026-09-24T05:42:45.911549Z`` as ``2026-09-24 05:42:45.911 UTC``."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d{1,3})?\d*Z", utc)
    return f"{m[1]} {m[2]}{m[3] or ''} UTC" if m else "not known"


def show_event(ref: Row) -> str:
    """``ep-02 · Security · 4624 · record 1678062 · 2026-09-24 05:42:45.911Z``."""
    when = show_time(ref["event_utc"])
    when = when.removesuffix(" UTC") + "Z" if when.endswith(" UTC") else "time not known"
    return f"{ref['host']} · {ref['channel']} · {ref['event_id']} · record {ref['record_id']} · {when}"


def show_rank(path: Row) -> str:
    """The rank as it is in the file; the page never numbers the paths itself (VW-19)."""
    return f"{path['rank']} (tied, {path['tie_size']} paths)" if int(path["tie_size"]) > 1 else path["rank"]


def show_account(name: str) -> str:
    return f"{name} (machine account)" if name.endswith("$") else name


def tie_sentence(paths: list[Row], shown: int) -> str | None:
    """How many hidden paths share the rank of the last path shown (section 3.6 part 2)."""
    if not 0 < shown < len(paths):
        return None
    rank = paths[shown - 1]["rank"]
    more = sum(p["rank"] == rank for p in paths[shown:])
    if not more:
        return None
    return f"{more} more {'path shares' if more == 1 else 'paths share'} rank {rank} with the last path shown."


# ---------------------------------------------------------------- which result is loaded

def newest_result(session: Path) -> Path | None:
    """The result folder of the newest upload, when its run is done."""
    uploads = [p for p in session.iterdir() if engine.UPLOAD_ID.fullmatch(p.name) and p.is_dir()]
    if not uploads:
        return None
    newest = max(uploads, key=lambda p: p.stat().st_ctime_ns)          # on Windows this is the creation time
    status = engine.read_status(newest)
    done = status is not None and (status["phase"], status["state"]) == ("run", "done")
    return newest / "viewer/result" if done else None


def close_opened() -> None:
    """Delete the folder of the opened saved result."""
    folder = st.session_state.pop("opened", None)
    if folder is not None:
        delete_tree(Path(folder).parent)


def open_uploader(session: Path) -> None:
    """**Open saved result**. The widget gets a new key after each file, so that the file's bytes leave memory."""
    turn = st.session_state.setdefault("open_turn", 0)
    file = st.file_uploader("Open saved result", type=["zip"], key=f"open_{turn}")
    if file is None:
        return
    st.session_state.open_turn = turn + 1
    st.session_state.pop("open_error", None)
    try:
        folder = results.open_saved(file.getvalue(), session, zipcheck.load_approved() if params.STUDY_LOCK else None)
    except Stop as stop:
        st.session_state.open_error = message(stop.code, stop.args_)
    else:
        close_opened()
        st.session_state.opened = str(folder)
    st.rerun()


# ---------------------------------------------------------------- page 3

def summary_part(result: Result, folder: Path, is_opened: bool) -> None:
    s, created = result.summary, result.head["created_utc"]
    if is_opened:
        st.text(f"Saved result from {show_time(created)}. Nothing was run again.")
    window, counts = s["window"], s["counts"]
    start, end = (show_time(window[k]).split(".")[0].removesuffix(" UTC") for k in ("start_utc", "end_utc"))
    line, button = st.columns([4, 1])
    line.text(f"{start} to {end} UTC ({RANGE_NAMES.get(window['source'], 'range')}) · {counts['events_in_window']} "
              f"events · {counts['hops']} hops · {counts['paths']} paths")
    name = f"apviewer_result_{created[:10].replace('-', '')}_{created[11:16].replace(':', '')}.zip"
    with button:
        st.download_button("Save result", results.save(folder), file_name=name, mime="application/zip",
                           on_click="ignore")
    st.caption("The file holds host names, accounts, times and event IDs, but no command lines. Keep it private and "
               "outside the project folder.")
    st.text("The score orders the paths. It is not a probability.")
    warnings_part(s["warnings"])


def warnings_part(warnings: list[dict]) -> None:
    """One line with the number, which opens the full list. Two codes stay visible, because they change how the whole
    page must be read."""
    texts = [(w["code"], f"Warning: {message(w['code'], w['args'])}") for w in warnings]
    for code, line in texts:
        if code in ALWAYS_VISIBLE:
            st.text(line)
    if not texts:
        st.text("No warnings")
        return
    with st.expander(f"{len(texts)} warning{'' if len(texts) == 1 else 's'}"):
        for _code, line in texts:
            st.text(line)


def path_row(result: Result, path: Row) -> dict[str, str | int]:
    return {"Rank": show_rank(path), "Score": f"{float(path['score']):.4f}", "Hosts": path["hosts"].replace(";", ", "),
            "Hops": int(path["n_hops"]),
            "Accounts": ", ".join(distinct(a for h in result.path_hops(path) for a in split(h["member_accounts"]))),
            "Techniques": " > ".join(technique_name(t) for t in path["technique_sequence"].split(">") if t),
            "Weakest link tier": path["best_tier_min"],
            "Clock": "check clock" if path["clock_unreliable"] == "1" else ""}


def paths_part(result: Result, token: str) -> tuple[list[Row], Row]:
    """The ranked list; returns the listed paths and the selected one."""
    paths, state = result.paths, st.session_state
    row_key, all_key = f"row_{token}", f"all_{token}"
    state.setdefault(row_key, 0)

    def switched() -> None:
        """The table is a new widget after the switch: start it at the selected row if that row is still listed."""
        row = state.get(f"picked_{token}", 0)
        state[row_key] = row if state[all_key] or row < params.TOP_PATHS else 0

    st.subheader("Ranked paths")
    show_all = len(paths) > params.TOP_PATHS and state.get(all_key, False)
    listed = paths if show_all else paths[:params.TOP_PATHS]
    st.text(f"Showing {len(listed)} of {len(paths)} paths")
    if len(paths) > params.TOP_PATHS:
        st.toggle(f"Show all {len(paths)} paths", key=all_key, on_change=switched)
    if sentence := tie_sentence(paths, len(listed)):
        st.text(sentence)
    event = st.dataframe([path_row(result, p) for p in listed], key=f"paths_{token}_{show_all}", hide_index=True,
                         on_select="rerun", selection_mode="single-row-required", row_height=WRAPPED_ROW,
                         column_config={"Techniques": st.column_config.TextColumn(width=300)},
                         selection_default={"selection": {"rows": [state[row_key]]}})
    if any(float(p["score"]) == 0 for p in paths):
        st.text(ZERO_SCORE)
    rows = event.selection.rows
    picked = rows[0] if rows and rows[0] < len(listed) else 0
    state[f"picked_{token}"] = picked
    return listed, listed[picked]


def graph_part(result: Result, listed: list[Row], path: Row, token: str) -> None:
    st.subheader("Host graph")
    st.text(f"Selected path: rank {show_rank(path)} · {path['hosts'].replace(';', ', ')}")
    every = st.toggle("Draw all listed paths", key=f"draw_{token}")
    st.graphviz_chart(graph.paths_dot(result, listed, path) if every else graph.path_dot(result, path),
                      width="stretch")


def link_row(link: Row) -> dict[str, str]:
    return {"Method": method_name(link["method"]), "Tier": link["confidence_tier"],
            "Candidates": link["candidate_count"],
            "Time difference (ms)": link["time_delta_ms"], "Account match": link["account_match"],
            "Source session account": link["source_session_account"]}


def hop_part(result: Result, number: int, hop: Row) -> None:
    hop_id = hop["hop_id"]
    names = distinct(n for a in result.artefacts.get(hop_id, []) for n in a["names"].split(";") if n)
    identity = [f"  {r['account']}: {IDENTITY_TEXTS.get(r['identity_status'], NOT_JUDGED)}"
                for r in result.identities.get(hop_id, [])] or [f"  {NOT_JUDGED}"]
    with st.container(border=True):
        st.text("\n".join([
            f"Hop {number}",
            f"Time: {show_time(hop['first_utc_corrected'])}, on dc01's clock",
            f"Source → target: {hop['source_host'] or 'unknown source'} → {hop['target_host']} "
            f"(source address {hop['source_ip'] or 'not known'})",
            f"Protocol: {protocol_name(hop['protocol'])}",
            f"Account: {', '.join(show_account(a) for a in distinct(split(hop['member_accounts'])))}",
            f"Service or file: {', '.join(names) or '–'}",
            "Identity:", *identity]))
        st.caption("Link to the source session")
        st.dataframe([link_row(r) for r in result.links.get(hop_id, [])], hide_index=True, row_height=WRAPPED_ROW,
                     column_config={"Method": st.column_config.TextColumn(width=300)})
        st.caption("Event IDs. The times are as logged on each host.")
        st.dataframe([{"Used for": use, "Event": show_event(ref)} for use, ref in results.hop_events(result, hop_id)],
                     hide_index=True)


def score_part(result: Result, path: Row) -> None:
    st.subheader("Score parts")
    parts = results.score_parts(result, path)
    rows = [{"Part": n, "Value": v, "Weight": w, "Value × weight": x} for n, v, w, x in parts]
    rows.append({"Part": "Score", "Value": None, "Weight": None, "Value × weight": sum(p[3] for p in parts)})
    number = st.column_config.NumberColumn(format="%.4f")
    st.dataframe(rows, hide_index=True, placeholder="",
                 column_config={"Value": number, "Weight": number, "Value × weight": number})
    low, high = float(path["identity_low"]), float(path["identity_high"])
    if low != high:
        st.text(f"IdentityCoherence is between {low:.4f} and {high:.4f}, because some hops are unknown.")


def result_page(session: Path) -> None:
    st.title("Result")
    if error := st.session_state.get("open_error"):
        st.error(error)
    opened = st.session_state.get("opened")
    folder = Path(opened) if opened else newest_result(session)
    if folder is None:
        open_uploader(session)
        return
    try:
        result = results.read(folder)
    except (OSError, ValueError, KeyError):
        st.error(message("F-UNEXPECTED", {}, "R7"))
    else:
        token = folder.parent.name if opened else folder.parent.parent.name
        summary_part(result, folder, bool(opened))
        if result.paths:
            above = st.container()                         # the graph stands above the table that selects its path
            listed, path = paths_part(result, token)
            with above:
                graph_part(result, listed, path, token)
            st.subheader("Evidence per hop")
            for number, hop in enumerate(result.path_hops(path), start=1):
                hop_part(result, number, hop)
            score_part(result, path)
    with st.expander("Open another saved result"):
        open_uploader(session)


# ---------------------------------------------------------------- the script

PAGES: dict[str, Callable[[Path], None]] = {"Result": result_page}


def sidebar() -> str:
    page = st.sidebar.radio("Page", list(PAGES), key="page")
    if params.STUDY_LOCK:
        st.sidebar.info("Study lock: on. Only approved development logs can be opened.")
    else:
        st.sidebar.info("Study lock: off.")
    if st.session_state.get("opened"):
        st.sidebar.button("Close this result", on_click=close_opened)
    return page


def main() -> None:
    st.set_page_config(page_title="Path viewer", layout="wide")
    page = sidebar()
    session = Path(os.environ.get(SESSION_VARIABLE) or "missing session folder")
    if not session.is_dir():
        st.error("The app was started without its working folder. Close it and start it again.")
    elif engine.touches_repo(session):
        st.error(message("F-REPO", {}))
    else:
        PAGES[page](session)


main()
