"""The viewer's web page (spec 09_viewer section 3.6): "Upload", "Run", "Result" and "Scenario check". The only
file that imports Streamlit (VW-02).

Streamlit runs this script again on every click. Everything shown comes from the newest upload folder of the session
or from an opened saved result, so a reload shows the same again. The page shows no exception text and no path (VW-14).
Text from the logs or the zip goes only into ``st.text``, ``st.dataframe`` and the escaped graph, never into Markdown
(VW-16).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import streamlit as st

from run_trial.dryrun import delete_tree
from viewer import engine, graph, params, precheck, results, scenario, zipcheck
from viewer.jobs import Jobs, is_result, newest_upload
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
NOT_SEEN = "Not judged: {host} has no Sysmon log, so an LSASS read there could not be seen."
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

@dataclass(frozen=True)
class View:
    """What one run of the script works on. ``ws`` and ``status`` belong to the newest upload; both None without one."""
    session: Path
    jobs: Jobs
    ws: Path | None
    status: dict[str, Any] | None


@st.cache_resource(show_spinner=False)
def jobs_of(session: str) -> Jobs:
    """The one ``Jobs`` of the server process, shared by every browser session."""
    return Jobs()


def look(session: Path) -> View:
    jobs = jobs_of(str(session))
    jobs.busy()                                            # first close a worker that is gone, with its folder
    ws = newest_upload(session)
    status = jobs.status(ws) if ws else None
    return View(session, jobs, ws if status else None, status)


def go_to(page: str) -> None:
    st.session_state.page = page


def delete_upload(jobs: Jobs, ws: Path) -> None:
    jobs.delete(ws)
    st.session_state.pop("upload_error", None)
    go_to("Upload")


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


# ---------------------------------------------------------------- pages 1 and 2

def problem(code: str, args: dict[str, Any], step: str = "") -> None:
    """A refusal or failure. WHY two lines: the message can quote a folder name of the zip, and ``st.error`` would
    read it as Markdown (VW-16)."""
    st.error("Stopped." if code.startswith("F-") else "Refused.")
    st.text(message(code, args, step))


def upload_problems(view: View) -> None:
    """What went wrong before there was an upload to show, or after its folder was deleted."""
    if error := st.session_state.get("upload_error"):
        problem(*error)
    if view.jobs.notice:
        problem(view.jobs.notice, {})


def zip_uploader(view: View) -> None:
    """The widget gets a new key after each file, so that the file's bytes leave memory."""
    turn = st.session_state.setdefault("upload_turn", 0)
    file = st.file_uploader("Zip with Windows event logs (.evtx)", type=["zip"], key=f"upload_{turn}")
    if file is None:
        return
    st.session_state.upload_turn = turn + 1
    st.session_state.pop("upload_error", None)
    try:
        view.jobs.upload(view.session, file.getbuffer())
    except Stop as stop:
        st.session_state.upload_error = (stop.code, stop.args_, "P1")
    st.rerun()


def steps_table(ws: Path, status: dict[str, Any]) -> None:
    st.dataframe(precheck.step_rows(ws, status), hide_index=True, height="content", width=560)
    st.text(precheck.seconds_text(status))


@st.fragment(run_every=1.0)
def live_steps(jobs: Jobs, ws: Path) -> None:
    """The step list while a worker runs, read again every second. The whole page is drawn again when it ends."""
    status = jobs.status(ws)
    if status is None or status["state"] != "running":
        st.rerun()
    steps_table(ws, status)


def precheck_part(facts: dict[str, Any], warnings: list[dict]) -> None:
    st.subheader("Hosts and logs")
    rows = precheck.log_rows(facts)
    st.dataframe(rows, hide_index=True)
    st.text(f"{sum(r['Logs'] for r in rows)} logs. The cells are numbers of records.")
    st.subheader("Time range")
    st.text(f"{show_time(facts['span_utc']['start_utc'])} to {show_time(facts['span_utc']['end_utc'])}, on dc01's clock")
    st.subheader("Warnings")
    st.text("\n".join(message(w["code"], w["args"]) for w in warnings) or "No warnings")
    st.subheader("Clocks")
    st.text("\n".join(precheck.clock_text(f) for f in facts["clock"]))


def start_run(jobs: Jobs, ws: Path, start: str | None, end: str | None) -> None:
    try:
        jobs.run(ws, start, end)
    except Stop as stop:
        st.session_state.upload_error = (stop.code, stop.args_, "R1")
        return
    go_to("Run")


def range_part(view: View, span: dict[str, str]) -> None:
    """The range choice and the Run button, which is off while the range cannot be used."""
    st.subheader("Range to use")
    st.caption(precheck.RANGE_HINT)
    choice = st.radio("Range to use", ["Whole range", "Choose a range"], key=f"range_{view.ws.name}",
                      label_visibility="collapsed")
    start = end = reason = None
    if choice == "Choose a range":
        first, last = precheck.default_range(span)
        left, right = st.columns(2)
        start = precheck.utc_text(left.datetime_input("Start (UTC)", first, key=f"start_{view.ws.name}", step=1,
                                                      format="YYYY-MM-DD"))
        end = precheck.utc_text(right.datetime_input("End (UTC)", last, key=f"end_{view.ws.name}", step=1,
                                                     format="YYYY-MM-DD"))
        try:
            engine.check_range(start, end, span)
        except Stop as stop:
            reason = message(stop.code, stop.args_)
    button, beside = st.columns([1, 6], vertical_alignment="center")
    button.button("Run", type="primary", disabled=reason is not None, on_click=start_run,
                  args=(view.jobs, view.ws, start, end))
    if reason:
        beside.text(reason)


def upload_page(view: View) -> None:
    st.title("Upload")
    st.caption("Put each log in a folder named after its host: dc01, ep-01, ep-02 or ep-03. dc01 is required.")
    zip_uploader(view)
    upload_problems(view)
    if view.ws is None:
        return
    phase, state = view.status["phase"], view.status["state"]
    if (phase, state) == ("prepare", "running"):
        live_steps(view.jobs, view.ws)
        return
    if phase == "prepare" and state != "done":
        problem(view.status["code"], view.status["args"], precheck.stopped_step(view.status))
        steps_table(view.ws, view.status)
        return
    if (facts := precheck.read(view.ws)) is None:
        return
    precheck_part(facts, view.status["warnings"])
    if phase == "prepare":
        range_part(view, facts["span_utc"])
        with st.expander("Steps"):
            steps_table(view.ws, view.status)
    else:
        st.text("This upload has already been run. To use another range, upload the zip again.")


def run_page(view: View) -> None:
    st.title("Run")
    upload_problems(view)
    if view.ws is None:
        st.text("There is no upload yet. Start on the Upload page.")
        return
    phase, state = view.status["phase"], view.status["state"]
    if state == "running":
        live_steps(view.jobs, view.ws)
        return
    if state != "done":
        problem(view.status["code"], view.status["args"], precheck.stopped_step(view.status))
        st.button("Delete this upload", key="delete_main", on_click=delete_upload, args=(view.jobs, view.ws))
    elif phase == "prepare":
        st.text("The pre-check is done. Choose the range on the Upload page and press Run there.")
    else:
        st.button("Show the result", type="primary", on_click=show_result)
    steps_table(view.ws, view.status)


def show_result() -> None:
    """To the fresh result, also when a saved one is open."""
    close_opened()
    go_to("Result")


# ---------------------------------------------------------------- the loaded result, for pages 3 and 4

def loaded_folder(view: View) -> tuple[Path | None, bool]:
    """The result folder to show, and whether it is an opened saved result, which goes before a fresh one."""
    if opened := st.session_state.get("opened"):
        return Path(opened), True
    return (view.ws / "viewer/result" if is_result(view.status) else None), False


def read_result(folder: Path) -> Result | None:
    """None, with a message on the page, when the files cannot be read."""
    try:
        return results.read(folder)
    except (OSError, ValueError, KeyError):
        st.error(message("F-UNEXPECTED", {}, "R7"))
        return None


def token_of(folder: Path, is_opened: bool) -> str:
    """The name of the upload or ``open_<hex>`` folder: what the user picked belongs to this result only."""
    return folder.parent.name if is_opened else folder.parent.parent.name


def saved_line(result: Result, is_opened: bool) -> None:
    if is_opened:
        st.text(f"Saved result from {show_time(result.head['created_utc'])}. Nothing was run again.")


def range_line(s: dict[str, Any]) -> str:
    window, counts = s["window"], s["counts"]
    start, end = (show_time(window[k]).split(".")[0].removesuffix(" UTC") for k in ("start_utc", "end_utc"))
    return (f"{start} to {end} UTC ({RANGE_NAMES.get(window['source'], 'range')}) · {counts['events_in_window']} "
            f"events · {counts['hops']} hops · {counts['paths']} paths")


# ---------------------------------------------------------------- page 3

def summary_part(result: Result, folder: Path, is_opened: bool) -> None:
    created = result.head["created_utc"]
    saved_line(result, is_opened)
    line, button = st.columns([4, 1])
    line.text(range_line(result.summary))
    name = f"apviewer_result_{created[:10].replace('-', '')}_{created[11:16].replace(':', '')}.zip"
    with button:
        st.download_button("Save result", results.save(folder), file_name=name, mime="application/zip",
                           on_click="ignore")
    st.caption("The file holds host names, accounts, times and event IDs, but no command lines. Keep it private and "
               "outside the project folder.")
    st.text("The score orders the paths. It is not a probability.")
    warnings_part(result.summary["warnings"])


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


def identity_text(result: Result, hop: Row, status: str) -> str:
    """The text of section 3.7. WHY the second case: the study writes ``not_exposed`` also when the source host has
    other logs but no Sysmon log, and then a read could not have been seen. Display only: the score counts it as 0."""
    if status == "not_exposed" and result.lacks_log(hop["source_host"], "sysmon"):
        return NOT_SEEN.format(host=hop["source_host"])
    return IDENTITY_TEXTS.get(status, NOT_JUDGED)


def hop_part(result: Result, number: int, hop: Row) -> None:
    hop_id = hop["hop_id"]
    names = distinct(n for a in result.artefacts.get(hop_id, []) for n in a["names"].split(";") if n)
    identity = [f"  {r['account']}: {identity_text(result, hop, r['identity_status'])}"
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


def result_page(view: View) -> None:
    session = view.session
    st.title("Result")
    if error := st.session_state.get("open_error"):
        st.error(error)
    folder, is_opened = loaded_folder(view)
    if folder is None:
        st.text("There is no result yet. Upload logs on the Upload page, or open a saved result.")
        open_uploader(session)
        return
    if result := read_result(folder):
        token = token_of(folder, is_opened)
        summary_part(result, folder, is_opened)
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


# ---------------------------------------------------------------- page 4

SCENARIO_HINT = ("Pick the scenario these logs were recorded for. The page cannot tell if the choice is wrong. Hops are "
                 "matched by target host, protocol and account, not by time. If matches come only from another source "
                 f'host, the result is "{scenario.OTHER_SOURCE}".')


def show_source(host: str) -> str:
    return host or "unknown source"


def planned_row(c: scenario.Check) -> dict[str, str]:
    s = c.step
    return {"Planned": s.role_name, "Planned source": s.source_host, "Planned target": s.target_host or "any host",
            "Protocol": s.protocol, "Account": s.account, "Result": c.result,
            "Source in the logs": ", ".join(show_source(h) for h in c.seen_sources) or "–"}


def found_row(hop: Row) -> dict[str, str]:
    return {"Time (dc01's clock)": show_time(hop["first_utc_corrected"]),
            "Source → target": f"{show_source(hop['source_host'])} → {hop['target_host']}",
            "Protocol": protocol_name(hop["protocol"]),
            "Account": ", ".join(show_account(a) for a in distinct(split(hop["member_accounts"])))}


def best_sentence(c: scenario.Comparison) -> str:
    if c.best is None:
        return "No path contains a planned attack hop"
    return (f"Best path: rank {show_rank(c.best)}, contains {c.covered} of {c.planned_attacks} planned attack "
            f"hop{'' if c.planned_attacks == 1 else 's'}")


def scenario_choice(plan: dict[str, list[scenario.Step]], token: str) -> str | None:
    """A button per scenario. WHY buttons: one that is not in the plan can be listed and still be off. Nothing is
    picked at first, because the app does not know which scenario an upload is from."""
    key = f"scenario_{token}"
    picked = st.session_state.get(key)
    for name, place in zip(scenario.SCENARIOS, st.columns(len(scenario.SCENARIOS))):
        place.button(name, key=f"pick_{name}_{token}", disabled=name not in plan, width="stretch",
                     type="primary" if name == picked else "secondary",
                     on_click=st.session_state.__setitem__, args=(key, name))
    for name in scenario.SCENARIOS:
        if name not in plan:
            st.caption(f"not available: {name} is not in the plan file")
    return picked


def comparison_part(c: scenario.Comparison) -> None:
    st.text(best_sentence(c) if c.planned_attacks else "No attack was planned.")
    st.subheader("Planned hops")
    st.dataframe([planned_row(x) for x in c.checks], hide_index=True)
    st.subheader("Matching hops in the result")
    for number, x in enumerate(c.checks, start=1):
        s = x.step
        st.text(f"{number}. {s.role_name}, {s.source_host} → {s.target_host or 'any host'}, {s.protocol}, {s.account}: "
                f"{x.result}")
        if x.hops:
            st.dataframe([found_row(h) for h in x.hops], hide_index=True)


def scenario_page(view: View) -> None:
    st.title("Compare with the planned hops")
    st.text("This checks one upload against the lab plan. It is not a result of the study.")
    folder, is_opened = loaded_folder(view)
    if folder is None:
        st.text("There is no result yet. Upload logs on the Upload page, or open a saved result on the Result page.")
        return
    if (result := read_result(folder)) is None:
        return
    saved_line(result, is_opened)
    st.text(range_line(result.summary))
    plan = scenario.load_plan()
    st.text(SCENARIO_HINT)
    if picked := scenario_choice(plan, token_of(folder, is_opened)):
        comparison_part(scenario.compare(plan[picked], list(result.hops.values()), result.paths))


# ---------------------------------------------------------------- the script

PAGES = {"Upload": upload_page, "Run": run_page, "Result": result_page, "Scenario check": scenario_page}
RESULT_PAGES = ("Result", "Scenario check")     # they show an opened saved result, so its button is there


def start_page(view: View) -> str:
    """The page a new browser session begins with: where the newest upload is."""
    if is_result(view.status):
        return "Result"
    return "Run" if view.status and view.status["phase"] == "run" else "Upload"


def sidebar(view: View) -> str:
    st.session_state.setdefault("page", start_page(view))
    page = st.sidebar.radio("Page", list(PAGES), key="page")
    if params.STUDY_LOCK:
        st.sidebar.info("Study lock: on. Only approved development logs can be opened.")
    else:
        st.sidebar.info("Study lock: off.")
    if page in RESULT_PAGES and st.session_state.get("opened"):
        st.sidebar.button("Close this result", on_click=close_opened)
    else:
        st.sidebar.button("Delete this upload", key="delete_side", disabled=view.ws is None, on_click=delete_upload,
                          args=(view.jobs, view.ws))
    return page


def main() -> None:
    st.set_page_config(page_title="Path viewer", layout="wide")
    session = Path(os.environ.get(SESSION_VARIABLE) or "missing session folder")
    if not session.is_dir():
        st.error("The app was started without its working folder. Close it and start it again.")
    elif engine.touches_repo(session):
        st.error(message("F-REPO", {}))
    else:
        view = look(session)
        PAGES[sidebar(view)](view)


main()
