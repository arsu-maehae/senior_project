# Stage spec: 09_viewer

**Owner:** <stage owner> · **Status:** draft · **Last updated:** 2026-12-27

Checked against commit `2cc65bf`. Every number marked **[P]** comes from a throwaway proof run on that commit (§10.1); **[M]** from an in-memory run of the unchanged stages on the development databases (§10.2). The builder needs no other document except the files named here.

**Read §0 first.** It lists what the builder must have before starting, and where the original request could not be followed literally.

## 0. Before you build

### 0.1 What the builder needs
| Need | Why | If missing |
|---|---|---|
| Owner's approval of this spec and of the decision record in Q2 (§8) | Decision [046](../decisions/046-stitch-development-allowlist.md) says widening the stitcher's allowlist needs the owner | Do not start step 1 |
| `data/manifest.csv` | Source of the approved-file list (VW-10) | Step 1 cannot finish |
| `data/raw/s02/t00`, `data/raw/s04/t00`, `data/raw/s07/t00` (160 MiB together) | Test uploads | The real-data tests skip; the step is **not** done |
| `data/processed/s02_t00.sqlite3`, `data/trial_windows.csv`, and `out/{gate,stitch,label,score}/` for those three trials | Reference for tests (a) and (b) | As above |

`data/` and `out/` are in `.gitignore`, so a clone does **not** contain them. The owner copies them over by hand (Q3). Never ask for, open or copy a t02–t10 trial.

### 0.2 Changes to the fixed decisions
Seven points of the request cannot work literally. This spec uses the smallest change for each.

| # | Request | Problem | This spec does |
|---|---|---|---|
| 1 | All new code in `src/viewer/` and `tests/` | `pyproject.toml` lists every package by name; `python -m viewer` would not import | Three edits in `pyproject.toml` only (§5.3) |
| 2 | An upload runs through the pipeline unchanged | `data_layout.batch` accepts only `S0N/trial_NN`. `clock_offset.run.run` refuses logs with no Caldera agent (confirmed [P]), and `trial_window.run` always picks the agent window, not the whole range | Calls the functions underneath these three. No study module is edited |
| 3 | The allowlist is changed in memory | Decision 046 requires owner approval for any widening | Same technique, plus a decision record before step 1 (Q2) |
| 4 | Test (a): same hops, paths and scores as `out/` | `event_uid` is a hash that includes the trial id, so no uid can be equal | Compare after the mapping of §7.1. Then all 20 CSV files are equal, scores to 12 decimals [P] |
| 5 | Deleted at exit | Streamlit has no reliable exit hook, and a hard kill skips all clean-up | A launcher process owns the folder and deletes it; the next start removes leftovers (VW-05, VW-06) |
| 6 | Never store command lines | The stitcher reads command lines from the database, so they are on disk while a run is in progress | They exist only inside the temporary workspace and are deleted right after scoring (VW-07). The UI, logs and kept files never hold them |
| 7 | Compare with the expected hops | `intended_steps.json` gives S03 the source ep-02; the logs show ep-01. An exact match would say "not found" for a hop that is there | Three results: found / found, other source host / not found (§3.6) |

**The original proof was not available.** `docs/study/viewer/upload_poc.py` is not in the working tree, any branch, any stash or the git history. It could not be run. A replacement proof was written in a temp folder, run and deleted (§10.1). Do not look for the file.

## 1. Purpose
A local web app: the user uploads one zip of Windows event logs and sees the reconstructed attack paths as a host graph and a ranked list, with the evidence for every hop. It lets the team demonstrate the pipeline on logs without preparing a trial, and it reuses the stitch, label and score stages without changing them.

## 2. Input contract

### 2.1 The zip
- One `.zip`. Each event log is an EVTX file inside a folder named after its host: `dc01/`, `ep-01/`, `ep-02/`, `ep-03/`. Folders above that are allowed (`S02_t00/ep-01/Security.evtx`).
- Host spelling follows `data_layout.layout.normalise_host`: `DC-01`, `dc01`, `ENDPOINT-02` and `ep02` all work.
- File names do not matter. The channel is read from the first record.
- `dc01` is required. The other three are optional.
- No trial ID and no scenario is asked for.

### 2.2 Channels used
| Channel | Short name | What is lost without it |
|---|---|---|
| Security | `security` | On an endpoint: no hop **into** that host can be found. On dc01: no clock correction for any host |
| Microsoft-Windows-Sysmon/Operational | `sysmon` | No LSASS-read evidence, so no exposed identity; fewer links to the source session |
| System | `system` | Service-install evidence is weaker (Security 4697 may still show it) |
| Microsoft-Windows-WinRM/Operational | `winrm` | Less evidence for WinRM hops |
| Microsoft-Windows-PowerShell/Operational | `powershell` | Less evidence for PowerShell activity |

"Windows PowerShell" (`psclassic`) is read when present; its absence gives no warning.

### 2.3 Files read from the repository (read-only)
`src/viewer/approved_files.csv`, `src/answer_key/intended_steps.json`, and the package data of `label` and `score`. Nothing under `data/`, `out/` or `ground_truth/` is read at run time.

## 3. Output contract
Nothing is written in the repository. Everything lives in the workspace.

### 3.1 Workspace
```
<system temp>/apviewer_<random>/            session folder, made by the launcher
  owner.lock                                held locked while the launcher runs
  viewer.log
  up_<hex>/                                 one upload; <hex> = secrets.token_hex(6)
    upload.zip            deleted at the end of step P2
    staged/<host>/<n>.evtx deleted at the end of step P4
    data/raw/up/<hex>/<host>/<channel>.evtx   deleted at the end of step P7
    data/manifest.csv
    data/processed/jsonl/up_<hex>/...         deleted at the end of step R7
    data/processed/up_<hex>.sqlite3           deleted at the end of step R7
    data/processed/up_<hex>.clock_offsets.csv, .clock_changes.csv
    data/trial_windows.csv
    out/{normalise,clock_offset,gate,stitch,label,score}/...
    viewer/status.json, precheck.json, event_refs.csv, run_summary.json
```
The trial id is `up_<hex>`. It must have exactly this shape: `lab_common.manifest` splits it at the first `_` into scenario `up` and trial `<hex>`.

### 3.2 `viewer/status.json`
Written by the worker with write-to-temp then `os.replace`. Read by the page.

| Field | Type | Meaning |
|---|---|---|
| `upload_id` | text | `up_<hex>` |
| `phase` | text | `prepare` or `run` |
| `state` | text | `running`, `done`, `refused`, `failed` |
| `steps` | list | One object per step: `id` (P1…P8, R1…R7), `state` (`waiting`, `running`, `done`, `refused`, `failed`), `seconds` |
| `code` | text or null | Refusal or failure code of §6 |
| `args` | object | Only the values the message of that code names (host, channel, file count, limit) |
| `warnings` | list | Objects `{code, args}` (§6.3) |

Example: `{"upload_id":"up_85e7fe974674","phase":"run","state":"running","steps":[{"id":"R1","state":"done","seconds":0.5},{"id":"R2","state":"running","seconds":0.0}],"code":null,"args":{},"warnings":[]}`

### 3.3 `viewer/precheck.json`
| Field | Meaning |
|---|---|
| `hosts` | Per host: `host`, `logs` (list of `channel`, `records`, `first_utc`, `last_utc`, `size_bytes`) |
| `ignored` | Count of ignored entries per reason. No file names |
| `span_utc` | Whole range on the corrected clock: `start_utc`, `end_utc` (from `corrected_manifest_span`) |
| `clock` | Per host: `status`, `offset_ms`, `offset_unc_ms`, `n_pairs`, `host_has_events` |

Example (one host): `{"host":"ep-01","status":"ok","offset_ms":1676,"offset_unc_ms":125}` [P].

### 3.4 `viewer/event_refs.csv`
One row for every event uid named in a `*_uid` or `*_uids` column of the CSV files in `out/{gate,stitch,label,score}/<id>/`. Built **before** the database is deleted, from table `events` (not `events_dedup`: a cell may name a duplicate).

| Column | Type | From |
|---|---|---|
| `event_uid` | text | `events.event_uid` |
| `host` | text | `events.host` |
| `channel` | text | `events.channel` |
| `event_id` | integer | `events.event_id` |
| `record_id` | integer | `events.record_id` |
| `event_utc` | text | `events.event_utc` (as logged) |

Example: `4de3971d…ea95,ep-02,Security,4624,1678062,2026-09-24T05:42:45.911549Z` (from s02_t00).

The SQL names these six columns explicitly. `SELECT *` is forbidden: the table also holds `command_line`, `raw_event` and `field_values_json`.

### 3.5 `viewer/run_summary.json`
`upload_id`, `window` (`start_utc`, `end_utc`, `source` = `viewer_whole_range` or `viewer_user_range`), `clock` (as §3.3, for the chosen range), `counts` (`events_loaded`, `events_in_window` from the gate's `stats.json` `events.loaded_total` and `events.in_window_total`; `hops`, `paths`), `seconds` per step, `warnings`, `lock_on` (true/false).

### 3.6 Pages
One Streamlit script. The page is chosen with `st.sidebar.radio(key="page")`: **Upload**, **Run**, **Result**, **Scenario check**. The sidebar always shows the study-lock state and a **Delete this upload** button.

**Page 1 — Upload and pre-check**
1. File uploader (`type=["zip"]`). On upload: write the bytes to `upload.zip`, reset the widget (change its `key`) so the bytes leave memory, start the worker with `prepare`.
2. While it runs: the step list of §4.2 with a state and seconds for each. For P5 also "file n of m": m = files copied, n = number of `*.jsonl` files under `per_file/`.
3. When done, show:
   - **Hosts and logs:** table with one row per host and one column per channel of §2.2; cell = record count, or "missing".
   - **Time range:** first and last event, in UTC on dc01's clock.
   - **Warnings** (§6.3).
   - **Clock status** per host with the text of §3.7.
   - **Range choice:** "Whole range" (selected by default) or "Choose a range" with a start and an end in UTC. The end must be after the start and the range must overlap the logs; otherwise the Run button is disabled with the reason beside it.
4. **Run** button.

Clock status needs decoded logs, so decoding happens on this page and not on page 2.

**Page 2 — Run**
The same step list, P1–R7. On success: a link to the result. On refusal or failure: the message and code of §6, and "Delete this upload". The page polls `status.json` with `@st.fragment(run_every=1.0)`.

**Page 3 — Result**
Four parts, top to bottom:

1. **Summary line:** range used, events in range, hops, paths, warnings. Below it, always: "The score orders the paths. It is not a probability."
2. **Ranked paths:** every row of `ranked_paths.csv` with `variant = full`, in file order. **No path is hidden and there is no score filter.** Columns:

   | Shown | Source column |
   |---|---|
   | Rank | `rank`; when `tie_size` > 1: "1 (tied, 2 paths)" |
   | Score | `score`, 4 decimals |
   | Hosts | `hosts` |
   | Hops | `n_hops` |
   | Accounts | distinct `member_accounts` of the path's hops (`hops.csv`) |
   | Techniques | `technique_sequence` |
   | Weakest link tier | `best_tier_min` |
   | Clock | "check clock" when `clock_unreliable` = 1 |

   Selecting a row sets the path for parts 3 and 4. Rank 1 (first row) is selected at the start.
3. **Host graph** (`st.graphviz_chart` with a DOT string): one node per host, one edge per hop of the selected path, label `<n>. <protocol> · <account> · tier <X>`, n = order in `hop_ids`. A switch "All paths" draws every path; edges with the same source, target, protocol and account are then drawn once, with a count. A blank `source_host` is drawn as a dashed node "unknown source".
4. **Evidence per hop**, one block per hop of the selected path:

   | Shown | Source |
   |---|---|
   | Time | `hops.first_utc_corrected`, UTC on dc01's clock |
   | Source → target | `hops.source_host`, `hops.target_host`, `hops.source_ip` |
   | Protocol | `hops.protocol` |
   | Account | distinct values of `hops.member_accounts`; names ending in `$` get "(machine account)" |
   | Link to the source session | every `links.csv` row of the hop in `link_rank` order: `method`, `confidence_tier`, `candidate_count`, `time_delta_ms`, `account_match`, `source_session_account`. A `target_only` row reads "no source session found" |
   | Service or file | `hop_artefacts.names`, shown only when each name matches `^[\w .()+-]{1,64}$`; otherwise "(name hidden)" |
   | Identity | `hop_identity_values.csv`, texts of §3.7 |
   | Event IDs | `event_refs.csv` rows for `hops.member_logon_uids`, `links.supporting_event_uids`, `hop_artefacts.event_uids`, `hop_identity_values.deciding_dump_event_uids` and `open_session_uids`, as "ep-02 · Security · 4624 · record 1678062 · 05:42:45.911Z" |

   **Score parts** of the selected path, as a table: LengthScore (`length_score`), NodeScore (`node_score`), IdentityCoherence (`identity_coherence`), each with its weight from `score.params.ScoreParams()` (`w1`, `w2`, `w3`; 1/3 each today) and value × weight. The three products must add up to `score` within 1e-9. When `identity_low` ≠ `identity_high`, add "between x and y, because some hops are unknown".

**Page 4 — Scenario check (optional)**
The user picks a scenario. This page **never** says evaluation, accuracy, precision, recall or F1, and shows no such number. Title: "Compare with the planned hops". Fixed note under it: "This checks one upload against the lab plan. It is not a result of the study."

| Scenario | Behaviour |
|---|---|
| S01 | Listed, disabled, "not available: S01 is not in the plan file" |
| S02, S03, S04, S05, S07 | Compared as below |
| S06 | "No attack was planned." The planned benign hops are listed as "planned benign hop". No attack hop and no best attack path is shown |

Read `intended_steps.json` → `scenarios.<s0N>.steps`, keep `kind = "move"`. `lsass_dump` steps are not compared. For each step, a hop **matches** when all hold:
- `target_host` is equal, or the step's `target_host` is null;
- `hops.protocol` starts with the step's `protocol` in lower case (`smb` matches `smb` and `smb_service`);
- the step's `account` is in `member_accounts` (split at `;`).

| Result | Condition |
|---|---|
| found | at least one match with the same `source_host` |
| found, other source host | matches exist, none with the same `source_host`; show both hosts |
| not found | no match |

Hops shown: with "found", only the matches with the same source host; otherwise all matches. Steps with role `attack` or `attack_pair` are "planned attack hop"; role `benign` is "planned benign hop".

**Rank of the best path:** among the `full` paths, take the one whose `hop_ids` cover the most planned attack steps (results found and found, other source host); on a tie, the lowest `rank`, then file order. Show "Best path: rank 1 (tied, 2 paths), contains 1 of 2 planned attack hops". If no path contains one: "No path contains a planned attack hop".

### 3.7 Fixed texts
| Value | Text |
|---|---|
| clock `reference` | "dc01: reference clock" |
| clock `ok` | "corrected by x ms (± y ms)" |
| clock `wide` | "corrected by x ms, but the evidence disagrees by more than usual (± y ms)" |
| clock `stale` | "not corrected: the clock changed or the machine restarted after the last usable evidence" |
| clock `none`, host has events | "not corrected: fewer than 2 matching Kerberos logons" |
| clock `none`, no events | "no events" |
| identity `exposed` | "Exposed: this account had an open session on the source host when LSASS was read there, before the move. Exposed does not mean stolen." |
| identity `not_exposed` | "Not exposed: no LSASS read on the source host while this account was logged on, before the move." |
| identity `unknown:machine_account` | "Not judged: machine account." |
| identity `unknown:source_host_unknown` | "Not judged: the source host is not known." |
| any other `unknown:*` | "Not judged." |

Words never used in the UI: "detects", "stolen", except in "Exposed does not mean stolen"; "attacker"; "probability", except in "It is not a probability"; "reduces false positives".

## 4. Rules

### 4.1 Rules table
| ID | Rule | Source |
|---|---|---|
| VW-01 | New code is in `src/viewer/` and `tests/` only, plus the three `pyproject.toml` edits of §5.3. No study module is edited, copied or monkeypatched except by VW-04 | request |
| VW-02 | Streamlit is an optional extra. `import viewer.engine` must work without it; only `viewer/app.py` imports it | request |
| VW-03 | The server binds to 127.0.0.1 only, with the flags of §5.2. The launcher has no option to change the address | request |
| VW-04 | The worker process, and no other, sets `stitch.inputs.ALLOWED_TRIALS = (upload_id,)` and `score.inputs.ALLOWED_TRIALS = (upload_id,)` after VW-08 has passed. These two names are enough: `label` uses the stitcher's check, and the gate has no allowlist. Because the change is in memory, the stages run **inside the worker** by calling their `main([...])`; `python -m stitch` in a subprocess would not see it | request, 046 |
| VW-05 | The launcher makes the session folder with `run_trial.dryrun.make_scratch(REPO, prefix="apviewer_")`, holds `owner.lock` locked (`msvcrt.locking`, one byte, non-blocking), starts Streamlit, and in `finally` stops the child (`run_trial.execute.kill_tree`) and deletes the folder with `run_trial.dryrun.delete_tree`. If something is left, it prints the path | request, DR-01, DR-05 |
| VW-06 | At start the launcher lists `run_trial.dryrun.leftover_dirs(tempfile.gettempdir(), "apviewer_")`. A folder whose `owner.lock` can be locked belongs to a dead launcher: delete it and print one line. A folder that is locked, or has no `owner.lock`, is left alone and its path printed | DR-05, ATK-EV-25 |
| VW-07 | Command text exists only in the files marked "deleted" in §3.1. On refusal or failure, all of them are deleted at once: by the worker in `finally`, and by the page when the worker process has ended or was stopped without a final state (code `F-UNEXPECTED` or `F-TIMEOUT`). After R7 the worker checks that none of them exists; if one does, the run fails with `F-CLEAN` and the whole upload folder is deleted | request |
| VW-08 | First action of the worker, before it opens any file: refuse if `run_trial.checks.is_under(ws, REPO)` or `is_under(REPO, ws)`, or if `run_trial.checks.repo_refusal(ws)` returns text (this also catches a `data/` or `out/` that is a link into the repo). `ws/data` and `ws/out` are created empty by the page before the worker starts | request, RT-08 |
| VW-09 | **Study lock.** `STUDY_LOCK = True` in `src/viewer/params.py`. While it is on, every EVTX in the zip must have its SHA-256 in `approved_files.csv`; one unknown file refuses the whole zip, before any event is parsed. There is no switch in the UI, no option and no environment variable. To turn it off, one commit sets `STUDY_LOCK = False` and `STUDY_LOCK_DECISION = "NNN"`; a test fails if the flag is False and `docs/decisions/NNN-*.md` does not exist | request, 019 |
| VW-10 | `src/viewer/approved_files.csv` has columns `sha256,trial_id,host,channel` and one row per `data/manifest.csv` row whose trial is in `clock_offset.params.DEVELOPMENT_TRIALS` (126 rows, 126 distinct hashes today), sorted by all columns. `python -m viewer.approved --write` makes it; a test compares it with the manifest. It must not be in a folder named `data`: `.gitignore` would hide it | request |
| VW-11 | Only the hosts in `evtx_pipeline.trial_import.HOSTS` are accepted. The viewer checks this itself: the pipeline silently **ignores** a folder it cannot parse (`SRV01`), and accepts `ep-04` until the import, where it fails [P] | request |
| VW-12 | The viewer checks that `dc01` is present. The pipeline does not: without dc01 it runs to the end with every clock uncorrected and 1 path instead of 5 [P] | request |
| VW-13 | Clock offsets are measured over the range the run uses. The pre-check measures them over the whole range, for display and for the corrected span | 043 |
| VW-14 | The page never shows an exception text, a stage message or a path. It shows the §6 message for the code. The worker captures stdout and stderr of every stage in memory, matches them to a code, and drops them | request |
| VW-15 | `viewer.log` holds only: UTC time, upload id, step id, state, seconds, code. For an unexpected error also the exception type and `module:line`, never the exception text | request |
| VW-16 | The page reads only the CSV columns named in §3.6. Log text used in DOT is escaped (`\` → `\\`, `"` → `\"`, line breaks → space). No log text goes through `unsafe_allow_html` or `st.markdown`; use `st.text` or `st.dataframe` | request |
| VW-17 | One worker at a time. A second upload while one runs is refused with `U-BUSY` | – |
| VW-18 | The `evaluate` and `run_trial.__main__` stages are never run; approved answer keys are never read | request |

### 4.2 Stage calls
`ws` = `<session>/up_<hex>`, `id` = `up_<hex>`, `hx` = `<hex>`. All calls were run in this order in the proof [P]. Imports:
```
from data_layout import layout as L
from evtx_pipeline.decoder import convert
from evtx_pipeline.trial_import import run_trial_import
from clock_offset import run as co, scan as cs, outputs as coo, params as cp
from trial_window import window as w
from lab_common.manifest import read_manifest_rows, read_manifest_span
from gate.__main__ import main as gate_main          # same for stitch, label, score
```

**Phase `prepare`** (`python -m viewer.worker prepare --workspace <ws> --id <id>`)

| Step | Call | Reads | Writes |
|---|---|---|---|
| P1 Check the zip | viewer code, §4.3 checks 1–7 | `upload.zip` | – |
| P2 Unpack | viewer code: stream each accepted entry to `staged/<host>/<n>.evtx`, hashing while writing. Check 8 (lock) runs on the hashes. Then delete `upload.zip` | `upload.zip` | `staged/` |
| P3 Identify logs | `rows = L.build_mapping(ws/"staged", hx, "up")`, then checks 9–12 of §4.3 | `staged/` | – |
| P4 Copy | `copied, ignored, errors = L.copy_all(ws/"staged", rows, ws/"data/raw")`; `L.append_manifest(ws/"data/raw", rows, ws/"data/manifest.csv")`. `errors` must be empty. Then delete `staged/` | `staged/` | `data/raw/up/<hx>/<host>/<channel>.evtx`, `data/manifest.csv` |
| P5 Decode | `convert(ws/"data/raw/up"/hx, ws/"data/processed/jsonl"/id, command="viewer")` | raw EVTX | `manifest.json`, `parse_errors.jsonl`, `phase1_report.md`, `per_file/<host>/<channel>.jsonl` |
| P6 Import | `run_trial_import(ws/"data/processed/jsonl"/id, "up", hx, co.db_path(ws, id), ws/"out/normalise")` | the P5 files | `data/processed/<id>.sqlite3`, `out/normalise/` |
| P7 Clocks | the clock call below with the whole range. Then delete `data/raw` | DB, JSONL, `data/manifest.csv` | – |
| P8 Summary | `offs = clock_offset.correct.offsets_from_rows(res["rows"])`; `cspan = w.corrected_manifest_span(read_manifest_rows(ws, id), offs)` | – | `viewer/precheck.json` |

**Phase `run`** (`python -m viewer.worker run --workspace <ws> --id <id> --start <utc> --end <utc>`, or no `--start`/`--end` for the whole range)

| Step | Call | Reads | Writes |
|---|---|---|---|
| R1 Clocks | the clock call below with the chosen range, then the three clock writes | DB, JSONL, `data/manifest.csv` | `data/processed/<id>.clock_offsets.csv`, `<id>.clock_changes.csv`, `out/clock_offset/<id>/` |
| R2 Time range | the window call below | clock files | `data/trial_windows.csv` |
| R3 Gate | `gate_main(["--trial", id, "--repo", str(ws)])` | DB, window, clock files | `out/gate/<id>/`: `triggers.csv`, `unmatched_remote.csv`, `dispositions.csv`, `supporting.csv`, `stats.json`, `report.md`, `run_info.json` |
| R4 Stitch | VW-04, then `stitch_main([...same...])` | DB, window, clock files, `out/gate/<id>/` | `out/stitch/<id>/`: `links.csv`, `hop_artefacts.csv`, `hop_identity.csv`, `hops.csv`, `paths.csv`, `path_edges.csv`, `path_nodes.csv`, `stats.json`, `report.md`, `run_info.json` |
| R5 Label | `label_main([...same...])` | DB, `out/gate/<id>/stats.json`, `out/stitch/<id>/` | `out/label/<id>/`: `event_labels.csv`, `node_labels.csv`, `hop_labels.csv`, `rules_manifest.csv`, `stats.json`, `report.md`, `run_info.json` |
| R6 Score | `score_main([...same...])` | `out/stitch/<id>/`, `out/label/<id>/` | `out/score/<id>/`: `ranked_paths.csv`, `path_steps.csv`, `path_node_units.csv`, `hop_identity_values.csv`, `b0_ranked.csv`, `stats.json`, `report.md`, `run_info.json` |
| R7 Evidence and clean-up | viewer code: write `event_refs.csv` and `run_summary.json`, then delete `data/processed/jsonl` and the database (`delete_tree`, `unlink`), then VW-07 | DB, `out/` | `viewer/event_refs.csv`, `viewer/run_summary.json` |

Each `main` returns 0 on success and 2 on a refusal, with the reason on stderr. Any other return value or exception is a failure.

**Clock call.** `lo`, `hi` = the chosen range as UTC text; for the whole range `span["start_utc"]`, `span["end_utc"]`.
```
db = co.db_path(ws, id)
events, sha, sha_after = co.load_trial(db)
span  = read_manifest_span(ws, id)
win   = w.operator_window(lo, hi, span, 0, 0)
sp    = cs.span_from_window(win.start_utc, win.end_utc, None)
hits  = cs.collect_export(ws, id, sp["lo_us"], sp["hi_us"])
res   = co.compute_trial(id, events, span, sha, co.display_path(db, ws), sha_after,
                         shifts=cs.resolve_db_shifts(ws, id, events), export=hits, win=win)
# the three writes, R1 only
coo.write_text(co.offsets_path(ws, id), coo.csv_text(res["rows"], cp.OFFSETS_COLUMNS))
coo.write_text(co.changes_path(ws, id), res["changes_text"])
coo.write_outputs(co.out_dir(ws, id), co.trial_files(res))
```
Passing `win` is what makes logs without a Caldera agent work. `sha != sha_after` is a refusal.

**Window call.**
```
clk   = w.load_clock_files(w.offsets_path(ws, id), w.clock_changes_path(ws, id))
cspan = w.corrected_manifest_span(read_manifest_rows(ws, id), clk.offsets)
final = w.operator_window(lo, hi, cspan, 0, 0)     # whole range: lo, hi = cspan["start_utc"], cspan["end_utc"]
reason = w.refusal(id, final.start_utc, clock=clk, db_sha256=sha)   # text = refuse
row   = w.window_row(id, final, source, "viewer range, no margin", sha, clock=w.clock_columns(clk))
row["margin_start_s"] = row["margin_end_s"] = 0
w.write_csv([row], ws / "data/trial_windows.csv")
```
`source` = `viewer_whole_range` or `viewer_user_range`. The margins are set by hand because `window_row` always writes 60 and 300. `operator_window` keeps a range that misses the logs instead of refusing it, so the viewer checks the overlap itself (`U-RANGE`).

### 4.3 Zip safety: order of checks
Entry names are **never** used as paths, and `ZipFile.extract`/`extractall` are never called. Files are written under names the viewer makes. The checks run in this order; the first problem stops the upload.

| # | Check | On failure |
|---|---|---|
| 1 | The file opens as a zip and its size is ≤ `MAX_ZIP_MB` | `U-ZIP`, `U-ZIP-SIZE` |
| 2 | At most `MAX_ENTRIES` entries; no entry is encrypted; compression is stored or deflate | `U-ENTRIES`, `U-ENCRYPTED`, `U-ZIP` |
| 3 | No name is absolute, has a drive letter, a `..` part or a NUL, after `\` → `/`. No entry is a symbolic link (`external_attr >> 16` file type) | `U-PATH` |
| 4 | Declared sizes: each entry ≤ `MAX_FILE_MB`, all together ≤ `MAX_TOTAL_MB`; free disk space ≥ `DISK_FACTOR` × the declared total | `U-FILE-SIZE`, `U-TOTAL-SIZE`, `U-DISK` |
| 5 | First 8 bytes = `L.EVTX_MAGIC`. Any other entry (text, nested zip, `.evt`, a renamed file) is not extracted; it is counted as ignored | warning `W-IGNORED`; no EVTX at all: `U-NO-EVTX` |
| 6 | Each EVTX has a host folder: `L.host_from_parts(folders)`, the deepest folder that names a host. If there is none, or the result is not in `HOSTS` | `U-HOST` |
| 7 | `dc01` has at least one EVTX | `U-NO-DC` |
| 8 | While streaming, the real byte count stays within the declared size and the limits of check 4. After it, the study lock (VW-09) | `U-FILE-SIZE`, `U-TOTAL-SIZE`, `U-LOCK` |
| 9 | `build_mapping` raises `ValueError` "dest_path collision": two files of one host hold the same log | `U-DUPLICATE` |
| 10 | A row has action `ignore`: reason starts "unreadable EVTX" → refuse; "unknown channel" or "no records" → ignored | `U-UNREADABLE`; warnings `W-IGNORED`, `W-EMPTY` |
| 11 | A `copy` row's reason starts with "Computer": the log was made on another computer than its folder says | `U-HOST-MISMATCH` |
| 12 | After 10, `dc01` still has at least one `copy` row | `U-NO-DC` |

- **There is no compression-ratio limit.** Real logs from the lab compress up to 70:1 (a nearly empty PowerShell log), so a ratio limit would refuse good files. The byte limits stop a zip bomb.
- Check 6 looks at the folder, so the name shown in `U-HOST` is the entry's last folder, cut to 40 characters, or "(no folder)".
- `U-HOST` comes before the lock. A fifth host is therefore named as the reason even when its files are also not approved.

### 4.4 What the whole-range default does
More time means more background activity, and every remote logon becomes a candidate hop. Nothing is filtered, so the list gets longer. Measured on the nine development trials, study window → whole range [M]:

| Trial | Whole range covers | Hops | Paths | Rank of the attack path, whole range |
|---|---|---|---|---|
| s02_t00 | 56 minutes | 27 → 31 | 4 → 5 | 1 |
| s04_t00 | 6 hours | 25 → 61 | 5 → 13 | 1, tied with 1 other |
| s07_t00 | 18 days | 33 → 70 | 6 → 14 | 1, tied with 1 other |
| s03_t00 | 7 days | 23 → 149 | 3 → 39 | 1 |
| s05_t00 | 25 days | 44 → 108 | 8 → 31 | 1 |
| s02_t01 | 28 days | 30 → 85 | 10 → 31 | 1 |
| s03_t01 | 28 days | 28 → 83 | 4 → 24 | 1 |
| s06_t00 (benign) | 25 days | 42 → 96 | 7 → 27 | no attack |
| s06_t01 (benign) | 40 days | 32 → 86 | 6 → 27 | no attack |

- The attack path kept rank 1 in all seven attack trials, with the same score. These trials are lab runs, so this is **not** evidence for other logs. The UI must not say so.
- Every added path scored 0 or 0.1667 and shares its rank with many others. Older admin activity (for example WinRM by `admin_it` on 2026-09-21) appears as real candidate paths.
- In S06 a benign path still has rank 1. A rank is only an order; it does not say that there was an attack.
- **The late-clock refusal can be bypassed.** The pipeline refuses uncorrected clocks only when the range **starts** on or after 2026-10-26 (CO-17). A whole range that starts earlier passes, even if its last days are not corrected. The viewer therefore shows `W-CLOCK` whenever a host with events is `none` or `stale`.
- Over a long range, a restart or a clock change drops all earlier clock evidence of that host. On all nine development trials the whole-range offsets were equal to the study offsets [M].
- Page 1 says next to the range choice: "The whole range includes everyday activity, so expect more paths. Choose a shorter range if you know when the activity happened."

## 5. Parameters

### 5.1 `src/viewer/params.py`
| Name | Value | Why | Sensitivity test? |
|---|---|---|---|
| `MAX_ZIP_MB` | 300 | The largest development trial is 49 MB zipped (769 MiB raw) | No |
| `MAX_FILE_MB` | 1024 | Largest development log: 568 MiB | No |
| `MAX_TOTAL_MB` | 2048 | About 2.7 × the largest development trial | No |
| `MAX_ENTRIES` | 200 | A full upload has at most 24 logs | No |
| `DISK_FACTOR` | 6 | Peak use is about 4.3 × the raw logs (raw + JSONL at about 3.1 × + database); the rest is margin | No |
| `WORKER_TIMEOUT_S` | 1800 per phase | Decode and import took 81–153 s for about 700 MB (ingest logs of s02_t01, s03_t01, s06_t01) | No |
| `STUDY_LOCK`, `STUDY_LOCK_DECISION` | `True`, `""` | VW-09 | No |
| `SESSION_PREFIX` | `apviewer_` | VW-06 | No |

No parameter of the study stages is set or changed.

### 5.2 Launcher
`python -m viewer [--port 8501]` starts, with `sys.executable`:
```
-m streamlit run <src/viewer/app.py>
  --server.address 127.0.0.1 --server.port <port> --server.allowedHosts 127.0.0.1
  --server.headless true --server.maxUploadSize 300 --server.fileWatcherType none
  --browser.gatherUsageStats false --client.showErrorDetails none --client.toolbarMode minimal
```
The session folder is passed in the environment variable `APVIEWER_SESSION`. Streamlit 1.69.0 accepted all these flags on this machine, and `netstat` showed a listener on 127.0.0.1 only. `allowedHosts` limits WebSocket connections to that name (protection against DNS rebinding); without it any `Host` header is accepted. The refusal itself was not tested: VWT-60 does it. The launcher prints `http://127.0.0.1:<port>` (`localhost` will not work).

### 5.3 `pyproject.toml`
1. Add `"viewer"` to `[tool.setuptools] packages`.
2. Add `viewer = ["approved_files.csv"]` to `[tool.setuptools.package-data]`.
3. Add `viewer = ["streamlit>=1.69,<2"]` to `[project.optional-dependencies]`.

Then `pip install -e ".[viewer,test]"` in the venv. The graph needs no Graphviz program and no `graphviz` package: the chart takes a DOT string and the browser draws it.

## 6. Refusals, warnings and edge cases
Each message ends with its code in brackets. `{…}` = a value from `args`.

### 6.1 Upload refusals (raised by the viewer)
| Code | When | Message |
|---|---|---|
| `U-BUSY` | VW-17 | Another upload is still being processed. Wait for it, or delete it first. |
| `U-ZIP` | check 1, 2 | This file is not a zip that can be read. Make a normal .zip and try again. |
| `U-ZIP-SIZE` | check 1 | The zip is larger than {limit} MB. |
| `U-ENTRIES` | check 2 | The zip holds more than {limit} files. Include only the event logs. |
| `U-ENCRYPTED` | check 2 | The zip is password-protected. Make one without a password. |
| `U-PATH` | check 3 | The zip holds an unsafe file path. Nothing was unpacked. |
| `U-FILE-SIZE` | check 4, 8 | One file in the zip is larger than {limit} MB when unpacked. |
| `U-TOTAL-SIZE` | check 4, 8 | The files in the zip are larger than {limit} MB together when unpacked. |
| `U-DISK` | check 4 | Not enough free disk space. About {need} GB is needed. |
| `U-NO-EVTX` | check 5 | The zip holds no Windows event log (.evtx). |
| `U-HOST` | check 6 | "{folder}" is not one of the four lab hosts. This version accepts only dc01, ep-01, ep-02 and ep-03. Put each log in a folder named after its host. |
| `U-NO-DC` | check 7, 12 | No usable log from dc01. It is required, because all clocks are compared with dc01. |
| `U-LOCK` | check 8 | {count} file(s) are not on the approved list. While the study is running, only approved development logs can be opened. No event was read. |
| `U-DUPLICATE` | check 9 | The zip holds the same log twice for one host. Keep one file per log and host. |
| `U-UNREADABLE` | check 10 | A log from {host} is damaged and cannot be read. Export it again. |
| `U-HOST-MISMATCH` | check 11 | A log in the folder {host} was recorded on another computer. Move it to the right folder. |
| `U-RANGE` | page 1, R2 | The chosen time range is empty or outside the logs. |

### 6.2 Pipeline refusals
Every refusal the called code can raise. "Normal" = a user can cause it. "Internal" = only a bug, a full disk or someone changing the workspace can cause it.

| Code | Raised by | Text to match | Kind |
|---|---|---|---|
| `P-DECODE` | P6 `TrialImportError` | "manifest lists failures", "parse_errors.jsonl is missing or not empty", "has status" | Normal |
| `P-NOTIME` | P6 `ValueError` | "NULL timestamp_utc" | Normal |
| `P-HOST` | P6 `TrialImportError`, `ValueError` | "not in HOSTS" | Internal (check 6 comes first) |
| `P-IMPORT` | P6 `TrialImportError`, `FileExistsError` | "does not match --scenario/--trial", "does not end in", "run_mode is", "no selected_inputs", "lines_read", "events accounted", "columns missing from the schema", "journal_mode", "validation failed", "refusing to overwrite existing database", "database appeared during import" | Internal |
| `P-COPY` | P4 `copy_all` errors; `append_manifest` `ValueError` | errors not empty; "manifest starts with a BOM", "manifest exists but is empty", "does not end in a newline" | Internal |
| `P-CLOCK-LATE` | R2 `w.refusal`; also R3, R4, R5 | "window starts on or after 2026-10-26 and host(s) with events are not corrected" | Normal |
| `P-CLOCK` | P7, R1 `ClockOffsetError`; R2 `w.refusal`, `ValueError`; R3–R5 | "trial DB not found", "has no valid event_utc", "DB changed while read", "clock offsets file missing", "clock changes file missing", a file of another trial, a hash that differs, an incomplete clock scan, an ok/wide row without an offset, a header or cell that cannot be read | Internal |
| `P-WINDOW` | R3 `GateError`, R4 `StitchError` | "trial window file not found", "no row for", "rows for", "empty start_utc or end_utc", "unparseable window edge", "is not before end", "time_basis", "gate window row differs", "window.row is not an object" | Internal |
| `P-ID` | R3–R6 | "invalid trial id", "quarantined trial or DB path", "is not a development trial" (the VW-04 change did not happen), an excluded or clock-only id | Internal |
| `P-DB` | R3 `GateError`, R4 `StitchError`, R5 `LabelError` | "trial DB not found", "trial DB changed while open", "DB SHA-256", "db_sha256", "lacks required column", "cannot read events_dedup" | Internal |
| `P-GATE-OUT` | R4 `StitchError` | "gate output(s) missing", "cannot read gate stats", "is not a JSON object", "gate stats.json lacks", "gate stats.json clock.", "cannot read gate file", "gate flag value", "gate row", "gate unmatched row", "gate logon uid", "supporting row", "supporting … rows", "uid … is not an in-window" | Internal |
| `P-STITCH` | R4 `StitchError` | "STA-01 broken", "has no links entry", "--disable-method" | Internal |
| `P-STITCH-OUT` | R5 `LabelError` | "stitch output(s) missing", "stitch run_info.json", "stitch … SHA-256", "data row … field count", "cannot read" a stitch file, "disabled_methods" | Internal |
| `P-RULES` | R5 `LabelError` | "logsource", "tags", "rule file", "rule …" | Internal |
| `P-SCORE` | R6 `ScoreError` | any other text of `ScoreError` (missing or changed input file, order table) | Internal |
| `F-TIMEOUT` | page | a phase took longer than `WORKER_TIMEOUT_S`; the worker is stopped with `kill_tree` | Normal |
| `F-REPO` | worker | VW-08 | Internal |
| `F-CLEAN` | worker | VW-07 | Internal |
| `F-DISK` | any step | `OSError` with `errno.ENOSPC` | Normal |
| `F-UNEXPECTED` | any step | anything else, including a `P-` stage error whose text matches nothing | Internal |

| Code | Message |
|---|---|
| `P-DECODE` | At least one log holds records that cannot be decoded. Export the logs again and upload a new zip. |
| `P-NOTIME` | At least one event has no time, so the logs cannot be put in order. Export the logs again. |
| `P-CLOCK-LATE` | The range starts on or after 26 October 2026, and the clock of at least one host could not be corrected. Clocks were up to 27 seconds apart in that period, so the order of events would not be reliable. Choose a longer range, or add the missing Security logs. |
| `F-TIMEOUT` | This step took longer than 30 minutes and was stopped. Try a smaller zip. |
| `F-REPO` | The working folder is inside the project folder. Set the system temp folder to a place outside it. |
| `F-CLEAN` | Temporary log files could not be deleted, so the result was thrown away. Close programs that may use the folder and try again. |
| `F-DISK` | The disk is full. Free some space and try again. |
| every other `P-` code and `F-UNEXPECTED` | Step "{step}" stopped because an internal check failed. Your logs were deleted. Upload the zip again; if it happens again, report this code. |

Match the texts in the order of the table and per step. `P-CLOCK-LATE` is matched before `P-CLOCK`.

### 6.3 Warnings (the run continues)
| Code | When | Message |
|---|---|---|
| `W-HOST-MISSING` | one of ep-01, ep-02, ep-03 has no log | No logs from {host}. Moves into this host cannot be seen. |
| `W-LOG-MISSING` | a host in the zip lacks a channel of §2.2 | {host} has no {channel} log. {the "What is lost" text of §2.2} |
| `W-IGNORED` | check 5 or "unknown channel" | {count} file(s) were ignored because they are not logs this tool uses. |
| `W-EMPTY` | "no records" | One log from {host} holds no readable event and was ignored. |
| `W-CLOCK` | a host with events is `none` or `stale` | The clock of {host} is not corrected. The order of events between hosts may be wrong. |
| `W-CLOCK-WIDE` | a host with events is `wide` | The clock of {host} is corrected, but less exactly than usual. |
| `W-NO-HOPS` | 0 hops after R4 | No remote logon was found in this range. |

### 6.4 Edge cases
| Case | Where it occurs | Expected behaviour | Test ID |
|---|---|---|---|
| Fifth host `SRV01` or `ep-04` | s02_t00 zip plus one copied file | `U-HOST`, names the folder | VWT-20, VWT-21 |
| EVTX with no host folder | zip root | `U-HOST` with "(no folder)" | VWT-22 |
| Only dc01 | s02_t00 without endpoints | Runs: 28 hops, 4 paths, all score 0 [P]; three `W-HOST-MISSING` | VWT-50 |
| No agent activity (ep-01 left out) | s02_t00 | Runs: 30 hops, 5 paths, rank 1 is ep-01>ep-02 with score 0.25 [P] | VWT-51 |
| Host without Sysmon | dc01 in s04_t00 | `W-LOG-MISSING`, runs | VWT-41 |
| Whole range starts before 2026-10-26 but ends later, host not corrected | any later upload | Runs with `W-CLOCK`, not refused | VWT-44 |
| Upload DB has 6 events more than the study DB | s02_t00: Security 4616 and System 1, kept for new imports since decision 043 | Expected; no effect on any result file [P] | VWT-01 |
| Two paths share rank 1 | s04_t00, s07_t00 | "1 (tied, 2 paths)" for both | VWT-31 |
| Browser closed during a run | – | Worker ends, launcher deletes at exit | VWT-61 |
| Account name with quotes or HTML | synthetic CSV | Shown as plain text, DOT stays valid | VWT-33 |

## 7. Acceptance tests
Files: `tests/unit/test_viewer_*.py`. Tests that need `data/` or `out/` are marked `slow` and use `real_data.missing_input`. Page tests start with `pytest.importorskip("streamlit")` and use `streamlit.testing.v1.AppTest` (its `file_uploader` has `set_value((name, bytes, mime))`). Tests never write under `out/`; the root `conftest.py` guard checks it. Zips are built in `tmp_path` from `data/raw/<s0N>/<tNN>/`.

### 7.1 (a) Same result as the study
**VWT-01** Upload s02_t00, range = `start_utc` and `end_utc` of its row in `data/trial_windows.csv` (2026-09-24T05:23:09.194Z to 05:47:46.005Z). Compare every CSV of `out/{gate,stitch,label,score}/` (20 files) with the committed one:
1. Map uids: key = (`source_relative_path`, `source_line`) in table `events` of both databases. Every study event must have a partner; the upload has exactly 6 more (Security 4616 ×3, System 1 ×3). The test reads the upload's database after R6, before R7 deletes it (call the engine with a test hook, or run the steps one by one).
2. In the upload's files, replace each mapped uid, and replace `up_<hex>` by `s02_t00`.
3. Ignore the column `window_source` of `triggers.csv` and `unmatched_remote.csv`.
4. Split every cell at `;` and `|` and sort the parts. Compare the rows as a multiset.

Expected: all 20 files equal [P]. 27 hops, 4 paths, top score 0.583333333333. `ranked_paths.csv`, `paths.csv`, `path_nodes.csv` and `node_labels.csv` are equal even without steps 3 and 4. JSON and Markdown files are not compared; they hold hashes and times. Steps 3 and 4 are needed because events with the same time are ordered by uid.

### 7.2 (b) Whole range
**VWT-02** Upload with the whole range. The attack path is the path that contains the planned attack hop (§3.6). The test prints its rank.

| Trial | Hops | Paths | Attack path | Expected rank | Score |
|---|---|---|---|---|---|
| s02_t00 | 31 | 5 | ep-01>ep-02, svc_backup | 1, alone | 0.583333333333 [P] |
| s04_t00 | 61 | 13 | ep-01>ep-02, svc_backup | 1, tie of 2 | 0.666666666667 [M] |
| s07_t00 | 70 | 14 | ep-01>ep-02, svc_backup (two paths) | 1, tie of 2 | 0.666666666667 [M] |

For s02_t00 also: events loaded = events in range = 4661 [P]. The s04_t00 and s07_t00 values come from [M], not from an upload. If an upload gives other values, explain the difference before changing the test.

### 7.3 (c) One test per refusal and warning
| Test | Covers |
|---|---|
| VWT-10 … VWT-19 | `U-ZIP`, `U-ZIP-SIZE`, `U-ENTRIES`, `U-ENCRYPTED`, `U-PATH` (one case each: `../x`, `C:\x`, `/x`, `..\x`, symbolic link), `U-FILE-SIZE` (also with a false declared size), `U-TOTAL-SIZE`, `U-DISK`, `U-NO-EVTX`, `U-BUSY` |
| VWT-20 … VWT-22 | `U-HOST`: `SRV01/`, `ep-04/`, no folder. **With the lock on** |
| VWT-23 … VWT-28 | `U-NO-DC`, `U-LOCK` (one byte changed; assert that no parser was called), `U-DUPLICATE`, `U-UNREADABLE`, `U-HOST-MISMATCH`, `U-RANGE` |
| VWT-29 | Every `P-` and `F-` code: feed each text of §6.2 to the matching function and check code and message. The texts are taken from the raised exceptions of the study code where a small input can cause them, not typed in again |
| VWT-40 … VWT-46 | One per warning of §6.3 |

Limits are lowered with function arguments in tests; no test makes a 1 GB file. The functions take `approved` and the limits as arguments, so checks after the lock can be tested without a switch.

### 7.4 (d) No command text
**VWT-03** After VWT-01's upload, collect from the study database every `command_line`, and from `field_values_json` every value whose key contains `CommandLine`, `ScriptBlock`, `Payload` or `ContextInfo` (events 1, 4688, 4697, 7045, 4103, 4104), longer than 15 characters and with a space (329 texts for s02_t00). None may appear, plain or JSON-escaped, in: every file left in the workspace, `viewer.log`, the captured output of the launcher and worker, and every element value on all four pages (AppTest). In the proof, `out/` held none [P].
**VWT-04** The files marked "deleted" in §3.1 are gone after a success, a refusal at P6 and a kill during R4.
**VWT-05** Static check: no viewer source file contains `SELECT *`, `command_line`, `raw_event`, `field_values_json`, `unsafe_allow_html` or `print(exc`.

### 7.5 (e) Repository unchanged
**VWT-06** Before and after VWT-01 and VWT-02: path, size and modification time of every file in `src/`, `tests/`, `docs/`, `out/`, `ground_truth/`, `data/*.csv` and `data/processed/`, without `__pycache__`, and `git status --porcelain`. No difference. Do not open or hash t02–t10 files; names, sizes and times are enough.

### 7.6 Pages, safety and scenario check
| Test | What must be true |
|---|---|
| VWT-30 | Every `full` path is listed; the list equals `ranked_paths.csv` in number and order |
| VWT-31 | Ties are shown; score parts × weights add up to the score |
| VWT-32 | Each event uid of the selected path resolves in `event_refs.csv` |
| VWT-33 | DOT escaping |
| VWT-34 | The forbidden words of §3.6 (page 4) and §3.7 appear on no page |
| VWT-35 | Scenario check gives the table below |
| VWT-60 | The launcher's command has the address 127.0.0.1 and no option changes it; a running server listens on no other address and refuses a WebSocket request with a foreign `Host` header |
| VWT-61 | The session folder is gone after a normal stop; after a hard kill the next start deletes it; a folder of a running launcher is kept |
| VWT-62 | `approved_files.csv` equals the manifest rows of `DEVELOPMENT_TRIALS`; lock flag and decision file agree |
| VWT-63 | The worker refuses a workspace inside the repo, and one whose `out/` is a junction into it (`F-REPO`) |
| VWT-64 | In a process that does not run the worker, `stitch.inputs.ALLOWED_TRIALS` is unchanged after an upload |

Scenario check, from the committed `out/` (study window):

| Trial | Step | Result | Best path |
|---|---|---|---|
| s02_t00, s02_t01 | s02-h1 | found | rank 1 |
| s03_t00, s03_t01 | s03-h1 | found, other source host (planned ep-02, seen ep-01) | rank 1 |
| s04_t00 | s04-B-h1 / s04-A-h1 (benign) | found / found | rank 1, tie of 2 |
| s05_t00 | s05-h1, s05-h2 | found, found | rank 1, contains 2 of 2 |
| s07_t00 | s07-h-x / s07-h-y | found / **not found** | rank 1, tie of 2, contains 1 of 2 |
| s06_t00, s06_t01 | both benign steps | planned benign hop, found | none shown |

## 8. OPEN questions
Only the owner can answer these. The builder uses the default until then, except where it says "blocks".

| # | Question | Options | Default | Needs council? |
|---|---|---|---|---|
| Q1 | Who is the stage owner, and who approves this spec? | – | **Blocks step 1** | No |
| Q2 | Do you approve changing the allowlist in memory for one upload id? Decision 046 asks for your approval and an amendment. | Approve, with a new decision record / refuse | **Blocks step 1** | Your call: 046 was an owner instruction |
| Q3 | How does your friend get the files of §0.1, which are not in git? Are they allowed to hold them? They contain command lines and lab account names. | Copy by hand / build on your PC | **Blocks the real-data tests** | No |
| Q4 | Which trials go on the approved list? | The 9 of `DEVELOPMENT_TRIALS` / also s01_t01, s04_t01, s05_t01, s07_t01 | The 9 | No |
| Q5 | Who may turn the study lock off, and is "after the final test run" the moment it is written, or after the report is handed in? | – | Nobody; the lock stays on | No |
| Q6 | S03 is shown as "found, other source host". Is that acceptable in the demo, or should `intended_steps.json` be corrected (a separate task)? | Keep / correct the file | Keep | If corrected |
| Q7 | Which trial is the demo? | s02_t00 (one clear path) / s04_t00 (two tied paths) / s05_t00 (3 hops, but 769 MiB and about 2 minutes) | s02_t00, then s04_t00 | No |
| Q8 | A second range on the same logs needs a new upload, because the logs are deleted after scoring. Is that acceptable? | Yes / keep the database until the upload is deleted | Yes | No |
| Q9 | Do you still have `upload_poc.py`? If it does something this spec does not, say so before step 1. | – | Ignored | No |

## 9. Out of scope
- Any host other than the four; any log type other than EVTX; live collection.
- Evaluation, precision, recall, F1, tuning, or any use of approved answer keys or t02–t10.
- Changing scores, weights, rules or the order table; a score threshold or filter.
- Several users, login, remote access, Docker, hosting.
- Keeping results after exit; export to PDF or CSV.
- Showing command lines, script text or raw events, even on request.

## 10. Evidence

### 10.1 Proof runs [P]
Python 3.13.5, evtx 0.15.0. Zip of the 9 s02_t00 logs (44 MiB, 4 MB zipped), run through the calls of §4.2 in one process, workspace in the system temp folder, deleted afterwards. 2,040 repository files had the same size and time before and after.

| Upload | Hops | Paths | Top path | Clocks |
|---|---|---|---|---|
| Study window | 27 | 4 | ep-01>ep-02, 0.5833 | ep-01 +1676 ms ok, ep-02 +247 ms ok |
| Whole range | 31 | 5 | ep-01>ep-02, 0.5833 | the same |
| Without ep-01 | 30 | 5 | ep-01>ep-02, 0.2500 | ep-01 none, ep-02 ok |
| Without dc01 | 3 | 1 | ep-01>ep-02, 0.5833 | none on both |
| Only dc01 | 28 | 4 | all 0 | – |

- Without the VW-04 change the stitcher refused the upload ("is not a development trial"), so the change is needed.
- Deleting `staged/`, `data/raw` and the zip right after the import changed nothing in the study-window run.
- Seconds: map 0.2, copy 0.1, manifest 0.3, decode 3.6, import 2.4, clock scan 0.5, gate 0.2, stitch 0.4, label 0.3, score under 0.1. For about 700 MB, earlier ingest logs show 61–112 s for decode and 20–41 s for import.
- **Not proven:** the split into two worker processes, a 700 MB upload through the browser, and every page.

### 10.2 In-memory runs [M]
Gate, stitch, label and score functions on the nine development databases with the whole export range, clocks measured over that range, and the range cut by the window call of §4.2; nothing written. The study-window columns of §4.4 are the committed `out/` files. The top score was the same in both windows on all nine. Clock offsets, uncertainties and statuses were equal to the study files on all nine, with the full export scan.

## 11. Build steps
One session each. Do them in order; stop when a done-check fails. Commit after each step, never push. Run `python -m pytest -m "not slow"` before each commit and the full `python -m pytest` before the last commit of each step. Only one agent edits `src/` at a time.

| Step | Build | Done when |
|---|---|---|
| **1 Engine** | Decision record for Q2. `pyproject.toml` (§5.3). `src/viewer/`: `__init__.py`, `params.py`, `approved.py` + `approved_files.csv`, `zipcheck.py` (§4.3), `engine.py` (§4.2), `messages.py` (§6), `worker.py` | `python -m viewer.worker` runs both phases on a s02_t00 workspace. VWT-01, 02, 04, 05, 06, 10–18, 20–29, 40–46, 50, 51, 62–64 pass; VWT-03 passes for files and logs. Streamlit is not imported |
| **2 Result page** | `results.py` (reads the CSVs, no Streamlit), `graph.py` (DOT), `app.py` with page 3 only, fed from a finished workspace | VWT-30–34 pass. Page 3 opened by hand on a finished s02_t00 workspace shows 5 paths for the whole range, and rank 1 has 3 score parts that add up |
| **3 Upload page** | `__main__.py` (launcher), pages 1 and 2, delete button, polling | VWT-19, 60, 61 pass; VWT-03 passes for pages 1–3. By hand: a s02_t00 zip goes from upload to result in the browser; a zip with an added `SRV01/` folder shows `U-HOST`; after Ctrl-C no `apviewer_*` folder is left |
| **4 Scenario check** | `scenario.py` (no Streamlit), page 4 | VWT-34, 35 pass; VWT-03 passes for page 4. S01 is disabled, S06 shows no attack |
| **5 Demo** | `docs/study/viewer/demo.md`: start command, zip to use, what to click, what to say, how to stop. One timed run with a large trial (s05_t00 or s02_t01) if the owner has given the files | The full suite passes with `REQUIRE_REAL_DATA=1` on a machine with the files. Someone who did not build it follows `demo.md` from start to finish. The large run ends without `F-TIMEOUT`; its time is written in `demo.md`. Then `/stage-review` |

**Before step 1 the owner answers Q1, Q2 and Q3 of §8.**
