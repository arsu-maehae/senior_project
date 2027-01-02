# Stage spec: 09_viewer

**Owner and approver:** A (the user) · **Builder:** A's friend · **Status:** approved (owner, 2026-12-27); display changes to page 3 in §3.6 and §3.7 approved (owner, 2026-12-29); Sysmon warning in §2.2 changed on A's request (2026-12-30); identity text for a source host without Sysmon in §3.7 decided by A (2027-01-01); note above the scenario buttons in §3.6 on A's request (2027-01-02) · **Last updated:** 2027-01-02

Checked against commit `2cc65bf`; no code has changed since. Numbers marked **[P]** come from a throwaway proof on that commit (§10.1), **[P2]** from a second proof with two worker processes and timing (§10.3), **[M]** from an in-memory run of the unchanged stages on the development databases (§10.2). The builder needs no other document except the files named here.

**Read §0 first.** It lists what the builder must have before starting, and where the original request could not be followed literally.

## 0. Before you build

### 0.1 What the builder needs
Two approvals, both given on 2026-12-27: A approved this spec, and A approved the in-memory allowlist change (decision [079](../decisions/079-viewer-in-memory-allowlist.md)).

`data/` and `out/` are in `.gitignore`, so a clone does **not** contain the files below. A hands them over by USB. Put each at the same path in the clone, where git ignores it (F1 is the exception).

| Pack | Path | Files | Size |
|---|---|---|---|
| F1 | `src/viewer/approved_files.csv` | 1 | 126 rows |
| F2 | `data/raw/s02/t00/` | 9 | 44.6 MiB |
| F3 | `out/gate/s02_t00/`, `out/stitch/s02_t00/`, `out/label/s02_t00/`, `out/score/s02_t00/` | 32 | 0.3 MiB |
| F4 | `data/raw/s04/t00/` | 8 | 44.5 MiB |
| F5 | the same four `out/` folders for `s04_t00` | 32 | 0.3 MiB |
| F6 | `data/raw/s05/t00/` | 20 | 770.3 MiB |
| F7 | the same four `out/` folders for `s05_t00` | 32 | 0.4 MiB |

| Build step | Needs | Used for |
|---|---|---|
| 1 Engine | F1, F2, F3, F4, F5 | Study lock; VWT-01 and VWT-02 on s02_t00 and s04_t00 |
| 2 Result page | F1, F2, F4 | One finished workspace per trial; s04_t00 shows the tie |
| 3 Upload page | F1, F2, F6 | Browser upload, small and full size |
| 4 Scenario check | F3, F5, F7 | VWT-35 reads the saved results only |
| 5 Demo | F1, F4, F6 | Demo runs and the two saved results |

**Nothing else is needed.** The study databases, `data/manifest.csv` and `data/trial_windows.csv` are not handed over and not used: the study window is in `out/gate/<trial>/stats.json` → `window.row`, and the test rebuilds its reference database from the raw logs (§7.1). Both were checked on all three trials [P2]. Never ask for, open or copy any other trial.

**F1 is made by A**, from the repo root on A's PC, once. It holds hashes, trial ids, hosts and channels of the nine development trials, no events. It is the only file of the pack that is committed (in step 1).
```
.venv/Scripts/python.exe -c "import csv,sys; from clock_offset.params import DEVELOPMENT_TRIALS as D; w=csv.writer(open(sys.argv[1],'w',newline='',encoding='utf-8'),lineterminator='\n'); w.writerow(['sha256','trial_id','host','channel']); w.writerows(sorted((r['sha256'],r['scenario']+'_'+r['trial'],r['host'],r['channel']) for r in csv.DictReader(open('data/manifest.csv',newline='',encoding='utf-8')) if r['scenario']+'_'+r['trial'] in D))" approved_files.csv
```
Tested in this form: 126 rows, 126 distinct hashes, and all 37 files of F2, F4 and F6 are in it. Move the file onto the USB drive; do not leave it in the repo root.

**Rules for F2–F7 (owner, 2026-12-27).** They contain command lines and lab account names.
- Never commit, upload or share them, or a zip, database or saved result made from them. Never `git add -f`.
- A coding assistant sends what it reads to an outside service. The builder's Claude Code must therefore **not open or print the contents of the logs or results**: not F2–F7, not a workspace, not a saved result (owner, Q10). It only runs tests, and the tests print only counts, codes, file names, column names and ids, also when they fail. A person may look at the pages in the browser; no screenshot or copied text of them goes to the assistant.
- When a test fails, pytest prints the compared values, and these can be log content. The builder's Claude Code therefore runs every slow or full suite only in this form, which shows test names and results but no values:
  `python -m pytest -v --tb=no -rN --disable-warnings`
  Every viewer test that reads F2–F7 is marked `slow`, so the fast suite, and the hook that runs it after each edit, never reads them.
- Viewer tests delete their workspaces in teardown, because pytest keeps old temp folders.
- After the project, delete: F2–F7, all zips made from them, all saved results, `%TEMP%\apviewer_*` and `%TEMP%\pytest-of-<user>`.

**Test suite on the builder's PC.** Without the study databases, 16 existing slow tests **fail** instead of being skipped. This is not a viewer fault; all 16 pass on A's PC. The owner allows a commit while these fail, and **only these exact 16** (Q11):
```
tests/unit/test_answer_key.py::test_ak21_clearing_reviewed_on_background_hop_blocks
tests/unit/test_answer_key.py::test_ak21_confirmed_attack_hop_changed_to_unconfirmed_blocks
tests/unit/test_answer_key.py::test_ak21_excluded_hop_skips_status_and_review_rules
tests/unit/test_answer_key.py::test_ak21_excluded_without_reason_blocks_and_with_reason_stops_blocking
tests/unit/test_answer_key.py::test_ak21_hop_without_valid_role_blocks_lock_even_if_excluded[False]
tests/unit/test_answer_key.py::test_ak21_hop_without_valid_role_blocks_lock_even_if_excluded[True]
tests/unit/test_answer_key.py::test_ak21_invalid_role_value_blocks
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[-4-1-True]
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[-6-1-False]
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[0-1-True]
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[30-0-False]
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[4-1-True]
tests/unit/test_answer_key.py::test_akt19_move_vs_dump_tolerance[6-0-False]
tests/unit/test_answer_key.py::test_s06_no_dump_everywhere_all_identity_zero
tests/unit/test_score_real.py::test_target_only_hops_get_an_identity_value
tests/unit/test_trial_window.py::test_gta06_runs_on_the_raw_basis_and_never_writes_the_real_window_file
```
- Any other failure or error blocks the commit, also another parameter of the same tests. The fast suite must pass completely.
- Do not edit, skip or deselect these tests, and do not add a test to the list. Only A may change it.
- Do not set `REQUIRE_REAL_DATA=1` on the builder's PC.
- **A runs the full suite on A's PC before accepting each step.** There, none of the 16 may fail. The next step starts only after A has accepted the last one.

### 0.2 Changes to the fixed decisions
Nine points of the request cannot work literally or need a reading. This spec uses the smallest change for each.

| # | Request | Problem | This spec does |
|---|---|---|---|
| 1 | All new code in `src/viewer/` and `tests/` | `pyproject.toml` lists every package by name; `python -m viewer` would not import | Three edits in `pyproject.toml` only (§5.3) |
| 2 | An upload runs through the pipeline unchanged | `data_layout.batch` accepts only `S0N/trial_NN`. `clock_offset.run.run` refuses logs with no Caldera agent (confirmed [P]), and `trial_window.run` always picks the agent window, not the whole range | Calls the functions underneath these three. No study module is edited |
| 3 | The allowlist is changed in memory | Decision 046 requires owner approval for any widening | Approved by the owner, only in the worker process and only for that upload's id (decision [079](../decisions/079-viewer-in-memory-allowlist.md)) |
| 4 | Test (a): same hops, paths and scores as `out/` | `event_uid` is a hash that includes the trial id, so no uid can be equal | Compare after the mapping of §7.1. Then all 20 CSV files are equal, scores to 12 decimals [P] |
| 5 | Deleted at exit | Streamlit has no reliable exit hook, and a hard kill skips all clean-up | A launcher process owns the folder and deletes it; the next start removes leftovers (VW-05, VW-06) |
| 6 | Never store command lines | The stitcher reads command lines from the database, so they are on disk while a run is in progress | They exist only inside the temporary workspace and are deleted right after scoring (VW-07). The UI, logs and kept files never hold them |
| 7 | Compare with the expected hops | `intended_steps.json` gives S03 the source ep-02; the logs show ep-01. An exact match would say "not found" for a hop that is there | Three results: found / found, other source host / not found (§3.6). The owner keeps this for S03; the plan file is not changed |
| 8 | Show the top 5 paths first | CLAUDE.md locks "output every candidate path" | Display only: five rows first, the total always visible, "Show all" one click away. Every path is ranked and saved |
| 9 | Save a result and open it later | Everything is deleted at exit, and the app cannot delete a file the user saved | Saving happens only on a click, to the browser's download folder, with a reduced set of columns (§3.8). The user deletes that file |

**The original proof** (`docs/study/viewer/upload_poc.py`) is not in the repository and is not needed (owner, 2026-12-27). Do not look for it. The replacement proofs are described in §10.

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
| Security | `security` | On an endpoint: no hop **into** that host can be found. On dc01: no clock correction for any host. |
| Microsoft-Windows-Sysmon/Operational | `sysmon` | LSASS reads on this host cannot be seen, and there may be fewer links from it. |
| System | `system` | Service-install evidence is weaker (Security 4697 may still show it). |
| Microsoft-Windows-WinRM/Operational | `winrm` | Less evidence for WinRM hops. |
| Microsoft-Windows-PowerShell/Operational | `powershell` | Less evidence for PowerShell activity. |

"Windows PowerShell" (`psclassic`) is read when present; its absence gives no warning.

### 2.3 Files read from the repository (read-only)
`src/viewer/approved_files.csv`, `src/answer_key/intended_steps.json`, and the package data of `label` and `score`. A saved result is read from the browser, not from the repository. Nothing under `data/`, `out/` or `ground_truth/` is read at run time.

## 3. Output contract
Nothing is written in the repository. Everything lives in the workspace, except a result the user saves (§3.8).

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
    viewer/status.json, precheck.json
    viewer/result/                            the eight files of §3.8, written in step R7
  open_<hex>/result/                          an opened saved result; the same eight files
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

### 3.4 `viewer/result/event_refs.csv`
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

### 3.5 `viewer/result/run_summary.json`
`upload_id`, `window` (`start_utc`, `end_utc`, `source` = `viewer_whole_range` or `viewer_user_range`), `clock` (as §3.3, for the chosen range), `counts` (`events_loaded`, `events_in_window` from the gate's `stats.json` `events.loaded_total` and `events.in_window_total`; `hops`, `paths`), `seconds` per step, `warnings`, `lock_on` (true/false).

### 3.6 Pages
One Streamlit script. The page is chosen with `st.sidebar.radio(key="page")`: **Upload**, **Run**, **Result**, **Scenario check**. The sidebar always shows the study-lock state and a **Delete this upload** button (on page 3 with an opened saved result: **Close this result**, which deletes `open_<hex>/`).

A browser reload loses the Streamlit session. The page must then show the newest `up_<hex>` folder of the session folder again, from its `status.json`, whatever its state. A reload never starts a second worker. A new browser session begins on the page where the newest upload is: Upload, Run or Result.

**Page 1 — Upload and pre-check**
1. File uploader (`type=["zip"]`). On upload: write the bytes to `upload.zip`, reset the widget (change its `key`) so the bytes leave memory, start the worker with `prepare`. Older uploads that have no result are deleted at this moment; finished ones stay.
2. While it runs: the step list of §4.2 with a state and seconds for each. For P5 also "file n of m": m = files copied, n = number of `*.jsonl` files under `per_file/`.
3. When done, show:
   - **Hosts and logs:** table with one row per host and one column per channel of §2.2; cell = record count, or "missing". A last column "Logs" counts every log of the host, also `psclassic`, and a line below gives the total.
   - **Time range:** first and last event, in UTC on dc01's clock.
   - **Warnings** (§6.3).
   - **Clock status** per host with the text of §3.7.
   - **Range choice:** "Whole range" (selected by default) or "Choose a range" with a start and an end in UTC, to the second. The end must be after the start and the range must overlap the logs; otherwise the Run button is disabled with the reason beside it.
4. **Run** button.

Clock status needs decoded logs, so decoding happens on this page and not on page 2.

**Page 2 — Run**
The same step list, P1–R7, with the seconds of both phases added up. On success: a link to the result. On refusal or failure: the message and code of §6, and "Delete this upload". The page polls `status.json` with `@st.fragment(run_every=1.0)`. On both pages a refusal or failure is a red line with fixed text and, below it, the message as plain text, because it can quote a folder name of the zip (VW-16).

**Page 3 — Result**
The page reads only the result folder of §3.8, for a fresh run and for an opened saved result alike. When nothing is loaded it shows only **Open saved result**, a file uploader (`type=["zip"]`); otherwise that uploader sits in a closed expander at the bottom. For an opened result a line at the top says: "Saved result from {created_utc} UTC. Nothing was run again."

**Save result** is an `st.download_button` beside the summary line. File name: `apviewer_result_<YYYYMMDD_HHMM>.zip` (UTC). Text beside it: "The file holds host names, accounts, times and event IDs, but no command lines. Keep it private and outside the project folder."

Five parts, top to bottom (order and display changed by A, 2026-12-29):

1. **Summary line:** range used, events in range, hops, paths. Below it, always: "The score orders the paths. It is not a probability."
   **Warnings:** one line with their number, for example "7 warnings", as a closed expander that holds the full list. `W-CLOCK` and `W-NO-HOPS` are also always visible above it. With no warning: "No warnings".
2. **Host graph** (`st.graphviz_chart` with a DOT string): one node per host, one edge per hop of the selected path, with a label of two lines: `<n>. <protocol>` and `<account> · tier <X>`, n = order in `hop_ids`. It stands above the table, and selecting a path there updates it. A blank `source_host` is drawn as a dashed node "unknown source".
   - The graph uses the full page width. Streamlit fixes the size of graph text, so the drawing is kept compact; stretched to the page, its text is then larger than the text of the page.
   - The selected path, edges and hosts, is blue (`#1f7ae0`) with thicker lines. Both colours have a contrast above 4:1 on the light and on the dark page.
   - A switch "Draw all listed paths" adds every other path in the table below, in grey (`#7a7a7a`). Grey edges with the same source, target, protocol and account are drawn once, with a count.
   - No path and no host is ever labelled as an attack or attacker.
3. **Ranked paths:** the rows of `ranked_paths.csv` in file order, `TOP_PATHS` (5) rows at first. Above the table: "Showing 5 of 31 paths" and a switch **Show all 31 paths**; with 5 paths or fewer, no switch. If the cut falls inside a group of tied paths, add "8 more paths share rank 2 with the last path shown." There is no score filter and no other way to hide a path.
   **Ties:** paths with the same score have the same rank, and the next rank is skipped (1, 1, 3). This is already so in the file; the page never numbers the rows itself. Columns:

   | Shown | Source column |
   |---|---|
   | Rank | `rank`; when `tie_size` > 1: "1 (tied, 2 paths)" |
   | Score | `score`, 4 decimals |
   | Hosts | `hosts` |
   | Hops | `n_hops` |
   | Accounts | distinct `member_accounts` of the path's hops (`hops.csv`) |
   | Techniques | `technique_sequence`, each with its name (§3.7) |
   | Weakest link tier | `best_tier_min` |
   | Clock | "check clock" when `clock_unreliable` = 1 |

   Below the table, when any path scores 0: "A score of 0 means that none of the three score parts found evidence that counts. The path is still listed." ("That counts", because an LSASS read whose order the clocks cannot settle is found and reported, but its value is 0.)

   Selecting a row sets the path for parts 2, 4 and 5. The first row is selected at the start, and again when "Show all" is switched off while a later row is selected.
4. **Evidence per hop**, one block per hop of the selected path:

   | Shown | Source |
   |---|---|
   | Time | `hops.first_utc_corrected`, UTC on dc01's clock |
   | Source → target | `hops.source_host`, `hops.target_host`, `hops.source_ip` |
   | Protocol | `hops.protocol`, with its name (§3.7) |
   | Account | distinct values of `hops.member_accounts`; names ending in `$` get "(machine account)" |
   | Link to the source session | every `links.csv` row of the hop in `link_rank` order: `method` with its name (§3.7), `confidence_tier`, `candidate_count`, `time_delta_ms`, `account_match`, `source_session_account`. |
   | Service or file | `hop_artefacts.names`, already cleaned as in §3.8 |
   | Identity | `hop_identity_values.csv`, texts of §3.7 |
   | Event IDs | `event_refs.csv` rows for `hops.member_logon_uids`, `links.supporting_event_uids`, `hop_artefacts.event_uids`, `hop_identity_values.deciding_dump_event_uids` and `open_session_uids`, as "ep-02 · Security · 4624 · record 1678062 · 2026-09-24 05:42:45.911Z", with what the event is used for; within each use sorted by time |

5. **Score parts** of the selected path, as a table: LengthScore (`length_score`), NodeScore (`node_score`), IdentityCoherence (`identity_coherence`), each with its weight from `result.json` and value × weight. The three products must add up to `score` within 1e-9. When `identity_low` ≠ `identity_high`, add "between x and y, because some hops are unknown".

**Page 4 — Scenario check (optional)**
Works on the loaded result, fresh or saved. The user picks a scenario. This page **never** says evaluation, accuracy, precision, recall or F1, and shows no such number. Title: "Compare with the planned hops". Fixed note under it: "This checks one upload against the lab plan. It is not a result of the study."

Above the scenario buttons, as plain text and always visible (A, 2027-01-02): "Pick the scenario these logs were recorded for. The page cannot tell if the choice is wrong. Hops are matched by target host, protocol and account, not by time. If matches come only from another source host, the result is "found, other source host"."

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
| identity `not_exposed`, and the source host has no Sysmon log in this upload | "Not judged: {host} has no Sysmon log, so an LSASS read there could not be seen." |
| identity `unknown:machine_account` | "Not judged: machine account." |
| identity `unknown:source_host_unknown` | "Not judged: the source host is not known." |
| any other `unknown:*` | "Not judged." |

**Source host without a Sysmon log (A, 2027-01-01).** This changes the display only.
- The page takes it from the `W-LOG-MISSING` warnings (`channel` = `sysmon`, `host` = the hop's `source_host`) in `run_summary.json`. So results saved earlier show it too, and the saved-result format is unchanged.
- `exposed` rows, and hosts that have a Sysmon log, keep their text.
- **The score still counts this case as 0**, exactly like "Not exposed". The status in `hop_identity_values.csv` stays `not_exposed`, and no score or rank changes. `identity_low` and `identity_high` do not treat the hop as unknown either, so the sentence "between x and y, because some hops are unknown" does not appear because of it.

**Plain names on page 3 (A, 2026-12-29).** The code always stays beside the name. An unknown code is shown alone.

| Kind | Code | Shown |
|---|---|---|
| Link method | `sysmon3_port` | "Network connection on the source host has the same port as the logon (sysmon3_port)" |
| Link method | `source_4648` | "Logon with explicit credentials on the source host names the target (source_4648)" |
| Link method | `cmdline_target` | "Command on the source host names the target (cmdline_target)" |
| Link method | `target_only` | "No source session found (target_only)" |
| Protocol | `smb`, `smb_service` | "SMB (smb)", "SMB (smb_service)" |
| Protocol | `winrm`, `rdp`, `none` | "WinRM (winrm)", "RDP (rdp)", "Not known (none)" |
| Technique | every ID in `src/label/rules/manifest.csv` | ID and official MITRE ATT&CK name, for example "T1021.002 SMB/Windows Admin Shares" |

Technique names, from attack.mitre.org on 2026-12-29: T1003.001 LSASS Memory, T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1021.006 Windows Remote Management, T1059.001 PowerShell, T1078 Valid Accounts, T1550.002 Pass the Hash, T1569.002 Service Execution, T1570 Lateral Tool Transfer.

Words never used in the UI: "detects", "stolen", except in "Exposed does not mean stolen"; "attacker"; "probability", except in "It is not a probability"; "reduces false positives".

### 3.8 The result folder and the saved result
`results.collect(ws, id)` writes `viewer/result/` in step R7. **Save result** puts exactly these eight files, with no folder, into a zip. **Open saved result** unpacks such a zip and shows it without starting a worker. So a saved result looks the same as the fresh one, and it is the backup for a live demo.

Only the columns below are kept, in this order, under the same names as in `out/`. All other columns and files are left out.

| File | Content |
|---|---|
| `result.json` | `format` (`"apviewer-result-1"`), `upload_id`, `created_utc`, `lock_on`, `inputs_sha256` (sorted SHA-256 of every EVTX used), `weights` (`w1`, `w2`, `w3` from `score.params.ScoreParams()`), `files` (name → SHA-256 of the other seven files) |
| `run_summary.json` | §3.5 |
| `event_refs.csv` | §3.4 |
| `ranked_paths.csv` | rows with `variant = full`: `path_id`, `rank`, `tie_size`, `score`, `length_score`, `node_score`, `identity_coherence`, `identity_low`, `identity_high`, `n_hops`, `hop_ids`, `hosts`, `technique_sequence`, `best_tier_min`, `clock_unreliable` |
| `hops.csv` | `hop_id`, `source_host`, `target_host`, `source_ip`, `first_utc_corrected`, `protocol`, `member_accounts`, `member_logon_uids` |
| `links.csv` | `hop_id`, `link_rank`, `method`, `confidence_tier`, `candidate_count`, `time_delta_ms`, `account_match`, `source_session_account`, `supporting_event_uids` |
| `hop_artefacts.csv` | `hop_id`, `names`, `event_uids`. Split `names` at `;`; a name that does not match `^[\w .()+-]{1,64}$` becomes "(name hidden)". On the three trials every name matches [P2] |
| `hop_identity_values.csv` | `hop_id`, `account`, `value`, `identity_status`, `deciding_dump_event_uids`, `open_session_uids` |

Example `result.json`: `{"format":"apviewer-result-1","upload_id":"up_85e7fe974674","created_utc":"2026-12-27T10:15:00Z","lock_on":true,"inputs_sha256":["…"],"weights":{"w1":0.333,"w2":0.333,"w3":0.333},"files":{"hops.csv":"…"}}` (write the weights with full precision).

**Opening** is done by the page, in this order. The first problem stops it, and `open_<hex>/` is deleted.

| # | Check | Code |
|---|---|---|
| 1 | A readable zip of at most `MAX_SAVED_MB`, not encrypted, whose entry names are exactly the eight above, each once; together at most `MAX_SAVED_UNPACKED_MB`, counted while reading | `S-FILE` |
| 2 | `result.json` is a JSON object and `format` is the one above | `S-FILE`; another `apviewer-result-…` value: `S-VERSION` |
| 3 | Every hash in `files` is right, every CSV has exactly the columns above, and `run_summary.json` has the fields of §3.5 | `S-FILE` |
| 4 | While the study lock is on: `inputs_sha256` is not empty and every hash is in `approved_files.csv` | `S-LOCK` |

The hashes find a damaged file. They do not stop someone who forges one on purpose. Opening is allowed while a run is in progress; the run goes on and its result can be shown afterwards.

## 4. Rules

### 4.1 Rules table
| ID | Rule | Source |
|---|---|---|
| VW-01 | New code is in `src/viewer/` and `tests/` only, plus the three `pyproject.toml` edits of §5.3. No study module is edited, copied or monkeypatched except by VW-04 | request |
| VW-02 | Streamlit is an optional extra. `import viewer.engine` must work without it; only `viewer/app.py` imports it | request |
| VW-03 | The server binds to 127.0.0.1 only, with the flags of §5.2. The launcher has no option to change the address | request |
| VW-04 | The worker process, and no other, sets `stitch.inputs.ALLOWED_TRIALS = (upload_id,)` and `score.inputs.ALLOWED_TRIALS = (upload_id,)` after VW-08 has passed. These two names are enough: `label` uses the stitcher's check, and the gate has no allowlist. Because the change is in memory, the stages run **inside the worker** by calling their `main([...])`; `python -m stitch` in a subprocess would not see it | 079 (amends 046) |
| VW-05 | The launcher makes the session folder with `run_trial.dryrun.make_scratch(REPO, prefix="apviewer_")`, holds `owner.lock` locked (`msvcrt.locking`, one byte, non-blocking), starts Streamlit, and in `finally` stops the child (`run_trial.execute.kill_tree`) and deletes the folder with `run_trial.dryrun.delete_tree`. If something is left, it prints the path | request, DR-01, DR-05 |
| VW-06 | At start the launcher lists `run_trial.dryrun.leftover_dirs(tempfile.gettempdir(), "apviewer_")`. A folder whose `owner.lock` can be locked belongs to a dead launcher: delete it and print one line. A folder that is locked, or has no `owner.lock`, is left alone and its path printed | DR-05, ATK-EV-25 |
| VW-07 | Command text exists only in the files marked "deleted" in §3.1. On refusal or failure, all of them are deleted at once: by the worker in `finally`, and by the page when the worker process has ended or was stopped without a final state (code `F-UNEXPECTED` or `F-TIMEOUT`). After R7 the worker checks that none of them exists; if one does, the run fails with `F-CLEAN` and the whole upload folder is deleted | request |
| VW-08 | First action of the worker, before it opens any file: refuse if `run_trial.checks.is_under(ws, REPO)` or `is_under(REPO, ws)`, or if `run_trial.checks.repo_refusal(ws)` returns text (this also catches a `data/` or `out/` that is a link into the repo). `ws/data` and `ws/out` are created empty by the page before the worker starts | request, RT-08 |
| VW-09 | **Study lock.** `STUDY_LOCK = True` in `src/viewer/params.py`. While it is on, every EVTX in the zip must have its SHA-256 in `approved_files.csv`; one unknown file refuses the whole zip, before any event is parsed. It also covers saved results (`S-LOCK`, §3.8). There is no switch in the UI, no option and no environment variable. **Only A may turn it off, after the final test run, in a new decision record.** The builder never does. To turn it off, one commit sets `STUDY_LOCK = False` and `STUDY_LOCK_DECISION = "NNN"`; a test fails if the flag is False and `docs/decisions/NNN-*.md` does not exist | request, 019 |
| VW-10 | `src/viewer/approved_files.csv` has columns `sha256,trial_id,host,channel` and one row per log of the nine trials in `clock_offset.params.DEVELOPMENT_TRIALS`, and no other (owner): 126 rows, 126 distinct hashes, sorted by all columns, UTF-8, LF. A makes it (§0.1, F1); the builder commits it unchanged and never adds a row. It must not be in a folder named `data`: `.gitignore` would hide it | owner |
| VW-11 | Only the hosts in `evtx_pipeline.trial_import.HOSTS` are accepted. The viewer checks this itself: the pipeline silently **ignores** a folder it cannot parse (`SRV01`), and accepts `ep-04` until the import, where it fails [P] | request |
| VW-12 | The viewer checks that `dc01` is present. The pipeline does not: without dc01 it runs to the end with every clock uncorrected and 1 path instead of 5 [P] | request |
| VW-13 | Clock offsets are measured over the range the run uses. P7 measures them over the whole range and writes the clock files; R1 measures again only for a chosen range and replaces them. For the whole range the second scan gives the same result files, and skipping it saves about 29 s on s05_t00 [P2] | 043 |
| VW-14 | The page never shows an exception text, a stage message or a path. It shows the §6 message for the code. The worker captures stdout and stderr of every stage in memory, matches them to a code, and drops them | request |
| VW-15 | `viewer.log` holds only: UTC time, upload id, step id, state, seconds, code. For an unexpected error also the exception type and `module:line`, never the exception text | request |
| VW-16 | The page reads only the CSV columns named in §3.6. Log text used in DOT is escaped (`\` → `\\`, `"` → `\"`, line breaks → space). No log text goes through `unsafe_allow_html` or `st.markdown`; use `st.text` or `st.dataframe` | request |
| VW-17 | One worker at a time. A second upload while one runs is refused with `U-BUSY` | – |
| VW-18 | The `evaluate` and `run_trial.__main__` stages are never run; approved answer keys are never read | request |
| VW-19 | The page shows `TOP_PATHS` rows first and can always show all; it states the total. Ranks come from the file, so tied paths have the same rank | owner, Correction J |
| VW-20 | A saved result holds only the files and columns of §3.8. It is written only on a click, by the browser. The app never saves or opens one by itself and writes none in the repository | owner |

### 4.2 Stage calls
`ws` = `<session>/up_<hex>`, `id` = `up_<hex>`, `hx` = `<hex>`. All calls were run in this order [P], also with `prepare` and `run` as two processes [P2]. Imports:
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
| P7 Clocks | the clock call below with the whole range, then the three clock writes. Then delete `data/raw` | DB, JSONL, `data/manifest.csv` | `data/processed/<id>.clock_offsets.csv`, `<id>.clock_changes.csv`, `out/clock_offset/<id>/` |
| P8 Summary | `offs = clock_offset.correct.offsets_from_rows(res["rows"])`; `cspan = w.corrected_manifest_span(read_manifest_rows(ws, id), offs)` | – | `viewer/precheck.json` |

**Phase `run`** (`python -m viewer.worker run --workspace <ws> --id <id> --start <utc> --end <utc>`, or no `--start`/`--end` for the whole range)

| Step | Call | Reads | Writes |
|---|---|---|---|
| R1 Clocks | Whole range: only `sha = co.load_trial(db)[1]`; the files of P7 stay. Chosen range: the clock call below with that range, then the three clock writes | DB, JSONL, `data/manifest.csv` | the P7 files, replaced (chosen range only) |
| R2 Time range | the window call below | clock files | `data/trial_windows.csv` |
| R3 Gate | `gate_main(["--trial", id, "--repo", str(ws)])` | DB, window, clock files | `out/gate/<id>/`: `triggers.csv`, `unmatched_remote.csv`, `dispositions.csv`, `supporting.csv`, `stats.json`, `report.md`, `run_info.json` |
| R4 Stitch | VW-04, then `stitch_main([...same...])` | DB, window, clock files, `out/gate/<id>/` | `out/stitch/<id>/`: `links.csv`, `hop_artefacts.csv`, `hop_identity.csv`, `hops.csv`, `paths.csv`, `path_edges.csv`, `path_nodes.csv`, `stats.json`, `report.md`, `run_info.json` |
| R5 Label | `label_main([...same...])` | DB, `out/gate/<id>/stats.json`, `out/stitch/<id>/` | `out/label/<id>/`: `event_labels.csv`, `node_labels.csv`, `hop_labels.csv`, `rules_manifest.csv`, `stats.json`, `report.md`, `run_info.json` |
| R6 Score | `score_main([...same...])` | `out/stitch/<id>/`, `out/label/<id>/` | `out/score/<id>/`: `ranked_paths.csv`, `path_steps.csv`, `path_node_units.csv`, `hop_identity_values.csv`, `b0_ranked.csv`, `stats.json`, `report.md`, `run_info.json` |
| R7 Evidence and clean-up | viewer code: write `viewer/result/` (`results.collect`, §3.8), then delete `data/processed/jsonl` and the database (`delete_tree`, `unlink`), then VW-07 | DB, `out/` | `viewer/result/` (eight files) |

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
# the three writes, P7 and R1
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
- In s04_t00 the two paths at rank 1 are different things: `svc_backup` is the planned attack hop, `admin_it` is the planned **benign** hop. The score does not separate them, and the page must not suggest that it does.
- In S06 a benign path still has rank 1. A rank is only an order; it does not say that there was an attack.
- **The late-clock refusal can be bypassed.** The pipeline refuses uncorrected clocks only when the range **starts** on or after 2026-10-26 (CO-17). A whole range that starts earlier passes, even if its last days are not corrected. The viewer therefore shows `W-CLOCK` whenever a host with events is `none` or `stale`.
- Over a long range, a restart or a clock change drops all earlier clock evidence of that host. On all nine development trials the whole-range offsets were equal to the study offsets [M].
- Page 1 says next to the range choice: "The whole range includes everyday activity, so expect more paths. Choose a shorter range if you know when the activity happened."

## 5. Parameters

### 5.1 `src/viewer/params.py`
| Name | Value | Why | Sensitivity test? |
|---|---|---|---|
| `MAX_ZIP_MB` | 100 | 2 × the s05_t00 zip (49.2 MiB) | No |
| `MAX_FILE_MB` | 1024 | 1.8 × the largest log (568 MiB, `security` of ep-03 in s05_t00) | No |
| `MAX_TOTAL_MB` | 1536 | 2 × the s05_t00 logs (770 MiB) | No |
| `MAX_ENTRIES` | 200 | A full upload has at most 24 logs | No |
| `DISK_FACTOR` | 6 | Peak use was 4.2 × the raw logs (s05_t00: 3.2 GiB) [P2]; the rest is margin | No |
| `WORKER_TIMEOUT_S` | 1800 per phase | 7 × the longest phase measured (s05_t00 `prepare`, 235 s) | No |
| `MAX_SAVED_MB`, `MAX_SAVED_UNPACKED_MB` | 20, 50 | The five result CSVs of s05_t00 are 68 KiB before the columns are cut | No |
| `TOP_PATHS` | 5 | Owner | No |
| `STUDY_LOCK`, `STUDY_LOCK_DECISION` | `True`, `""` | VW-09 | No |
| `SESSION_PREFIX` | `apviewer_` | VW-06 | No |

No parameter of the study stages is set or changed. 1 MB = 2^20 bytes everywhere.

**Measured sizes and times [P2]** (A's PC, 12 threads, whole range, normal zip compression):

| Trial | Logs | Raw | Zip | `prepare` | `run` | Total | Peak disk |
|---|---|---|---|---|---|---|---|
| s02_t00 | 9 | 44.6 MiB | 3.1 MiB | 14.7 s | 3.9 s | **19 s** | 174 MiB |
| s04_t00 | 8 | 44.5 MiB | 3.3 MiB | 13.9 s | 3.8 s | **18 s** | 173 MiB |
| s05_t00 | 20 | 770.3 MiB | 49.2 MiB | 234.9 s | 47.8 s | **283 s (4.7 min)** | 3.2 GiB |

- s05_t00 in detail: unpack 3, identify 11, copy 14, decode 128, import 49, clocks 29; then clocks 29, gate 2, stitch 13, label 4, score under 1. With VW-13 the second clock step falls away, so expect about 4.2 minutes. Workers used at most 252 MiB of memory.
- Not included: the browser upload, the checks 1–8 except unpacking and hashing, and step R7.
- **The limits are based on s05_t00 because it is the largest upload there is.** By the sizes in the manifest it is the largest of all 63 trials (the next has 692 MiB), so the limits need no change when the lock is turned off.

### 5.2 Launcher
`python -m viewer [--port 8501]` starts, with `sys.executable`:
```
-m streamlit run <src/viewer/app.py>
  --server.address 127.0.0.1 --server.port <port> --server.allowedHosts 127.0.0.1
  --server.headless true --server.maxUploadSize 100 --server.fileWatcherType none
  --browser.gatherUsageStats false --client.showErrorDetails none --client.toolbarMode minimal
```
The session folder is passed in the environment variable `APVIEWER_SESSION`. Streamlit 1.69.0 accepted all these flags on this machine (with 300 as the upload size; it is 100 now), and `netstat` showed a listener on 127.0.0.1 only. `allowedHosts` limits WebSocket connections to that name (protection against DNS rebinding); without it any `Host` header is accepted. The refusal itself was not tested: VWT-60 does it. The launcher prints `http://127.0.0.1:<port>` when the server answers (`localhost` will not work). A port that is in use is reported before anything is made. The server's own output is dropped (VW-14). The launcher and everything it starts are in one Windows job, so that after a hard kill of the launcher no server or worker goes on.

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

Refusals of **Open saved result** (§3.8):

| Code | When | Message |
|---|---|---|
| `S-FILE` | check 1, 2, 3 | This is not a saved result of this app, or it is damaged. To open logs, use the Upload page. |
| `S-VERSION` | check 2 | This result was saved by another version of the app and cannot be opened. |
| `S-LOCK` | check 4 | This result was made from logs that are not on the approved list. It cannot be opened while the study is running. |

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
| "Not exposed" hop from a host without Sysmon | made-up result; no hop of s02_t00 or s04_t00 | Text "Not judged: {host} has no Sysmon log …" (§3.7); the score still counts 0 | VWT-77 |
| Whole range starts before 2026-10-26 but ends later, host not corrected | any later upload | Runs with `W-CLOCK`, not refused | VWT-44 |
| Upload DB has more events than the study DB | s02_t00 +6, s04_t00 +4, s05_t00 +54, kept for new imports since decision 043 | Expected; no effect on any result file [P2] | VWT-01 |
| Two paths share rank 1 | s04_t00 | "1 (tied, 2 paths)" for both; the next path has rank 3 | VWT-31 |
| The first five rows end inside a tie | s04_t00 and s05_t00, whole range | "8 more paths share rank 3 …" (s04_t00), "… rank 2 …" (s05_t00) | VWT-36 |
| A log zip is given to "Open saved result", or a saved result to "Upload" | – | `S-FILE`; `U-NO-EVTX` | VWT-39 |
| Browser closed during a run | – | Worker ends, launcher deletes at exit | VWT-61 |
| Account name with quotes or HTML | synthetic CSV | Shown as plain text, DOT stays valid | VWT-33 |

## 7. Acceptance tests
Files: `tests/unit/test_viewer_*.py`. Tests that need `data/` or `out/` are marked `slow` and use `real_data.missing_input`. Page tests start with `pytest.importorskip("streamlit")` and use `streamlit.testing.v1.AppTest` (its `file_uploader` has `set_value((name, bytes, mime))`). Tests never write under `out/`; the root `conftest.py` guard checks it. Zips are built in `tmp_path` from `data/raw/<s0N>/<tNN>/` and deleted in teardown, together with every workspace. No test prints log content (§0.1). Real-data tests use s02_t00 and s04_t00; s05_t00 is used by hand only, because one run takes minutes.

### 7.1 (a) Same result as the study
**VWT-01** For s02_t00 and s04_t00: upload with the study window (`start_utc`, `end_utc` of `window.row` in `out/gate/<trial>/stats.json`; s02_t00: 2026-09-24T05:23:09.194Z to 05:47:46.005Z). Compare every CSV of `out/{gate,stitch,label,score}/<trial>/` (20 files) with the upload's:
1. Build a reference database from the same raw logs under the study's trial id, in the test's temp folder: `convert(<raw copy ending in s02/t00>, <jsonl>/s02_t00, command="viewer")`, then `run_trial_import(<jsonl>/s02_t00, "s02", "t00", <db>, <report dir>)`. Its uids are the study's uids [P2]. It takes about 11 s.
2. Map uids: key = (`source_relative_path`, `source_line`) in table `events` of the reference and of the upload. Both hold the same keys (4661 events for s02_t00, 4332 for s04_t00). Read the upload's database after R6, before R7 deletes it (run the steps one by one).
3. In the upload's files, replace each mapped uid, and replace `up_<hex>` by the trial id.
4. Ignore the column `window_source` of `triggers.csv` and `unmatched_remote.csv`.
5. Split every cell at `;` and `|` and sort the parts. Compare the rows as a multiset.

Expected: all 20 files equal, for both trials [P2]; it also held for s05_t00. s02_t00: 27 hops, 4 paths, top score 0.583333333333. s04_t00: 25 hops, 5 paths, two paths at rank 1 with 0.666666666667. JSON and Markdown files are not compared; they hold hashes and times. Steps 4 and 5 are needed because events with the same time are ordered by uid, and the uids differ.

### 7.2 (b) Whole range
**VWT-02** Upload with the whole range. The attack path is the path that contains the planned attack hop (§3.6). The test prints its rank.

| Trial | How | Hops | Paths | Attack path | Expected rank | Score |
|---|---|---|---|---|---|---|
| s02_t00 | automatic | 31 | 5 | ep-01>ep-02, svc_backup | 1, alone | 0.583333333333 |
| s04_t00 | automatic | 61 | 13 | ep-01>ep-02, svc_backup | 1, tie of 2 (the other is admin_it, planned benign) | 0.666666666667 |
| s05_t00 | by hand, VWT-65 | 108 | 31 | ep-01>ep-02 and ep-02>ep-03, both planned hops | 1, alone | 0.655916132479 |

All values are from uploads [P2]. For s02_t00 also: events loaded = events in range = 4661. If a value differs, explain the difference before changing the test.

### 7.3 (c) One test per refusal and warning
| Test | Covers |
|---|---|
| VWT-10 … VWT-19 | `U-ZIP`, `U-ZIP-SIZE`, `U-ENTRIES`, `U-ENCRYPTED`, `U-PATH` (one case each: `../x`, `C:\x`, `/x`, `..\x`, symbolic link), `U-FILE-SIZE` (also with a false declared size), `U-TOTAL-SIZE`, `U-DISK`, `U-NO-EVTX`, `U-BUSY` |
| VWT-20 … VWT-22 | `U-HOST`: `SRV01/`, `ep-04/`, no folder. **With the lock on** |
| VWT-39 | `S-FILE` (not a zip, a log zip, one file missing, one extra, `../x`, one byte changed, one column added), `S-VERSION`, `S-LOCK` (one unknown hash; also an empty list) |
| VWT-23 … VWT-28 | `U-NO-DC`, `U-LOCK` (one byte changed; assert that no parser was called), `U-DUPLICATE`, `U-UNREADABLE`, `U-HOST-MISMATCH`, `U-RANGE` |
| VWT-29 | Every `P-` and `F-` code: feed each text of §6.2 to the matching function and check code and message. The texts are taken from the raised exceptions of the study code where a small input can cause them, not typed in again |
| VWT-40 … VWT-46 | One per warning of §6.3 |

Limits are lowered with function arguments in tests; no test makes a 1 GB file. The functions take `approved` and the limits as arguments, so checks after the lock can be tested without a switch.

### 7.4 (d) No command text
**VWT-03** After VWT-01's upload, collect from the upload's own database, before R7, every `command_line`, and from `field_values_json` every value whose key contains `CommandLine`, `ScriptBlock`, `Payload` or `ContextInfo` (events 1, 4688, 4697, 7045, 4103, 4104), longer than 15 characters and with a space (329 texts for s02_t00). None may appear, plain or JSON-escaped, in: every file left in the workspace, a saved result (unpacked), `viewer.log`, the captured output of the launcher and worker, and every element value on all four pages (AppTest). On a failure the test prints the number of hits and the file names, never the text. In the proofs, `out/` held none on all three trials (329, 275 and 8,497 texts) [P2].
**VWT-04** The files marked "deleted" in §3.1 are gone after a success, a refusal at P6 and a kill during R4.
**VWT-05** Static check: no viewer source file contains `SELECT *`, `command_line`, `raw_event`, `field_values_json`, `unsafe_allow_html` or `print(exc`.

### 7.5 (e) Repository unchanged
**VWT-06** Before and after VWT-01 and VWT-02: path, size and modification time of every file in `src/`, `tests/`, `docs/`, `out/`, `ground_truth/`, `data/*.csv` and `data/processed/`, without `__pycache__`, and `git status --porcelain`. No difference. Do not open or hash t02–t10 files; names, sizes and times are enough.

### 7.6 Pages, safety and scenario check
| Test | What must be true |
|---|---|
| VWT-30 | With "Show all" on, every `full` path is listed; the list equals `out/score/<id>/ranked_paths.csv` in number and order |
| VWT-31 | Tied paths show the same rank, and the next rank is skipped (s04_t00: 1, 1, 3); score parts × weights add up to the score |
| VWT-32 | Each event uid of the selected path resolves in `event_refs.csv` |
| VWT-33 | DOT escaping |
| VWT-34 | The forbidden words of §3.6 (page 4) and §3.7 appear on no page |
| VWT-35 | Scenario check gives the table below |
| VWT-36 | s04_t00, whole range: five rows at first, "Showing 5 of 13 paths", the tie sentence with 8 paths; after the switch, 13 rows. With 5 paths or fewer there is no switch |
| VWT-37 | Save, delete the upload, open: pages 3 and 4 show the same values as before, and no worker process was started |
| VWT-38 | A saved result has exactly the eight files and the columns of §3.8 |
| VWT-60 | The launcher's command has the address 127.0.0.1 and no option changes it; a running server listens on no other address and refuses a WebSocket request with a foreign `Host` header |
| VWT-61 | The session folder is gone after a normal stop; after a hard kill the next start deletes it; a folder of a running launcher is kept |
| VWT-62 | `approved_files.csv` has 126 rows, 126 distinct hashes and exactly the trials of `DEVELOPMENT_TRIALS`; where `data/manifest.csv` exists (A's PC), it equals those manifest rows. Lock flag and decision file agree |
| VWT-63 | The worker refuses a workspace inside the repo, and one whose `out/` is a junction into it (`F-REPO`) |
| VWT-64 | In a process that does not run the worker, `stitch.inputs.ALLOWED_TRIALS` is unchanged after an upload |
| VWT-66 | Warnings are one closed line with their number; `W-CLOCK` and `W-NO-HOPS` are always visible too |
| VWT-67 | The graph is above the table, uses the full width and follows the selection; selected path in one colour, others grey; both readable on light and dark; nothing is called an attack |
| VWT-68 | Event times have a date, and events are sorted by time within each use |
| VWT-69 | Every link method, protocol and technique the study code can write has a name, and its code is shown |
| VWT-70 | The sentence about a score of 0 appears exactly when a path scores 0, and is true: all three parts are then 0 |
| VWT-71 | A worker that ends without a final state, runs too long, or reports `F-CLEAN` or `F-REPO` by exit code gives the right code, and no private file is left |
| VWT-72 | "Delete this upload" stops a running worker and deletes the folder; a new upload keeps finished results and deletes the rest |
| VWT-73 | Page 1 shows logs, time range, warnings and clocks with the texts of §3.7 |
| VWT-74 | The whole range is the default; a bad range disables Run with `U-RANGE` beside it; a good one reaches the worker |
| VWT-75 | Page 2 leads to the result or shows the failure with the delete button; a reload shows the same upload and starts nothing |
| VWT-76 | Through the pages, with real logs: s02_t00 whole range gives 5 paths, s04_t00 with the study window 25 hops and 5 paths, and an added `SRV01/` folder gives `U-HOST` |
| VWT-77 | A `not_exposed` hop whose source host has no Sysmon log shows "Not judged: {host} has no Sysmon log …", in a fresh and in an opened saved result. Other statuses, other missing logs and hosts with Sysmon keep their text, and the score shown is unchanged |

**VWT-65 Full-size upload through a real browser** (step 3, by hand; AppTest does not use the browser or the network). Make a zip of `data/raw/s05/t00/` (about 49 MiB), start `python -m viewer`, and upload it in a normal browser. It passes when:
1. all 20 files pass the study lock, which proves that every byte arrived unchanged, and page 1 shows 20 logs: dc01 3, ep-01 5, ep-02 6, ep-03 6, with three `W-LOG-MISSING` (dc01 WinRM and PowerShell, ep-01 WinRM);
2. the whole range gives 108 hops and 31 paths, and rank 1 is one path with 3 hops and score 0.655916132479;
3. no `F-TIMEOUT` occurs, the page keeps updating, and it can be reloaded during the run;
4. **Save result** and **Open saved result** work with this result;
5. a file of 101 MiB is refused, by Streamlit or by `U-ZIP-SIZE`, and no worker starts;
6. after Ctrl-C no `apviewer_*` folder is left.

Write into the commit message: seconds for browser upload, `prepare` and `run`, and the highest memory use of the Streamlit process from Task Manager. More than 10 minutes in total, or more than 1 GB of memory, is reported to A before step 4.

Scenario check, from the saved `out/` (study window). The builder has the first three rows. The others use `missing_input`, so they are skipped on the builder's PC and run on A's. To cover their three cases everywhere, the builder also writes small made-up CSV files for: other source host (S03), a planned hop that is missing (S07), no attack planned (S06).

| Trial | Step | Result | Best path |
|---|---|---|---|
| s02_t00 | s02-h1 | found | rank 1 |
| s04_t00 | s04-B-h1 / s04-A-h1 (benign) | found / found | rank 1, tie of 2 |
| s05_t00 | s05-h1, s05-h2 | found, found | rank 1, contains 2 of 2 |
| s02_t01 (A) | s02-h1 | found | rank 1 |
| s03_t00, s03_t01 (A) | s03-h1 | found, other source host (planned ep-02, seen ep-01) | rank 1 |
| s07_t00 (A) | s07-h-x / s07-h-y | found / **not found** | rank 1, tie of 2, contains 1 of 2 |
| s06_t00, s06_t01 (A) | both benign steps | planned benign hop, found | none shown |

## 8. Questions

### 8.1 Answered by the owner (2026-12-27)
| # | Question | Answer |
|---|---|---|
| Q1 | Owner and approver | A. The builder is A's friend |
| Q2 | In-memory allowlist change | Approved, only in the viewer's worker process and only for that upload's `up_<hex>` id: decision [079](../decisions/079-viewer-in-memory-allowlist.md) |
| Q3 | Files for the builder | Logs and saved `out/` results of s02_t00, s04_t00 and s05_t00, by USB. Never committed, uploaded or shared; deleted after the project (§0.1) |
| Q4 | Approved list | Only the 9 current development trials |
| Q5 | Study lock | Only A may turn it off, after the final test run, in a new decision record |
| Q6 | S03 | Keep "found, other source host". The plan file is not changed |
| Q7 | Demo | s05_t00 first, then s04_t00; s02_t00 for tests. Assessment in §11.1 |
| Q8 | Second time range | A new upload is acceptable |
| Q9 | Original proof | Not needed |
| Q10 | May the builder's Claude Code read the handed-over files? | No. It must not open or print the contents of the logs or results. It only runs tests that print counts and ids (§0.1) |
| Q11 | May the builder commit while existing tests fail on their PC? | Yes, but only for the exact 16 tests named in §0.1. Any other failure blocks the commit. A runs the full suite on A's PC before accepting each step |

### 8.2 OPEN questions
None.

## 9. Out of scope
- Any host other than the four; any log type other than EVTX; live collection.
- Evaluation, precision, recall, F1, tuning, or any use of approved answer keys or t02–t10.
- Changing scores, weights, rules or the order table; a score threshold or filter.
- Several users, login, remote access, Docker, hosting.
- Export to PDF or for other programs; the saved result of §3.8 is only for this app.
- A second time range on the same upload (a new upload is needed).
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
- Sizes and times: use §5.1, which was measured later under the final design.

### 10.2 In-memory runs [M]
Gate, stitch, label and score functions on the nine development databases with the whole export range, clocks measured over that range, and the range cut by the window call of §4.2; nothing written. The study-window columns of §4.4 are the committed `out/` files. The top score was the same in both windows on all nine. Clock offsets, uncertainties and statuses were equal to the study files on all nine, with the full export scan.

### 10.3 Second proof [P2]
2026-12-27, same Python and evtx. A normal zip of each trial's logs, then `prepare` and `run` as two separate processes with the calls of §4.2, one trial at a time. Workspaces deleted afterwards; `src/`, `tests/`, `out/`, `ground_truth/` and `data/processed/` unchanged.

| Trial | Study window: hops / paths | CSV files equal to `out/` | Whole range: hops / paths | Rank 1, whole range |
|---|---|---|---|---|
| s02_t00 | 27 / 4 | 20 of 20 | 31 / 5 | 0.583333333333, alone |
| s04_t00 | 25 / 5 | 20 of 20 | 61 / 13 | 0.666666666667, tie of 2 |
| s05_t00 | 44 / 8 | 20 of 20 | 108 / 31 | 0.655916132479, alone |

- The comparison used only files of the pack in §0.1. The reference databases rebuilt from the raw logs gave every study uid unchanged on all three trials.
- Skipping the second clock scan for the whole range (VW-13) gave identical CSV files on s04_t00 under one fixed upload id.
- **Friend setup:** a fresh clone of `interface` with F2–F7 in place, existing full suite: 4,755 passed, 1,699 skipped, 1 expected failure, and the 16 failures of §0.1. The same 16 tests pass on A's PC. None of them is in the fast suite.

**Not proven:** every page, the browser upload (VWT-65), saving and opening a result, and the refusal of a foreign `Host` header (VWT-60).

## 11. Build steps
One session each. Do them in order; stop when a done-check fails. Commit after each step, never push. Run `python -m pytest -m "not slow"` before each commit and the full suite, in the form of §0.1, before the last commit of each step; on the builder's PC, only the 16 tests named in §0.1 may fail. After each step A runs the full suite on A's PC and accepts the step before the next one starts. Only one agent edits `src/` at a time. The files each step needs are in §0.1.

| Step | Build | Done when |
|---|---|---|
| **1 Engine** | `pyproject.toml` (§5.3). `src/viewer/`: `__init__.py`, `params.py`, `approved_files.csv` (F1), `zipcheck.py` (§4.3), `engine.py` (§4.2), `messages.py` (§6), `results.py` with `collect` only (§3.8), `worker.py` | `python -m viewer.worker` runs both phases on a s02_t00 workspace. VWT-01, 02, 04, 05, 06, 10–18, 20–29, 40–46, 50, 51, 62–64 pass; VWT-03 passes for files and logs. Streamlit is not imported |
| **2 Result page** | `results.py`: read, save and open (no Streamlit); `graph.py` (DOT); `app.py` with page 3 only, fed from a finished workspace, with top 5, "Show all", "Save result" and "Open saved result" | VWT-30–34, 36–39, 66–70 and 77 pass (VWT-37 for page 3). Page 3 opened by hand on a finished s02_t00 workspace shows 5 paths for the whole range, and rank 1 has 3 score parts that add up |
| **3 Upload page** | `__main__.py` (launcher), pages 1 and 2, delete button, polling | VWT-19, 60, 61, 71–76 pass; VWT-03 passes for pages 1–3. **VWT-65 (full-size upload in a real browser) passes.** By hand: a s02_t00 zip goes from upload to result in the browser; a zip with an added `SRV01/` folder shows `U-HOST`; after Ctrl-C no `apviewer_*` folder is left |
| **4 Scenario check** | `scenario.py` (no Streamlit), page 4 | VWT-34, 35 pass, VWT-37 also for page 4; VWT-03 passes for page 4. S01 is disabled, S06 shows no attack |
| **5 Demo** | `docs/study/viewer/demo.md`: start command, the order of §11.1, what to click, what to say, how to stop, and what to do if the live run fails. Two saved results, s05_t00 and s04_t00 (whole range), given to A by USB and never committed | Someone who did not build it follows `demo.md` from start to finish, once with the live run and once with only the saved results. Its text has no log content beyond hosts, accounts and the numbers of this spec. A runs `REQUIRE_REAL_DATA=1 python -m pytest` on A's PC and it passes. Then `/stage-review` |

### 11.1 Demo order
**s05_t00 is the best story and a poor live run.** Keep it first, but show it from the saved result.

Why it is a good example: it is the only development trial with two planned moves in a row (ep-01 to ep-02 by SMB, then ep-02 to ep-03 by WinRM), both are found, and its path is alone at rank 1 out of 31.

Why it is poor to run live:
- **It takes 4 to 5 minutes** (§5.1). A shorter time range does not help, because all logs are decoded first.

What the presenter must be ready to explain:
- **The path has 3 hops, but only 2 were planned.** The first, `admin_it` from ep-01 to ep-02 at 07:05:12, is background activity (spec [05_score](05_score.md) §6). It joins the path because it reaches ep-02 before the move to ep-03.
- That hop has no source session (tier D) and is "Not exposed". So the whole path shows weakest tier D and IdentityCoherence 2/3, although both planned hops are tier B or better and exposed.
- 12 paths share rank 2. The first ones in the list are WinRM sessions by `admin_it` on 2026-09-21, three weeks before this attack.

Order:
1. Before the audience arrives, start the app and upload s05_t00, so that the run finishes in the background.
2. Show s05_t00: the finished live run, or **Open saved result** if it is not ready or failed.
3. Then upload s04_t00 live. If the s05_t00 run is still going, press **Delete this upload** first, because only one run is allowed at a time (VW-17). It takes about 20 seconds and shows the limit of the score: the attack hop and a benign admin hop share rank 1.
4. If anything fails, open the saved s04_t00 result.

**Before step 1:** A hands over F1–F5.

## 12. Build log

### Step 1: Engine (2026-12-27)
Built by the builder on branch `interface`, after A approved the spec: `pyproject.toml` (§5.3) and `src/viewer/` with `params.py`, `approved_files.csv`, `zipcheck.py`, `engine.py`, `messages.py`, `results.py` (`collect` only) and `worker.py`. 162 new tests. The study lock is on. No study module was changed.

**Check results on the builder's PC**

| Check | Result |
|---|---|
| `python -m viewer.worker` runs both phases on s02_t00 | Pass, 18 s |
| VWT-01 | Pass: 20 of 20 CSV files equal to `out/` for s02_t00 and s04_t00 |
| VWT-02 | Pass: s02_t00 31 hops, 5 paths, attack path alone at rank 1; s04_t00 61 hops, 13 paths, attack path at rank 1 in a tie of 2 |
| VWT-03, files, log and worker output | Pass |
| VWT-04, 05, 06 | Pass |
| VWT-10–18, 20–29 | Pass |
| VWT-40–46, 50, 51 | Pass |
| VWT-62 | Pass, but the comparison with `data/manifest.csv` is skipped here; it runs on A's PC |
| VWT-63, 64 | Pass |
| Streamlit is not imported | Pass |
| Full suite, 6,640 tests | 4,923 passed, 1,700 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

Not run: a full run on s05_t00.

**Accepted by A (2026-12-28)**, including the five smaller readings below. Full suite on A's PC: 6,638 passed, 0 failed, 1 skipped, 1 xfailed.

**Differences from the spec, accepted by A**
1. **Exit codes.** `F-CLEAN` deletes the folder that holds `status.json`, and `F-REPO` must not write there. The worker therefore reports these two only by exit code: 4 for `F-CLEAN`, 5 for `F-REPO`. The page of step 3 must read them.
2. **Damaged logs.** Some give `W-EMPTY` instead of `U-UNREADABLE`; see the open item below.
3. **Code matching (§6.2).** The label step (R5) can also give gate-output and time-range codes, because it repeats those checks. A full disk reported by SQLite also gives `F-DISK`.
4. **Time range.** `U-RANGE` is also checked at the start of R1, before the clocks are measured again, not only in R2.
5. **`run_summary.json`.** `seconds` ends at R6, because R7 is still running when the file is written.

**Smaller readings of the spec, accepted by A**
1. The clean-up does not touch a workspace that leads into the repository, because it could delete study data there.
2. The size of the zip is checked before the zip is opened.
3. An event uid that is named in an output but missing in the database stops the run (`F-UNEXPECTED`) instead of being left out.
4. `messages.py` already holds the texts of the saved-result codes and `U-BUSY`; their behaviour comes in steps 2 and 3.
5. Built and tested with Python 3.13.0; the proof used 3.13.5.

### Step 2: Result page (2026-12-28)
Built by the builder on branch `interface`: `results.py` (read, save, open), `graph.py` (DOT text) and `app.py` with page 3 only. 95 new tests. The study lock is on. No study module was changed.

**Check results on the builder's PC**

| Check | Result |
|---|---|
| VWT-30 | Pass: s02_t00 5 paths, s04_t00 13 paths, same order as `ranked_paths.csv` |
| VWT-31 | Pass: s04_t00 shows ranks 1, 1, 3; score parts × weights add up to the score for all 18 paths |
| VWT-32 | Pass: every event of every path resolves |
| VWT-33 | Pass |
| VWT-34, page 3 | Pass |
| VWT-36 | Pass: "Showing 5 of 13 paths", 8 more paths share rank 3, 13 rows after the switch; no switch on s02_t00 |
| VWT-37, page 3 | Pass on s02_t00 and s04_t00; no process was started |
| VWT-38 | Pass |
| VWT-39 | Pass |
| VWT-03, page 3 and saved result (due in step 3) | Pass |
| Page 3 on a finished s02_t00 workspace, whole range: 5 paths, 3 score parts that add up | Pass in the automatic page test. The look by hand is done by the builder, not by the coding assistant (§0.1) |
| Full suite, 6,735 tests | 5,018 passed, 1,700 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

Row selection and both switches were also tried in a real browser, with a made-up result. Saving and opening were tested only with AppTest, not in a real browser.

**Differences from the spec and readings, accepted by A (2026-12-29)**
1. **Sidebar.** It has only the page "Result", the lock state and "Close this result". "Delete this upload" comes with step 3.
2. **File name of a saved result.** The time in it is `created_utc` of the result, not the time of the click. The same result always gets the same name.
3. **Opening.** All checks run in memory and `open_<hex>/` is written only after the last one, so a refused file never reaches the disk. A full disk gives `F-DISK`.
4. **Check 3 is stricter.** `S-FILE` is also given when the tables do not fit together, for example a hop or event that is missing, or a score that is not a number.
5. **"Draw all listed paths".** A hop that is in two paths counts once. An edge names every tier its hops have, for example "tier B/D · 3 hops".
6. **Additions to page 3.** A "Used for" column beside each event, a note that event times are as logged on each host, and a total row under the score parts.
7. **Event times have no date**, as in the example of §3.6. An LSASS read or a logon can be from an earlier day than the hop, and the page does not show that. **Changed on 2026-12-29:** the date is now shown.
8. **A fresh result that cannot be read** gives `F-UNEXPECTED`. A missing session folder gives a text without a code, because §6 has none for it.

### Step 2: Display changes (2026-12-29)
A looked at the result page: the content is right. A approved six display changes to §3.6, now in §3.6, §3.7 and §7.6. No score, rank, path order or saved-result column was changed, and results saved before still open. "Delete this upload" stays in step 3.

| # | Change | Test |
|---|---|---|
| 1 | Warnings are one closed line with their number; `W-CLOCK` and `W-NO-HOPS` stay visible | VWT-66 |
| 2 | Order: summary line, host graph, ranked paths, evidence per hop, score parts | VWT-67 |
| 3 | Graph over the full page width, larger, selected path blue, other listed paths grey | VWT-67 |
| 4 | Event times with date, sorted by time within each use | VWT-68 |
| 5 | Plain names for link methods, techniques and protocols, with the code beside them | VWT-69 |
| 6 | A sentence below the table when a path scores 0 | VWT-70 |

**The sentence of change 6 was corrected.** A's text was "… none of the three score parts found evidence." `src/score/identity.py` shows an exception: an LSASS read with an open session, whose order before or after the move the clocks cannot settle, is found and reported (`identity_high` > 0), but its value is 0. The page therefore says "found evidence **that counts**". The rest holds: all weights are above 0, and every locked rule has at least level "low", so a matched rule always gives a NodeScore above 0. If a rule of level "informational" is ever added, a test fails.

**Done-checks of step 2, run again on the builder's PC**

| Check | Result |
|---|---|
| VWT-30–34, 36–39 (VWT-34 and 37 for page 3) | Pass |
| VWT-66–70, on made-up results and on s02_t00 and s04_t00 | Pass |
| VWT-03, page 3 and saved result | Pass |
| Full suite, 6,750 tests | 5,033 passed, 1,700 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

The graph, the switches and the selection were also looked at in a real browser, light and dark, with a made-up result.

**Accepted by A (2026-12-30)**: step 2 with these changes and the four readings below. Full suite on A's PC: 0 failures.

**Readings, accepted by A**
1. The number of warnings is no longer in the summary line, because the line below it shows it.
2. Table rows are higher, so that the longer names wrap and the last columns stay on the screen.
3. In the graph the protocol also has its code beside it, so `smb` and `smb_service` can be told apart.
4. The browser tab is now called "Path viewer" instead of "Attack path viewer" (change 3).

### Step 3: Upload page (2026-12-30)
Built by the builder on branch `interface`: the launcher `__main__.py`, pages 1 and 2 in `app.py`, `jobs.py` (start, watch, stop and delete the worker) and `precheck.py` (texts and rows of pages 1 and 2). 79 new tests. The study lock is on. No study module was changed.

**Check results on the builder's PC**

| Check | Result |
|---|---|
| VWT-19 | Pass |
| VWT-60 | Pass: listens on 127.0.0.1 only; a foreign `Host` gets 403. By hand also: a foreign `Origin` gets 403 |
| VWT-61 | Pass: after a real Ctrl-C nothing is left; after a hard kill the server ends too and the next start deletes the folder; the folder of a running launcher is kept |
| VWT-71–76 | Pass |
| VWT-03, pages 1–3 and `viewer.log` | Pass on s02_t00 |
| VWT-03, output of the launcher | Holds by design: it prints only fixed texts, the port and folder names, and drops the server's output |
| s02_t00 from upload to result in a browser | Pass in headless Edge, by a script that read only counts and codes: 9 logs, 5 paths, reload while decoding, save, open and close a saved result. Pre-check 17 s, run 3 s |
| A zip with an added `SRV01/` folder, in the browser | Pass: `U-HOST` names SRV01 |
| After Ctrl-C no `apviewer_*` folder is left | Pass |
| **VWT-65, s05_t00 in a real browser** | **Pass**, by hand by the builder (reported 2027-01-01); numbers below. Checked before with made-up files: 101 MiB is refused and no worker starts; a zip of 98 MiB arrives, and the server then used at most 275 MB of memory |
| Full suite, 6,829 tests | 5,112 passed, 1,700 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

**The Sysmon warning (A, 2026-12-30).** It sounded as if it covered the whole result. New text: "dc01 has no Sysmon log. LSASS reads on this host cannot be seen, and there may be fewer links from it." Every warning now ends with a full stop.
- True: LSASS reads come only from Sysmon event 10 of the host itself (`stitch/identity.py`, `label/rules.py`).
- A's example said "there **are** fewer links". Only the method `sysmon3_port` needs Sysmon on the source host. `source_4648` does not, and `cmdline_target` can also use Security 4688. So links can be missing, but need not be: "there **may be** fewer links".

**Differences from the spec and readings, accepted by A (2027-01-01)**
1. **Two more files**, `jobs.py` and `precheck.py`, which §11 does not name. They keep the logic out of `app.py`, so it can be tested without Streamlit.
2. **Logs column.** §2.2 has five channels, but VWT-65 counts 20 logs, including "Windows PowerShell". The page therefore has a column "Logs" and a total.
3. **Older uploads.** A new upload deletes older ones without a result. Otherwise a hidden folder could hold the decoded logs until the app stops.
4. **Sidebar.** With an opened saved result, "Close this result" is on page 3; on pages 1 and 2 the button is "Delete this upload".
5. **Launcher.** The Windows job, the report of a port in use and Ctrl-Break as a normal stop are additions.
6. **Time limit.** The page checks the 30 minutes, so it takes effect only while a page is open. Stopping the launcher always ends the worker.

### Step 3: VWT-65 and open item B2 (2027-01-01)
**VWT-65 passed**, done by hand by the builder with s05_t00 in a real browser.

| Point | Result |
|---|---|
| Logs and warnings | 20 logs, 3 `W-LOG-MISSING` |
| Result, whole range | 108 hops, 31 paths; rank 1 is alone, with 3 hops and score 0.655916132479 |
| Reload during the run; save and open | Work |
| `big.zip`, 101 MiB | Refused |
| After Ctrl-C | No `apviewer_*` folder left |
| Time | Pre-check 215 s, run 22 s. The seconds of the browser upload were not noted; A does not need them, because the upload stays on the same computer |
| Highest memory of the server | 227 MB (limit for a report to A: 1 GB) |

**B2 closed: A decided to fix it in the display only.** "Not exposed: no LSASS read on the source host …" was also shown when that host had no Sysmon log, so that a read could not have been seen. The page now says "Not judged: {host} has no Sysmon log, so an LSASS read there could not be seen." (§3.7). Changed: `app.py`, and one small function in `results.py` that looks for the warning. Not changed: `src/score`, `src/stitch`, any score or rank, the saved-result format. The score still counts this case as 0.

| Check | Result |
|---|---|
| VWT-77, made-up results, fresh and opened from a saved file | Pass |
| VWT-77, s02_t00 and s04_t00, whole range | Pass: no hop of a path has this case, so their pages look the same as before |
| Full suite, 6,842 tests | 5,125 passed, 1,700 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

**Accepted by A (2027-01-01)**: step 3, including the six differences above. A's code review is done: no changes needed. Full suite on A's PC: 0 failures.

### Step 4: Scenario check (2027-01-01)
Built by the builder on branch `interface`: `scenario.py` (the comparison, no Streamlit) and page 4 in `app.py`. 38 new tests. The study lock is on. No study module was changed. The only file the comparison reads is `src/answer_key/intended_steps.json`.

**Check results on the builder's PC**

| Check | Result |
|---|---|
| VWT-35, saved `out/` of s02_t00, s04_t00 and s05_t00 | Pass: as in the table of §7.6 |
| VWT-35, the six trials that only A has (s02_t01, s03_t00, s03_t01, s06_t00, s06_t01, s07_t00) | **Skipped here; runs on A's PC** |
| VWT-35, made-up cases: S03 other source host, S06 no attack planned, S07 a planned hop missing, S04 tie | Pass, in `scenario.py` and on the page |
| S01 is listed and disabled; S06 shows no attack hop and no best path | Pass |
| VWT-34, page 4, every scenario | Pass, on made-up results and on s02_t00 and s04_t00 |
| VWT-37, page 4 | Pass: an opened saved result shows the same, and no worker starts |
| VWT-03, page 4 | Pass on s02_t00 and s04_t00 |
| VW-18: no answer key is read | Pass: a test watches every file that is opened |
| Full suite, 6,880 tests | 5,157 passed, 1,706 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel, one pytest process per test file, with the options of §0.1 |

Page 4 was also looked at in a real browser, light and dark, with made-up results.

**Differences from the spec and readings, accepted by A (2027-01-02), subject to code review**
1. **Buttons.** The scenarios are seven buttons, because a Streamlit list cannot disable a single entry (S01).
2. **No scenario is picked at first.** The app does not know which scenario an upload is from. The choice belongs to one result and is gone with the next one.
3. **Sidebar.** With an opened saved result, "Close this result" is also on page 4, not only on page 3. Otherwise "Delete this upload" there would stop another upload that runs in the background.
4. **Two more lines.** Page 4 shows the range line of page 3, and the "Saved result from …" line for an opened result, so that it is clear which result is compared. A saved result is opened on page 3 only.
5. **One planned attack hop** is written in the singular: "contains 1 of 1 planned attack hop".

**What the page cannot tell**
- **A wrong scenario is not noticed.** S02, S04, S05 and S07 all plan the same SMB move by `svc_backup` from ep-01 to ep-02. So s02_t00 compared with S04, S05 or S07 also says "found" for that hop.
- **The plan has no times.** With the whole range, every hop with the same hosts, protocol and account matches, also one from before the trial. All of them are listed with their time.

**Note above the scenario buttons (A, 2027-01-02).** Page 4 now always says both limits (§3.6). It replaces "Pick the scenario of this upload.", which was shown only until a scenario was picked. How hops are matched, the scores, the ranks and the saved-result format are unchanged.
- A's text said "Hops are matched by **hosts**, protocol and account". In `scenario.py` only the **target** host must be equal. A hop from another source host still matches and gives "found, other source host" (S03). The sentence now says "target host", and a fourth sentence explains the source host.
- S06 plans no target host, so there any target matches; the table shows "any host".
- Two tests: the text is there before and after every choice, as plain text above the buttons; and each part of it is true for `scenario.py`.
- **Two unreliable tests repaired.** A first full run had a 17th failure, `test_viewer_jobs.py::test_vwt71_both_phases_and_the_range`. The cause was in the test: its stand-in worker wrote `status.json` in place, so a reader could see it half-written. Another stand-in deleted its folder without trying again. Both now use the functions of the real worker, which replaces the file in one step and repeats a refused delete. Repeated under load: 4 of 24 runs failed before, 0 of 56 after. The viewer's code was not the cause and was not changed for this.
- Full suite, 6,882 tests: 5,159 passed, 1,706 skipped, 1 xfailed, 16 failed: exactly the 16 of §0.1. Run in parallel as before.

### Open items
| # | Item | Fix before |
|---|---|---|
| B1 | **A damaged log with a valid header can give `W-EMPTY` instead of `U-UNREADABLE`.** The run then continues without that log. Seen with made-up files: cut off or garbage before the end of the first 64 KB chunk, or a wrong checksum in the header of that chunk. A complete first chunk of garbage is refused correctly. Cause: the parser returns no record and no error, so `build_mapping` says "no records". While the study lock is on, such a file is refused with `U-LOCK`, because its hash is not on the approved list | **The study lock is ever turned off** (VW-09) |
