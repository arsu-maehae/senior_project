# Build plan

Status marks: `[ ]` todo · `[~]` in progress · `[x]` done. The coordinator (`/next`) updates this file.
Critical path: T1 → T3 → T4 → T6 → **T7** → T9 → T10. T2, T5, T8 run alongside. T6b (clock offset correction) runs alongside T6 and must be done before any trial collected on or after 2026-10-26 is gated and before T7.6 on t01.

Data split (decision 019): **development** = t00 (dry run) for S02–S07 + t01 for all 7 scenarios once ingested (S01 t00 is excluded: target side only — source EP-01 and DC01 files are S02 exports filed under S01) · **test** = t02–t10 for all 7 scenarios (locked answer keys).
Never tune code or weights on the test set.

## T0. Setup — depends on: nothing  (DONE 2026-11-09)
- [x] 0.1 Repo layout (src/, tests/unit, tests/sample, docs/, data/, out/, ground_truth/drafts, ground_truth/approved)
- [x] 0.2 Kit installed; `/agents` shows 6 agents; skills listed
- [x] 0.3 Python venv works; existing parser tests run
- [x] 0.4 Papers in docs/papers/
**Done when:** a first `/next` run produces a plan for T1.

## T1. Standardise the data — depends on: T0  (DONE 2026-11-09; 1.5 stays open for the real trials)
- [x] 1.1 Layout `data/raw/<scenario>/<trial>/<host>/<channel>.evtx`
- [x] 1.2 Mapping CSV for the dry runs (old path → new path)
- [x] 1.3 Resolve: S01 EP-02 exported twice, the `.evt` file in S06, non-log files
- [x] 1.4 Copy script using the mapping (never move originals)
- [ ] 1.5 Same for the ×10 trials as they arrive (`/ingest-trial`) — scripts ready, no trials yet
- [x] 1.6 `data/manifest.csv` (path, hash, size, scenario, trial, host, channel)
- [x] 1.7 `docs/data_inventory.md`: expected vs present hosts/channels per scenario
**Done when:** every gap in the inventory is fixed or explained. (S01 t00 gap explained, decision 001; S06 expectations settled in T5.)

## T2. Collect S01 ×10 — owner: user (manual RDP)
- [ ] 2.1 Checklist for one trial (revert → run → export)
- [ ] 2.2 Ten trials collected → `/ingest-trial`

## T3. Normaliser fixes — depends on: T1 — spec: docs/specs/01_normalise_fixes.md  (DONE 2026-11-10)
- [x] 3.1 trial_id; no hard-coded counts/paths (NF-01, NF-02)
- [x] 3.2 IpPort → source_port (NF-03)
- [x] 3.3 account_name; Sysmon 10 SourceUser (NF-04, NF-05)
- [x] 3.4 No Execution ProcessID fallback for Security/System/WinRM (NF-06)
- [x] 3.5 Views events_display (hex) and events_dedup (NF-07, NF-08)
- [x] 3.6 One DB per trial, relevant events + logoffs, raw pointer (NF-09)
- [x] 3.7 Host names one style (NF-10)
- [x] 3.8 Unit tests with one real example per event type
- [x] 3.9 Import all available trials; counts match manifests
**Done when:** tests pass and counts match.

## T4. Data reality check — depends on: T3  (DONE 2026-11-10)
- [x] 4.1 `/log-check` on the development trial of every scenario
- [x] 4.2 `docs/research/data_reality.md`: per scenario, which linking evidence exists
- [x] 4.3 Decision records for problems that affect linking or identity
**Done when:** the linking design can be based on measured evidence.

## T5. Answer keys — depends on: T1 (alongside T3–T7)
- [x] 5.1 YAML format (steps → event ids, paths, benign paths, expected identity per hop)
- [x] 5.2 Draft helper from the agent process tree (splunkd.exe) + handoff intended steps + target-side events (decision 020; Caldera logs lost)
- [x] 5.3 Development key drafts → user approves → ground_truth/approved/  (S02–S07 t00 approved by the owner, commit 94b19b5; t01 keys follow when t01 is ingested)
- [x] 5.4 (records 021–025, owner approved the keys) Settle S04-A identity, S05 hop 2, S07 accounts, S06 benign paths
- [x] 5.5 Every listed event exists in the logs  (verify ok on the six approved keys, 0 failures)
- [ ] 5.6 Test key drafts → user approves
- [ ] 5.7 Lock test keys: git tag `answer-keys-locked` (before T10). Gate (AK-21): every hop in an approved key is `confirmed` or explicitly excluded by the owner; no `unconfirmed` hop may remain; every hop has `role` (attack | benign | background)
  - Test allowlist (T10 test part): read `docs/lab/test_set.csv`, never a `t02`–`t10` pattern. Decision 078 excludes trials in S02, S03 and S06, and the new S02, S03 and S06 test trials are `t11`+ in x10_v2 (034 amendments, 2026-11-26 and 2026-11-28).

## T6. Gate — depends on: T4 — spec: docs/specs/02_gate.md (create with /stage-spec)
- [x] 6.1 Spec from handoff §7.2 — docs/specs/02_gate.md approved by the owner 2026-11-11 (decisions 037–039)
- [x] 6.2 Implement as specified; trigger list + stats per trial (done 2026-11-12, t00 s02–s07; out/gate/<trial>/)
- [x] 6.3 Tests + stage review (done 2026-11-12: GTT-01..18, GTA-01..04 and GTA-06 pass on t00, GTA-05 skipped; review docs/reviews/02_gate-2026-11-12.md, no blocking items)
- [x] 6.4 *(done for t00 only, 2026-11-12; other trials wait for the decision 032 clock correction)* Trial window clip (decision 026, owner 2026-11-10; window source amended by decision 039, owner 2026-11-11): the pipeline clips each trial DB to that trial's window BEFORE gating and linking, so earlier trials' events and paths are never scored (the 07:05:15 admin_it logon appears in the s05, s06 and s07 DBs; files start 2026-09-17). The window is computed from the agent process tree into `data/trial_windows.csv` by `src/trial_window` (decision 040; S01: operator-recorded start/end); the pipeline never reads `ground_truth/`. On the six t00 trials its start must equal the start of the key's `agent.run_interval`, and every key-hop event must lie inside it (GTA-06, decision 040). Until the decision 032 clock correction exists, only t00 trials are gated. Acceptance test: an event outside the window never reaches the gate or the stitcher (tests in 02_gate.md; repeated for the stitcher in 7.7)
- [ ] 6.5 R5 (RDP) real-data test on the S01 ×10 trials once ingested. Until then R5 is proven on synthetic data only (GTT-05/10/16): the t00 trials contain no port 3389 events and S01 t00 is excluded (decision 019). Review docs/reviews/02_gate-2026-11-12.md
**Done when:** every movement in the development answer keys produces a trigger.

## T6b. Clock offset correction — depends on: T4 (alongside T6) — spec: docs/specs/08_clock_offset.md — decision 032
- [x] 6b.1 *(step 1 = method approved by the owner 2026-11-12, decision 043 accepted for step 1; step 2 open, see 6b.4)* Spec docs/specs/08_clock_offset.md: per-host, per-trial offset vs dc01 = median of 1:1 mutual-nearest endpoint 4624 ↔ dc01 4769 LogonGuid pairs; method decided on development data only (t00, valid t01; s04_t01/s07_t01 as clock-only evidence), never on test trials
- [x] 6b.2 *(done 2026-11-12)* Implement as a separate step: offsets stored per trial next to the DB and reported with every result; original times kept; a host with no usable pairs gets no correction and the trial is flagged; also: 02_gate / trial_window switch to corrected times (spec 08 §4.1; refusal per CO-17); spec 01 amendment so new ingests keep Security 4616 and System 1 (CO-18, no re-ingest of existing trials); read-only clock-change scan of existing trials' decoded exports (CO-19); rerun clock-reading ingest and w32tm parser (CO-12)
- [x] 6b.3 *(done 2026-11-12; review docs/reviews/08_clock_offset-2026-11-12.md: no blocking, SF-1..SF-4 before any t02–t10 trial is gated)* Tests + stage review (includes the decision 032 kill criterion: corrected host pairs within 5 s)
- [ ] 6b.4 Step 2 (after the x10_v2 ingest): confirm MIN_PAIRS, MAX_LOO_SHIFT_S, READING_AGREE_S and the late_gap_s limit on the rerun t01 trials and their start/end w32tm readings (spec 08 CO-11b, CO-12; no rerun trial is synced, t01 and t02–t10 alike, owner 2026-11-12); t02–t10 readings are reported, never used to tune
**Must be done before:** gating any trial collected on or after 2026-10-26 (spec 02_gate §2.2), and T7.6 link accuracy on t01.

## T6c. Lab tooling for the x10_v2 reruns — before the first x10_v2 trial is ingested (before 23 Nov) — decisions 034, 052; plan approved 2026-11-15
- [x] 6c.1 *(done 2026-11-17: decision 052 accepted by the owner with a changed item 6; decision 034 amendment and docs/lab/rerun_plan.md updated; docs/lab/test_set.csv created)* Decision 052 (lab stopping rule) accepted by the owner; amendments to decision 034 and docs/lab/rerun_plan.md; docs/lab/test_set.csv created
- [x] 6c.2 Batch ingest `--source x10_v2` (own report folder out/ingest/x10_v2/, `source` in ingest.json, shadow guard against old copies on the normal paths)
- [x] 6c.3 Ingest keeps each host's `<HOST>_clock.txt` as data/raw/<s>/<t>/<host>/clock.txt + manifest row (channel=clock); a missing file is noted in ingest.json, not a failure (spec 08 §4.2)
- [x] 6c.4 Validator `--source x10_v2` (out/x10_validate_v2/, s01 among the scenarios, v1 output unchanged)
- [x] 6c.5 Attacker review of the archive design (before 6c.6)
- [x] 6c.6 One-time archive of old S04/S07 t01–t10 (not t00) with hash checks, plus `retire-failed` for failed v2 attempts; built and tested on synthetic folders only, NOT run on real data (the owner runs it once)
**Done when:** fast and full suites pass; v1 behaviour is unchanged; no real data was opened or moved. (6c.2-6c.6 done 2026-11-15, full suite 4448 passed; 6c.1 done 2026-11-17 with decision 052 accepted; the owner runs `archive-v1 --execute` once before the first x10_v2 ingest.)

## T7. Cross-host linking — depends on: T6 — CRITICAL — spec: docs/specs/03_stitch.md
- [x] 7.1 *(done 2026-11-13: docs/specs/03_stitch.md approved by the owner; review docs/reviews/03_stitch-spec-2026-11-13.md; decisions 044 (council, after side 15 s) and 045 (tier rule scope) accepted; decision 014 window amended; Q9 open for T8/T9)* Spec; council on the NTLM linking approach and the time window. Input notes the spec must handle: docs/specs/03_stitch_input_notes.md (IN-01 several 4624s per hop, IN-02 file copy under an earlier session; F2, F3 of review 02_gate-2026-11-12)
- [x] 7.2 *(done 2026-11-14: src/stitch/ inputs, scan, sessions, processes, index, check_index; decisions 046 (development allowlist) and 047 (session model, amended by the owner); spec ST-10/§5/STT-11 amended; counts in out/stitch_check/<trial>/t72_index.json; no spec output file yet, the outputs of spec §3 start in 7.3)* Sessions per host (Logon ID); process trees (ProcessGuid)
- [x] 7.3 *(done 2026-11-14: src/stitch/ cmdtext, hops, artefacts, source, confirm, links, check_links; decision 048; counts in out/stitch_check/<trial>/t73_links.json; spec §3 files start in 7.4/7.5)* Cross-host links per protocol (Correction I); Kerberos confirmation
- [x] 7.4 *(done 2026-11-14: src/stitch/ tiers, identity, outputs, `python -m stitch`; decision 049; spec 03 amended by 049 (not_applicable source_host_no_logs, L-ST4, STT-13 note); out/stitch/<trial>/ links.csv, hop_artefacts.csv, hop_identity.csv, run_info.json on the 9 dev trials; hops.csv, paths, stats.json, report.md follow in 7.5)* Every link records method, candidate count, time gap, confidence
- [x] 7.5 *(done 2026-11-14: src/stitch/ linkids, paths, nodes, report; hops.csv, paths.csv, path_edges.csv, path_nodes.csv, stats.json, report.md on the 9 dev trials; decision 050; 2 host_time edges into s05-h2, one merged s05 path, s07 X/Y separate with notes)* Candidate paths from triggers; merge on shared nodes; never drop isolated paths
- [x] 7.6 *(done 2026-11-15: decision 051; src/evaluate/ (`python -m evaluate --trial <id>` / `--development`), outputs out/evaluate/<trial>/ and out/evaluate/development/; DEVELOPMENT numbers, not results: 15/15 key hops matched, key session rank 1 11/11, only candidate 9/11, session_compare logon_uid 11/11, background target_only 4/4, identity 15/15; t01 reported without right/wrong; STA-07 sensitivity in tests; key lock manifest supported for T10, not created)* Link accuracy vs development keys (on t01: after T6b)
- [x] 7.7 *(done 2026-11-17: stage review docs/reviews/03_stitch-2026-11-17.md (attacker + data-checker; data-checker no mismatch); fixed ATK-17 (evaluate --out guard), ATK-23, ATK-24a, ATK-27; owner rulings decision 055 (ST-05 copies in hops.csv, target_only_ok, limitations L-ST5..L-ST9); decision 054: tests write nothing under out/ (root conftest guard), --out for stitch/check/evaluate CLIs; missing tests CO-17, incomplete scan, log clear end to end, hop clock flags, whole-file ST-01 on real outputs; every STT/STA clause mapped to its tests)* Tests + stage review (includes: an event outside the trial's window never reaches the stitcher as an anchor, trigger or path node; exception, decision 039: a source-host session open logged before the window may be looked up for the identity check only)
**Done when:** the attack path is among the candidates in every development trial. **T7 done 2026-11-17:** STA-09 holds on the six keyed development trials (s02-s07 t00: every key attack hop is a seed in exactly one path; s05-p1 by host_time chaining); the three t01 development trials have no approved key yet and are reported without a right/wrong label (STA-06).

## T8. Sigma labelling — depends on: T4 (alongside T7) — spec: docs/specs/04_label.md
- [x] 8.1 *(done 2026-11-17: docs/specs/04_label.md approved by the owner; candidate list committed before measurement (2628082); review docs/reviews/04_label-spec-2026-11-17.md (data-checker + attacker); rule list locked by decision 056: 14 rules (P1 adapted SR-10, P2 SR-42 dropped, P3′ SR-31 filter), own Sigma-subset matcher, own rules low, dump only through identity, context = 1 out of NodeScore; Q13 level asymmetry = first question of the T9 spec; measurement scripts committed in 8.2)* In-scope techniques; 1–3 rules each (rule, source, level); lock the list
- [x] 8.2 *(done 2026-11-17: PyYAML (057); src/label/rules 14 locked rule files + manifest, DRL 1.1 attribution; src/label stage (`python -m label --trial/--development/--out`); out/label/<trial>/ event_labels, node_labels, hop_labels, rules_manifest, stats, report, run_info on the 9 dev trials; counts = spec §10.4/§10.2; readings 058; SR-20 share literal fix 059; measurement scripts in tools/label_measure)* Run rules; join matches to events/nodes
- [x] 8.3 *(done 2026-11-17: src/evaluate `--label-recall`; out/evaluate/<trial>/label_recall.csv, out/evaluate/development/label_recall.md; decision 060; rule coverage of key events, DEVELOPMENT numbers, not results: T1003.001 14/14, T1021.002 5/23, T1570 10/15, T1569.002 8/8, T1021.006 9/9, overall 46/69; t01 counts only)* Labelling recall vs development keys
- [x] 8.4 *(done 2026-11-17: tests LBT-01..10, LBA-01..06; stage review docs/reviews/04_label-stage-2026-11-17.md (data-checker 6/6 OK; attacker ATK-S01 blocking: rule lock pinned in code, decision 061; S03-S06 fixed; L-LB5, L-LB6); fact-check of 056-058 no blocking item; full suite with REQUIRE_REAL_DATA=1 passes)* Tests + stage review

**Done when:** on the 6 keyed development trials every key LSASS dump is labelled T1003.001 (LBA-02) and every key attack hop has a labelled `context` = 0 node (LBA-03); the labelling recall table is written for all 9 development trials (t01 without right/wrong); the stage review has no open blocking item. **T8 done 2026-11-17:** LBA-02 14/14 dumps, LBA-03 holds on every key attack hop, recall written for 9/9 trials, ATK-S01 fixed (061).

## T9. Scoring and identity — depends on: T7, T8 — spec: docs/specs/05_score.md (approved by the owner 2026-11-18)  (DONE 2026-11-18)
- [x] 9.1 *(done 2026-11-18: src/score/order_table.json, templates R1–R5 from ATT&CK/CTI (R2 shortened, T1550.002 in no template, weak step T1078→T1003.001 and R5 stated), tactic-PT with consecutive repeats filtered (TPPR p. 5); decisions 062, 067; research docs/research/score_order_templates.md)* Own tactic-order table (decision record: substitute for TPPR's tree)
- [x] 9.2 *(done 2026-11-18: technique sequence S1 per hop, hop_chain only across real chain edges, Eq. 2/3/5 (ScoreNI dropped, stated), Eq. 6/7 over technique transitions (stated); NodeScore over context-0 count_key units (context=1 out as a reading of Correction G, node_score_ctx1 reported); decisions 062, 063, 069)* Edge order score, LengthScore, NodeScore
- [x] 9.3 *(done 2026-11-18: Correction K value from stitch facts, (b′) system-image exclusion, max over accounts, identity_status, clock low/high per account; closes spec 03 Q9; 15/15 keyed hops = identity_expected; decisions 064, 069)* IdentityCoherence (Correction K)
- [x] 9.4 *(done 2026-11-18: `python -m score`, out/score/<t>/ 8 files on the 9 development trials, competition ranking with ties, variants full/b1/b2 and b0; decisions 065, 067)* Path score + ranking (no θ); ranked list per trial
- [x] 9.5 *(done 2026-11-18: a-priori values λ = 1/ln 2, w = 1/3 each, α = β = 0.5, a = b = 1, ε = 0.01, **frozen at 6338884** with the order-table hash, H1–H5 numbers and readings (066); `evaluate --rank` / `--rank-sweep` development check (068); sweep never moves a value and is not informative on development data)* Weights and λ chosen on the development set only (decision record)
- [x] 9.6 *(done 2026-11-18: tests test_score_* / test_rank_* / test_rank_pins; stage review docs/reviews/05_score-2026-11-18.md (data-checker 7/7 MATCH, fact-checker no blocking, attacker ATK-SC-14..25; fix batch 069); fact-check of 062–069; hand-check docs/reviews/05_score-samples-2026-11-18.md)* Tests + stage review
**Done when:** ranked output on every development trial; identity values match the keys. **T9 done 2026-11-18:** out/score on 9/9 development trials (53 paths, every path ranked per variant); identity 15/15 keyed hops; full suite REQUIRE_REAL_DATA=1: 5718 passed, 1 skipped, 1 xfailed.

## T10. Evaluation — depends on: T9, T5.7 — spec: docs/specs/06_evaluate.md (development part approved by the owner 2026-11-18)
- [ ] 10.1 Baselines B0–B3 + Full *(partly, 2026-11-18: full/b1/b2/b0 in the results tables on development data; the handoff's B1 "linked, no ranking" is replaced by the chance line (065))*
- [x] 10.2 *(done 2026-11-25 on development data: top-1, MRR per key and per trial, score gap, S06 check, H4 recall, chance lines (2026-11-18); node P/R/F1/FNR on top-k per trial / scenario / overall, pooled and per-trial ROC-AUC (076); processing time per stage, trial and scenario with DB size (`run_trial` run_log.md, PT-01/02); test-set values come with 10.4)* Metrics per handoff §14.2 + processing time
- [x] 10.3 *(done 2026-11-25: `python -m run_trial.dryrun` rebuilds the 9 development trials in a scratch repo and reproduces out/ (074, 075; rerun 2026-11-24/25 after the ablation switch: 309 identical, 54 equal after normalising, 0 differ); results tables on development data labelled DEVELOPMENT, incl. 10.2's metrics)* Dry run of the evaluation on the development set
- [ ] 10.4 `/eval-run` on the test set, once
- [ ] 10.5 Weight sensitivity; results tables; fact-checked summary *(development part done 2026-11-25: sweep with per-key MRR and the weight-sensitivity table, development-only and never moving a frozen default (SW-04); fact-checked docs/results/T10-development-summary-2026-11-25.md; the test-set part waits for 10.4)*
- [ ] 10.6 Ablation independent of the key's evidence: run the stitcher with the command-line source-session method disabled (ports and 4648 only) and score it against the same keys, so at least one result does not rest on the evidence the key uses (decision 020, spec 07 limits) *(development part done 2026-11-25: `python -m run_trial.ablation` → out/ablation/no_cmdline/, no-flag control arm passed, no verdict (077); the test-set part waits for 10.4)*
- [x] 10.7 *(done 2026-11-18: per-key MRR primary, labelled-node recall primary with the 071 denominator, contested reading (072), per-key chance line, chance columns in every table, results tables with dev_check; records 071–075; review docs/reviews/06_evaluate-2026-11-18.md)* Before the test run: implement the decision 070 readings in `evaluate --rank` (per-key MRR primary for H2/H3, labelled-node recall primary for H4, contested-trial secondary reading for full/b0/b1/b2, chance line over all and scored candidates in every results table); the development check currently labels the 065 readings as primary

## T11. Output, demo, report — depends on: T10
- [ ] 11.1 HTML/CSV report per trial (ranked paths, identity per hop, evidence)
- [ ] 11.2 Demo script (S04 or S05)
- [ ] 11.3 (If time) web UI · 11.4 (If time) path severity column
- [ ] 11.5 Report chapters from specs, decisions, results; limitations; future work
- [ ] 11.6 `/explain-module` for every stage before the final defense
