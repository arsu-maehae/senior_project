# 034 — Full reruns go to `x10_v2`; partial replacements stay `trial_11+`; dev/test split for the reruns

**Date:** 2026-11-11 · **Status:** accepted (owner, 2026-11-11) · **Task:** ×10 ingest and validation · **Relates to:** 019 (split), 029 (replacement rule), 030 (S05 quarantine), 033 (S07)

## Context
Validation (`docs/research/x10_design_validation.md`, decisions 029–033) leaves two kinds of redo:
- **Partial replacements:** S03 (one trial, replacing `s03_t08`) and S06 (two trials, replacing `s06_t09` and `s06_t10`).
- **Full reruns of ten trials:** S04, S07, S05 (rebuilt to the t00 design) and S01 (built for the first time).
Decision 029 numbers replacements from `trial_11`. That is fine for a few replacements, but a full rerun would make `trial_11`–`trial_20` and leave old broken `t01`–`t10` next to them. The old S04 and S07 `t01` are also invalid, so the development trial of those scenarios must be replaced too.

## Decision
1. **Partial replacements** (S03, S06) are numbered `trial_11`, `trial_12` and stay in the scenario folders of `data/incoming/x10/`, ids `s03_t11`, `s06_t11`, `s06_t12`.
2. **Full reruns** (S04, S07, S05, S01) arrive in a new folder `data/incoming/x10_v2/` as fresh `trial_01`–`trial_10` (ids `s04_t01` … `s04_t10`, same mapping as 029). `data/incoming/x10/` is not touched.
3. **The old broken trials are archived, never deleted.** Before the `x10_v2` ingest, the old S04 and S07 trials (and the old S05 trials already in quarantine, decision 030) stay out of the development and test sets, are marked in the validation report, and are kept in `data/incoming/x10/` as they are. Because the new trials reuse the ids `tNN`, the old S04 and S07 copies in `data/raw/`, `data/processed/` and `data/manifest.csv` are moved by a script, with hash checks, to an archive path (`data/raw/archive_x10_v1/`, `data/processed/archive_x10_v1/`, `data/manifest_archive_x10_v1.csv`) before the new trials are ingested, so that the current trials sit on the normal paths. Nothing is moved by this record. The old S05 copies are already under `quarantine/` and do not collide.
4. **Development and test split (decision 019 restated for the reruns).** For S04, S07, S05 and S01 the new `t01` is **development** and the new `t02`–`t10` are **test**. The old `t01` of S04 and S07 is no longer development (invalid). The replacement trials `s03_t11`, `s06_t11` and `s06_t12` are **test**, because the trials they replace (`t08`, `t09`, `t10`) were test; each scenario keeps 9 test trials. Development stays: `t00` for S02–S07 plus `t01` for all seven scenarios (S02, S03 and S06 keep their current `t01`; S01 `t00` stays excluded). Never tune on test.

| Scenario | Development | Test |
|---|---|---|
| S01 | v2 `t01` | v2 `t02`–`t10` |
| S02 | `t00`, `t01` | `t02`–`t10` |
| S03 | `t00`, `t01` | `t02`–`t07`, `t09`, `t10`, `t11` |
| S04 | `t00`, v2 `t01` | v2 `t02`–`t10` |
| S05 | `t00`, v2 `t01` | v2 `t02`–`t10` |
| S06 | `t00`, `t01` | `t02`–`t08`, `t11`, `t12` |
| S07 | `t00`, v2 `t01` | v2 `t02`–`t10` |

## Consequences
- The batch ingest and the validator read `data/incoming/x10`; they need an `x10_v2` source, a separate output folder (`out/ingest/x10_v2/`, `out/x10_validate_v2/`) and an archive step. This is implementation work for the implementer and is listed in `docs/lab/rerun_plan.md`. The validator needs an S01 design table (a decision record first).
- Replacement trials and v2 trials are validated with the same criteria (029, 031).
- The rule "run 1 trial, ingest, validate, proceed only if it passes" applies to every v2 scenario; the first accepted trial is `t01`.
- If a v2 trial fails, it is replaced by a new trial in `x10_v2` numbered `trial_11` onwards, as in 029.

## Amended by decision 052 (2026-11-15)
- **Archive scope (item 3):** the archive moves the old S04 and S07 trials `t01`–`t10` only. `t00` of S04 and S07 stays on the normal paths (development, table above). Besides `data/raw/`, `data/processed/` and `data/manifest.csv`, the script also moves the per-trial files that share the id and would be overwritten or deleted by the new ingest: `data/processed/jsonl/<id>/`, `data/processed/<id>.clock_{offsets,changes}.csv`, `out/normalise/<id>/`, `out/clock_offset/<id>/`. `out/ingest/x10/` and `out/x10_validate/` do not collide and stay. Old manifest rows are recognised by `source_path` starting `x10/`.
- **Failed v2 trials (Consequences):** "If a v2 trial fails, it is replaced by a new trial in `x10_v2` numbered `trial_11` onwards" is replaced (decision 052 item 6, accepted by the owner 2026-11-17): **any** failed v2 trial is moved to `data/incoming/x10_v2_failed/<scenario>/attempt_N/`, its ingested copies are retired by the `retire-failed` tool, and its number is reused (never `trial_11+`; a failed first trial never takes `trial_01`). A failed 1-trial gate (`trial_01`) stops the scenario until the design is fixed. A later failed trial is retired and its number is run again; the lab stops and asks the owner only if two trials of the same scenario fail in a row.
- **Split (item 4):** `t01` stays development. The test set is every v2 trial that passed the operational checks by the cutoff, recorded in `docs/lab/test_set.csv`, with a minimum of `t02`–`t05` (4 test trials) per scenario, not a fixed 9. In the table above read "v2 `t02`–`t10`" as "v2 `t02` … `t(N)`, N = accepted by the cutoff". Replacement trials of S03 and S06 are unchanged.

## Amended by decision 078 (owner, 2026-11-26): S06 test trials come from x10_v2 as t11+
- Item 1: the partial replacements `s06_t11`, `s06_t12` in `data/incoming/x10/` are cancelled and are never run
  there. `s03_t11` stays as planned.
- New S06 trials arrive in `data/incoming/x10_v2/S06/trial_11`, `trial_12`, … (ids `s06_t11` onwards; at most
  `trial_20`). They are numbered from 11 so that they never collide with the old S06 ids `t01`–`t10`. No archive step
  is needed, and the old S06 copies stay on the normal paths.
- Split for S06: development `t00`, `t01` (unchanged; old `t01` is kept with the limitation in 078). Test: the
  accepted v2 trials `t11` … `t(10+N)`. The old `t02`–`t10` are not test (078: t02–t08 fail the tail rule; t09 and
  t10 failed the validator). Table row S06 reads: development `t00`, `t01` · test v2 `t11` … `t(10+N)`.
- Item 3 (archive) does not apply to S06.

## Amended by decision 078 (owner, 2026-11-28): S02 and S03 test trials also come from x10_v2 as t11+
- Item 1: the partial replacement `s03_t11` in `data/incoming/x10/S03/trial_11` is cancelled and is never run there
  (the line "`s03_t11` stays as planned" above is superseded). No partial replacement in `data/incoming/x10/` remains.
- New S02 and S03 trials arrive in `data/incoming/x10_v2/S02/trial_11` … and `data/incoming/x10_v2/S03/trial_11` …
  (ids `s02_t11`, `s03_t11` onwards; at most `trial_20`), exactly as for S06: numbered from 11 so they never collide
  with the old ids `t01`–`t10`, all test, no archive step, and the old copies stay on the normal paths.
- Planned numbers (owner, from trial counts only): S02 `t11`–`t12` (2 trials), S03 `t11`–`t14` (4 trials), so each
  reaches 9 test trials with its old accepted ones (decision 052 amendment of the same date: target 10 trials per
  scenario including the development `t01`).
- Split: development unchanged (`t00`, `t01`). Table rows read:
  S02 development `t00`, `t01` · test `t02`–`t04`, `t07`–`t10` (078), v2 `t11` … `t(10+N)`;
  S03 development `t00`, `t01` · test `t02`, `t05`–`t07`, `t09` (078; `t08` failed the validator), v2 `t11` … `t(10+N)`.
- Item 3 (archive) does not apply to S02 or S03.

## Kill criteria
If the archive move cannot be verified by hash, it is not done and the v2 trials get a separate path (as in decision 030) instead.

## Committee answer
**EN:** The full reruns go into their own folder as fresh trials 1–10, the old broken trials are kept but not used, and the first new trial of each scenario is development while trials 2–10 are test.
**TH:** การรันซ้ำทั้งชุดแยกเก็บในโฟลเดอร์ใหม่เป็นรอบที่ 1–10 รอบเดิมที่เสียยังเก็บไว้แต่ไม่ใช้ รอบที่ 1 ของแต่ละสถานการณ์เป็นชุดพัฒนา และรอบที่ 2–10 เป็นชุดทดสอบ
