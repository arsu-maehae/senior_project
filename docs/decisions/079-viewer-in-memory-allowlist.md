# 079 — The viewer may run the stitcher and scorer on one uploaded id, in memory only

**Date:** 2026-12-27 · **Status:** accepted (owner, 2026-12-27) · **Task:** viewer (spec [09_viewer](../specs/09_viewer.md)) · **Amends:** 046, for the viewer's worker process only · **Relates to:** 019 (split), 043 (`DEVELOPMENT_TRIALS`), 046

## Context
Decision 046 makes `src/stitch` refuse every trial id outside `clock_offset.params.DEVELOPMENT_TRIALS`, and says that lifting this needs the owner. `src/score` uses the same kind of list. The viewer gives each upload a random id, `up_<hex>`, so both stages refuse it. In a proof run on s02_t00 (2026-12-27) the unchanged stitcher answered "is not a development trial".

## Options considered
| Option | Pros | Cons | Evidence |
|---|---|---|---|
| A. Set the two lists in memory, in the viewer's worker process, to the one upload id | No study file changes. Every other process keeps the full refusal | The viewer needs its own guard against test data | Proof: 20 of 20 result files equal to `out/` after mapping the ids (spec 09 §10) |
| B. Add an `up_*` rule to the study code | No patching | Changes a frozen stage; the rule would hold for every process | 046 |
| C. Copy the stages into the viewer | No patching | Two versions of the logic that can drift apart | spec 09 VW-01 |

## Decision
Option A. The viewer's worker process, and no other, sets `stitch.inputs.ALLOWED_TRIALS` and `score.inputs.ALLOWED_TRIALS` to `(upload_id,)`, where `upload_id` is that upload's own `up_<hex>`. It does so only after it has checked that the workspace is outside the repository. Nothing is written to a study file, and the change ends with the process. For every other process, and for every `s0N_tNN` id, decision 046 stands as written.

Test data stays out by a second guard, the **study lock**. The viewer opens an EVTX file only if its SHA-256 is one of the 126 files of the nine development trials. Only the owner may turn the lock off, after the final test run, in a new decision record. This record does not do that.

## Consequences
- An upload runs through the same stitch, label and score code as the study.
- The guard for uploads is the file hash, not the trial id. A renamed test file is still refused.
- The lock is a rule in the code, not a protection against someone who edits the code.

## Kill criteria
Withdraw this record if a viewer test shows that the lists change in another process (VWT-64), or that a file outside the approved list reaches a parser (VWT-24).

## Committee answer
**EN:** The demo app runs the same code as the study. Only its own temporary process may accept one uploaded id, and it opens only log files on the approved development list. The test trials stayed closed.
**TH:** แอปสาธิตใช้โค้ดชุดเดียวกับงานวิจัย มีเพียงโปรเซสชั่วคราวของแอปเท่านั้นที่ยอมรับรหัสของไฟล์ที่อัปโหลดครั้งนั้น และเปิดเฉพาะไฟล์ log ที่อยู่ในรายการชุดพัฒนาที่อนุมัติแล้ว ข้อมูลชุดทดสอบจึงยังไม่ถูกเปิด
