"""Runs the real viewer worker in its own process with one test change (spec 09 section 7). Test helper only.

    python viewer_child.py '{"keep_db": "<copy>"}' run --workspace ... --id ...

WHY a process of its own: the worker changes the two allowlists in memory (VW-04), which must never happen in the
pytest process. WHY this file and not options of the worker: the worker then has no test switch.

Options: ``keep_db`` copies the upload's database to that path right before step R7 deletes it (sections 7.1, 7.4);
``break_decode`` adds a line to parse_errors.jsonl after P5, so the study's own check refuses in P6 (VWT-04);
``hang_after`` names a step; when it has run, the marker file ``marker`` is written and the process sleeps (VWT-04).
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from clock_offset.run import db_path
from viewer import engine, worker


def _wrap(step: str, before=None, after=None) -> None:
    original = engine.STEP_FUNCS[step]

    def changed(ctx) -> None:
        if before:
            before(ctx)
        original(ctx)
        if after:
            after(ctx)

    engine.STEP_FUNCS[step] = changed


def main() -> int:
    options = json.loads(sys.argv[1])
    if "keep_db" in options:
        _wrap("R7", before=lambda c: shutil.copyfile(db_path(c.ws, c.upload_id), options["keep_db"]))
    if "break_decode" in options:
        def add_error(c) -> None:
            path = c.ws / "data/processed/jsonl" / c.upload_id / "parse_errors.jsonl"
            path.write_text("{}\n", encoding="utf-8")
        _wrap("P5", after=add_error)
    if "hang_after" in options:
        def hang(_c) -> None:
            Path(options["marker"]).write_text("ready", encoding="utf-8")
            time.sleep(120)
        _wrap(options["hang_after"], after=hang)
    return worker.main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
