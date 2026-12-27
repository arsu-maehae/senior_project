"""Helpers for the viewer tests (spec 09_viewer section 7). Test helper only.

No helper prints log content (spec 09 section 0.1): failures name counts, codes, file names, column names and ids.
Zips and workspaces are made in pytest temp folders and deleted by the caller in teardown.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Iterable, Mapping, Sequence

REPO = Path(__file__).resolve().parents[2]
CHILD = Path(__file__).resolve().parent / "viewer_child.py"
MAGIC = b"ElfFile\x00"
STAGES = ("gate", "stitch", "label", "score")


def fake_evtx(body: bytes = b"") -> bytes:
    """Bytes that start like an EVTX file and hold no event."""
    return MAGIC + body.ljust(200, b"\0")


def write_zip(path: Path, entries: Iterable[tuple[str, bytes]]) -> Path:
    """A normal deflate zip of made-up entries."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


def zip_trial(raw: Path, dest: Path, *, hosts: Sequence[str] | None = None, top: str = "upload") -> Path:
    """Zip a trial's raw logs as ``<top>/<host>/<file>``; ``hosts`` keeps only those hosts."""
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
        for p in sorted(raw.rglob("*.evtx")):
            rel = p.relative_to(raw)
            if hosts is None or rel.parts[0] in hosts:
                z.write(p, f"{top}/{rel.as_posix()}")
    return dest


def child_env() -> dict[str, str]:
    """The environment of a worker process started by a test."""
    return {**os.environ, "PYTHONIOENCODING": "utf-8"}


def run_worker(args: Sequence[str], *, child: Mapping[str, str] | None = None,
               timeout: float = 600) -> subprocess.CompletedProcess:
    """Run ``python -m viewer.worker`` or, with ``child`` options, the same worker through ``viewer_child.py``."""
    head = [sys.executable, "-m", "viewer.worker"] if child is None else [
        sys.executable, str(CHILD), json.dumps(dict(child))]
    return subprocess.run([*head, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=child_env(), cwd=str(REPO), timeout=timeout, stdin=subprocess.DEVNULL)


def read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def remove(path: Path) -> None:
    """Teardown: delete a folder with log content (Windows may hold a file for a moment)."""
    from run_trial.dryrun import delete_tree
    delete_tree(Path(path))


def repo_listing() -> dict[str, tuple[int, int]]:
    """VWT-06: size and mtime of every file in the listed places, without ``__pycache__``. Nothing is opened."""
    files: list[Path] = []
    for top in ("src", "tests", "docs", "out", "ground_truth", "data/processed"):
        for folder, dirs, names in os.walk(REPO / top):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            files += [Path(folder) / n for n in names]
    files += list((REPO / "data").glob("*.csv"))
    return {f.relative_to(REPO).as_posix(): (f.stat().st_size, f.stat().st_mtime_ns) for f in files}


def git_status() -> str:
    return subprocess.run(["git", "status", "--porcelain", "-uall"], cwd=REPO, capture_output=True, text=True,
                          check=True).stdout


def split_cell(text: str) -> tuple[str, ...]:
    """Section 7.1 item 5: a cell split at ``;`` and ``|``, parts sorted."""
    return tuple(sorted(re.split(r"[;|]", text)))


def copy_file(src: Path, dest: Path) -> None:
    shutil.copyfile(src, dest)
