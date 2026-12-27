"""Parameters of the viewer (spec 09_viewer section 5.1). No parameter of a study stage is set here."""
from __future__ import annotations

from pathlib import Path

MB = 1 << 20                                   # 1 MB = 2^20 bytes everywhere in the viewer

MAX_ZIP_MB = 100
MAX_FILE_MB = 1024
MAX_TOTAL_MB = 1536
MAX_ENTRIES = 200
DISK_FACTOR = 6
WORKER_TIMEOUT_S = 1800                        # per phase
MAX_SAVED_MB, MAX_SAVED_UNPACKED_MB = 20, 50
TOP_PATHS = 5
SESSION_PREFIX = "apviewer_"

# VW-09: only the owner may turn the lock off, after the final test run, in a new decision record. One commit then
# sets both values; a test fails when the flag is False and docs/decisions/<NNN>-*.md does not exist.
STUDY_LOCK = True
STUDY_LOCK_DECISION = ""
APPROVED_FILES = Path(__file__).resolve().parent / "approved_files.csv"     # VW-10: never add a row
