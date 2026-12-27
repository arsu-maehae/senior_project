"""Safety checks of an uploaded zip and its unpacking (spec 09_viewer section 4.3, checks 1-8).

Entry names are never used as paths and ``extract`` is never called: files get names made here. The checks run in the
order of the spec and the first problem stops the upload. Limits and the approved list are arguments, so a test can
lower them without a switch in the app.
"""
from __future__ import annotations

import copy
import csv
import hashlib
import math
import re
import stat
import struct
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Iterable, Iterator

from data_layout import layout as L
from evtx_pipeline.trial_import import HOSTS

from . import params
from .messages import Stop

__all__ = ["Limits", "Entry", "Checked", "check_zip", "unpack", "check_lock", "load_approved", "BAD_ZIP",
           "open_entry"]

_CHUNK = 1 << 20
_FOLDER_CHARS = 40
# What the zip and inflate code raises on a damaged or odd file. OSError is not listed: it can be a full disk.
BAD_ZIP = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError,
            ValueError, OverflowError, struct.error)


@dataclass(frozen=True)
class Limits:
    """Byte limits, entry count and disk factor (spec 5.1)."""
    zip_bytes: int = params.MAX_ZIP_MB * params.MB
    file_bytes: int = params.MAX_FILE_MB * params.MB
    total_bytes: int = params.MAX_TOTAL_MB * params.MB
    entries: int = params.MAX_ENTRIES
    disk_factor: int = params.DISK_FACTOR


@dataclass(frozen=True)
class Entry:
    """One accepted EVTX entry and the host its folder names."""
    info: zipfile.ZipInfo
    host: str


@dataclass(frozen=True)
class Checked:
    """Result of checks 1-7: the event logs in zip order and the number of other files, which stay in the zip."""
    entries: tuple[Entry, ...]
    ignored: int


def _name(info: zipfile.ZipInfo) -> str:
    """The name as stored, with ``/``. WHY ``orig_filename``: zipfile cuts ``filename`` at a NUL, which would hide it."""
    return info.orig_filename.replace("\\", "/")


def _unsafe(info: zipfile.ZipInfo) -> bool:
    """Check 3: absolute, drive letter, ``..`` part, NUL, or a symbolic link."""
    name = _name(info)
    return (name.startswith("/") or re.match(r"[A-Za-z]:", name) is not None or ".." in name.split("/")
            or "\0" in name or stat.S_ISLNK(info.external_attr >> 16))


@contextmanager
def _zip_errors() -> Iterator[None]:
    """Turn every error of a damaged zip into ``U-ZIP``."""
    try:
        yield
    except BAD_ZIP as exc:
        raise Stop("U-ZIP") from exc


def open_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> IO[bytes]:
    """Open an entry so that reading can go past its declared size; the caller counts and stops.

    WHY a changed copy: zipfile silently stops at the declared size, so a false one would not be noticed (check 8)."""
    wide = copy.copy(info)
    wide.file_size = 1 << 62
    return zf.open(wide)


def _folder(parts: list[str]) -> str:
    """The entry's last folder for the U-HOST message: at most 40 characters, control characters replaced."""
    named = [p for p in parts if p]
    if not named:
        return "(no folder)"
    return "".join(c if c.isprintable() else "?" for c in named[-1][:_FOLDER_CHARS])


def _host(info: zipfile.ZipInfo) -> str:
    """Check 6: the host of the deepest folder that names one; it must be one of the four."""
    parts = _name(info).split("/")[:-1]
    host = L.host_from_parts(parts)
    if host not in HOSTS:
        raise Stop("U-HOST", {"folder": _folder(parts)})
    return host


def _check_sizes(infos: list[zipfile.ZipInfo], limits: Limits, free_bytes: int) -> None:
    """Check 4 on the declared sizes."""
    if any(i.file_size > limits.file_bytes for i in infos):
        raise Stop("U-FILE-SIZE", {"limit": limits.file_bytes // params.MB})
    total = sum(i.file_size for i in infos)
    if total > limits.total_bytes:
        raise Stop("U-TOTAL-SIZE", {"limit": limits.total_bytes // params.MB})
    if free_bytes < limits.disk_factor * total:
        raise Stop("U-DISK", {"need": math.ceil(limits.disk_factor * total / (1 << 30))})


def check_zip(path: Path, limits: Limits, free_bytes: int) -> Checked:
    """Checks 1-7. Nothing is written; of each entry only the first 8 bytes are read."""
    if path.stat().st_size > limits.zip_bytes:                      # before opening: an over-size file is not parsed
        raise Stop("U-ZIP-SIZE", {"limit": limits.zip_bytes // params.MB})
    with _zip_errors(), zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > limits.entries:
            raise Stop("U-ENTRIES", {"limit": limits.entries})
        if any(i.flag_bits & 0x1 for i in infos):
            raise Stop("U-ENCRYPTED")
        if any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in infos):
            raise Stop("U-ZIP")
        if any(_unsafe(i) for i in infos):
            raise Stop("U-PATH")
        _check_sizes(infos, limits, free_bytes)
        logs, ignored = [], 0
        for info in infos:
            if _name(info).endswith("/"):
                continue                                            # a folder entry is not a file
            with open_entry(zf, info) as fh:
                is_log = fh.read(len(L.EVTX_MAGIC)) == L.EVTX_MAGIC
            if is_log:
                logs.append(info)
            else:
                ignored += 1
    if not logs:
        raise Stop("U-NO-EVTX")
    entries = tuple(Entry(i, _host(i)) for i in logs)
    if not any(e.host == "dc01" for e in entries):
        raise Stop("U-NO-DC")
    return Checked(entries, ignored)


def unpack(path: Path, checked: Checked, staged: Path, limits: Limits) -> list[str]:
    """Check 8, first half: stream each log to ``staged/<host>/<n>.evtx`` while counting; the SHA-256 of each."""
    hashes, total = [], 0
    with _zip_errors(), zipfile.ZipFile(path) as zf:
        for n, entry in enumerate(checked.entries, start=1):
            dest = staged / entry.host / f"{n}.evtx"
            dest.parent.mkdir(parents=True, exist_ok=True)
            digest, size = hashlib.sha256(), 0
            with open_entry(zf, entry.info) as src, open(dest, "xb") as out:
                while chunk := src.read(_CHUNK):
                    size += len(chunk)
                    total += len(chunk)
                    if size > min(entry.info.file_size, limits.file_bytes):
                        raise Stop("U-FILE-SIZE", {"limit": limits.file_bytes // params.MB})
                    if total > limits.total_bytes:
                        raise Stop("U-TOTAL-SIZE", {"limit": limits.total_bytes // params.MB})
                    digest.update(chunk)
                    out.write(chunk)
            hashes.append(digest.hexdigest())
    return hashes


def check_lock(hashes: Iterable[str], approved: frozenset[str] | set[str] | None) -> None:
    """Check 8, second half, the study lock (VW-09): every log must be approved; None = the lock is off."""
    if approved is None:
        return
    unknown = sum(h not in approved for h in hashes)
    if unknown:
        raise Stop("U-LOCK", {"count": unknown})


def load_approved(path: Path = params.APPROVED_FILES) -> frozenset[str]:
    """The SHA-256 values of the approved list (VW-10)."""
    with open(path, newline="", encoding="utf-8") as fh:
        return frozenset(r["sha256"] for r in csv.DictReader(fh))
