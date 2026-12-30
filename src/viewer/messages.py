"""Codes, messages and the text matching of spec 09_viewer section 6.

WHY codes: the page never shows an exception text, a stage message or a path (VW-14). A stage's own text is compared
here with the patterns of section 6.2, turned into a code, and dropped.
"""
from __future__ import annotations

import errno
import re
import sqlite3
from typing import Any, Mapping

from clock_offset.run import ClockOffsetError
from evtx_pipeline.trial_import import TrialImportError

__all__ = ["Stop", "STEPS", "PREPARE", "RUN", "MESSAGES", "LOST", "CHANNEL_NAMES", "message", "state_of", "match",
           "match_exception", "METHOD_NAMES", "TECHNIQUE_NAMES", "PROTOCOL_NAMES", "ZERO_SCORE", "method_name",
           "technique_name", "protocol_name", "EXIT_OK", "EXIT_FAILED", "EXIT_REFUSED", "EXIT_CLEAN", "EXIT_REPO"]

# Exit codes of the worker (2 is argparse's usage error). F-CLEAN deletes the folder that holds status.json and
# F-REPO must not write into the workspace, so for these two the exit code is the only sign.
EXIT_OK, EXIT_FAILED, EXIT_REFUSED, EXIT_CLEAN, EXIT_REPO = 0, 1, 3, 4, 5

# Section 4.2: step id -> the name shown in the step list and in the messages.
STEPS: dict[str, str] = {
    "P1": "Check the zip", "P2": "Unpack", "P3": "Identify logs", "P4": "Copy", "P5": "Decode", "P6": "Import",
    "P7": "Clocks", "P8": "Summary", "R1": "Clocks", "R2": "Time range", "R3": "Gate", "R4": "Stitch", "R5": "Label",
    "R6": "Score", "R7": "Evidence and clean-up",
}
PREPARE = tuple(s for s in STEPS if s.startswith("P"))
RUN = tuple(s for s in STEPS if s.startswith("R"))


class Stop(Exception):
    """A refusal or failure with its code of section 6 and only the values its message names."""

    def __init__(self, code: str, args: Mapping[str, Any] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.args_ = dict(args or {})


# ---------------------------------------------------------------- messages

# Section 2.2: short channel name -> shown name and what is lost without the log.
CHANNEL_NAMES = {"security": "Security", "sysmon": "Sysmon", "system": "System", "winrm": "WinRM",
                 "powershell": "PowerShell"}
LOST = {
    "security": "On an endpoint: no hop **into** that host can be found. On dc01: no clock correction for any host.",
    "sysmon": "LSASS reads on this host cannot be seen, and there may be fewer links from it.",
    "system": "Service-install evidence is weaker (Security 4697 may still show it).",
    "winrm": "Less evidence for WinRM hops.",
    "powershell": "Less evidence for PowerShell activity.",
}

_INTERNAL = ('Step "{step}" stopped because an internal check failed. Your logs were deleted. Upload the zip again; if '
             "it happens again, report this code.")

MESSAGES: dict[str, str] = {
    # 6.1 upload
    "U-BUSY": "Another upload is still being processed. Wait for it, or delete it first.",
    "U-ZIP": "This file is not a zip that can be read. Make a normal .zip and try again.",
    "U-ZIP-SIZE": "The zip is larger than {limit} MB.",
    "U-ENTRIES": "The zip holds more than {limit} files. Include only the event logs.",
    "U-ENCRYPTED": "The zip is password-protected. Make one without a password.",
    "U-PATH": "The zip holds an unsafe file path. Nothing was unpacked.",
    "U-FILE-SIZE": "One file in the zip is larger than {limit} MB when unpacked.",
    "U-TOTAL-SIZE": "The files in the zip are larger than {limit} MB together when unpacked.",
    "U-DISK": "Not enough free disk space. About {need} GB is needed.",
    "U-NO-EVTX": "The zip holds no Windows event log (.evtx).",
    "U-HOST": '"{folder}" is not one of the four lab hosts. This version accepts only dc01, ep-01, ep-02 and ep-03. '
              "Put each log in a folder named after its host.",
    "U-NO-DC": "No usable log from dc01. It is required, because all clocks are compared with dc01.",
    "U-LOCK": "{count} file(s) are not on the approved list. While the study is running, only approved development "
              "logs can be opened. No event was read.",
    "U-DUPLICATE": "The zip holds the same log twice for one host. Keep one file per log and host.",
    "U-UNREADABLE": "A log from {host} is damaged and cannot be read. Export it again.",
    "U-HOST-MISMATCH": "A log in the folder {host} was recorded on another computer. Move it to the right folder.",
    "U-RANGE": "The chosen time range is empty or outside the logs.",
    # 6.1 open saved result
    "S-FILE": "This is not a saved result of this app, or it is damaged. To open logs, use the Upload page.",
    "S-VERSION": "This result was saved by another version of the app and cannot be opened.",
    "S-LOCK": "This result was made from logs that are not on the approved list. It cannot be opened while the study "
              "is running.",
    # 6.2 pipeline
    "P-DECODE": "At least one log holds records that cannot be decoded. Export the logs again and upload a new zip.",
    "P-NOTIME": "At least one event has no time, so the logs cannot be put in order. Export the logs again.",
    "P-CLOCK-LATE": "The range starts on or after 26 October 2026, and the clock of at least one host could not be "
                    "corrected. Clocks were up to 27 seconds apart in that period, so the order of events would not "
                    "be reliable. Choose a longer range, or add the missing Security logs.",
    "F-TIMEOUT": "This step took longer than 30 minutes and was stopped. Try a smaller zip.",
    "F-REPO": "The working folder is inside the project folder. Set the system temp folder to a place outside it.",
    "F-CLEAN": "Temporary log files could not be deleted, so the result was thrown away. Close programs that may use "
               "the folder and try again.",
    "F-DISK": "The disk is full. Free some space and try again.",
    # 6.3 warnings
    "W-HOST-MISSING": "No logs from {host}. Moves into this host cannot be seen.",
    "W-LOG-MISSING": "{host} has no {channel} log. {lost}",
    "W-IGNORED": "{count} file(s) were ignored because they are not logs this tool uses.",
    "W-EMPTY": "One log from {host} holds no readable event and was ignored.",
    "W-CLOCK": "The clock of {host} is not corrected. The order of events between hosts may be wrong.",
    "W-CLOCK-WIDE": "The clock of {host} is corrected, but less exactly than usual.",
    "W-NO-HOPS": "No remote logon was found in this range.",
}
_INTERNAL_CODES = frozenset({
    "P-HOST", "P-IMPORT", "P-COPY", "P-CLOCK", "P-WINDOW", "P-ID", "P-DB", "P-GATE-OUT", "P-STITCH", "P-STITCH-OUT",
    "P-RULES", "P-SCORE", "F-UNEXPECTED"})


def message(code: str, args: Mapping[str, Any], step: str = "") -> str:
    """The text of a code with its values, ending in the code in brackets."""
    values = dict(args)
    if code == "W-LOG-MISSING":
        values.update(channel=CHANNEL_NAMES[args["channel"]], lost=LOST[args["channel"]].replace("**", ""))
    if code in _INTERNAL_CODES:
        text = _INTERNAL.format(step=STEPS.get(step, step))
    else:
        text = MESSAGES[code].format(**values)
    return f"{text} [{code}]"


def state_of(code: str) -> str:
    """``refused`` for an upload or stage refusal, ``failed`` for an ``F-`` code (section 3.2)."""
    return "failed" if code.startswith("F-") else "refused"


# ---------------------------------------------------------------- plain names (section 3.7); the code stays beside them

METHOD_NAMES = {
    "sysmon3_port": "Network connection on the source host has the same port as the logon",
    "source_4648": "Logon with explicit credentials on the source host names the target",
    "cmdline_target": "Command on the source host names the target",
    "target_only": "No source session found",
}
PROTOCOL_NAMES = {"smb": "SMB", "smb_service": "SMB", "winrm": "WinRM", "rdp": "RDP", "none": "Not known"}
# The names on attack.mitre.org (read 2026-12-29) of every technique in the rule files of the label stage.
TECHNIQUE_NAMES = {
    "T1003.001": "LSASS Memory", "T1021.001": "Remote Desktop Protocol", "T1021.002": "SMB/Windows Admin Shares",
    "T1021.006": "Windows Remote Management", "T1059.001": "PowerShell", "T1078": "Valid Accounts",
    "T1550.002": "Pass the Hash", "T1569.002": "Service Execution", "T1570": "Lateral Tool Transfer",
}
# WHY "that counts": an LSASS read whose order the clocks cannot settle is found and reported, but its value is 0.
ZERO_SCORE = ("A score of 0 means that none of the three score parts found evidence that counts. The path is still "
              "listed.")


def _named(names: Mapping[str, str], code: str) -> str:
    return f"{names[code]} ({code})" if code in names else code


def method_name(code: str) -> str:
    """A link method as "<plain name> (<code>)"; an unknown code stays as it is."""
    return _named(METHOD_NAMES, code)


def protocol_name(code: str) -> str:
    """A protocol as "<plain name> (<code>)"."""
    return _named(PROTOCOL_NAMES, code)


def technique_name(code: str) -> str:
    """A technique as "<ID> <official name>"."""
    return f"{code} {TECHNIQUE_NAMES[code]}" if code in TECHNIQUE_NAMES else code


# ---------------------------------------------------------------- text -> code (section 6.2, in table order)

_LATER = ("R3", "R4", "R5")                    # label repeats the stitcher's and the gate's input checks

_PATTERNS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("P-DECODE", ("P6",), (r"manifest lists failures", r"parse_errors\.jsonl is missing or not empty", r"has status")),
    ("P-NOTIME", ("P6",), (r"NULL timestamp_utc",)),
    ("P-HOST", ("P6",), (r"not in HOSTS",)),
    ("P-IMPORT", ("P6",), (
        r"does not match --scenario/--trial", r"does not end in", r"run_mode is", r"no selected_inputs", r"lines_read",
        r"events accounted", r"columns missing from the schema", r"journal_mode", r"validation failed",
        r"refusing to overwrite existing database", r"database appeared during import")),
    ("P-COPY", ("P4",), (r"manifest starts with a BOM", r"manifest exists but is empty", r"does not end in a newline")),
    ("P-CLOCK-LATE", ("R2", *_LATER), (r"window starts on or after \S+ and host\(s\) with events are not corrected",)),
    ("P-CLOCK", ("P7", "R1"), (r"trial DB not found", r"DB changed while read")),
    ("P-CLOCK", ("P7", "R1", *_LATER), (r"has no valid event_utc",)),
    ("P-CLOCK", ("R2", *_LATER), (
        r"clock offsets file missing", r"clock changes file missing", r"clock (offsets|changes) file is for trial",
        r"(^|: )offsets (clock_changes_sha256|db_sha256) ", r"(^|: )window (offsets|clock_changes)_sha256 ",
        r"clock-change scan incomplete", r"malformed clock offsets file", r"offsets header", r"offsets rows must",
        r"clock_changes header", r"clock_changes rows name", r"unknown offset_status", r"duplicate host row",
        r"unknown clock change classification", r"boolean where an integer was expected", r"not a boolean cell",
        r"invalid literal for int", r"cannot read the clock files")),
    ("P-WINDOW", _LATER, (
        r"trial window file not found", r"no row for", r"\d+ rows for", r"empty start_utc or end_utc",
        r"unparseable window edge", r"is not before end", r"time_basis", r"gate window row differs",
        r"window\.row is not an object")),
    ("P-ID", (*_LATER, "R6"), (
        r"invalid trial id", r"quarantined trial", r"is not a development trial", r"excluded from the data split",
        r"clock-only trial")),
    ("P-DB", _LATER, (
        r"trial DB not found", r"trial DB changed while open", r"DB SHA-256", r"db_sha256", r"lacks required column",
        r"cannot read events_dedup")),
    ("P-GATE-OUT", ("R4", "R5"), (
        r"gate output\(s\) missing", r"cannot read gate (stats|file)", r"gate stats .*is not a JSON object",
        r"gate stats\.json lacks", r"gate stats\.json clock\.", r"gate flag value", r"gate row", r"gate unmatched row",
        r"gate logon uid", r"supporting row", r"supporting .* rows", r"uid .* is not an in-window")),
    ("P-STITCH", ("R4",), (r"STA-01 broken", r"has no links entry", r"--disable-method")),
    ("P-STITCH-OUT", ("R5",), (
        r"stitch output\(s\) missing", r"stitch run_info\.json", r"stitch .* SHA-256",
        r"data row \d+ has a field count", r"cannot read", r"disabled_methods", r"run_info\.json is not a JSON object")),
    ("P-RULES", ("R5",), (r"logsource", r"\btags\b", r"\brule file", r"\brule\b", r"refused: (rules )?manifest ")),
    ("P-SCORE", ("R6",), (r".",)),
)
_COMPILED = tuple((code, frozenset(steps), re.compile("|".join(f"(?:{p})" for p in pats)))
                  for code, steps, pats in _PATTERNS)


def match(step: str, text: str) -> str:
    """The code of a stage's refusal text at ``step``; ``F-UNEXPECTED`` when nothing matches."""
    return next((code for code, steps, rx in _COMPILED if step in steps and rx.search(text)), "F-UNEXPECTED")


def _disk_full(exc: BaseException | None) -> bool:
    """True when the exception or one of its causes is a full disk (also as SQLite reports it)."""
    while exc is not None:
        if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
            return True
        if isinstance(exc, sqlite3.Error) and getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return True
        exc = exc.__cause__ or exc.__context__
    return False


# Section 6.2, "Raised by": the exceptions the viewer's direct calls let through. The four stages turn their own
# errors into exit code 2, so an exception out of them is a bug.
_RAISED: dict[str, tuple[type[BaseException], ...]] = {
    "P4": (ValueError,), "P6": (TrialImportError, ValueError, FileExistsError),
    "P7": (ClockOffsetError,), "R1": (ClockOffsetError,), "R2": (ValueError,),
}


def match_exception(step: str, exc: BaseException) -> str:
    """The code of an exception raised inside a step."""
    if _disk_full(exc):
        return "F-DISK"
    if isinstance(exc, _RAISED.get(step, ())):
        return match(step, str(exc))
    return "F-UNEXPECTED"
