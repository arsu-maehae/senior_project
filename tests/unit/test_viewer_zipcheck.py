"""Zip checks of the viewer (spec 09_viewer section 4.3): VWT-10..18, VWT-20..27, W-IGNORED and W-EMPTY.

Every zip is made up in ``tmp_path``. Limits and the approved list are arguments, so no test makes a large file and no
test needs a switch for the study lock.
"""
from __future__ import annotations

import hashlib
import struct
import zipfile
from pathlib import Path

import pytest

import viewer_fixtures as vf
from data_layout import layout as L
from viewer import engine, zipcheck
from viewer.messages import Stop

HEX = "0123456789ab"
MB = 1 << 20
PLENTY = 1 << 50


def limits(**kw) -> zipcheck.Limits:
    base = dict(zip_bytes=MB, file_bytes=MB, total_bytes=4 * MB, entries=50, disk_factor=6)
    return zipcheck.Limits(**{**base, **kw})


def check(path: Path, lim: zipcheck.Limits | None = None, free: int = PLENTY) -> zipcheck.Checked:
    return zipcheck.check_zip(path, lim or limits(), free)


def refused(code: str, fn, *args, **kw) -> Stop:
    with pytest.raises(Stop) as e:
        fn(*args, **kw)
    assert e.value.code == code
    return e.value


def good(extra=()) -> list[tuple[str, bytes]]:
    return [("S02_t00/dc01/Security.evtx", vf.fake_evtx(b"dc")), ("S02_t00/ep-01/a.evtx", vf.fake_evtx(b"e1")), *extra]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- checks 1-5

def test_a_good_zip_passes_with_the_host_of_each_log(tmp_path):
    c = check(vf.write_zip(tmp_path / "a.zip", good()))
    assert [e.host for e in c.entries] == ["dc01", "ep-01"] and c.ignored == 0


@pytest.mark.parametrize("folder,host", [("DC-01", "dc01"), ("ENDPOINT-02", "ep-02"), ("ep02", "ep-02")])
def test_host_spellings(tmp_path, folder, host):
    c = check(vf.write_zip(tmp_path / "a.zip", good([(f"{folder}/x.evtx", vf.fake_evtx())])))
    assert c.entries[-1].host == host


def test_vwt10_not_a_zip(tmp_path):
    p = tmp_path / "a.zip"
    p.write_bytes(b"not a zip at all")
    refused("U-ZIP", check, p)


def test_vwt10_other_compression_and_damaged_data(tmp_path):
    p = tmp_path / "lzma.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_LZMA) as z:
        z.writestr("dc01/a.evtx", vf.fake_evtx())
    refused("U-ZIP", check, p)
    q = tmp_path / "bad.zip"
    with zipfile.ZipFile(q, "w", zipfile.ZIP_STORED) as z:
        z.writestr("dc01/a.evtx", vf.fake_evtx(b"x" * 9000 + b"payload-here"))
    q.write_bytes(q.read_bytes().replace(b"payload-here", b"payload-hexx", 1))       # wrong CRC
    refused("U-ZIP", zipcheck.unpack, q, check(q), tmp_path / "staged", limits())


def test_vwt11_zip_too_large(tmp_path):
    e = refused("U-ZIP-SIZE", check, vf.write_zip(tmp_path / "a.zip", good()), limits(zip_bytes=50))
    assert e.args_ == {"limit": 0}


def test_vwt12_too_many_entries(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good([(f"n{i}.txt", b"x") for i in range(5)]))
    assert refused("U-ENTRIES", check, p, limits(entries=6)).args_ == {"limit": 6}


def _patch_headers(path: Path, name: bytes, *, flag: int | None = None, size: int | None = None) -> None:
    """Change flag bits or the declared size of one entry in its local and central header."""
    data = bytearray(path.read_bytes())
    for magic, flag_at, size_at, name_at in ((b"PK\x03\x04", 6, 22, 30), (b"PK\x01\x02", 8, 24, 46)):
        i = data.find(magic)
        while i >= 0:
            if data[i + name_at:i + name_at + len(name)] == name:
                if flag is not None:
                    struct.pack_into("<H", data, i + flag_at, flag)
                if size is not None:
                    struct.pack_into("<I", data, i + size_at, size)
            i = data.find(magic, i + 4)
    path.write_bytes(bytes(data))


def test_vwt13_encrypted(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good())
    _patch_headers(p, b"S02_t00/ep-01/a.evtx", flag=1)
    refused("U-ENCRYPTED", check, p)


@pytest.mark.parametrize("name", ["../x", "C:\\x", "/x", "..\\x", "dc01/../../x", "dc01\\..\\x", "dc01/a\0b"])
def test_vwt14_unsafe_names(tmp_path, name):
    p = tmp_path / "a.zip"
    plain = name.replace("\\", "~").replace("\0", "^")
    vf.write_zip(p, good([(plain, vf.fake_evtx())]))
    p.write_bytes(p.read_bytes().replace(plain.encode(), name.encode()))      # zipfile would clean the name itself
    refused("U-PATH", check, p)


def test_vwt14_symbolic_link(tmp_path):
    p = tmp_path / "a.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("dc01/a.evtx", vf.fake_evtx())
        link = zipfile.ZipInfo("ep-01/a.evtx")
        link.create_system, link.external_attr = 3, 0o120777 << 16
        z.writestr(link, "target")
    refused("U-PATH", check, p)


def test_vwt15_declared_file_size(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good([("ep-02/b.evtx", vf.fake_evtx(b"x" * 5000))]))
    refused("U-FILE-SIZE", check, p, limits(file_bytes=4000))


def test_vwt15_false_declared_size_is_found_while_streaming(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good([("ep-02/b.evtx", vf.fake_evtx(b"x" * 5000))]))
    _patch_headers(p, b"ep-02/b.evtx", size=300)
    c = check(p, limits(file_bytes=4000))
    refused("U-FILE-SIZE", zipcheck.unpack, p, c, tmp_path / "staged", limits(file_bytes=4000))


def test_vwt16_total_size(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good([("ep-02/b.evtx", vf.fake_evtx(b"x" * 5000))]))
    refused("U-TOTAL-SIZE", check, p, limits(total_bytes=5100))


def test_vwt17_disk_space(tmp_path):
    p = vf.write_zip(tmp_path / "a.zip", good())
    total = 2 * len(vf.fake_evtx())
    check(p, free=6 * total)
    assert refused("U-DISK", check, p, free=6 * total - 1).args_ == {"need": 1}


def test_vwt18_no_evtx(tmp_path):
    refused("U-NO-EVTX", check, vf.write_zip(tmp_path / "a.zip", [("dc01/a.txt", b"text"), ("dc01/b.evtx", b"text")]))


def test_vwt42_other_files_are_counted_and_never_unpacked(tmp_path):
    inner = vf.write_zip(tmp_path / "inner.zip", good()).read_bytes()
    p = vf.write_zip(tmp_path / "a.zip", good([("notes.txt", b"n"), ("dc01/inner.zip", inner), ("SRV01/", b""),
                                               ("ep-01/old.evt", b"LfLe....")]))
    c = check(p)
    files = zipcheck.unpack(p, c, tmp_path / "staged", limits())
    assert c.ignored == 3 and len(files) == 2                               # a folder entry is not a file
    assert sorted(f.relative_to(tmp_path / "staged").as_posix() for f in (tmp_path / "staged").rglob("*.*")) == [
        "dc01/1.evtx", "ep-01/2.evtx"]


# ---------------------------------------------------------------- checks 6-8

@pytest.mark.parametrize("name,folder", [
    ("S02_t00/SRV01/Security.evtx", "SRV01"),              # VWT-20
    ("ep-04/Security.evtx", "ep-04"),                      # VWT-21
    ("Security.evtx", "(no folder)"),                      # VWT-22
    ("x" * 60 + "/Security.evtx", "x" * 40)])
def test_vwt20_to_22_unknown_host_comes_before_the_lock(tmp_path, name, folder):
    p = vf.write_zip(tmp_path / "a.zip", good([(name, vf.fake_evtx())]))
    assert refused("U-HOST", check, p).args_ == {"folder": folder}


def test_vwt23_no_dc01(tmp_path):
    refused("U-NO-DC", check, vf.write_zip(tmp_path / "a.zip", [("ep-01/a.evtx", vf.fake_evtx())]))


def test_vwt24_unknown_hash_is_refused_with_the_count():
    known = {sha(b"a")}
    zipcheck.check_lock([sha(b"a")], known)
    zipcheck.check_lock([sha(b"a"), sha(b"b")], None)                       # None = lock off
    assert refused("U-LOCK", zipcheck.check_lock, [sha(b"a"), sha(b"b"), sha(b"c")], known).args_ == {"count": 2}


def test_vwt24_no_parser_is_called_before_the_lock(tmp_path, monkeypatch):
    """The whole prepare phase on an unapproved zip: refused in P2, and nothing that parses a log was reached."""
    called = []
    monkeypatch.setattr(L, "scan_evtx", lambda p: called.append("scan"))
    monkeypatch.setattr(engine, "convert", lambda *a, **k: called.append("convert"))
    ws = engine.new_workspace(tmp_path, f"up_{HEX}")
    vf.write_zip(ws / "upload.zip", good())
    from viewer import worker
    assert worker.main(["prepare", "--workspace", str(ws), "--id", ws.name]) != 0
    status = vf.read_json(ws / "viewer/status.json")
    assert (status["state"], status["code"], status["args"]) == ("refused", "U-LOCK", {"count": 2})
    assert called == [] and not (ws / "staged").exists() and not (ws / "upload.zip").exists()


# ---------------------------------------------------------------- checks 9-12 (after the lock)

def info(channel: str, computer: str, records: int = 3) -> L.LogInfo:
    t = "2026-09-24T05:00:00.000000Z"
    return L.LogInfo(channel, computer, records, t if records else "", t if records else "")


def identify(tmp_path: Path, monkeypatch, logs: dict[str, L.LogInfo | Exception]) -> engine.Identified:
    """``engine.identify_logs`` on staged files whose content the test decides (``<host>/<n>.evtx`` -> LogInfo)."""
    for rel in logs:
        f = tmp_path / "staged" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(vf.fake_evtx())

    def scan(path: Path) -> L.LogInfo:
        found = logs[path.relative_to(tmp_path / "staged").as_posix()]
        if isinstance(found, Exception):
            raise found
        return found

    monkeypatch.setattr(L, "scan_evtx", scan)
    return engine.identify_logs(tmp_path / "staged", HEX)


DC = {"dc01/1.evtx": info("Security", "DC-01.lab.local")}


def test_vwt25_same_log_twice(tmp_path, monkeypatch):
    refused("U-DUPLICATE", identify, tmp_path, monkeypatch, {**DC, "dc01/2.evtx": info("Security", "DC-01")})


def test_vwt26_unreadable_log(tmp_path, monkeypatch):
    e = refused("U-UNREADABLE", identify, tmp_path, monkeypatch, {**DC, "ep-01/2.evtx": OSError("damaged")})
    assert e.args_ == {"host": "ep-01"}


def test_vwt26_a_cut_file_is_unreadable_for_the_real_parser(tmp_path):
    f = tmp_path / "staged/dc01/1.evtx"
    f.parent.mkdir(parents=True)
    f.write_bytes(vf.MAGIC)
    refused("U-UNREADABLE", engine.identify_logs, tmp_path / "staged", HEX)


@pytest.mark.parametrize("computer", ["ENDPOINT-02.lab.local", "WIN-ABC123"])
def test_vwt27_log_of_another_computer(tmp_path, monkeypatch, computer):
    e = refused("U-HOST-MISMATCH", identify, tmp_path, monkeypatch, {**DC, "ep-01/2.evtx": info("System", computer)})
    assert e.args_ == {"host": "ep-01"}


def test_vwt23_dc01_with_only_an_empty_log(tmp_path, monkeypatch):
    refused("U-NO-DC", identify, tmp_path, monkeypatch,
            {"dc01/1.evtx": info("", "", 0), "ep-01/2.evtx": info("Security", "EP-01")})


def test_vwt42_vwt43_unknown_channel_and_empty_log_are_warnings(tmp_path, monkeypatch):
    got = identify(tmp_path, monkeypatch, {**DC, "ep-01/2.evtx": info("Application", "EP-01"),
                                           "ep-01/3.evtx": info("", "", 0), "ep-02/4.evtx": info("System", "EP-02")})
    assert got.unknown_channel == 1 and got.empty_hosts == ["ep-01"]
    assert sorted((r.host, r.channel) for r in got.rows if r.action == "copy") == [("dc01", "security"),
                                                                                    ("ep-02", "system")]
