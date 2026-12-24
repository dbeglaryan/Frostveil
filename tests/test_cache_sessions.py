"""Cache and session readers: no invented rows, correct fields. Synthetic data only."""
import json
import struct
from pathlib import Path

import pytest

from modules import cache_forensics, sessions, utils

SIMPLE_MAGIC = 0xfcfb6d1ba7725c30


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    utils.reset_issues()
    yield
    utils.cleanup_temp()


def simple_cache_entry(url):
    key = url.encode("utf-8")
    # SimpleFileHeader: uint64 magic, uint32 version, uint32 key_length, uint32 key_hash,
    # padded to 24 bytes (8-byte alignment from the uint64), then the key.
    header = struct.pack("<QIII", SIMPLE_MAGIC, 1, len(key), 0)
    header += b"\x00" * (24 - len(header))
    return header + key + b"\x00" * 64  # some body


def test_simple_cache_entry_url_is_read(tmp_path):
    cache = tmp_path / "Default" / "Cache" / "Cache_Data"
    cache.mkdir(parents=True)
    (cache / "0123456789abcdef_0").write_bytes(simple_cache_entry("https://cached.example/page.js"))
    rows = cache_forensics.extract("chrome", tmp_path / "Default" / "History", {})
    urls = [r["url"] for r in rows]
    assert "https://cached.example/page.js" in urls


def test_dk_key_url_is_the_last_part(tmp_path):
    cache = tmp_path / "Default" / "Cache" / "Cache_Data"
    cache.mkdir(parents=True)
    key = "1/0/_dk_https://top.example https://frame.example https://real.example/img.png"
    (cache / "abcdef0123456789_0").write_bytes(simple_cache_entry(key))
    rows = cache_forensics.extract("chrome", tmp_path / "Default" / "History", {})
    urls = [r["url"] for r in rows]
    assert "https://real.example/img.png" in urls
    assert not any(" " in u for u in urls), "the key must be split, not kept whole"


def test_block_file_cache_is_reported_not_guessed(tmp_path):
    # A Windows block-file cache: an 'index' file with the block-file magic, plus a data file
    # that contains a URL inside page content. The reader must NOT report that URL as a visit.
    cache = tmp_path / "Default" / "Cache"
    cache.mkdir(parents=True)
    (cache / "index").write_bytes(struct.pack("<I", 0xC103CAC3) + b"\x00" * 100)
    (cache / "data_1").write_bytes(b"<html><a href='https://inside-a-page.example/'>x</a></html>" * 10)
    (cache / "f_000001").write_bytes(b"GET https://also-inside.example/ HTTP/1.1")
    rows = cache_forensics.extract("chrome", tmp_path / "Default" / "History", {})
    urls = [r["url"] for r in rows]
    assert "https://inside-a-page.example/" not in urls
    assert "https://also-inside.example/" not in urls
    # it should record that this format is not supported, not stay silent
    assert any("block" in i["message"].lower() or i["status"] == "unsupported_schema"
               for i in utils.get_issues())


# ---- FV-010: Chromium session navigation is parsed, not regex-scraped ----
def snss_session(url, title):
    """A minimal SNSS file with one UpdateTabNavigation (command id 6) command."""
    url_b = url.encode("utf-8")
    title_b = title.encode("utf-16-le")

    def p32(n):
        return struct.pack("<I", n)

    def pstr(b):
        # Pickle string: length prefix then bytes, padded to a 4-byte boundary
        pad = (-len(b)) % 4
        return p32(len(b)) + b + b"\x00" * pad

    def pstr16(text):
        b = text.encode("utf-16-le")
        pad = (-len(b)) % 4
        return p32(len(text)) + b + b"\x00" * pad   # char16 count prefix, then the bytes
    # Pickle content: tab id(4) + index(4) + url(string) + title(string16)
    pickle = p32(0) + p32(0) + pstr(url_b) + pstr16(title)
    payload = p32(len(pickle)) + pickle          # 4-byte pickle size, then the pickle
    body = struct.pack("<B", 6) + payload        # command id 6
    data = b"SNSS" + p32(1)
    data += struct.pack("<H", len(body)) + body
    return data


def test_session_url_and_title_are_separate(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    (prof / "Current Session").write_bytes(snss_session("https://sess.example/page", "My Tab Title"))
    rows = sessions.extract("chrome", prof / "History", {})
    assert rows, "the session command should produce a row"
    r = rows[0]
    assert r["url"] == "https://sess.example/page", r["url"]
    # the title must not have the next field glued onto it, and must be the real title
    assert r["title"] == "My Tab Title", repr(r["title"])


# ---- FV-005/FV-006: carved WAL rows are not falsely called "deleted" ----
def test_wal_carving_does_not_claim_recovered_deletion(tmp_path):
    import sqlite3
    from modules import wal_forensics
    prof = tmp_path / "Default"
    prof.mkdir()
    db = prof / "History"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    # a live row that sits in the WAL, never deleted
    con.execute("INSERT INTO urls(url, title) VALUES ('https://still-here.example/page', 'Live page')")
    con.commit()
    con.close()
    rows = wal_forensics.recover_deleted("chrome", db, {})
    # whatever is carved must be labelled as carved (possibly live), never as proven deleted
    for r in rows:
        assert r["artifact"] in ("carved_record", "carved_data"), r["artifact"]
        extra = json.loads(r["extra"]) if r.get("extra") else {}
        assert "deleted" not in json.dumps(extra).lower() or extra.get("note", "").find("may be live") >= 0
    # the module must not assert these are deleted history
    import inspect
    src = inspect.getsource(wal_forensics)
    assert '"recovered_history"' not in src and '"recovered_data"' not in src
