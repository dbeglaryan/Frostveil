"""The pure-Python LevelDB reader, checked by round-tripping minimal files we build."""
import struct

import pytest

from modules import leveldb

_SST_MAGIC = 0xdb4775248b80fb57


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def snappy_literal(data: bytes) -> bytes:
    """A valid all-literal Snappy block (no copies), for the compressed-block path."""
    body = bytearray(varint(len(data)))
    i = 0
    while i < len(data):
        chunk = data[i:i + 60]
        body.append((len(chunk) - 1) << 2)  # literal tag, length-1 in the top 6 bits
        body += chunk
        i += 60
    return bytes(body)


def test_snappy_literals_and_copies():
    assert leveldb.snappy_decompress(bytes([6, 0x14]) + b"ABCDEF") == b"ABCDEF"
    # "ABC" literal, then copy 3 bytes from offset 3 -> "ABCABC"
    assert leveldb.snappy_decompress(bytes([6, 0x08]) + b"ABC" + bytes([0x0A, 0x03, 0x00])) == b"ABCABC"
    # a long literal that uses the extended length form
    big = b"x" * 100
    assert leveldb.snappy_decompress(snappy_literal(big)) == big
    assert leveldb.snappy_decompress(snappy_literal(b"")) == b""


# ---- .log round trip ----
def write_batch(records, seq):
    """records: list of (key, value_or_None). value None means a delete."""
    out = bytearray(struct.pack("<Q", seq) + struct.pack("<I", len(records)))
    for key, value in records:
        if value is None:
            out += bytes([0]) + varint(len(key)) + key
        else:
            out += bytes([1]) + varint(len(key)) + key + varint(len(value)) + value
    return bytes(out)


def log_record(rtype, data):
    return struct.pack("<I", 0) + struct.pack("<H", len(data)) + bytes([rtype]) + data


def test_log_reads_full_and_fragmented_records(tmp_path):
    batch1 = write_batch([(b"key1", b"val1"), (b"key2", None)], seq=1)
    big = write_batch([(b"bigkey", b"V" * 40000)], seq=10)  # must span a 32 KiB block

    data = bytearray()
    data += log_record(leveldb._FULL, batch1)
    # split the big batch into FIRST + LAST across the block boundary
    room = leveldb._BLOCK_SIZE - (len(data) % leveldb._BLOCK_SIZE) - leveldb._HEADER
    data += log_record(leveldb._FIRST, big[:room])
    pad = leveldb._BLOCK_SIZE - (len(data) % leveldb._BLOCK_SIZE)
    if pad < leveldb._HEADER:
        data += b"\x00" * pad   # trailer padding, as real LevelDB does
    data += log_record(leveldb._LAST, big[room:])

    p = tmp_path / "000001.log"
    p.write_bytes(bytes(data))
    got = {k: (v, d) for k, v, d, s in leveldb.read_log(p)}
    assert got[b"key1"] == (b"val1", False)
    assert got[b"key2"][1] is True  # delete
    assert got[b"bigkey"] == (b"V" * 40000, False)


# ---- .ldb / .sst round trip ----
def _block(entries):
    """A LevelDB block with no prefix compression and a single restart point."""
    body = bytearray()
    for key, value in entries:
        body += varint(0) + varint(len(key)) + varint(len(value)) + key + value
    body += struct.pack("<I", 0)   # one restart, at offset 0
    body += struct.pack("<I", 1)   # restart count
    return bytes(body)


def build_sst(entries, compress=False):
    """entries: list of (user_key, value, seq, is_put). Returns the .ldb bytes."""
    internal = []
    for user_key, value, seq, is_put in entries:
        ikey = user_key + struct.pack("<Q", (seq << 8) | (1 if is_put else 0))
        internal.append((ikey, value))
    out = bytearray()

    def add_block(block):
        offset = len(out)
        stored = snappy_literal(block) if compress else block
        out.extend(stored)
        out.append(1 if compress else 0)      # compression type
        out.extend(struct.pack("<I", 0))      # crc (not verified by the reader)
        return offset, len(stored)

    data_off, data_size = add_block(_block(internal))
    last_key = internal[-1][0]
    index_off, index_size = add_block(_block([(last_key, varint(data_off) + varint(data_size))]))
    meta_off, meta_size = add_block(_block([]))

    footer = bytearray()
    footer += varint(meta_off) + varint(meta_size)
    footer += varint(index_off) + varint(index_size)
    footer += b"\x00" * (40 - len(footer))
    footer += struct.pack("<Q", _SST_MAGIC)
    out.extend(footer)
    return bytes(out)


@pytest.mark.parametrize("compress", [False, True])
def test_table_round_trip(tmp_path, compress):
    entries = [(b"_https://a.example\x00k1", b"\x00value-one", 5, True),
               (b"_https://a.example\x00k2", b"", 6, False)]  # a deletion
    p = tmp_path / "000007.ldb"
    p.write_bytes(build_sst(entries, compress=compress))
    got = {k: (v, d, s) for k, v, d, s in leveldb.read_table(p)}
    assert got[b"_https://a.example\x00k1"][0] == b"\x00value-one"
    assert got[b"_https://a.example\x00k1"][1] is False
    assert got[b"_https://a.example\x00k2"][1] is True  # delete


def test_store_merges_log_over_table(tmp_path):
    # table has an old value; the log supersedes it and deletes another key
    (tmp_path / "000007.ldb").write_bytes(build_sst([
        (b"k1", b"old", 1, True), (b"k2", b"keepme", 1, True)], compress=True))
    (tmp_path / "000009.log").write_bytes(
        log_record(leveldb._FULL, write_batch([(b"k1", b"new"), (b"k3", None)], seq=10)))
    store = leveldb.read_store(tmp_path)
    assert store[b"k1"] == b"new"       # log wins over the table
    assert store[b"k2"] == b"keepme"    # untouched table value survives
    assert b"k3" not in store           # deleted in the log


# ---- LocalStorage integration ----
import json  # noqa: E402
import sqlite3  # noqa: E402

from modules import localstorage, utils  # noqa: E402


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    utils.reset_issues()
    yield


def ls_value(text, latin1=False):
    """A Chromium LocalStorage value: a 1-byte marker then the encoded string."""
    if latin1:
        return b"\x01" + text.encode("latin-1")
    return b"\x00" + text.encode("utf-16-le")


def test_chromium_localstorage_decodes_origin_key_and_value(tmp_path, isolated):
    ls_dir = tmp_path / "Default" / "Local Storage" / "leveldb"
    ls_dir.mkdir(parents=True)
    # key = _<origin>\x00<marker><script key>; value = <marker><string>
    entries = [
        (b"_https://shop.example\x00" + ls_value("token"), ls_value("abc123"), 5, True),
        (b"_https://shop.example\x00" + ls_value("gone"), b"", 6, False),   # deleted
        (b"META:https://shop.example", b"x", 1, True),                      # metadata, skipped
        (b"VERSION", b"1", 1, True),                                        # skipped
    ]
    (ls_dir / "000005.ldb").write_bytes(build_sst(entries, compress=True))
    rows = localstorage.extract("chrome", tmp_path / "Default" / "History", {})
    ls = [r for r in rows if r["artifact"] == "localstorage"]
    assert len(ls) == 1, [r["title"] for r in ls]
    r = ls[0]
    assert r["url"] == "https://shop.example"
    assert r["title"] == "token"
    assert json.loads(r["extra"])["value"] == "abc123"


def test_chromium_localstorage_latin1_value(tmp_path, isolated):
    ls_dir = tmp_path / "Default" / "Local Storage" / "leveldb"
    ls_dir.mkdir(parents=True)
    entries = [(b"_https://a.example\x00" + ls_value("k", latin1=True),
                ls_value("caf\u00e9", latin1=True), 3, True)]
    (ls_dir / "000003.ldb").write_bytes(build_sst(entries))
    rows = [r for r in localstorage.extract("chrome", tmp_path / "Default" / "History", {})
            if r["artifact"] == "localstorage"]
    assert rows[0]["title"] == "k"
    assert json.loads(rows[0]["extra"])["value"] == "caf\u00e9"


def test_firefox_origin_key_is_reversed_only_on_the_host(tmp_path, isolated):
    prof = tmp_path / "ab.default"
    prof.mkdir()
    (prof / "prefs.js").write_text("")  # marks the folder as a Firefox profile
    con = sqlite3.connect(prof / "webappsstore.sqlite")
    con.execute("CREATE TABLE webappsstore2 (originAttributes TEXT, originKey TEXT, scope TEXT, key TEXT, value TEXT)")
    # Firefox stores "<reversed host>.:<scheme>:<port>"
    con.execute("INSERT INTO webappsstore2 VALUES ('', 'moc.elpmaxe.www.:https:443', 's', 'k', 'v')")
    con.execute("INSERT INTO webappsstore2 VALUES ('', 'moc.elpmaxe.:http:80', 's', 'k2', NULL)")  # NULL value
    con.commit()
    con.close()
    rows = [r for r in localstorage.extract("firefox", tmp_path, {}) if r["artifact"] == "localstorage"]
    origins = {r["url"] for r in rows}
    assert "https://www.example.com" in origins, origins
    assert "http://example.com" in origins


def test_firefox_modern_localstorage_data_sqlite(tmp_path, isolated):
    # storage/default/<origin>/ls/data.sqlite, values may be Snappy-compressed
    lsdir = tmp_path / "ab.default" / "storage" / "default" / "https+++app.example" / "ls"
    lsdir.mkdir(parents=True)
    (tmp_path / "ab.default" / "places.sqlite").write_bytes(b"")  # profile marker
    con = sqlite3.connect(lsdir / "data.sqlite")
    con.execute("CREATE TABLE data (key TEXT, value BLOB, utf16_length INTEGER, compression_type INTEGER)")
    con.execute("INSERT INTO data VALUES ('plainkey', ?, 5, 0)", (b"plain",))
    con.execute("INSERT INTO data VALUES ('zipkey', ?, 11, 1)", (snappy_literal(b"compressed!"),))
    con.commit()
    con.close()
    rows = [r for r in localstorage.extract("firefox", tmp_path, {}) if r["artifact"] == "localstorage"]
    by = {r["title"]: json.loads(r["extra"])["value"] for r in rows}
    assert by.get("plainkey") == "plain"
    assert by.get("zipkey") == "compressed!"
    assert any("app.example" in r["url"] for r in rows)
