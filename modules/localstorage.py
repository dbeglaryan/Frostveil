"""
Frostveil LocalStorage extraction — Chromium LevelDB and the Firefox stores.

Chromium keeps LocalStorage in a LevelDB folder; this module reads it with the
pure-Python reader in modules/leveldb.py, decoding the one-byte encoding marker
on each key and value. Firefox is read from the old webappsstore.sqlite and the
newer per-origin data.sqlite stores.
"""
import json
import struct
from pathlib import Path

from . import leveldb, utils


def extract(browser, path: Path, meta):
    rows = []
    if browser in ["chrome", "edge"]:
        _extract_chromium_localstorage(browser, path, meta, rows)
        _extract_chromium_indexeddb_meta(browser, path, meta, rows)
    elif browser == "firefox":
        _extract_firefox_webappsstore(path, meta, rows)
        _extract_firefox_modern_localstorage(path, meta, rows)
    return rows


# ---------------------------------------------------------------------------
# Chromium LocalStorage (LevelDB)
# ---------------------------------------------------------------------------
def _ls_decode(b: bytes) -> str:
    """Decode a LocalStorage key or value. Byte 0 is the encoding marker."""
    if not b:
        return ""
    marker, body = b[0], b[1:]
    if marker == 0:          # UTF-16-LE
        return body.decode("utf-16-le", "replace")
    if marker == 1:          # Latin-1 / ISO-8859-1
        return body.decode("latin-1", "replace")
    return b.decode("utf-8", "replace")  # unmarked: read the whole thing


def _extract_chromium_localstorage(browser, path, meta, rows):
    ls_dir = path.parent / "Local Storage" / "leveldb"
    if not ls_dir.exists():
        return

    # Read each table and log on a safe copy, and merge by sequence number so
    # the newest write of each key wins and deletions drop out.
    merged = {}
    sources = (sorted(ls_dir.glob("*.ldb")) + sorted(ls_dir.glob("*.sst"))
               + sorted(ls_dir.glob("*.log")))
    if not sources:
        return
    for source in sources:
        copy = utils.safe_copy(source)
        if not copy:
            continue
        reader = leveldb.read_log if source.suffix == ".log" else leveldb.read_table
        try:
            for key, value, deleted, seq in reader(copy):
                have = merged.get(key)
                if have is None or seq >= have[0]:
                    merged[key] = (seq, value, deleted)
        except (ValueError, OSError, struct.error) as e:
            utils.record_issue("localstorage", source, e)

    count = 0
    for key, (seq, value, deleted) in merged.items():
        if deleted or not key.startswith(b"_"):   # skip META: / VERSION / deletes
            continue
        body = key[1:]
        if b"\x00" not in body:
            continue
        origin_b, script_key_b = body.split(b"\x00", 1)
        rows.append({
            **meta, "browser": browser, "artifact": "localstorage",
            "profile": str(path.parent),
            "url": origin_b.decode("utf-8", "replace"),
            "title": _ls_decode(script_key_b),
            "visit_count": None,
            "visit_time_utc": None,
            "extra": json.dumps({"value": _ls_decode(value)[:4000]}),
        })
        count += 1
    utils.log_line(f"LocalStorage: {count} entries from {ls_dir}")


def _extract_chromium_indexeddb_meta(browser, path, meta, rows):
    """Record which origins use IndexedDB and how much space they take."""
    idb_base = path.parent / "IndexedDB"
    if not idb_base.exists():
        return
    try:
        for idb_dir in idb_base.iterdir():
            if idb_dir.is_dir():
                origin = idb_dir.name.replace("_0.indexeddb.leveldb", "")
                origin = origin.replace("_", "://", 1).replace("_", ".")
                total_size = sum(f.stat().st_size for f in idb_dir.rglob("*") if f.is_file())
                rows.append({
                    **meta, "browser": browser, "artifact": "indexeddb",
                    "profile": str(path.parent),
                    "url": origin,
                    "title": idb_dir.name,
                    "visit_count": None,
                    "visit_time_utc": None,
                    "extra": json.dumps({"size_bytes": total_size})
                })
    except Exception as e:
        utils.record_issue("localstorage", path, e)


# ---------------------------------------------------------------------------
# Firefox LocalStorage
# ---------------------------------------------------------------------------
def _firefox_origin(origin_key):
    """Rebuild the origin from Firefox's "<reversed host>.:<scheme>:<port>" key."""
    if not origin_key:
        return ""
    parts = origin_key.split(":")
    if len(parts) < 2:
        return origin_key[::-1]
    host = parts[0][::-1].strip(".")
    scheme = parts[1]
    port = parts[2] if len(parts) > 2 else ""
    origin = f"{scheme}://{host}"
    if port and port not in ("80", "443"):
        origin += f":{port}"
    return origin


def _extract_firefox_webappsstore(path, meta, rows):
    if not path.is_dir():
        return
    for prof in utils.firefox_profiles(path):
        ws = prof / "webappsstore.sqlite"
        tmp = utils.safe_copy(ws)
        if not tmp:
            continue
        try:
            con = utils.open_copy(tmp)
            for attrs, origin_key, scope, key, value in con.execute(
                    "SELECT originAttributes, originKey, scope, key, value FROM webappsstore2"):
                rows.append({
                    **meta, "browser": "firefox", "artifact": "localstorage",
                    "profile": str(prof),
                    "url": _firefox_origin(origin_key),
                    "title": key or "",
                    "visit_count": None,
                    "visit_time_utc": None,
                    "extra": json.dumps({"value": (value or "")[:4000], "scope": scope})
                })
            con.close()
            utils.log_line(f"Firefox webappsstore from {ws}")
        except Exception as e:
            utils.record_issue("localstorage", ws, e)


def _extract_firefox_modern_localstorage(path, meta, rows):
    """Read the newer per-origin storage/default/<origin>/ls/data.sqlite stores."""
    if not path.is_dir():
        return
    for prof in utils.firefox_profiles(path):
        default = prof / "storage" / "default"
        if not default.is_dir():
            continue
        for origin_dir in default.iterdir():
            data_db = origin_dir / "ls" / "data.sqlite"
            if not data_db.exists():
                continue
            tmp = utils.safe_copy(data_db)
            if not tmp:
                continue
            origin = _firefox_dir_to_origin(origin_dir.name)
            try:
                con = utils.open_copy(tmp)
                cols = {r[1] for r in con.execute("PRAGMA table_info(data)")}
                comp_col = "compression_type" if "compression_type" in cols else None
                query = "SELECT key, value" + (", compression_type" if comp_col else "") + " FROM data"
                for row in con.execute(query):
                    key, value = row[0], row[1]
                    comp = row[2] if comp_col else 0
                    rows.append({
                        **meta, "browser": "firefox", "artifact": "localstorage",
                        "profile": str(prof),
                        "url": origin,
                        "title": key or "",
                        "visit_count": None,
                        "visit_time_utc": None,
                        "extra": json.dumps({"value": _firefox_value(value, comp)[:4000]})
                    })
                con.close()
            except Exception as e:
                utils.record_issue("localstorage", data_db, e)


def _firefox_value(value, compression_type):
    """A data.sqlite value, Snappy-decompressed when compression_type says so."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if compression_type == 1:  # Snappy
        try:
            return leveldb.snappy_decompress(bytes(value)).decode("utf-8", "replace")
        except (ValueError, OSError):
            return ""
    return bytes(value).decode("utf-8", "replace")


def _firefox_dir_to_origin(name):
    """Turn a Firefox storage folder name into an origin.

    Firefox encodes "https://app.example.com" as "https+++app.example.com".
    """
    origin = name.replace("+++", "://").replace("+", ":")
    return origin
