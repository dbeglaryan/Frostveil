import json
from urllib.parse import unquote, urlparse
from pathlib import Path
from . import utils

def extract(browser, path: Path, meta):
    rows = []
    if browser in ["chrome","edge"]:
        tmp = utils.safe_copy(path)
        if not tmp: return rows
        try:
            con = utils.open_copy(tmp)
            have = {r[1] for r in con.execute("PRAGMA table_info(downloads)")}
            optional = [c for c in ("received_bytes", "total_bytes", "state", "danger_type",
                                    "end_time", "opened", "referrer", "tab_url", "mime_type") if c in have]
            cols = ["id", "target_path", "start_time"] + optional
            for row in con.execute("SELECT %s FROM downloads" % ",".join(cols)):
                d = dict(zip(cols, row))
                # The file's real source is the last link in the redirect chain
                final = con.execute(
                    "SELECT url FROM downloads_url_chains WHERE id = ? ORDER BY chain_index DESC LIMIT 1",
                    (d["id"],)).fetchone()
                url = (final[0] if final else "") or d.get("tab_url", "")
                extra = {k: d[k] for k in optional if d.get(k) not in (None, "")}
                rows.append({
                    **meta, "browser": browser, "artifact": "download",
                    "profile": str(path.parent), "url": url, "title": d.get("target_path", ""),
                    "visit_count": None, "visit_time_utc": utils.utc_from_webkit(d["start_time"]),
                    "extra": json.dumps(extra) if extra else ""
                })
            con.close()
        except Exception as e:
            utils.record_issue("downloads", path, e)
    elif browser=="firefox":
        for prof in utils.firefox_profiles(path):
            places = prof / "places.sqlite"
            tmp = utils.safe_copy(places)
            if not tmp:
                continue
            found = False
            try:
                con = utils.open_copy(tmp)
                # Modern Firefox keeps downloads as annotations on history rows
                rows_q = con.execute("""
                    SELECT p.url, dest.content, meta.content
                    FROM moz_annos dest
                    JOIN moz_anno_attributes da ON da.id = dest.anno_attribute_id
                                               AND da.name = 'downloads/destinationFileURI'
                    JOIN moz_places p ON p.id = dest.place_id
                    LEFT JOIN moz_annos meta ON meta.place_id = p.id
                        AND meta.anno_attribute_id = (SELECT id FROM moz_anno_attributes
                                                      WHERE name = 'downloads/metaData')
                """).fetchall()
                found = True
                for url, file_uri, metadata in rows_q:
                    info = {}
                    try:
                        info = json.loads(metadata) if metadata else {}
                    except (ValueError, TypeError):
                        pass
                    end_ms = info.get("endTime")
                    rows.append({
                        **meta, "browser": "firefox", "artifact": "download",
                        "profile": str(prof), "url": url,
                        "title": _uri_to_path(file_uri),
                        "visit_count": None,
                        # endTime is in milliseconds; utc_from_unix expects microseconds
                        "visit_time_utc": utils.utc_from_unix(end_ms * 1000) if end_ms else None,
                        "extra": json.dumps(info) if info else ""
                    })
                con.close()
            except Exception as e:
                # Fall back to the pre-2026 downloads.sqlite only if it exists
                old_db = prof / "downloads.sqlite"
                if old_db.exists():
                    _read_legacy_downloads(old_db, prof, meta, rows)
                elif not found:
                    utils.record_issue("downloads", places, e)
    return rows


def _uri_to_path(file_uri):
    """Turn a file:// URI into a readable path, keeping the file name intact."""
    if not file_uri:
        return ""
    if file_uri.startswith("file:"):
        path = unquote(urlparse(file_uri).path)
        return path.lstrip("/") if path[2:3] == ":" else path
    return file_uri


def _read_legacy_downloads(db, prof, meta, rows):
    tmp = utils.safe_copy(db)
    if not tmp:
        return
    try:
        con = utils.open_copy(tmp)
        for src, tgt, ts in con.execute("SELECT source, target, startTime FROM moz_downloads"):
            rows.append({
                **meta, "browser": "firefox", "artifact": "download",
                "profile": str(prof), "url": src, "title": _uri_to_path(tgt),
                "visit_count": None, "visit_time_utc": utils.utc_from_unix(ts), "extra": ""
            })
        con.close()
    except Exception as e:
        utils.record_issue("downloads", db, e)
