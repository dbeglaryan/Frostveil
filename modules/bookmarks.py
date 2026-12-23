import json
from pathlib import Path
from . import utils

def extract(browser, path: Path, meta):
    rows = []
    if browser in ["chrome","edge"]:
        bm_file = path.parent / "Bookmarks"
        if bm_file.exists():
            try:
                data = json.loads(bm_file.read_text(encoding="utf-8"))
                def walk(node):
                    if isinstance(node, dict):
                        if node.get("type")=="url":
                            rows.append({
                                **meta, "browser": browser, "artifact": "bookmark",
                                "profile": str(path.parent), "url": node.get("url",""),
                                "title": node.get("name",""), "visit_count": None,
                                "visit_time_utc": None, "extra": ""
                            })
                        for v in node.values(): walk(v)
                    elif isinstance(node, list):
                        for v in node: walk(v)
                walk(data)
                utils.log_line(f"Bookmarks extracted from {bm_file}")
            except Exception as e:
                utils.record_issue("bookmarks", bm_file, e)
    elif browser=="firefox":
        profs = utils.firefox_profiles(path)
        for prof in profs:
            bm_file = prof / "places.sqlite"
            tmp = utils.safe_copy(bm_file)
            if not tmp: continue
            try:
                con = utils.open_copy(tmp)
                # Real bookmarks live in moz_bookmarks (type 1), not in the history table.
                # Tags are also type-1 rows under the tags root, so they are excluded.
                tag_filter = ""
                try:
                    tags_root = con.execute(
                        "SELECT id FROM moz_bookmarks WHERE guid = 'tags________'").fetchone()
                    if tags_root:
                        tag_folders = [r[0] for r in con.execute(
                            "SELECT id FROM moz_bookmarks WHERE parent = ?", (tags_root[0],))]
                        skip = set(tag_folders) | {tags_root[0]}
                        tag_filter = " AND b.parent NOT IN (%s)" % ",".join("?" * len(skip))
                        tag_params = tuple(skip)
                except Exception:
                    tag_params = ()
                if not tag_filter:
                    tag_params = ()
                cur = con.execute(
                    "SELECT COALESCE(b.title, p.title, ''), p.url, b.dateAdded "
                    "FROM moz_bookmarks b JOIN moz_places p ON b.fk = p.id "
                    "WHERE b.type = 1" + tag_filter, tag_params)
                for title, url, added in cur.fetchall():
                    rows.append({
                        **meta, "browser": "firefox", "artifact": "bookmark",
                        "profile": str(prof), "url": url, "title": title,
                        "visit_count": None, "visit_time_utc": utils.utc_from_unix(added),
                        "extra": ""
                    })
                con.close()
            except Exception as e:
                utils.record_issue("bookmarks", bm_file, e)
    return rows
