from pathlib import Path
from . import utils

def extract(browser, path: Path, meta):
    """
    Extract browsing history from Chrome, Edge, and Firefox.
    Live records only (no deleted record carving).
    """
    rows = []

    # ---- Chromium family (Chrome/Edge) ----
    if browser in ["chrome", "edge"]:
        tmp = utils.safe_copy(path)
        if not tmp:
            return rows
        try:
            con = utils.open_copy(tmp)
            cur = con.cursor()
            cur.execute("SELECT url, title, visit_count, last_visit_time FROM urls")
            for url, title, vc, ts in cur.fetchall():
                rows.append({
                    **meta,
                    "browser": browser,
                    "artifact": "history",
                    "profile": str(path.parent),
                    "url": url,
                    "title": title or "",
                    "visit_count": vc,
                    "visit_time_utc": utils.utc_from_webkit(ts),
                    "extra": ""
                })
            con.close()
            utils.log_line(f"History extracted from {path}")
        except Exception as e:
            utils.record_issue("history", path, e)

    # ---- Firefox ----
    elif browser == "firefox":
        if path.is_dir():
            for prof in utils.firefox_profiles(path):
                db = prof / "places.sqlite"
                tmp = utils.safe_copy(db)
                if not tmp:
                    continue
                try:
                    con = utils.open_copy(tmp)
                    cur = con.cursor()
                    cur.execute("SELECT url, title, visit_count, last_visit_date FROM moz_places")
                    for url, title, vc, ts in cur.fetchall():
                        rows.append({
                            **meta,
                            "browser": "firefox",
                            "artifact": "history",
                            "profile": str(prof),
                            "url": url,
                            "title": title or "",
                            "visit_count": vc,
                            "visit_time_utc": utils.utc_from_unix(ts),
                            "extra": ""
                        })
                    con.close()
                    utils.log_line(f"History extracted from {db}")
                except Exception as e:
                    utils.record_issue("history", db, e)

    return rows


def extract_visits(browser, path: Path):
    """
    Every recorded visit, for sessions and visit counts.

    extract() returns one row per page with its last visit only. These rows are
    kept apart so that pages are not counted twice elsewhere.
    """
    if browser in ("chrome", "edge"):
        sources = [(path, str(path.parent), utils.utc_from_webkit,
                    "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url")]
    elif browser == "firefox":
        sources = [(prof / "places.sqlite", str(prof), utils.utc_from_unix,
                    "SELECT p.url, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id")
                   for prof in utils.firefox_profiles(path)]
    else:
        return []

    visits = []
    for source, profile, to_utc, query in sources:
        tmp = utils.safe_copy(source)
        if not tmp:
            continue
        try:
            con = utils.open_copy(tmp)
            visits.extend({"browser": browser, "artifact": "history", "profile": profile,
                           "url": url, "visit_time_utc": to_utc(ts)} for url, ts in con.execute(query))
            con.close()
        except Exception as e:
            utils.record_issue("visits", source, e)
    return visits
