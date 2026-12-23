from pathlib import Path
from . import utils

def extract(browser, path: Path, meta):
    rows = []
    if browser in ["chrome","edge"]:
        tmp = utils.safe_copy(path)
        if not tmp: return rows
        try:
            con = utils.open_copy(tmp)
            cur = con.cursor()
            cur.execute("SELECT tab_url, target_path, start_time FROM downloads JOIN downloads_url_chains ON downloads.id=downloads_url_chains.id")
            for url, target, ts in cur.fetchall():
                rows.append({
                    **meta, "browser": browser, "artifact": "download",
                    "profile": str(path.parent), "url": url, "title": target,
                    "visit_count": None, "visit_time_utc": utils.utc_from_webkit(ts), "extra": ""
                })
            con.close()
        except Exception as e:
            utils.record_issue("downloads", path, e)
    elif browser=="firefox":
        profs = utils.firefox_profiles(path)
        for prof in profs:
            dl = prof / "downloads.sqlite"
            tmp = utils.safe_copy(dl)
            if not tmp: continue
            try:
                con = utils.open_copy(tmp)
                cur = con.cursor()
                cur.execute("SELECT source, target, startTime FROM moz_downloads")
                for src, tgt, ts in cur.fetchall():
                    rows.append({
                        **meta, "browser": "firefox", "artifact": "download",
                        "profile": str(prof), "url": src, "title": tgt,
                        "visit_count": None, "visit_time_utc": utils.utc_from_unix(ts), "extra": ""
                    })
                con.close()
            except Exception as e:
                utils.record_issue("downloads", dl, e)
    return rows
