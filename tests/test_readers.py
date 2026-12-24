"""Browser file readers must read the right tables and not duplicate records.

All fixtures are invented SQLite files. No real browser profile is opened.
"""
import json
import sqlite3
from pathlib import Path

import pytest

from modules import bookmarks, downloads, utils

FF_EPOCH_US = 1_790_000_000_000_000  # microseconds, a 2026 date
WEBKIT_2026 = 13_412_000_000_000_000


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    utils.reset_issues()
    yield
    utils.cleanup_temp()


def firefox_places(folder):
    folder.mkdir(parents=True)
    con = sqlite3.connect(folder / "places.sqlite")
    con.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER,
                                    title TEXT, dateAdded INTEGER, lastModified INTEGER, guid TEXT);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
    """)
    return con, folder


def test_firefox_bookmarks_come_from_the_bookmark_table(tmp_path):
    con, prof = firefox_places(tmp_path / "ab.default")
    # Three visited pages; only two are bookmarked, and one bookmark has no title of its own.
    con.executemany("INSERT INTO moz_places(id,url,title,visit_count,last_visit_date) VALUES (?,?,?,?,?)",
                    [(1, "https://kept.example/", "Kept page", 9, FF_EPOCH_US),
                     (2, "https://also.example/", "Also page", 1, FF_EPOCH_US),
                     (3, "https://visited-not-bookmarked.example/", "Just visited", 5, FF_EPOCH_US)])
    # type 2 = folder (the tags root), type 1 = bookmark
    # roots: tags root (guid tags________) and the normal menu root
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,title,guid) VALUES (1,2,NULL,0,'root',?)", ("root________",))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,title,guid) VALUES (10,2,NULL,1,'tags',?)", ("tags________",))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,title,guid) VALUES (20,2,NULL,1,'menu',?)", ("menu________",))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,title,guid) VALUES (30,2,NULL,10,'work',NULL)")  # a tag folder under tags root
    con.executemany("INSERT INTO moz_bookmarks(id,type,fk,parent,title,dateAdded,guid) VALUES (?,?,?,?,?,?,?)",
                    [(11, 1, 1, 20, "My name for it", FF_EPOCH_US, "b1__________"),   # real bookmark, has its own name
                     (12, 1, 2, 20, None, FF_EPOCH_US, "b2__________"),               # real bookmark, no name of its own
                     (13, 1, 1, 30, None, FF_EPOCH_US, "t1__________")])              # a TAG on page 1, under a tag folder
    con.commit()
    con.close()

    rows = bookmarks.extract("firefox", tmp_path, {})
    by_url = {r["url"]: r for r in rows}
    # The visited-but-not-bookmarked page must not appear
    assert "https://visited-not-bookmarked.example/" not in by_url
    # Both real bookmarks appear exactly once (the tag is not a second bookmark)
    assert len(rows) == 2
    assert by_url["https://kept.example/"]["title"] == "My name for it"
    # A bookmark with no name of its own falls back to the page title
    assert by_url["https://also.example/"]["title"] == "Also page"
    # The date the bookmark was added is recorded
    assert by_url["https://kept.example/"]["visit_time_utc"] == utils.utc_from_unix(FF_EPOCH_US)


def test_firefox_downloads_read_the_modern_annotation_store(tmp_path):
    con, prof = firefox_places(tmp_path / "cd.default")
    con.execute("INSERT INTO moz_places(id,url,title,visit_count,last_visit_date) VALUES (1,'https://files.example/setup.exe','setup',1,?)", (FF_EPOCH_US,))
    con.executemany("INSERT INTO moz_anno_attributes(id,name) VALUES (?,?)",
                    [(1, "downloads/destinationFileURI"), (2, "downloads/metaData")])
    con.execute("INSERT INTO moz_annos(id,place_id,anno_attribute_id,content) VALUES (1,1,1,'file:///C:/Users/me/Downloads/setup.exe')")
    # metaData endTime is in MILLISECONDS
    end_ms = 1_790_000_000_000
    con.execute("INSERT INTO moz_annos(id,place_id,anno_attribute_id,content) VALUES (2,1,2,?)",
                (json.dumps({"state": 1, "endTime": end_ms, "fileSize": 1048576}),))
    con.commit()
    con.close()

    rows = downloads.extract("firefox", tmp_path, {})
    assert len(rows) == 1
    r = rows[0]
    assert r["url"] == "https://files.example/setup.exe"
    assert "setup.exe" in r["title"]
    # endTime is milliseconds, so it must convert to the 2026 date, not 1970
    assert r["visit_time_utc"] == utils.utc_from_unix(end_ms * 1000)
    assert json.loads(r["extra"])["fileSize"] == 1048576


def chromium_downloads(folder):
    folder.mkdir(parents=True)
    con = sqlite3.connect(folder / "History")
    con.executescript("""
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, current_path TEXT, target_path TEXT, start_time INTEGER,
                                received_bytes INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER,
                                interrupt_reason INTEGER, end_time INTEGER, opened INTEGER, referrer TEXT,
                                tab_url TEXT, mime_type TEXT);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
    """)
    return con, folder


def test_chrome_download_is_one_row_with_the_real_source_url(tmp_path):
    con, prof = chromium_downloads(tmp_path / "Default")
    con.execute("""INSERT INTO downloads(id,current_path,target_path,start_time,received_bytes,total_bytes,state,
                   danger_type,interrupt_reason,end_time,opened,referrer,tab_url,mime_type)
                   VALUES (1,'C:/d/f.zip','C:/d/f.zip',?,100,100,1,0,0,?,1,'https://ref.example/','https://page.example/','application/zip')""",
                (WEBKIT_2026, WEBKIT_2026))
    # three redirect hops; the LAST is where the file really came from
    con.executemany("INSERT INTO downloads_url_chains(id,chain_index,url) VALUES (?,?,?)",
                    [(1, 0, "https://page.example/go"), (1, 1, "https://cdn1.example/r"), (1, 2, "https://cdn2.example/f.zip")])
    con.commit()
    con.close()

    rows = downloads.extract("chrome", prof / "History", {})
    assert len(rows) == 1, "a download through three hops must be one row, not three"
    r = rows[0]
    assert r["url"] == "https://cdn2.example/f.zip", "the url is where the file came from, not the tab"
    extra = json.loads(r["extra"])
    assert extra["tab_url"] == "https://page.example/"
    assert extra["referrer"] == "https://ref.example/"
    assert extra["received_bytes"] == 100
    assert r["visit_time_utc"] == utils.utc_from_webkit(WEBKIT_2026)


def test_chrome_download_without_a_chain_is_kept(tmp_path):
    con, prof = chromium_downloads(tmp_path / "Default")
    con.execute("""INSERT INTO downloads(id,current_path,target_path,start_time,received_bytes,total_bytes,state,
                   danger_type,interrupt_reason,end_time,opened,referrer,tab_url,mime_type)
                   VALUES (1,'C:/d/f.zip','C:/d/f.zip',?,1,1,1,0,0,?,0,'','https://only.example/f.zip','')""",
                (WEBKIT_2026, WEBKIT_2026))
    con.commit()
    con.close()
    rows = downloads.extract("chrome", prof / "History", {})
    assert len(rows) == 1 and rows[0]["url"] == "https://only.example/f.zip"
