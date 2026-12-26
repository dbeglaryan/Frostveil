"""Collection must return every record, from the right profile, and report what it could not read.

All records here are invented. No real browser profile is opened.
"""
import csv
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

import main
from modules import bookmarks, cookies, credentials, engine, history, searches, utils

WEBKIT_2026 = 13_412_000_000_000_000


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep the log and temporary copies inside the test folder."""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    getattr(utils, "reset_issues", lambda: None)()
    yield temp
    utils.cleanup_temp()


def chromium_profile(base, name, count):
    folder = base / name
    folder.mkdir(parents=True)
    con = sqlite3.connect(folder / "History")
    con.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, tab_url TEXT);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
    """)
    con.executemany("INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES (?,?,1,?)",
                    [(f"https://{name}.example/{i}", f"page {i}", WEBKIT_2026 + i) for i in range(count)])
    con.commit()
    con.close()
    return folder / "History"


def firefox_profile(base, name, urls=("https://one.example/",)):
    folder = base / name
    folder.mkdir(parents=True)
    con = sqlite3.connect(folder / "places.sqlite")
    con.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, title TEXT, dateAdded INTEGER, guid TEXT);
    """)
    con.executemany("INSERT INTO moz_places(id,url,title,visit_count,last_visit_date) VALUES (?,?,'t',1,1790000000000000)",
                    [(i + 1, u) for i, u in enumerate(urls)])
    # one real bookmark per profile, so profile discovery through bookmarks still works
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,title,dateAdded,guid) VALUES (1,1,1,2,'B',1790000000000000,'b1__________')")
    con.commit()
    con.close()
    return folder


# FV-001
def test_parallel_profiles_are_never_mixed(tmp_path):
    paths = [chromium_profile(tmp_path / "chrome", f"p{i}", 300 + i * 40) for i in range(6)]
    expected = {str(p.parent): 300 + i * 40 for i, p in enumerate(paths)}
    for _ in range(8):
        rows, errors, _stats = engine.extract_all({"chrome": paths}, {}, max_workers=8, quiet=True)
        got = {}
        for r in rows:
            if r["artifact"] == "history":
                assert r["url"].startswith(f"https://{Path(r['profile']).name}.example/")
                got[r["profile"]] = got.get(r["profile"], 0) + 1
        assert got == expected
        assert errors == []


# FV-004
def test_newest_records_in_the_wal_file_are_read(tmp_path):
    prof = firefox_profile(tmp_path / "ff", "ab.default-release")
    db = prof / "places.sqlite"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("INSERT INTO moz_places(url,title,visit_count,last_visit_date) VALUES ('https://newest.example/','n',1,1790000000000001)")
    con.commit()
    wal = Path(str(db) + "-wal")
    before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (db, wal)]
    urls = {r["url"] for r in history.extract("firefox", tmp_path / "ff", {})}
    after = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (db, wal)]
    con.close()
    assert "https://newest.example/" in urls
    assert before == after, "the source must not change"


# FV-003
@pytest.mark.parametrize("content,status", [
    (b"this is not a database at all" * 100, "corrupt"),
    (b"", "empty"),
    (None, "unsupported_schema"),
])
def test_unreadable_sources_are_reported(tmp_path, content, status):
    folder = tmp_path / "chrome" / "Default"
    folder.mkdir(parents=True)
    source = folder / "History"
    if content is None:
        con = sqlite3.connect(source)
        con.execute("CREATE TABLE something_else (a)")
        con.commit()
        con.close()
    else:
        source.write_bytes(content)
    rows, _errors, stats = engine.extract_all({"chrome": [source]}, {}, quiet=True)
    assert rows == []
    issues = [i for i in utils.get_issues() if i["extractor"] == "history"]
    assert [i["status"] for i in issues] == [status]
    assert issues[0]["source"] == str(source)
    assert stats["issues"] >= 1
    manifest = utils.build_manifest({}, [], rows, [])
    assert manifest["collection_issues"] == utils.get_issues()


def test_locked_source_is_reported(tmp_path, monkeypatch):
    source = chromium_profile(tmp_path / "chrome", "Default", 3)

    def refuse(*_a, **_k):
        raise PermissionError(13, "in use")
    monkeypatch.setattr(utils.shutil, "copy2", refuse)
    monkeypatch.setattr(utils, "copy_with_vss", lambda *_a: None)
    assert history.extract("chrome", source, {}) == []
    assert [i["status"] for i in utils.get_issues()] == ["locked"]


def test_absent_optional_file_is_not_an_issue(tmp_path):
    assert utils.safe_copy(tmp_path / "nothing here") is None
    assert utils.get_issues() == []


# FV-028
def test_one_bad_row_does_not_lose_the_others(tmp_path):
    source = chromium_profile(tmp_path / "chrome", "Default", 100)
    con = sqlite3.connect(source)
    con.execute("UPDATE urls SET title = CAST(X'41FF42' AS TEXT) WHERE id = 90")
    con.execute("UPDATE urls SET last_visit_time = 'not a time' WHERE id = 10")
    con.commit()
    con.close()
    rows = history.extract("chrome", source, {})
    assert len(rows) == 100
    assert [r["title"] for r in rows if r["url"].endswith("/89")] == ["A\\xffB"]
    assert [r["visit_time_utc"] for r in rows if r["url"].endswith("/9")] == [None]


# FV-020
def test_firefox_profiles_with_any_name_are_found(tmp_path):
    base = tmp_path / "Profiles"
    for name in ("ab12.default-release", "cd34.dev-edition-default", "ef56.work"):
        firefox_profile(base, name)
    (base / "not a profile").mkdir()
    found = {Path(r["profile"]).name for r in history.extract("firefox", base, {})}
    assert found == {"ab12.default-release", "cd34.dev-edition-default", "ef56.work"}
    assert {Path(r["profile"]).name for r in bookmarks.extract("firefox", base, {})} == found


def test_firefox_cookies_and_logins_are_read_from_profiles_with_any_name(tmp_path):
    base = tmp_path / "Profiles"
    for name in ("ab12.default-release", "ef56.work"):
        (base / name).mkdir(parents=True)
        con = sqlite3.connect(base / name / "cookies.sqlite")
        con.execute("CREATE TABLE moz_cookies (host, name, value, path, expiry, isSecure, isHttpOnly, lastAccessed, sameSite)")
        con.execute("INSERT INTO moz_cookies VALUES ('shop.example', 'theme', 'dark', '/', 0, 0, 0, 0, 0)")
        con.commit()
        con.close()
        (base / name / "logins.json").write_text(json.dumps({"logins": [{"hostname": "https://shop.example"}]}), encoding="utf-8")
    for reader in (cookies, credentials):
        rows = reader.extract("firefox", base, {})
        assert [Path(r["profile"]).name for r in rows] == ["ab12.default-release", "ef56.work"]


# FV-042
def test_temporary_copies_are_private_and_removed(tmp_path, isolated):
    a = chromium_profile(tmp_path / "chrome", "a", 1)
    b = chromium_profile(tmp_path / "chrome", "b", 1)
    first, second = utils.safe_copy(a), utils.safe_copy(b)
    assert first != second and first.name == second.name == "History"
    other_run = isolated / "frostveil_someone_else"
    other_run.mkdir()
    utils.cleanup_temp()
    assert [p.name for p in isolated.iterdir()] == ["frostveil_someone_else"]
    assert utils.safe_copy(a).exists(), "copying still works after a cleanup"


def test_copies_are_removed_when_the_program_stops_early(tmp_path):
    import subprocess
    source = chromium_profile(tmp_path / "chrome", "Default", 1)
    temp = tmp_path / "child"
    temp.mkdir()
    code = ("import sys, tempfile; tempfile.tempdir = sys.argv[2]\n"
            "from pathlib import Path\nfrom modules import utils\n"
            "utils._log_file = sys.argv[2] + '.log'\n"
            "assert utils.safe_copy(Path(sys.argv[1])).exists()\nraise SystemExit(3)")
    done = subprocess.run([sys.executable, "-c", code, str(source), str(temp)],
                          cwd=Path(__file__).parent.parent)
    assert done.returncode == 3
    assert list(temp.iterdir()) == []


# FV-036
@pytest.mark.parametrize("fmt", ["csv", "sqlite"])
def test_rows_with_different_fields_are_all_written(tmp_path, fmt):
    rows = [{"artifact": "media", "url": "https://a.example/"},
            {"artifact": "history", "url": "https://b.example/", "visit_count": 4}]
    out = tmp_path / f"out.{fmt}"
    main.write_outputs(rows, fmt, str(out))
    if fmt == "csv":
        got = [r["visit_count"] for r in csv.DictReader(out.open(encoding="utf-8"))]
    else:
        con = sqlite3.connect(out)
        got = [r[0] for r in con.execute("SELECT visit_count FROM data")]
        con.close()
    assert got == ["", "4"]


# X04-09
@pytest.mark.parametrize("fmt", ["csv", "json", "jsonl", "sqlite"])
def test_half_an_emoji_does_not_stop_the_run(tmp_path, fmt):
    rows = [{"artifact": "session", "title": "party \ud83c", "url": "https://a.example/"},
            {"artifact": "session", "title": "caf\u00e9 \u0532\u0561\u0580\u0587", "url": "https://b.example/"}]
    assert utils.clean_text(rows) == 1
    assert rows[0]["title"] == "party \\ud83c"
    assert rows[1]["title"] == "caf\u00e9 \u0532\u0561\u0580\u0587"
    main.write_outputs(rows, fmt, str(tmp_path / f"out.{fmt}"))


def test_search_terms_come_from_the_right_profile(tmp_path):
    paths = []
    for name in ("a", "b"):
        p = chromium_profile(tmp_path / "chrome", name, 1)
        con = sqlite3.connect(p)
        con.execute("INSERT INTO keyword_search_terms VALUES (1, 1, ?)", (f"term {name}",))
        con.commit()
        con.close()
        paths.append(p)
    for p in paths:
        assert [r["title"] for r in searches.extract("chrome", p, {})] == [f"term {p.parent.name}"]


def test_whole_run_reports_gaps_and_leaves_nothing_behind(tmp_path, monkeypatch, capsys, isolated):
    good = [chromium_profile(tmp_path / "chrome", n, 50) for n in ("a", "b", "c")]
    bad = tmp_path / "chrome" / "broken" / "History"
    bad.parent.mkdir()
    bad.write_bytes(b"not a database" * 200)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(utils, "find_browsers", lambda: {"chrome": good + [bad]})
    monkeypatch.setattr(sys, "argv", ["frostveil", "--format", "json", "--out", "case.json", "--ioc-scan"])
    main.main()
    shown = capsys.readouterr().out
    rows = json.loads((work / "case.json").read_text(encoding="utf-8"))
    manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    assert sum(r["artifact"] == "history" for r in rows) == 150
    assert {i["source"] for i in manifest["collection_issues"]} == {str(bad)}
    assert "Results are incomplete" in shown and str(bad) in shown
    assert list(isolated.iterdir()) == []
