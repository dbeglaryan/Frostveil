"""More browser-file readers: correct dates, current file formats, and no crash on odd input.

All fixtures are invented. No real browser profile is opened.
"""
import json
import sqlite3
from pathlib import Path

import pytest

from modules import extensions, hsts, ioc_engine, media_history, preference_mining, utils, visited_links

WIN_EPOCH_OFFSET = 11_644_473_600  # seconds between 1601 and 1970


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    utils.reset_issues()
    yield
    utils.cleanup_temp()


# ---- FV-035: media history dates and watch time ----
def test_media_history_dates_are_not_centuries_off(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    con = sqlite3.connect(prof / "Media History")
    con.executescript("""
        CREATE TABLE playbackSession (id INTEGER PRIMARY KEY, url TEXT, duration_ms INTEGER, position_ms INTEGER,
                                      title TEXT, artist TEXT, album TEXT, source_title TEXT, last_updated_time_s INTEGER);
        CREATE TABLE origin (id INTEGER PRIMARY KEY, origin TEXT, last_updated_time_s INTEGER,
                             aggregate_watchtime_audio_video_s INTEGER);
    """)
    # seconds since 1601 for a 2026 timestamp
    secs_1601 = 13_412_000_000
    con.execute("INSERT INTO playbackSession VALUES (1,'https://v.example/','60000','3000','Clip','a','b','v',?)", (secs_1601,))
    con.execute("INSERT INTO origin VALUES (1,'https://v.example',?,7200)", (secs_1601,))
    con.commit()
    con.close()

    rows = media_history.extract("chrome", prof / "History", {})
    play = [r for r in rows if r["artifact"] == "media_playback"][0]
    assert play["visit_time_utc"].startswith("2025-") or play["visit_time_utc"].startswith("2026-"), play["visit_time_utc"]
    # watch time per origin is read from the real column name
    origin = [r for r in rows if r["artifact"] == "media_watchtime"][0]
    assert json.loads(origin["extra"])["watchtime_s"] == 7200
    assert media_history.summarize(rows)["total_watchtime_hours"] == 2.0


# ---- FV-034: HSTS current format ----
def test_hsts_reads_the_current_list_format(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    (prof / "TransportSecurity").write_text(json.dumps({
        "version": 2,
        "sts": [{"host": "aGFzaGVkaG9zdA==", "expiry": 1_900_000_000, "sts_observed": 1_790_000_000,
                 "mode": "force-https", "sts_include_subdomains": True}],
    }))
    rows = hsts.extract("chrome", prof / "History", {})
    assert len(rows) == 1
    r = rows[0]
    assert r["visit_time_utc"] == hsts._unix_ts_to_iso(1_790_000_000)  # observed, not expiry
    assert json.loads(r["extra"])["sts_include_subdomains"] is True
    assert hsts.summarize(rows)["total_entries"] == 1


def test_hsts_still_reads_the_old_map_format(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    (prof / "TransportSecurity").write_text(json.dumps({
        "abc=": {"expiry": 1_900_000_000, "sts_observed": 1_790_000_000, "mode": "force-https"},
    }))
    assert len(hsts.extract("chrome", prof / "History", {})) == 1


# ---- FV-011: Manifest V3 host permissions are scored ----
def test_all_sites_extension_is_not_clean():
    mv3 = {"manifest_version": 3, "name": "x", "permissions": ["storage"],
           "host_permissions": ["<all_urls>"]}
    result = ioc_engine.scan_extension(mv3)
    assert result["threat_score"] > 0
    assert result["risk_level"] != "CLEAN"


def test_many_narrow_hosts_do_not_all_add_up_to_critical():
    many = {"manifest_version": 3, "name": "x",
            "host_permissions": [f"https://site{i}.example/*" for i in range(40)]}
    assert ioc_engine.scan_extension(many)["threat_score"] <= 100


# ---- FV-012: a Firefox theme does not stop the extension list ----
def test_a_firefox_theme_does_not_hide_later_addons(tmp_path):
    base = tmp_path / "Profiles"
    prof = base / "ab.default"
    prof.mkdir(parents=True)
    (prof / "prefs.js").write_text("")  # a real profile has prefs.js, which marks it as one
    (prof / "extensions.json").write_text(json.dumps({"addons": [
        {"id": "theme@x", "type": "theme", "name": "Dark", "userPermissions": None, "version": "1"},
        {"id": "real@x", "type": "extension", "version": "2", "active": True,
         "userPermissions": {"permissions": ["tabs"], "origins": ["<all_urls>"]},
         "defaultLocale": {"name": "Real Add-on", "description": "does things"}},
    ]}))
    rows = extensions.extract("firefox", base, {})
    titles = {r["title"] for r in rows}
    assert "Real Add-on" in titles, "the add-on after the theme must still be listed"
    real = [r for r in rows if r["title"] == "Real Add-on"][0]
    assert json.loads(real["extra"])["description"] == "does things"


# ---- FV-041: Firefox preferences keep the profile and whole value ----
def test_firefox_preferences_keep_the_profile_and_value(tmp_path):
    base = tmp_path / "Profiles"
    prof = base / "ab.default"
    prof.mkdir(parents=True)
    (prof / "prefs.js").write_text(
        'user_pref("browser.startup.homepage", "https://home.example/?a=1&b=2");\n'
        'user_pref("services.sync.username", "me@example.com");\n')
    rows = preference_mining.extract("firefox", base, {})
    by = {r["title"]: r for r in rows}
    assert "homepage" in by
    # the profile is the profile folder, not its parent
    assert Path(by["homepage"]["profile"]).name == "ab.default"
    # the whole value is kept, including the query string
    assert by["homepage"]["url"] == "https://home.example/?a=1&b=2"


# ---- FV-060 + FV-038: Top Sites rank and the predictor table ----
def test_top_sites_rank_is_not_a_visit_count(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    con = sqlite3.connect(prof / "Top Sites")
    con.execute("CREATE TABLE top_sites (url TEXT, url_rank INTEGER, title TEXT, redirects TEXT)")
    con.execute("INSERT INTO top_sites VALUES ('https://top.example/', 0, 'Top', '')")
    con.commit()
    con.close()
    rows = [r for r in visited_links.extract("chrome", prof / "History", {}) if r["artifact"] == "top_site"]
    assert rows and rows[0]["visit_count"] is None, "rank 0 must not read as 0 visits"
    assert json.loads(rows[0]["extra"])["rank"] == 0


def test_network_predictor_uses_the_right_table(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    con = sqlite3.connect(prof / "Network Action Predictor")
    con.execute("CREATE TABLE network_action_predictor (id TEXT, user_text TEXT, url TEXT, number_of_hits INTEGER, number_of_misses INTEGER)")
    con.execute("INSERT INTO network_action_predictor VALUES ('1','bank','https://bank.example/',9,1)")
    con.commit()
    con.close()
    rows = [r for r in visited_links.extract("chrome", prof / "History", {}) if r["artifact"] == "url_prediction"]
    assert rows and rows[0]["url"] == "https://bank.example/"
