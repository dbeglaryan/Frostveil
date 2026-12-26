"""Results must say what was measured, and never present a guess or a gap as a fact."""
import json
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

import pytest

import main
from modules import (analyzer, anti_forensics, cache_forensics, favicon_forensics, history, hsts,
                     ioc_engine, media_history, password_audit, report, utils)

UTC = timezone.utc
NOW = datetime.now(UTC)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(utils.tempfile, "tempdir", str(temp))
    monkeypatch.setattr(utils, "_log_file", str(tmp_path / "frostveil.log"))
    utils.reset_issues()
    yield
    utils.cleanup_temp()


def row(artifact="history", url="https://a.example/", when=None, **more):
    return {"artifact": artifact, "browser": "chrome", "profile": "p1", "url": url, "title": "",
            "visit_count": 1, "visit_time_utc": when, "extra": "", **more}


# ---- FV-018: one kind of time ----
def test_every_time_helper_states_utc(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    for text in (cache_forensics._file_time_to_iso(f), hsts._unix_ts_to_iso(1790000000),
                 media_history._utc_from_epoch_s(1790000000 + 11644473600), utils.utc_from_unix(1790000000000000)):
        assert text.endswith("+00:00")


@pytest.mark.parametrize("text", ["2026-12-01T10:00:00", "2026-12-01T10:00:00Z", "2026-12-01T12:00:00+02:00"])
def test_parse_utc_accepts_every_form(text):
    assert utils.parse_utc(text) == datetime(2026, 12, 1, 10, tzinfo=UTC)
    assert utils.parse_utc("nonsense") is None and utils.parse_utc(None) is None


def test_mixed_times_do_not_stop_the_scans():
    rows = [row(when=f"2026-12-01T10:{i:02d}:00+00:00") for i in range(20)] + [row("cache", when="2026-12-01T10:00:00")]
    ioc_engine.analyze_all(rows)
    assert anti_forensics.detect_timestamp_anomalies(rows, {}) == []


def test_real_future_visits_are_still_found():
    future = (NOW + timedelta(days=30)).isoformat()
    found = anti_forensics.detect_timestamp_anomalies([row(when=future)], {})
    assert [f["title"] for f in found] == ["TIMESTAMP_MANIPULATION"]


def test_an_expiry_date_is_not_an_event(tmp_path):
    future = NOW.timestamp() + 86400 * 300
    (tmp_path / "TransportSecurity").write_text(json.dumps({"abc=": {"expiry": future, "sts_observed": 1790000000}}))
    rows = hsts.extract("chrome", tmp_path / "History", {})
    assert rows[0]["visit_time_utc"] == hsts._unix_ts_to_iso(1790000000)
    assert json.loads(rows[0]["extra"])["expiry"] == hsts._unix_ts_to_iso(future)
    assert anti_forensics.detect_timestamp_anomalies(rows, {}) == []
    assert hsts.summarize(rows)["active_count"] == 1


# ---- X03-02: night means night where the computer is ----
def local_rows(hour, artifact="history"):
    day = datetime(2026, 11, 3, hour, 0).astimezone()
    return [row(artifact, when=(day + timedelta(minutes=i)).astimezone(UTC).isoformat()) for i in range(30)]


def test_night_uses_local_time_and_names_the_zone():
    found = [f for f in ioc_engine.analyze_all(local_rows(3))["time_anomalies"] if f["type"] == "night_activity"]
    assert len(found) == 1 and "local time" in found[0]["detail"]


@pytest.mark.parametrize("rows", [local_rows(18), local_rows(11), local_rows(3, "cookie")])
def test_day_browsing_and_cookies_are_not_night_activity(rows):
    assert ioc_engine.analyze_all(rows)["time_anomalies"] == []


# ---- FV-022, FV-044: visits are visits ----
def visited_profile(folder):
    folder.mkdir(parents=True)
    con = sqlite3.connect(folder / "History")
    con.executescript("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);"
                      "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);")
    def webkit(day, minute):
        return int((datetime(2026, 11, day, 9, minute, tzinfo=UTC).timestamp() + 11644473600) * 1e6)
    sites = ["mail.example", "news.example", "work.example"]
    for i, site in enumerate(sites, 1):
        con.execute("INSERT INTO urls VALUES (?,?,?,5,?)", (i, f"https://{site}/", site, webkit(5, i)))
        con.executemany("INSERT INTO visits(url,visit_time) VALUES (?,?)", [(i, webkit(d, i)) for d in range(1, 6)])
    con.execute("INSERT INTO urls VALUES (4,'https://once.example/','once',1,?)", (webkit(5, 9),))
    con.execute("INSERT INTO visits(url,visit_time) VALUES (4,?)", (webkit(5, 9),))
    con.commit()
    con.close()
    return folder / "History"


def test_each_visit_counts(tmp_path):
    source = visited_profile(tmp_path / "p")
    rows = history.extract("chrome", source, {})
    visits = history.extract_visits("chrome", source)
    assert len(rows) == 4 and len(visits) == 16
    result = analyzer.full_analysis(rows + [row("bookmark", "https://never.example/"), row("cookie", "https://mail.example/")], visits)
    assert result["session_reconstruction"]["total_sessions"] == 5
    domains = {d["domain"]: d for d in result["domain_intel"]["top_50_domains"]}
    assert domains["mail.example"]["visits"] == 5 and domains["mail.example"]["active_days"] == 5
    assert "never.example" not in domains
    assert result["domain_intel"]["one_time_domains_sample"] == ["once.example"]
    assert result["domain_intel"]["basis"] == "every recorded visit"


def test_without_visit_records_the_limit_is_stated():
    rows = [row(when="2026-12-01T10:00:00+00:00", visit_count=7), row("credential", visit_count=99)]
    result = analyzer.full_analysis(rows)
    assert result["domain_intel"]["top_50_domains"][0]["visits"] == 7
    assert "last visit" in result["domain_intel"]["basis"]
    assert "last visit" in result["session_reconstruction"]["basis"]


def test_a_profile_without_visit_records_is_kept_and_named(tmp_path):
    source = visited_profile(tmp_path / "p")
    rows = history.extract("chrome", source, {}) + [row(url="https://other.example/", profile="p2", when="2026-11-02T10:00:00+00:00")]
    result = analyzer.full_analysis(rows, history.extract_visits("chrome", source))
    assert "other.example" in {d["domain"] for d in result["domain_intel"]["top_50_domains"]}
    assert "except 1 profile" in result["domain_intel"]["basis"]


# ---- FV-021: a shared username is not a shared password ----
def login(site, user, password):
    return row("credential", f"https://{site}/login", title=user, extra=json.dumps({"password": password}))


def test_shared_username_is_not_called_password_reuse():
    rows = [login("a.example", "sam", "first-Pass-1"), login("b.example", "sam", "other-Pass-2")]
    found = analyzer.full_analysis(rows)["credential_analysis"]
    assert found["shared_usernames"] == {"sam": ["a.example", "b.example"]}
    assert "reuse_risk" not in found
    assert password_audit.analyze_all(rows)["reused_passwords"] == 0


def test_same_password_on_two_sites_is_reuse_but_two_profiles_are_not():
    same = "same-Pass-3"
    assert password_audit.analyze_all([login("a.example", "sam", same), login("b.example", "kim", same)])["reused_passwords"] == 1
    assert password_audit.analyze_all([login("a.example", "sam", same)] * 2)["reused_passwords"] == 0


def test_unread_passwords_are_not_reported_as_no_reuse():
    result = password_audit.analyze_all([login("a.example", "sam", "<encrypted>")])
    assert result["total_analyzed"] == 0 and result["reuse_status"] == "not determinable"


# ---- FV-019: an icon without history proves little ----
def icon(url, profile="p1"):
    return row("favicon", url, profile=profile, extra=json.dumps({"icon_url": url + "i"}))


def test_icon_without_history_is_worded_as_a_lead():
    rows = [icon("https://gone.example/"), row(url="https://here.example/")]
    found = favicon_forensics.cross_reference_with_history(rows[:1], rows)
    extra = json.loads(found[0]["extra"])
    assert extra["evidence"] == "favicon_without_history_match" and extra["forensic_significance"] == "LOW"
    assert "expired" in extra["possible_reasons"]


def test_profiles_are_compared_with_their_own_history():
    rows = [icon("https://x.example/", "p1"), row(url="https://x.example/", profile="p2"), row(url="https://y.example/", profile="p1")]
    assert len(favicon_forensics.cross_reference_with_history(rows[:1], rows)) == 1


def test_bookmarks_are_not_leads():
    rows = [icon("https://b.example/"), row("bookmark", "https://b.example/"), row(url="https://y.example/")]
    assert favicon_forensics.cross_reference_with_history(rows[:1], rows) == []


def test_unread_history_is_not_assessed():
    rows = [icon("https://x.example/")]
    assert favicon_forensics.cross_reference_with_history(rows, rows) == []
    assert [i["status"] for i in utils.get_issues()] == ["not_assessed"]


# ---- FV-048: the worst category leads, and gaps are named ----
def test_exposure_is_not_averaged_away():
    rows = [row("credential") for _ in range(10)] + [row("credit_card") for _ in range(4)]
    found = analyzer.full_analysis(rows, collected={"credentials", "autofill"})["privacy_exposure"]
    assert found["overall_exposure_score"] == 100
    assert "web_storage" in found["not_collected"] and "web_storage" not in found["category_scores"]


def test_small_amounts_do_not_round_to_nothing():
    found = analyzer.full_analysis([row()], collected=set())["privacy_exposure"]
    assert found["category_scores"]["browsing_history"] == 1


# ---- whole run ----
def test_a_failing_scan_does_not_lose_the_case(tmp_path, monkeypatch, capsys):
    source = visited_profile(tmp_path / "chrome" / "Default")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(utils, "find_browsers", lambda: {"chrome": [source]})

    def broken(_rows):
        raise RuntimeError("scan broke")
    monkeypatch.setattr(main.ioc_engine, "analyze_all", broken)
    monkeypatch.setattr(sys, "argv", ["frostveil", "--format", "json", "--out", "case.json", "--ioc-scan", "--analyze", "--report", "--html-report"])
    main.main()
    manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    assert any("scan broke" in e for e in manifest["errors"])
    assert not (work / "ioc_report.json").exists()
    analysis = json.loads((work / "analysis_report.json").read_text(encoding="utf-8"))
    assert analysis["session_reconstruction"]["total_sessions"] == 5
    text = (work / "report.md").read_text(encoding="utf-8")
    assert "Password reuse detected" not in text and "every recorded visit" in text
    assert "scan broke" in capsys.readouterr().out


# ---- FV-045: app-bound and empty passwords are not counted as decrypted ----
def test_undecrypted_passwords_are_not_counted_as_decrypted():
    rows = [
        login("real.example", "a", "actual-Password-1"),      # truly decrypted
        login("v20.example", "b", "<v20:app_bound_encrypted>"),  # app-bound, not decrypted
        login("fail.example", "c", "<decryption_failed>"),    # could not decrypt
        login("empty.example", "d", ""),                       # empty, not a real password
    ]
    found = analyzer.full_analysis(rows)["credential_analysis"]
    assert found["decrypted_count"] == 1, "only the one real password is decrypted"
    assert found["total_credentials"] == 4


def test_cleaning_up_leaves_the_files_of_other_programs_alone(tmp_path, monkeypatch):
    import tempfile
    from modules import opsec
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    for name in ("copy_of_my_thesis.docx", "artifact_1.zip", "fv_notes.txt"):
        (tmp_path / name).write_text("not ours")
    (tmp_path / "frostveil.log").write_text("ours")
    opsec.cleanup_all_traces()
    left = {p.name for p in tmp_path.iterdir()}
    assert {"artifact_1.zip", "copy_of_my_thesis.docx", "fv_notes.txt"} <= left and "frostveil.log" not in left
