"""Reports and exports must be valid, complete, and must not leak secrets."""
import csv
import io
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

import main
from modules import export_formats, html_report, pdf_report, report, utils

TS_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(\+00:00|Z)$")


def rows_with_everything():
    return [
        {"browser": "chrome", "artifact": "history", "profile": "p1", "url": "https://news.example/a|b",
         "title": "Pipe | and `tick` and =SUM(1)", "visit_count": 3, "visit_time_utc": "2026-12-01T10:00:00+00:00", "extra": ""},
        {"browser": "chrome", "artifact": "credential", "profile": "p1", "url": "https://bank.example/login",
         "title": "sam@example.com", "visit_count": None, "visit_time_utc": "2026-12-01T11:00:00+00:00",
         "extra": json.dumps({"password": "hunter2-secret"})},
        {"browser": "chrome", "artifact": "cookie", "profile": "p1", "url": ".bank.example",
         "title": "SID", "visit_count": None, "visit_time_utc": None,
         "extra": json.dumps({"value": "a-live-session-token", "classification": "session/auth"})},
        {"browser": "chrome", "artifact": "download", "profile": "p1", "url": "https://files.example/setup.exe",
         "title": "C:/Users/me/Downloads/setup.exe", "visit_count": None, "visit_time_utc": "2026-12-01T12:00:00+00:00", "extra": ""},
        {"browser": "firefox", "artifact": "bookmark", "profile": "p2", "url": "https://café.example/dra   ",
         "title": "Арм 日本 café", "visit_count": None, "visit_time_utc": None, "extra": ""},
    ]


def manifest_for(rows, **more):
    import collections
    base = {"frostveil_version": utils.VERSION, "metadata": {"hostname": "H", "username": "u", "os": "Windows",
            "acquired_utc": "2026-12-22T09:00:00+00:00"},
            "counts": dict(collections.Counter(r["artifact"] for r in rows)),
            "total_artifacts": len(rows), "errors": [], "collection_issues": [], "outputs": {}}
    base.update(more)
    return base


# ---- X04-02, X04-06: valid timestamps and stable ids ----
@pytest.mark.parametrize("export", ["stix", "case", "elasticsearch", "bodyfile"])
def test_exports_use_valid_timestamps(tmp_path, export):
    rows = rows_with_everything()
    path = getattr(export_formats, "export_" + export)(rows, str(tmp_path / "out"))
    text = Path(path).read_text(encoding="utf-8")
    assert "+00:00Z" not in text
    for stamp in re.findall(r'"(?:created|modified|first_observed|last_observed|@timestamp|valid_from)":\s*"([^"]+)"', text):
        assert TS_PATTERN.match(stamp), stamp


def test_elasticsearch_ids_are_stable_and_distinct(tmp_path):
    # Two cookies that differ only in their extra value must get different ids (the real bug)
    rows = [{"browser": "chrome", "artifact": "cookie", "profile": "p1", "url": ".a.example",
             "title": "SID", "visit_time_utc": None, "extra": json.dumps({"value": "one"})},
            {"browser": "chrome", "artifact": "cookie", "profile": "p1", "url": ".a.example",
             "title": "SID", "visit_time_utc": None, "extra": json.dumps({"value": "two"})}]
    first = export_formats.export_elasticsearch(rows, output_path=str(tmp_path / "a.ndjson"))
    ids = [json.loads(l)["index"]["_id"] for l in Path(first).read_text(encoding="utf-8").splitlines()[::2]]
    assert len(ids) == 2 and ids[0] != ids[1], "records that differ must get different ids"
    # A later run keeps the same ids, so a re-import updates rather than duplicates
    second = export_formats.export_elasticsearch(rows, output_path=str(tmp_path / "b.ndjson"))
    assert ids == [json.loads(l)["index"]["_id"] for l in Path(second).read_text(encoding="utf-8").splitlines()[::2]]


# ---- X04-05: bodyfile survives pipes ----
def test_bodyfile_round_trips_a_pipe(tmp_path):
    path = export_formats.export_bodyfile(rows_with_everything(), str(tmp_path / "b.txt"))
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        assert len(line.split("|")) == 11, line
        name = line.split("|")[1]
        assert "\n" not in name
        # mactime decodes %XX, so the original pipe comes back
        assert "|" in name.replace("%7C", "|") or "news.example" not in name


# ---- X04-15, X04-16: no secrets leak ----
def test_exports_do_not_carry_passwords_or_cookie_values(tmp_path):
    rows = rows_with_everything()
    for export in ("stix", "case", "elasticsearch"):
        text = Path(getattr(export_formats, "export_" + export)(rows, str(tmp_path / export))).read_text(encoding="utf-8")
        assert "hunter2-secret" not in text and "a-live-session-token" not in text


def test_html_report_escapes_and_hides_secrets(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rows = rows_with_everything()
    pwd = {"total_analyzed": 1, "average_score": 10, "reused_passwords": 0, "common_passwords_found": 1,
           "strength_distribution": {"critical": 1}, "reuse_status": "checked",
           "weakest_passwords": [{"url": "https://x.example/<img>", "username": "aaaa", "score": 3,
                                  "issues": ["repeated_chars(aaa)"]}]}
    out = html_report.generate(manifest_for(rows), None,
                               {"credential_analysis": {"shared_usernames": {"<script>x": ["<b>"]}}}, pwd,
                               output_path=str(tmp_path / "r.html"))
    text = Path(out).read_text(encoding="utf-8")
    assert "<script>x" not in text and "<img>" not in text
    assert "<script" not in text.split("</style>")[1].replace('<script type="application/json"', "")


# ---- X04-11: PDF is readable ----
def test_pdf_keeps_accents_and_marks_other_scripts(tmp_path):
    rows = rows_with_everything()
    m = manifest_for(rows); m["metadata"]["hostname"] = "café-Арм日本-PC"
    out = pdf_report.generate(m, None, None, None, output_path=str(tmp_path / "r.pdf"))
    raw = Path(out).read_bytes()
    assert raw.startswith(b"%PDF-1.4") and raw.rstrip().endswith(b"%%EOF")
    assert b"/Encoding /WinAnsiEncoding" in raw
    body = raw.decode("latin-1")
    assert "caf\xe9" in body  # é survives as WinAnsi
    assert "???" not in body  # other scripts become a visible code, not bare ?


# ---- X04-13: the manifest covers the reports, and is signed last ----
def test_manifest_lists_the_reports_and_is_signed_over_them(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "find_browsers", lambda: {"chrome": []})
    work = tmp_path / "w"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr("sys.argv", ["frostveil", "--format", "json", "--out", "case.json",
                                     "--report", "--html-report", "--stix"])
    main.main()
    manifest = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    named = set(manifest["outputs"])
    assert {"report.md", "frostveil_report.html", "frostveil_stix.json"} <= named
    assert "frostveil.log" not in named and "manifest.json" not in named
    for name, digest in manifest["outputs"].items():
        if (work / name).exists():
            assert utils.sha256_file(work / name) == digest


# ---- X04-14: lists say how much was cut ----
def test_reports_say_how_many_findings_there_are(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ioc = {"overall_risk_score": 90, "overall_risk_level": "CRITICAL", "total_iocs": 131,
           "critical_count": 131, "high_count": 0, "medium_count": 0,
           "critical_findings": [{"type": "t", "severity": 90, "url": f"https://e{i}.example/", "detail": "d"} for i in range(50)],
           "high_findings": [], "medium_findings": [], "time_anomalies": [], "exfiltration_indicators": [], "urls_scanned": 200}
    text = Path(report.generate(manifest_for([]), ioc, None)).read_text(encoding="utf-8")
    assert "131" in text and "50" in text and "Showing" in text


# ---- X04-08, X04-19: CSV and output naming ----
def test_csv_is_excel_ready(tmp_path):
    rows = rows_with_everything()
    out = main.write_outputs(rows, "csv", str(tmp_path / "out.csv"))
    raw = (tmp_path / "out.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM for Excel
    parsed = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    assert len(parsed) == len(rows)  # no blank line between rows


def test_spreadsheet_safe_csv_defuses_formulas(tmp_path):
    rows = [{"browser": "chrome", "artifact": "history", "profile": "p", "url": "https://x.example/",
             "title": "=SUM(A1:A9)", "visit_count": 1, "visit_time_utc": None, "extra": ""}]
    main.write_outputs(rows, "csv", str(tmp_path / "out.csv"), spreadsheet_safe=True)
    safe = (tmp_path / "out.spreadsheet.csv").read_text(encoding="utf-8-sig")
    assert "'=SUM(A1:A9)" in safe  # the formula cell is prefixed so a spreadsheet shows it as text
    exact = (tmp_path / "out.csv").read_text(encoding="utf-8-sig")
    assert "=SUM(A1:A9)" in exact and "'=SUM" not in exact  # the evidence copy is unchanged


def test_version_is_one_constant():
    assert utils.build_manifest({}, [], [], [])["frostveil_version"] == utils.VERSION == "2.2.0"
    for path in ("modules/report.py", "modules/pdf_report.py", "modules/html_report.py", "modules/opsec.py"):
        assert "2.0.0" not in Path(path).read_text(encoding="utf-8")
        assert "v2.0 " not in Path(path).read_text(encoding="utf-8")


def test_html_report_is_one_file_in_the_shared_look(tmp_path):
    # Fonts, logo and styles are inside, so it opens anywhere and prints in the light colours
    out = html_report.generate(manifest_for(rows_with_everything()), None, None, None, output_path=str(tmp_path / "r.html"))
    text = Path(out).read_text(encoding="utf-8")
    assert 'data-app="veil"' in text and "@media print" in text and "data:font/woff2;base64," in text
    assert 'url("fonts/' not in text and 'url("marks/' not in text and not re.search(r"(src|href)=|https?://(?![a-z|]+\.example)", text)
    assert "default-src 'none'" in text


def test_html_report_says_what_was_not_checked(tmp_path):
    out = html_report.generate(manifest_for([], collection_issues=[{"status": "locked", "source": "C:/p/Cookies"}]), None, None, None,
                               output_path=str(tmp_path / "r.html"))
    text = Path(out).read_text(encoding="utf-8")
    assert "The threat scan was not run." in text and "Not checked" in text
    assert "Results are incomplete" in text and "C:/p/Cookies" in text


def test_html_report_escapes_every_value(tmp_path):
    bad = '"><img src=x onerror=alert(1)>'
    finding = {"type": bad, "severity": bad, "url": bad, "detail": bad}
    ioc = {"overall_risk_score": bad, "overall_risk_level": bad, "urls_scanned": bad, "critical_count": 131, "critical_findings": [finding],
           "high_findings": [finding], "medium_findings": [finding], "time_anomalies": [finding], "exfiltration_indicators": [finding]}
    analysis = {"privacy_exposure": {"category_scores": {bad: 5}, "not_collected": [bad]},
                "domain_intel": {"unique_domains": 1, "top_50_domains": [{"domain": bad, "visits": bad, "active_days": bad}]},
                "download_analysis": {"high_risk_count": 1, "risky_downloads": [{"file": bad, "source": bad, "extension": bad, "risk_score": 90}]}}
    audit = {"total_analyzed": 1, "average_score": bad, "strength_distribution": {bad: bad},
             "weakest_passwords": [{"url": bad, "username": bad, "score": bad, "issues": [bad]}]}
    case = manifest_for([], metadata=dict.fromkeys(("hostname", "username", "os", "acquired_utc"), bad), counts={bad: 1},
                        outputs={bad: bad}, errors=[bad], collection_issues=[{"status": bad, "source": bad}])
    text = Path(html_report.generate(case, ioc, analysis, audit, output_path=str(tmp_path / "r.html"))).read_text(encoding="utf-8")
    assert "<img" not in text and "1 of 131" in text


def test_reports_end_with_the_real_version(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert utils.VERSION in Path(report.generate(manifest_for([]))).read_text(encoding="utf-8").splitlines()[-1]
    for name in ("report.md",):
        assert "{VERSION}" not in Path(name).read_text(encoding="utf-8")
