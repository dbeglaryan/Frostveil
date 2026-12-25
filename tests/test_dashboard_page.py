"""The dashboard page in a real browser, with stored text that tries to become code."""
import html
import json
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

import server
from tests.test_dashboard_data import emitted_types

NASTY = "\"><img src=x onerror=\"window.hit=1\"><script>window.hit=1</script>&quot;'); window.hit=1; ('"
WHEN = "2026-10-14T21:39:12+00:00"


def find_browser():
    for name in ("google-chrome", "chromium", "chrome", "msedge"):
        if shutil.which(name):
            return shutil.which(name)
    for base in filter(None, map(os.environ.get, ("ProgramFiles", "ProgramFiles(x86)"))):
        for path in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe"):
            if (Path(base) / path).exists():
                return str(Path(base) / path)
    mac = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    return str(mac) if mac.exists() else None


def nasty_case():
    keys = ("password", "value", "detail", "source", "service", "type", "content_type", "classification", "icon_url",
            "match", "description", "category", "user_agent", "version", "address", "insecurity_type")
    rows = [{"artifact": a, "browser": NASTY, "profile": NASTY, "url": NASTY, "title": NASTY, "visit_count": 1,
             "visit_time_utc": WHEN, "extra": json.dumps({k: k + " " + NASTY for k in keys})}
            for a in sorted(emitted_types()) + ["from_a_plugin", "constructor", "__proto__"]]
    rows += [{"artifact": "history", "browser": "chrome", "profile": "p", "url": f"https://news.example/{i}",
              "title": "News", "visit_count": 1, "visit_time_utc": f"2026-09-{i % 28 + 1:02d}T10:00:00+00:00", "extra": ""} for i in range(250)]
    rows.append({"artifact": "address", "browser": "chrome", "profile": "p", "url": "", "title": "Home", "visit_count": 1,
                 "visit_time_utc": None, "extra": json.dumps({"address": "Zürich"})})
    finding = {"type": NASTY, "severity": NASTY, "url": NASTY, "detail": "made-up reason " + NASTY,
               "browser": NASTY, "artifact": "history", "timestamp": WHEN}
    ioc = {"overall_risk_level": NASTY, "overall_risk_score": NASTY, "urls_scanned": 3, "critical_findings": [finding],
           "critical_count": 131, "time_anomalies": [finding]}
    analysis = {"download_analysis": {"high_risk_count": 1, "risky_downloads": [
                    {"file": NASTY[-100:], "source": NASTY, "risk_score": 90, "timestamp": WHEN}]},
                "credential_analysis": {"shared_usernames": {NASTY: [NASTY]}},
                "privacy_exposure": {"category_scores": {NASTY: 50}, "not_collected": [NASTY]}}
    manifest = {"metadata": {"hostname": NASTY, "username": NASTY, "os": NASTY, "acquired_utc": NASTY},
                "collection_issues": [{"status": NASTY, "source": NASTY}]}
    return rows, ioc, analysis, manifest


@pytest.mark.parametrize("width", [1440, 600])
def test_every_page_shows_stored_text_as_text(tmp_path, monkeypatch, width):
    browser = find_browser()
    if not browser:
        pytest.skip("no Chrome or Edge on this computer")
    monkeypatch.setattr(server.FrostveilHandler, "data_cache", {})
    rows, ioc, analysis, manifest = nasty_case()
    server.show_run(rows, ioc, analysis, manifest, data_file=NASTY, left_out=[NASTY])

    page = (server.UI_DIR / "index.html").read_text(encoding="utf-8")
    (tmp_path / "check.html").write_text(page.replace("</body>", '<script src="/check.js"></script></body>'), encoding="utf-8")
    monkeypatch.setitem(server.UI_FILES, "/check", (str(tmp_path / "check.html"), "text/html"))
    monkeypatch.setitem(server.UI_FILES, "/check.js", (str(Path(__file__).parent / "dashboard_check.js"), "text/javascript"))

    srv, url = server.create_server("127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        done = subprocess.run(
            [browser, "--headless=new", "--disable-gpu", "--no-first-run", f"--window-size={width},900",
             "--user-data-dir=" + str(tmp_path / "profile"), "--virtual-time-budget=30000", "--dump-dom",
             url.replace("/#", "/check#")], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90)
    except subprocess.TimeoutExpired:
        pytest.skip("the browser did not finish")
    finally:
        srv.shutdown()
        srv.server_close()
    text = done.stdout.decode("utf-8", "replace")
    if "<html" not in text:
        pytest.skip("the browser did not start")
    result = re.search(r'data-result="([^"]*)"', text)
    assert result, "the check did not finish"
    assert json.loads(html.unescape(result.group(1))) == []
