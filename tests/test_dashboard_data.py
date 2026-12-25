"""The dashboard shows one run, never a mix of two, and knows every kind of record."""
import csv
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import main
import server
from modules import utils

ROOT = Path(__file__).parent.parent
APP = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")


def emitted_types():
    """Every record type written by a module."""
    code = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "modules").glob("*.py"))
    return set(re.findall(r"""["']artifact["']: ["'](\w+)["']""", code)) | set(re.findall(r'^\s+artifact="(\w+)"', code, re.M))


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(server.FrostveilHandler, "data_cache", {})
    monkeypatch.chdir(tmp_path)
    return tmp_path


def cache():
    return server.FrostveilHandler.data_cache


def rows(host, n=3):
    return [{"hostname": host, "browser": "chrome", "artifact": "history", "profile": "p", "url": f"https://{host}.example/{i}",
             "title": "Größe", "visit_count": 1, "visit_time_utc": "2026-10-01T10:00:00+00:00", "extra": ""} for i in range(n)]


def write_run(where, host, fmt="json", **options):
    """A data file, a threat report and a manifest, as one run writes them."""
    where.mkdir(exist_ok=True)
    outputs = main.write_outputs(rows(host), fmt, str(where / f"evidence.{fmt}"), **options)
    (where / "ioc_report.json").write_text(json.dumps({"overall_risk_level": host}), encoding="utf-8")
    outputs.append(where / "ioc_report.json")
    manifest = utils.build_manifest({"hostname": host}, outputs, rows(host), [])
    (where / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return outputs[0]


def test_reports_of_the_same_run_are_shown(folder):
    assert server.load_data(write_run(folder / "a", "alpha")) == 3
    assert cache()["ioc"] == {"overall_risk_level": "alpha"}
    assert cache()["manifest"]["metadata"]["hostname"] == "alpha" and cache()["reports_left_out"] == []


def test_two_cases_are_never_mixed(folder):
    write_run(folder, "beta")  # the current folder holds another case
    data = write_run(folder / "a", "alpha")
    (folder / "a" / "manifest.json").unlink()
    server.load_data(data)
    assert cache()["ioc"] is None and cache()["manifest"] is None
    assert {"ioc_report.json", "manifest.json"} <= set(cache()["reports_left_out"])


def test_a_leftover_report_is_left_out(folder):
    data = write_run(folder, "alpha")
    (folder / "analysis_report.json").write_text("{}", encoding="utf-8")  # not named in this manifest
    server.load_data(data)
    assert cache()["analysis"] is None and cache()["ioc"]
    assert cache()["reports_left_out"] == ["analysis_report.json"]


def test_loading_a_second_case_forgets_the_first(folder):
    server.load_data(write_run(folder / "a", "alpha"))
    second = folder / "b" / "evidence.json"
    second.parent.mkdir()
    shutil.copy(str(write_run(folder / "c", "gamma")), str(second))
    server.load_data(second)
    assert cache()["ioc"] is None and cache()["artifacts"][0]["hostname"] == "gamma"


@pytest.mark.parametrize("fmt", ["csv", "json", "jsonl"])
@pytest.mark.parametrize("compress", [False, True])
def test_every_format_opens(folder, fmt, compress):
    assert server.load_data(write_run(folder, "alpha", fmt, compress=compress)) == 3
    first = cache()["artifacts"][0]
    assert first["hostname"] == "alpha" and first["title"] == "Größe" and first["artifact"] == "history"


def test_a_very_long_csv_value_opens(folder):
    row = dict(rows("alpha")[0], extra="x" * 200000)
    main.write_outputs([row], "csv", "evidence.csv")
    assert server.load_data("evidence.csv") == 1 and csv.field_size_limit() > 200000


def test_the_newest_file_is_opened_when_none_is_named(folder):
    write_run(folder, "old")
    main.write_outputs(rows("new"), "csv", "artifacts_export.csv")
    os.utime("evidence.json", (1, 1))
    server.load_data()
    assert cache()["artifacts"][0]["hostname"] == "new"


@pytest.mark.parametrize("name, content", [
    ("cut.json", b'[{"artifact": "history"'), ("object.json", b'{"overall_risk_level": "HIGH"}'), ("list.json", b"[1, 2]"),
    ("cut.json", gzip.compress(b"[]")[:-9]), ("data.db", b"SQLite format 3\x00"), ("bytes.csv", b"\xff\xfe\x00"), ("other.csv", b"a,b\n1,2\n")])
def test_a_file_that_cannot_be_shown_gives_one_clear_line(folder, name, content):
    Path(name).write_bytes(content)
    with pytest.raises(server.DataError) as problem:
        server.load_data(name)
    assert name in str(problem.value) and "\n" not in str(problem.value)


def test_a_missing_file_gives_a_clear_line():
    with pytest.raises(server.DataError, match="does not exist"):
        server.load_data("nowhere.json")


@pytest.mark.parametrize("options", [["--out", "mine.csv"], ["--format", "sqlite", "--out", "mine.db"], ["--format", "json", "--compress"], ["--per-browser"]])
def test_the_dashboard_after_a_run_shows_that_run(folder, monkeypatch, options):
    write_run(folder, "old")  # an earlier case in the same folder
    monkeypatch.setattr(utils, "find_browsers", lambda: {})
    monkeypatch.setattr(utils, "clean_text", lambda all_rows: all_rows.extend(rows("fresh", 2)))

    def no_server(bind, port):
        raise OSError("stop here")
    monkeypatch.setattr(server, "create_server", no_server)
    monkeypatch.setattr("sys.argv", ["frostveil", "--dashboard"] + options)
    with pytest.raises(SystemExit):
        main.main()
    assert [r["hostname"] for r in cache()["artifacts"]] == ["fresh", "fresh"]
    assert cache()["ioc"] is None and cache()["manifest"]["total_artifacts"] == 2


def test_search_counts_every_match_and_reads_accents_and_paths():
    many = rows("alpha", 250)
    many.append(dict(rows("beta")[0], title="", extra=json.dumps({"address": "Zürich", "file": "C:\\Case\\plan.txt"})))
    server.show_run(many)
    handler = server.FrostveilHandler.__new__(server.FrostveilHandler)
    found = handler._search("alpha.example")
    assert found["total"] == 250 and found["truncated"] and len(found["rows"]) == server.SEARCH_LIMIT
    assert handler._search("zürich")["total"] == 1 and handler._search("c:\\case\\plan")["total"] == 1
    assert handler._search("")["total"] == 0


def test_every_record_type_has_a_page_of_its_own():
    known = set(re.findall(r'"(\w+)"', " ".join(re.findall(r"types: \[([^\]]*)\]", APP))))
    # These few are shown under "Other records", like those of a plugin
    assert emitted_types() - known == {"top_site", "shortcut", "url_prediction", "hsts_entry"}
    flags = set(re.findall(r'flag: "(--[a-z-]+)"', APP))
    assert flags and all(f'"{flag}"' in (ROOT / "main.py").read_text(encoding="utf-8") for flag in flags)


def test_the_page_never_builds_html_from_text():
    for way in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser"):
        assert way not in APP, way


def test_every_class_and_token_exists():
    page = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    own = (ROOT / "ui" / "style.css").read_text(encoding="utf-8")
    parts = (ROOT / "ui" / "frost" / "frost.css").read_text(encoding="utf-8")
    tokens = (ROOT / "ui" / "frost" / "frost-tokens.css").read_text(encoding="utf-8")
    report = (ROOT / "modules" / "html_report.py").read_text(encoding="utf-8")
    for name in set(re.findall(r"\bfr-[a-z-]*[a-z]\b", APP + page + report)):
        assert "." + name in parts, name
    for name in set(re.findall(r"var\((--fr-[a-z0-9-]+)", own)):
        assert name + ":" in tokens, name
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b(?=[^{]*;)", own), "colours come from the tokens"


def test_nothing_is_loaded_from_the_internet():
    for path in [ROOT / "ui" / n for n in ("index.html", "app.js", "style.css", "frost/frost.css", "frost/frost-tokens.css")]:
        links = set(re.findall(r"https?://[^\s\"')]+", path.read_text(encoding="utf-8")))
        assert links <= {"http://www.w3.org/2000/svg"}, path.name


def test_json_under_the_default_file_name_opens(folder):
    # --format json without --out writes to artifacts_export.csv
    main.write_outputs(rows("alpha"), "json", "artifacts_export.csv")
    assert server.load_data() == 3 and cache()["artifacts"][0]["hostname"] == "alpha"


def test_rare_line_ends_inside_a_title_do_not_cut_a_json_line(folder):
    title = "a\u2028b\u2029c\x85d"
    main.write_outputs([dict(rows("alpha")[0], title=title)] * 2, "jsonl", "evidence.jsonl")
    assert server.load_data("evidence.jsonl") == 2 and cache()["artifacts"][0]["title"] == title


def test_one_site_is_found_when_other_records_have_no_address():
    server.show_run(rows("alpha", 1) + [dict(rows("beta")[0], url=None)])
    handler = server.FrostveilHandler.__new__(server.FrostveilHandler)
    assert len(handler._domain_detail("alpha.example")) == 1


def test_the_start_does_not_wait_for_the_name_of_the_computer(monkeypatch):
    """That lookup can take half a minute on a Mac."""
    monkeypatch.setattr("socket.getfqdn", lambda *a: pytest.fail("the name of the computer was looked up"))
    with server.DashboardServer(("127.0.0.1", 0), server.FrostveilHandler) as started:
        assert started.server_port == started.server_address[1]


def test_the_link_appears_at_once_when_the_output_is_not_a_window(folder):
    """As in Docker without -t: the link is the only way in, so it must not wait in a buffer."""
    data = folder / "\u0434\u0435\u043b\u043e.json"  # a name the old Windows character set does not have
    data.write_text(json.dumps(rows("alpha")), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUNBUFFERED", "PYTHONUTF8")}
    env["PYTHONIOENCODING"] = "cp1252"
    program = subprocess.Popen([sys.executable, str(ROOT / "server.py"), "--data", str(data), "--port", "0", "--no-open"],
                               cwd=str(folder), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    said = []
    reader = threading.Thread(target=lambda: said.extend(iter(program.stdout.readline, b"")), daemon=True)
    reader.start()
    try:
        for _ in range(100):
            if any(b"#token=" in line for line in said) or program.poll() is not None:
                break
            time.sleep(0.05)
        assert any(b"#token=" in line for line in said), b"".join(said).decode("cp1252")
    finally:
        program.kill()
        program.wait()
        reader.join(5)
        program.stdout.close()
