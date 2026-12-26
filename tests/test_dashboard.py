"""The dashboard shows private records, so only the person who started it may read them."""
import http.client
import json
import re
import socket
import threading
from pathlib import Path

import pytest

import server

ROOT = Path(__file__).parent.parent
API = ["artifacts", "ioc", "analysis", "manifest", "timeline", "summary", "search?q=example",
       "artifacts/by_type?type=history", "artifacts/by_browser?browser=chrome", "domain?d=example", "nothing"]


@pytest.fixture
def dashboard(monkeypatch):
    monkeypatch.setattr(server.FrostveilHandler, "data_cache", {
        "artifacts": [{"artifact": "history", "browser": "chrome", "url": "https://one.example/", "title": "t"}]})
    srv, url = server.create_server("127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield srv, url
    srv.shutdown()
    srv.server_close()


def ask(srv, path, headers=None, method="GET"):
    con = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
    con.request(method, path, headers=headers or {})
    reply = con.getresponse()
    body = reply.read()
    con.close()
    return reply, body


def token(url):
    return url.split("#token=")[1]


@pytest.mark.parametrize("route", API)
def test_api_needs_the_token(dashboard, route):
    srv, url = dashboard
    for headers in ({}, {"X-Frostveil-Token": "wrong"}):
        reply, body = ask(srv, "/api/" + route, headers)
        assert reply.status == 401 and b"one.example" not in body
    reply, _ = ask(srv, "/api/" + route, {"X-Frostveil-Token": token(url)})
    assert reply.status == (404 if route == "nothing" else 200)
    assert reply.getheader("Access-Control-Allow-Origin") is None


def test_the_token_is_new_each_time_and_never_sent_to_the_server():
    first, url1 = server.create_server("127.0.0.1", 0)
    second, url2 = server.create_server("127.0.0.1", 0)
    first.server_close()
    second.server_close()
    assert token(url1) != token(url2) and len(token(url1)) >= 32
    assert "?" not in url1, "a browser keeps the part after # to itself"


def test_other_host_names_are_refused(dashboard):
    srv, url = dashboard
    good = {"X-Frostveil-Token": token(url)}
    for path in ("/", "/api/artifacts"):
        assert ask(srv, path, {**good, "Host": f"rebound.example:{srv.server_port}"})[0].status == 403
    assert ask(srv, "/api/artifacts", {**good, "Host": f"localhost:{srv.server_port}"})[0].status == 200


def test_page_loads_with_protective_headers(dashboard):
    srv, _ = dashboard
    for path in ("/", "/app.js", "/style.css", "/favicon.svg", "/favicon.ico", "/frost/frost.css", "/frost/frost-tokens.css",
                 "/frost/fonts/figtree-400.woff2", "/frost/marks/veil-24.png"):
        reply, body = ask(srv, path)
        assert reply.status == 200 and body
        policy = reply.getheader("Content-Security-Policy")
        assert "unsafe-inline" not in policy and "default-src 'none'" in policy and "script-src 'self';" in policy
        assert reply.getheader("X-Content-Type-Options") == "nosniff"


@pytest.mark.parametrize("path", ["/../server.py", "/%2e%2e/server.py", "/..\\server.py", "/README.md", "/frost/../../server.py", "/frost/build.mjs", "//host/share/x"])
def test_only_the_dashboard_files_are_served(dashboard, path):
    reply, body = ask(dashboard[0], path)
    assert reply.status == 404 and b"FrostveilHandler" not in body


def test_other_methods_reveal_nothing(dashboard):
    assert ask(dashboard[0], "/README.md", method="HEAD")[0].status in (405, 501)


def test_reports_that_were_not_made_are_null_not_empty(dashboard):
    srv, url = dashboard
    for route in ("ioc", "analysis", "manifest", "timeline"):
        _, body = ask(srv, "/api/" + route, {"X-Frostveil-Token": token(url)})
        assert json.loads(body) is None


def test_an_idle_connection_does_not_block_others(dashboard):
    srv, _ = dashboard
    idle = socket.create_connection(("127.0.0.1", srv.server_port))
    try:
        assert ask(srv, "/")[0].status == 200
    finally:
        idle.close()


def test_a_port_in_use_is_refused(dashboard):
    with pytest.raises(OSError):
        server.create_server("127.0.0.1", dashboard[0].server_port)


def test_page_has_no_inline_code():
    script = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    page = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"\son[a-z]+\s*=\s*[\"']", script + page)
    assert not re.search(r"<script(?![^>]*\ssrc=)", page)


def test_the_usual_web_port_is_allowed():
    """A browser leaves out the port when it is 80."""
    assert {"127.0.0.1", "localhost", "127.0.0.1:80"} <= server.hosts_for("127.0.0.1", 80)
    assert "localhost" not in server.hosts_for("127.0.0.1", 8080)
