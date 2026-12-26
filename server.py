"""
FrostVeil dashboard server: a web page for one case, on this computer only.

Serves the page and a JSON API over the collected records.
No dependencies, only Python's built-in http.server.

Usage:
    python server.py                         # open the newest results in this folder
    python server.py --data evidence.json    # specify data file
    python server.py --port 9090             # custom port
    python server.py --bind 0.0.0.0          # allow LAN access (careful)
"""
import argparse, csv, gzip, hashlib, hmac, io, json, os, secrets, socketserver, sys, webbrowser, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from modules.terminal import paint, prepare_output

BASE_DIR = Path(__file__).parent
UI_DIR = BASE_DIR / "ui"


# The only files the dashboard serves
UI_FILES = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/app.js": ("app.js", "application/javascript"),
    "/style.css": ("style.css", "text/css"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
}
for _folder, _ending, _type in (("frost", "css", "text/css"), ("frost/fonts", "woff2", "font/woff2"),
                                ("frost/marks", "png", "image/png"), ("frost/marks", "svg", "image/svg+xml")):
    for _file in (UI_DIR / _folder).glob("*." + _ending):
        if _file.name == "frost-tailwind.css":  # for programs that use Tailwind
            continue
        UI_FILES["/%s/%s" % (_folder, _file.name)] = ("%s/%s" % (_folder, _file.name), _type)

# Stored page titles and links come from other people's websites. Even if one
# slipped into the page as markup, this keeps the browser from running it.
CONTENT_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                  "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
                  "frame-ancestors 'none'")


SEARCH_LIMIT = 200

# What one run writes next to its data
REPORTS = {"ioc": "ioc_report.json", "analysis": "analysis_report.json", "timeline": "timeline.json"}
DATA_FILES = [stem + ending for stem in ("artifacts_export", "evidence") for ending in (".json", ".jsonl", ".csv")]


class DashboardServer(ThreadingHTTPServer):
    """One idle connection must not block the page, and two cases must not share a port."""
    daemon_threads = True
    request_queue_size = 128  # with the usual 5, Windows can refuse a file of the page
    # On Windows this option would let a second dashboard start on a port already in use
    allow_reuse_address = os.name != "nt"

    token = None
    allowed_hosts = None  # None means any, used when listening on every network address

    def server_bind(self):
        # The one of HTTPServer also looks up the full name of the computer, which can take half a minute on a Mac
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class FrostveilHandler(BaseHTTPRequestHandler):
    """Serves the UI and the JSON API."""

    data_cache = {}  # Class-level cache for loaded data

    def log_message(self, fmt, *args):
        # Quieter logging
        if args and "/api/" in str(args[0]):
            return
        super().log_message(fmt, *args)

    def do_GET(self):
        allowed = self.server.allowed_hosts
        if allowed is not None and self.headers.get("Host", "").lower() not in allowed:
            self.send_error(403, "Forbidden")
            return

        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/"):
            sent = self.headers.get("X-Frostveil-Token", "")
            if not hmac.compare_digest(sent.encode("utf-8", "replace"), self.server.token.encode()):
                self._json_response({"error": "open the dashboard with the link printed in the terminal"}, 401)
                return
            self._handle_api(path, parsed)
        elif path in UI_FILES:
            name, content_type = UI_FILES[path]
            self._serve_file(UI_DIR / name, content_type)
        else:
            self.send_error(404, "Not found")

    def _handle_api(self, path, parsed):
        params = parse_qs(parsed.query)

        if path == "/api/artifacts":
            self._json_response(self._get_data("artifacts"))
        elif path == "/api/ioc":
            self._json_response(self.data_cache.get("ioc"))
        elif path == "/api/analysis":
            self._json_response(self.data_cache.get("analysis"))
        elif path == "/api/manifest":
            self._json_response(self.data_cache.get("manifest"))
        elif path == "/api/timeline":
            self._json_response(self.data_cache.get("timeline"))
        elif path == "/api/summary":
            self._json_response(self._build_summary())
        elif path == "/api/search":
            query = params.get("q", [""])[0].lower()
            self._json_response(self._search(query))
        elif path == "/api/artifacts/by_type":
            atype = params.get("type", [""])[0]
            self._json_response(self._filter_by_type(atype))
        elif path == "/api/artifacts/by_browser":
            browser = params.get("browser", [""])[0]
            self._json_response(self._filter_by_browser(browser))
        elif path == "/api/domain":
            domain = params.get("d", [""])[0]
            self._json_response(self._domain_detail(domain))
        else:
            self._json_response({"error": "unknown endpoint"}, 404)

    def _get_data(self, key):
        if key in self.data_cache:
            return self.data_cache[key]
        return {}

    def _build_summary(self):
        artifacts = self._get_data("artifacts")
        if not artifacts:
            return {"error": "no data loaded"}
        ioc = self._get_data("ioc") or {}
        analysis = self._get_data("analysis") or {}
        manifest = self._get_data("manifest") or {}

        from collections import Counter
        return {
            "total_artifacts": len(artifacts),
            "artifact_types": dict(Counter(r.get("artifact", "") for r in artifacts)),
            "browsers": dict(Counter(r.get("browser", "") for r in artifacts)),
            "metadata": manifest.get("metadata", {}),
            "risk_level": ioc.get("overall_risk_level", "N/A"),
            "risk_score": ioc.get("overall_risk_score", 0),
            "total_iocs": ioc.get("total_iocs", 0),
            "privacy_score": analysis.get("privacy_exposure", {}).get("overall_exposure_score", 0),
            "data_file": self.data_cache.get("data_file", ""),
            "reports_left_out": self.data_cache.get("reports_left_out", []),
        }

    def _search(self, query):
        """Every matching record is counted. At most SEARCH_LIMIT of them are sent."""
        found = [r for r in self._get_data("artifacts") or [] if query and query in _search_text(r)]
        return {"total": len(found), "truncated": len(found) > SEARCH_LIMIT, "rows": found[:SEARCH_LIMIT]}

    def _filter_by_type(self, atype):
        artifacts = self._get_data("artifacts")
        return [r for r in artifacts if r.get("artifact") == atype]

    def _filter_by_browser(self, browser):
        artifacts = self._get_data("artifacts")
        return [r for r in artifacts if r.get("browser") == browser]

    def _domain_detail(self, domain):
        artifacts = self._get_data("artifacts")
        if not domain:
            return []
        results = []
        for r in artifacts:
            url = str(r.get("url") or "")
            if domain in url:
                results.append(r)
        return results

    def _protective_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CONTENT_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")

    def _json_response(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self._protective_headers()
        self.end_headers()
        self.wfile.write(body)

    def _serve_file(self, filepath, content_type):
        try:
            data = filepath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type + ("; charset=utf-8" if "text" in content_type or "javascript" in content_type else ""))
            self.send_header("Content-Length", len(data))
            self._protective_headers()
            self.end_headers()
            self.wfile.write(data)
        except FileNotFoundError:
            self.send_error(404, f"File not found: {filepath.name}")


def hosts_for(bind, port):
    """The names a browser may use for this dashboard. It leaves out the port when it is 80."""
    names = {bind.lower(), "127.0.0.1", "localhost"}
    return {f"{name}:{port}" for name in names} | (names if port == 80 else set())


def create_server(bind="127.0.0.1", port=8080):
    """Start listening. Returns the server and the only link that opens it."""
    srv = DashboardServer((bind, port), FrostveilHandler)
    port = srv.server_port
    srv.token = secrets.token_urlsafe(24)
    everywhere = bind in ("", "0.0.0.0", "::")
    if not everywhere:
        srv.allowed_hosts = hosts_for(bind, port)
    if bind not in ("127.0.0.1", "localhost"):
        print(f"[!] WARNING: other computers on the network can reach this dashboard on {bind}.")
        print("    The connection is not encrypted. Anyone with the full link below can read every record.")
    # Browsers never send the part after "#" to a server, so it stays out of logs
    return srv, f"http://{'127.0.0.1' if everywhere else bind}:{port}/#token={srv.token}"


class DataError(Exception):
    """The file cannot be shown. The message says why, in one line."""


def _search_text(row):
    """What a person sees in a record, in lower case. `extra` is JSON, where é and \\ are written as codes."""
    extra = row.get("extra") or ""
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            pass
    if not isinstance(extra, str):
        extra = json.dumps(extra, ensure_ascii=False, default=str).replace("\\\\", "\\")
    return " ".join(str(row.get(k) or "") for k in ("browser", "profile", "artifact", "url", "title")).lower() + " " + extra.lower()


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_records(path):
    """The records in a CSV, JSON or JSON Lines file, also when it was written with --compress."""
    path = Path(path)
    try:
        raw = path.read_bytes()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
    except (OSError, EOFError) as e:
        raise DataError(f"{path.name} could not be read: {e}")
    if raw.startswith(b"SQLite format 3"):
        raise DataError(f"{path.name} is a SQLite file. The dashboard reads CSV, JSON and JSON Lines.")
    try:
        text = raw.decode("utf-8-sig")
        if text.lstrip()[:1] not in ("[", "{") and path.name.lower().endswith((".csv", ".csv.gz")):
            csv.field_size_limit(2 ** 31 - 1)  # stored values can be longer than the usual limit
            rows = [{k: v for k, v in row.items() if k} for row in csv.DictReader(io.StringIO(text, newline=""))]
        elif text.lstrip().startswith("["):
            rows = json.loads(text)
        else:
            rows = [json.loads(line) for line in text.split("\n") if line.strip()]
    except (ValueError, csv.Error) as e:
        raise DataError(f"{path.name} is damaged or not a list of records: {e}")
    if not all(isinstance(r, dict) and "artifact" in r for r in rows):
        raise DataError(f"{path.name} is not a list of FrostVeil records.")
    return rows


def _reports_of_the_same_run(data_file):
    """The reports made together with this data file, and the names of those that were not.

    The manifest lists the SHA-256 of every file of its run. A report counts only when
    the manifest names both the data file and that report, so two cases never mix.
    """
    digest = _sha256(data_file)
    folders = [Path(data_file).parent]
    if folders[0].resolve() != Path(".").resolve():
        folders.append(Path("."))
    left_out = []
    for folder in folders:
        manifest = None
        if (folder / "manifest.json").exists():
            try:
                manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
                hashes = set(manifest["outputs"].values())
            except (ValueError, KeyError, TypeError, AttributeError, OSError):
                manifest = None
        same = manifest is not None and digest in hashes
        found = {"manifest": manifest} if same else {}
        if not same and (folder / "manifest.json").exists():
            left_out.append("manifest.json")
        for name, filename in REPORTS.items():
            path = folder / filename
            if not path.exists():
                continue
            if same and _sha256(path) in hashes:
                try:
                    found[name] = json.loads(path.read_text(encoding="utf-8"))
                    continue
                except ValueError:
                    pass
            left_out.append(filename)
        if same:
            return found, left_out
    return {}, left_out


def show_run(rows, ioc=None, analysis=None, manifest=None, data_file="", timeline=None, left_out=()):
    """Put one run into the dashboard, and nothing of any earlier one."""
    FrostveilHandler.data_cache.clear()
    FrostveilHandler.data_cache.update(artifacts=rows, ioc=ioc, analysis=analysis, manifest=manifest,
                                       timeline=timeline, data_file=data_file, reports_left_out=list(left_out))


def load_data(data_file=None):
    """Load a data file, and the reports of the same run. Returns the number of records."""
    if data_file:
        path = Path(data_file)
        if not path.exists():
            raise DataError(f"{path} does not exist.")
    else:
        there = [Path(name) for name in DATA_FILES if Path(name).exists()]
        if not there:
            raise DataError("There is no data file in this folder.")
        path = max(there, key=lambda p: p.stat().st_mtime)

    rows = read_records(path)
    found, left_out = _reports_of_the_same_run(path)
    show_run(rows, data_file=path.name, left_out=left_out, **found)
    print(f"[+] {len(rows):,} records from {path.name}" + (f", with {', '.join(sorted(found))}" if found else ""))
    if left_out:
        print(f"[!] Not shown, because they do not belong to this data file: {', '.join(left_out)}")
    return len(rows)


def main():
    prepare_output()
    ap = argparse.ArgumentParser(
        prog="frostveil-dashboard",
        description="FrostVeil dashboard: look at one case in the browser, on this computer only"
    )
    ap.add_argument("--data", help="Data file: CSV, JSON or JSON Lines, also compressed")
    ap.add_argument("--port", type=int, default=8080, help="Server port (default: 8080)")
    ap.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--no-open", action="store_true", help="Don't auto-open browser")
    args = ap.parse_args()

    try:
        problem = None if load_data(args.data) else "The data file holds no records."
    except DataError as e:
        problem = str(e)
    if problem:
        print(f"\n[!] {problem}")
        print("    Collect records first, then open them:")
        source = Path(sys.argv[0]).suffix == ".py"  # or installed, with commands of its own
        print(f"    {'python main.py' if source else 'frostveil'} --full --format json --out evidence.json")
        print(f"    {'python server.py' if source else 'frostveil-dashboard'} --data evidence.json")
        sys.exit(1)

    try:
        server, url = create_server(args.bind, args.port)
    except OSError as e:
        print(f"[!] Could not start on port {args.port}: {e}")
        print("    Another dashboard may be open. Close it or choose another port with --port.")
        sys.exit(1)

    print(f"\n{paint('FrostVeil dashboard', 'accent')}\n  {url}\n  Press Ctrl+C to stop\n")

    if not args.no_open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
