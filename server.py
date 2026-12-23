"""
Frostveil Dashboard Server — local-only web interface for forensic analysis.

Serves the SPA dashboard and provides a JSON API over the extraction results.
Zero dependencies — uses Python's built-in http.server.

Usage:
    python server.py                         # auto-detect latest results
    python server.py --data evidence.json    # specify data file
    python server.py --port 9090             # custom port
    python server.py --bind 0.0.0.0          # allow LAN access (careful)
"""
import argparse, hmac, json, os, secrets, sys, webbrowser, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

BASE_DIR = Path(__file__).parent
UI_DIR = BASE_DIR / "ui"


# The only files the dashboard serves
UI_FILES = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/app.js": ("app.js", "application/javascript"),
    "/style.css": ("style.css", "text/css"),
}

# Stored page titles and links come from other people's websites. Even if one
# slipped into the page as markup, this keeps the browser from running it.
CONTENT_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                  "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
                  "frame-ancestors 'none'")


class DashboardServer(ThreadingHTTPServer):
    """One idle connection must not block the page, and two cases must not share a port."""
    daemon_threads = True
    # On Windows this option would let a second dashboard start on a port already in use
    allow_reuse_address = os.name != "nt"

    token = None
    allowed_hosts = None  # None means any, used when listening on every network address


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
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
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
        ioc = self._get_data("ioc")
        analysis = self._get_data("analysis")
        manifest = self._get_data("manifest")

        if not artifacts:
            return {"error": "no data loaded"}

        from collections import Counter
        type_counts = Counter(r.get("artifact", "") for r in artifacts)
        browser_counts = Counter(r.get("browser", "") for r in artifacts)

        return {
            "total_artifacts": len(artifacts),
            "artifact_types": dict(type_counts),
            "browsers": dict(browser_counts),
            "metadata": manifest.get("metadata", {}),
            "risk_level": ioc.get("overall_risk_level", "N/A") if ioc else "N/A",
            "risk_score": ioc.get("overall_risk_score", 0) if ioc else 0,
            "total_iocs": ioc.get("total_iocs", 0) if ioc else 0,
            "privacy_score": (analysis.get("privacy_exposure", {}).get("overall_exposure_score", 0)
                              if analysis else 0),
        }

    def _search(self, query):
        artifacts = self._get_data("artifacts")
        if not query or not artifacts:
            return []
        results = []
        for r in artifacts:
            searchable = f"{r.get('url','')} {r.get('title','')} {r.get('extra','')}".lower()
            if query in searchable:
                results.append(r)
            if len(results) >= 200:
                break
        return results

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
            url = r.get("url", "")
            if domain in url:
                results.append(r)
        return results

    def _protective_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CONTENT_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")

    def _json_response(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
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
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Content-Length", len(data))
            self._protective_headers()
            self.end_headers()
            self.wfile.write(data)
        except FileNotFoundError:
            self.send_error(404, f"File not found: {filepath.name}")


def create_server(bind="127.0.0.1", port=8080):
    """Start listening. Returns the server and the only link that opens it."""
    srv = DashboardServer((bind, port), FrostveilHandler)
    port = srv.server_port
    srv.token = secrets.token_urlsafe(24)
    everywhere = bind in ("", "0.0.0.0", "::")
    if not everywhere:
        srv.allowed_hosts = {f"{h}:{port}" for h in (bind.lower(), "127.0.0.1", "localhost")}
    if bind not in ("127.0.0.1", "localhost"):
        print(f"[!] WARNING: other computers on the network can reach this dashboard on {bind}.")
        print("    The connection is not encrypted. Anyone with the full link below can read every record.")
    # Browsers never send the part after "#" to a server, so it stays out of logs
    return srv, f"http://{'127.0.0.1' if everywhere else bind}:{port}/#token={srv.token}"


def load_data(data_file=None):
    """Load extraction results into the handler's cache."""
    cache = FrostveilHandler.data_cache

    # Auto-detect files if not specified
    base = Path(".")

    # Artifacts data
    if data_file:
        p = Path(data_file)
        if p.exists():
            if p.suffix == ".json":
                cache["artifacts"] = json.loads(p.read_text(encoding="utf-8"))
            elif p.suffix == ".csv":
                import csv
                with open(p, "r", encoding="utf-8") as f:
                    cache["artifacts"] = list(csv.DictReader(f))
    else:
        # Auto-detect: look for common output names
        for candidate in ["artifacts_export.json", "artifacts_export.csv",
                          "evidence.json", "evidence.csv"]:
            p = base / candidate
            if p.exists():
                if p.suffix == ".json":
                    cache["artifacts"] = json.loads(p.read_text(encoding="utf-8"))
                elif p.suffix == ".csv":
                    import csv
                    with open(p, "r", encoding="utf-8") as f:
                        cache["artifacts"] = list(csv.DictReader(f))
                print(f"[+] Loaded artifacts from {candidate}")
                break

    # Load supplementary files
    for name, filename in [("ioc", "ioc_report.json"),
                           ("analysis", "analysis_report.json"),
                           ("manifest", "manifest.json"),
                           ("timeline", "timeline.json")]:
        p = base / filename
        if p.exists():
            try:
                cache[name] = json.loads(p.read_text(encoding="utf-8"))
                print(f"[+] Loaded {name} from {filename}")
            except Exception as e:
                print(f"[!] Failed to load {filename}: {e}")

    total = len(cache.get("artifacts", []))
    print(f"[+] Total artifacts in memory: {total:,}")
    return total


def main():
    ap = argparse.ArgumentParser(
        prog="frostveil-dashboard",
        description="Frostveil Dashboard — local web interface for forensic analysis"
    )
    ap.add_argument("--data", help="Path to artifacts JSON/CSV file")
    ap.add_argument("--port", type=int, default=8080, help="Server port (default: 8080)")
    ap.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    ap.add_argument("--no-open", action="store_true", help="Don't auto-open browser")
    args = ap.parse_args()

    total = load_data(args.data)
    if total == 0:
        print("\n[!] No artifact data found. Run extraction first:")
        print("    python main.py --full --format json --out artifacts_export.json")
        print("    python server.py")
        print("\n    Or specify a data file:")
        print("    python server.py --data /path/to/artifacts.json")
        sys.exit(1)

    try:
        server, url = create_server(args.bind, args.port)
    except OSError as e:
        print(f"[!] Could not start on port {args.port}: {e}")
        print("    Another dashboard may be open. Close it or choose another port with --port.")
        sys.exit(1)

    print(f"\n{'='*50}")
    print(f"  FROSTVEIL DASHBOARD")
    print(f"  {url}")
    print(f"  Press Ctrl+C to stop")
    print(f"{'='*50}\n")

    if not args.no_open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Dashboard stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
