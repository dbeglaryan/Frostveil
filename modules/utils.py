import atexit, hmac, os, sys, shutil, sqlite3, tempfile, threading, hashlib, platform, getpass, socket, subprocess
from pathlib import Path
from datetime import datetime, timezone

VERSION = "2.2.0"

# ---- Time helpers ----
def utc_from_webkit(ts):
    if not ts or ts == 0:
        return None
    try:
        return datetime.fromtimestamp(ts/1e6 - 11644473600, tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError, TypeError):
        return None

def utc_from_unix(ts):
    if not ts or ts == 0:
        return None
    try:
        return datetime.fromtimestamp(ts/1e6, tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError, TypeError):
        return None

def iso_utc(text):
    """Any stored time as STIX/XSD text (...Z), or None. Zone-less input is read as UTC."""
    when = parse_utc(text)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z" if when else None

def row_id(row, extra_fields=()):
    """A stable id for a record. The acquisition time is left out so re-runs keep the same id."""
    import hashlib
    parts = [str(row.get(k, "")) for k in ("browser", "artifact", "url", "title", "visit_time_utc", "profile", "extra")]
    parts += [str(row.get(k, "")) for k in extra_fields]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]

def utc_from_seconds(ts):
    """Seconds since 1970 as UTC text, always with the zone."""
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError, TypeError):
        return None

def parse_utc(text):
    """Any stored time as an aware UTC datetime, or None. Times without a zone are UTC."""
    try:
        when = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        return when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc)

# ---- Hashing ----
def sha256_file(path: Path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

# ---- Metadata ----
def get_metadata():
    meta = {
        "hostname": socket.gethostname(),
        "username": getpass.getuser(),
        "os": platform.platform(),
        "acquired_utc": datetime.now(timezone.utc).isoformat(),
        "local_timezone": datetime.now().astimezone().tzname(),
    }
    # Extended metadata for forensic context
    try:
        meta["python_version"] = platform.python_version()
        meta["arch"] = platform.machine()
        meta["fqdn"] = socket.getfqdn()
    except Exception:
        pass
    return meta

# ---- Logging ----
_log_file = "frostveil.log"

def log_line(msg):
    with open(_log_file, "a", encoding="utf-8") as f:
        f.write(f"[{datetime.now(timezone.utc).isoformat()}] {msg}\n")

def progress(msg):
    print(f"[.] {msg}")

# ---- Manifest ----
def build_manifest(meta, outputs, all_rows, errors):
    import collections
    counts = collections.Counter(r["artifact"] for r in all_rows)
    return {
        "frostveil_version": VERSION,
        "metadata": meta,
        "outputs": {str(f): sha256_file(f) for f in outputs},
        "counts": dict(counts),
        "total_artifacts": len(all_rows),
        "errors": errors,
        "collection_issues": get_issues(),
    }

def sign_manifest(path, key=None):
    """Write an integrity record for the manifest.

    With no key this is only a SHA-256 checksum: it catches accidental change,
    but it is not proof against tampering, because anyone who can run the tool
    can recompute it. Pass a secret key the examiner keeps off the machine for a
    real keyed HMAC-SHA256 signature that a third party cannot forge.
    """
    import json
    try:
        data = Path(path).read_bytes()
        when = datetime.now(timezone.utc).isoformat()
        if key:
            record = {
                "type": "hmac-sha256",
                "keyed": True,
                "signature": hmac.new(key, data, hashlib.sha256).hexdigest(),
                "signed_at": when,
                "signer": f"{getpass.getuser()}@{socket.gethostname()}",
            }
            log_line("Manifest signed with a supplied key (HMAC-SHA256)")
        else:
            record = {
                "type": "integrity-checksum",
                "algorithm": "sha256",
                "value": hashlib.sha256(data).hexdigest(),
                "computed_at": when,
                "note": ("Detects accidental change only. This is NOT proof against "
                         "tampering: anyone who can run the tool can recompute it. "
                         "Use --sign-key with a secret kept off this machine for a "
                         "signature a third party cannot forge."),
            }
            log_line("Manifest integrity checksum written (no signing key supplied)")
        Path(path + ".sig").write_text(json.dumps(record, indent=2), encoding="utf-8")
    except Exception as e:
        log_line(f"Failed to write manifest integrity record: {e}")

# ---- What could not be read ----
_issues = []
_issues_lock = threading.Lock()

def record_issue(extractor, source, error, status=None):
    """Remember a source that could not be read, so the results never look complete when they are not."""
    text = str(error)
    lower = text.lower()
    if status:
        pass
    elif isinstance(error, PermissionError) or "database is locked" in lower:
        status = "locked"
    elif _is_empty_file(source):
        status = "empty"
    elif "not a database" in lower or "malformed" in lower:
        status = "corrupt"
    elif "no such table" in lower or "no such column" in lower:
        status = "unsupported_schema"
    else:
        status = "failed"
    issue = {"extractor": extractor, "source": str(source), "status": status, "message": text}
    with _issues_lock:
        if issue not in _issues:
            _issues.append(issue)
    log_line(f"NOT READ [{status}] {extractor} {source}: {text}")

def get_issues():
    with _issues_lock:
        return sorted(_issues, key=lambda i: (i["source"], i["extractor"]))

def reset_issues():
    with _issues_lock:
        _issues.clear()

def _is_empty_file(path):
    try:
        return Path(path).is_file() and Path(path).stat().st_size == 0
    except OSError:
        return False

# ---- Private temporary copies ----
_run_dir = None
_run_dir_lock = threading.Lock()
_open_copies = []  # Windows cannot delete a copy that a failed parser left open

def _new_copy_dir():
    """A new folder for one copy, inside a folder only this run uses."""
    global _run_dir
    with _run_dir_lock:
        if _run_dir is None:
            _run_dir = Path(tempfile.mkdtemp(prefix="frostveil_"))
        return Path(tempfile.mkdtemp(dir=str(_run_dir)))

def copy_with_vss(path: Path, target: Path) -> Path:
    try:
        output = subprocess.check_output(["vssadmin", "list", "shadows"], text=True, stderr=subprocess.DEVNULL)
        for line in output.splitlines():
            if "Shadow Copy Volume:" in line:
                vol = line.split(":",1)[1].strip()
                candidate = Path(vol) / str(path).lstrip("\\")
                if candidate.exists():
                    shutil.copy2(candidate, target)
                    return target
    except Exception as e:
        log_line(f"VSS fallback failed for {path}: {e}")
    return None

def _fingerprint(files):
    return [(f.stat().st_size, f.stat().st_mtime_ns) if f.exists() else None for f in files]

def safe_copy(path: Path, sidecars: bool = True) -> Path:
    """Copy a file to a private temporary folder and return the copy, or None.

    SQLite keeps its newest records in "-wal" or "-journal" files beside the
    database, so they are copied too. Raw byte carving passes sidecars=False,
    because opening a copy with its WAL changes the copy.
    """
    path = Path(path)
    names = [path.name]
    if sidecars:
        names += [path.name + "-wal", path.name + "-journal"]
    sources = [path.with_name(n) for n in names]
    try:
        if not path.exists():
            return None
        for _attempt in range(3):
            folder = _new_copy_dir()
            before = _fingerprint(sources)
            for source in sources:
                if source.exists():
                    shutil.copy2(source, folder / source.name)
            if _fingerprint(sources) == before:
                return folder / path.name
        record_issue("copy", path, "the file kept changing while it was copied, so records may be missing")
        return folder / path.name
    except PermissionError as e:
        log_line(f"Permission denied copying {path}, trying VSS")
        if sys.platform.startswith("win"):
            vss = copy_with_vss(path, _new_copy_dir() / path.name)
            if vss:
                return vss
        record_issue("copy", path, e)
    except Exception as e:
        record_issue("copy", path, e)
    return None

def open_copy(path: Path):
    """Open a copied database. Text that is not valid UTF-8 is kept as visible \\x bytes."""
    con = sqlite3.connect(str(path), check_same_thread=False)
    _open_copies.append(con)
    con.text_factory = lambda raw: raw.decode("utf-8", "backslashreplace")
    return con

def cleanup_temp():
    """Remove this run's temporary copies. Also runs when the program stops early."""
    global _run_dir
    with _run_dir_lock:
        folder, _run_dir = _run_dir, None
    while _open_copies:
        _open_copies.pop().close()
    if folder is not None:
        shutil.rmtree(str(folder), ignore_errors=True)
        if folder.exists():
            print(f"[!] Could not remove temporary copies in {folder}", file=sys.stderr)

atexit.register(cleanup_temp)

# ---- Text that cannot be written ----
def clean_text(rows):
    """Replace broken characters, such as half an emoji, with a visible code. Returns how many values changed."""
    changed = 0
    for row in rows:
        for key, value in row.items():
            if isinstance(value, str):
                try:
                    value.encode("utf-8")
                except UnicodeEncodeError:
                    row[key] = value.encode("utf-8", "backslashreplace").decode("utf-8")
                    changed += 1
    return changed

# ---- Firefox profiles ----
def firefox_profiles(base: Path):
    """Every folder in base that holds Firefox data, whatever its name."""
    if not base.is_dir():
        return []
    markers = ("places.sqlite", "prefs.js", "cookies.sqlite", "logins.json")
    try:
        return sorted(p for p in base.iterdir()
                      if p.is_dir() and any((p / m).exists() for m in markers))
    except OSError as e:
        record_issue("firefox_profiles", base, e)
        return []

# ---- User home discovery ----
def find_all_user_homes():
    homes = [Path.home()]
    plat = sys.platform
    if plat.startswith("win"):
        # Use HOMEDRIVE or SystemDrive to support non-C: installs
        drive = os.environ.get("HOMEDRIVE", os.environ.get("SystemDrive", "C:"))
        base = Path(f"{drive}/Users")
    elif plat == "darwin":
        base = Path("/Users")
    else:
        base = Path("/home")
    if base.exists():
        found = [p for p in base.iterdir() if p.is_dir()]
        if found:
            homes = found
    return homes

# ---- Browser profile discovery ----
def find_browsers():
    found = {}
    for home in find_all_user_homes():
        plat = sys.platform

        def add(name, path):
            try:
                if path.exists():
                    found.setdefault(name, []).append(path)
            except PermissionError:
                log_line(f"[ACCESS DENIED] Could not access {path} (user={home.name})")
            except Exception as e:
                log_line(f"[ERROR] Failed to check {path}: {e}")

        try:
            if plat.startswith("win"):
                base_local = home / "AppData/Local"
                base_roam  = home / "AppData/Roaming"

                # Chrome: all profiles
                chrome_base = base_local / "Google/Chrome/User Data"
                try:
                    if chrome_base.exists():
                        for prof in chrome_base.glob("*/History"):
                            add("chrome", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Chrome profiles for {home}")

                # Edge: all profiles
                edge_base = base_local / "Microsoft/Edge/User Data"
                try:
                    if edge_base.exists():
                        for prof in edge_base.glob("*/History"):
                            add("edge", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Edge profiles for {home}")

                # Brave
                brave_base = base_local / "BraveSoftware/Brave-Browser/User Data"
                try:
                    if brave_base.exists():
                        for prof in brave_base.glob("*/History"):
                            add("brave", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Brave profiles for {home}")

                # Opera
                opera_base = base_roam / "Opera Software/Opera Stable"
                try:
                    if opera_base.exists():
                        for prof in opera_base.glob("*/History"):
                            add("opera", prof)
                        # Opera stores History in the base dir too
                        hist = opera_base / "History"
                        if hist.exists():
                            add("opera", hist)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Opera profiles for {home}")

                # Opera GX
                operagx_base = base_roam / "Opera Software/Opera GX Stable"
                try:
                    if operagx_base.exists():
                        for prof in operagx_base.glob("*/History"):
                            add("opera_gx", prof)
                        hist = operagx_base / "History"
                        if hist.exists():
                            add("opera_gx", hist)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Opera GX profiles for {home}")

                # Vivaldi
                vivaldi_base = base_local / "Vivaldi/User Data"
                try:
                    if vivaldi_base.exists():
                        for prof in vivaldi_base.glob("*/History"):
                            add("vivaldi", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Vivaldi profiles for {home}")

                # Yandex
                yandex_base = base_local / "Yandex/YandexBrowser/User Data"
                try:
                    if yandex_base.exists():
                        for prof in yandex_base.glob("*/History"):
                            add("yandex", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Yandex profiles for {home}")

                # Chromium
                chromium_base = base_local / "Chromium/User Data"
                try:
                    if chromium_base.exists():
                        for prof in chromium_base.glob("*/History"):
                            add("chromium", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Chromium profiles for {home}")

                # Firefox
                add("firefox", base_roam / "Mozilla/Firefox/Profiles")

                # Waterfox
                add("waterfox", base_roam / "Waterfox/Profiles")

            elif plat == "darwin":
                chrome_base = home / "Library/Application Support/Google/Chrome"
                try:
                    if chrome_base.exists():
                        for prof in chrome_base.glob("*/History"):
                            add("chrome", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Chrome profiles for {home}")

                edge_base = home / "Library/Application Support/Microsoft Edge"
                try:
                    if edge_base.exists():
                        for prof in edge_base.glob("*/History"):
                            add("edge", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Edge profiles for {home}")

                add("safari", home / "Library/Safari/History.db")
                add("firefox", home / "Library/Application Support/Firefox/Profiles")

                # Brave macOS
                brave_base = home / "Library/Application Support/BraveSoftware/Brave-Browser"
                try:
                    if brave_base.exists():
                        for prof in brave_base.glob("*/History"):
                            add("brave", prof)
                except PermissionError:
                    pass

                # Vivaldi macOS
                vivaldi_base = home / "Library/Application Support/Vivaldi"
                try:
                    if vivaldi_base.exists():
                        for prof in vivaldi_base.glob("*/History"):
                            add("vivaldi", prof)
                except PermissionError:
                    pass

                # Chromium macOS
                chromium_base = home / "Library/Application Support/Chromium"
                try:
                    if chromium_base.exists():
                        for prof in chromium_base.glob("*/History"):
                            add("chromium", prof)
                except PermissionError:
                    pass

            else:  # Linux
                chrome_base = home / ".config/google-chrome"
                try:
                    if chrome_base.exists():
                        for prof in chrome_base.glob("*/History"):
                            add("chrome", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Chrome profiles for {home}")

                edge_base = home / ".config/microsoft-edge"
                try:
                    if edge_base.exists():
                        for prof in edge_base.glob("*/History"):
                            add("edge", prof)
                except PermissionError:
                    log_line(f"[ACCESS DENIED] Cannot list Edge profiles for {home}")

                add("firefox", home / ".mozilla/firefox")

                # Brave Linux
                brave_base = home / ".config/BraveSoftware/Brave-Browser"
                try:
                    if brave_base.exists():
                        for prof in brave_base.glob("*/History"):
                            add("brave", prof)
                except PermissionError:
                    pass

                # Vivaldi Linux
                vivaldi_base = home / ".config/vivaldi"
                try:
                    if vivaldi_base.exists():
                        for prof in vivaldi_base.glob("*/History"):
                            add("vivaldi", prof)
                except PermissionError:
                    pass

                # Chromium Linux
                chromium_base = home / ".config/chromium"
                try:
                    if chromium_base.exists():
                        for prof in chromium_base.glob("*/History"):
                            add("chromium", prof)
                except PermissionError:
                    pass

                # Yandex Linux
                yandex_base = home / ".config/yandex-browser"
                try:
                    if yandex_base.exists():
                        for prof in yandex_base.glob("*/History"):
                            add("yandex", prof)
                except PermissionError:
                    pass

        except PermissionError:
            log_line(f"[ACCESS DENIED] Skipping entire home directory {home}")
        except Exception as e:
            log_line(f"[ERROR] Unexpected error scanning {home}: {e}")

    return found
