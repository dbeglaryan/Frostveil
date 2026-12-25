"""
FrostVeil Cache Forensics — extract cached pages, images, API responses.

Chromium uses a custom disk cache format (blockfile or simple cache).
This module parses both formats to recover cached web content metadata.
"""
import struct, json, re
from pathlib import Path
from . import utils

def extract(browser, path: Path, meta) -> list:
    rows = []
    if browser in ("chrome", "edge"):
        _extract_chromium_cache(browser, path, meta, rows)
    elif browser == "firefox":
        _extract_firefox_cache(path, meta, rows)
    return rows

# ---------------------------------------------------------------------------
# Chromium Simple Cache parser
# ---------------------------------------------------------------------------

# Simple cache entry header (at the end of _0 stream files)
SIMPLE_EOF_MAGIC = 0xd4a018c8
SIMPLE_INITIAL_MAGIC = 0xfcfb6d1ba7725c30

# Chromium block-file cache index magic (little-endian uint32 at the start of "index")
_BLOCKFILE_MAGIC = 0xC103CAC3


def _extract_chromium_cache(browser, path, meta, rows):
    """Extract Chromium Simple Cache entries. Block-file caches are reported, not guessed."""
    cache_dir = path.parent / "Cache" / "Cache_Data"
    if not cache_dir.exists():
        cache_dir = path.parent / "Cache"
    if not cache_dir.exists():
        return

    # Old Chrome/Edge on Windows use the block-file format, which this reader does
    # not parse. Scanning the data files would report links inside cached pages as
    # if they were visits, so report the format instead of inventing rows.
    index = cache_dir / "index"
    if index.exists():
        try:
            magic = struct.unpack_from("<I", index.read_bytes(), 0)[0]
            if magic == _BLOCKFILE_MAGIC:
                utils.record_issue("cache_forensics", cache_dir,
                                   "block-file cache format is not supported", status="unsupported_schema")
                return
        except (struct.error, OSError):
            pass

    try:
        # Simple cache format: files named with hex hash
        # Each entry file has: key (URL) embedded in the data
        count = 0
        for entry_file in cache_dir.iterdir():
            if not entry_file.is_file():
                continue
            if entry_file.name in ("index", "index-dir", "the-real-index"):
                continue
            if entry_file.stat().st_size < 40:
                continue

            try:
                entry = _parse_simple_cache_entry(entry_file)
                if entry and entry.get("url"):
                    content_type = entry.get("content_type", "")
                    cache_size = entry.get("size", 0)

                    rows.append({
                        **meta, "browser": browser, "artifact": "cache",
                        "profile": str(path.parent),
                        "url": entry["url"],
                        "title": content_type or entry_file.name,
                        "visit_count": None,
                        "visit_time_utc": entry.get("timestamp"),
                        "extra": json.dumps({
                            "content_type": content_type,
                            "size": cache_size,
                            "file": entry_file.name,
                            "response_code": entry.get("response_code", ""),
                            "cache_control": entry.get("cache_control", ""),
                            "server": entry.get("server", ""),
                        })
                    })
                    count += 1
                    if count >= 5000:  # Safety limit
                        break
            except Exception:
                continue

        utils.log_line(f"Cache extracted: {count} entries from {cache_dir}")
    except Exception as e:
        utils.record_issue("cache_forensics", cache_dir, e)

def _parse_simple_cache_entry(filepath: Path) -> dict:
    """
    Parse a Chromium simple cache entry file.

    Simple cache entry format:
    - Stream 0 data (HTTP headers as key-value)
    - Stream 1 data (HTTP response body)
    - EOF record at the end with metadata

    The URL (key) is stored at the beginning after the initial header.
    """
    try:
        data = filepath.read_bytes()
        if len(data) < 24:
            return None

        # Check for simple cache initial magic at the start
        initial_magic = struct.unpack_from("<Q", data, 0)[0]
        if initial_magic != SIMPLE_INITIAL_MAGIC:
            return None  # not a simple-cache entry; do not guess from raw bytes

        # After the 8-byte magic: version(4) + key_length(4) + key_hash(4), padded
        # to 24 bytes by the struct's 8-byte alignment, so the key starts at 24.
        key_length = struct.unpack_from("<I", data, 12)[0]
        if key_length > 2048 or key_length == 0:
            return None

        key_start = 24
        if key_start + key_length > len(data):
            return None

        key = data[key_start:key_start + key_length].decode("utf-8", errors="replace")
        url = _url_from_cache_key(key)
        if not url:
            return None

        result = {
            "url": url,
            "size": len(data),
            "timestamp": _file_time_to_iso(filepath),
        }

        # Try to parse HTTP headers from the data after the key
        headers_start = key_start + key_length
        _parse_http_headers(data[headers_start:], result)

        return result

    except Exception:
        return None

def _url_from_cache_key(key: str) -> str:
    """The real URL inside a simple-cache key.

    Modern keys look like "1/0/_dk_https://top https://frame https://url"; the
    resource URL is the last space-separated part. Older keys are just the URL,
    sometimes behind a numeric "1/" prefix.
    """
    if "_dk_" in key:
        return key.rsplit(" ", 1)[-1] if " " in key else key.split("_dk_", 1)[1]
    if key.startswith(("http://", "https://", "ftp://")):
        return key
    if "/" in key:
        rest = key.split("/", 1)[1]
        if rest.startswith(("http://", "https://")):
            return rest
    return ""


def _parse_http_headers(data: bytes, result: dict):
    """Extract HTTP response headers from cache data."""
    try:
        text = data[:4096].decode("utf-8", errors="replace")

        # Content-Type
        ct_match = re.search(r'content-type:\s*([^\r\n]+)', text, re.IGNORECASE)
        if ct_match:
            result["content_type"] = ct_match.group(1).strip()

        # Response code
        code_match = re.search(r'HTTP/[\d.]+\s+(\d{3})', text)
        if code_match:
            result["response_code"] = code_match.group(1)

        # Cache-Control
        cc_match = re.search(r'cache-control:\s*([^\r\n]+)', text, re.IGNORECASE)
        if cc_match:
            result["cache_control"] = cc_match.group(1).strip()

        # Server
        srv_match = re.search(r'server:\s*([^\r\n]+)', text, re.IGNORECASE)
        if srv_match:
            result["server"] = srv_match.group(1).strip()
    except Exception:
        pass

def _file_time_to_iso(filepath: Path) -> str:
    """Convert file modification time to ISO format."""
    try:
        mtime = filepath.stat().st_mtime
        return utils.utc_from_seconds(mtime)
    except Exception:
        return None

# ---------------------------------------------------------------------------
# Firefox cache2 parser
# ---------------------------------------------------------------------------

def _extract_firefox_cache(path, meta, rows):
    """Extract Firefox cache entries from cache2."""
    if not path.is_dir():
        return
    for prof in utils.firefox_profiles(path):
        cache_dir = prof / "cache2" / "entries"
        if not cache_dir.exists():
            continue

        count = 0
        try:
            for entry_file in cache_dir.iterdir():
                if not entry_file.is_file() or entry_file.stat().st_size < 36:
                    continue

                try:
                    entry = _parse_firefox_cache_entry(entry_file)
                    if entry and entry.get("url"):
                        rows.append({
                            **meta, "browser": "firefox", "artifact": "cache",
                            "profile": str(prof),
                            "url": entry["url"],
                            "title": entry.get("content_type", entry_file.name),
                            "visit_count": None,
                            "visit_time_utc": entry.get("timestamp"),
                            "extra": json.dumps({
                                "content_type": entry.get("content_type", ""),
                                "size": entry.get("size", 0),
                                "file": entry_file.name,
                            })
                        })
                        count += 1
                        if count >= 5000:
                            break
                except Exception:
                    continue

            utils.log_line(f"Firefox cache: {count} entries from {cache_dir}")
        except Exception as e:
            utils.record_issue("cache_forensics", cache_dir, e)

def _parse_firefox_cache_entry(filepath: Path) -> dict:
    """
    Parse a Firefox cache2 entry.
    Metadata is stored at the end of the file in a fixed-size chunk.
    The URL is stored as part of the metadata key.
    """
    try:
        data = filepath.read_bytes()
        if len(data) < 36:
            return None

        # Firefox cache2 stores metadata at the end
        # Last 4 bytes: metadata offset (big-endian)
        meta_offset = struct.unpack_from(">I", data, len(data) - 4)[0]
        if meta_offset >= len(data):
            return None  # do not guess a URL from raw cache bytes

        metadata = data[meta_offset:-4]

        # Metadata format: version(4) + fetch_count(4) + last_fetched(4) + last_modified(4) + frecency(4) + expire(4) + key_size(4) + key
        if len(metadata) < 28:
            return None

        key_size = struct.unpack_from(">I", metadata, 24)[0]
        if key_size > 2048 or key_size == 0:
            return None

        key = metadata[28:28 + key_size].decode("utf-8", errors="replace")
        # Firefox keys are in format: ":<scheme>,<flags>,:http://example.com/path"
        url_match = re.search(r'(https?://[^\x00]+)', key)
        url = url_match.group(1) if url_match else key

        fetch_count = struct.unpack_from(">I", metadata, 4)[0]
        last_fetched = struct.unpack_from(">I", metadata, 8)[0]

        result = {
            "url": url,
            "size": len(data),
            "fetch_count": fetch_count,
            "timestamp": utils.utc_from_seconds(last_fetched),
        }

        _parse_http_headers(data[:4096], result)
        return result

    except Exception:
        return None
