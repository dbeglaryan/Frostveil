import json
from pathlib import Path
from datetime import datetime, timezone
from . import utils

# Chromium-family browsers that use TransportSecurity
_CHROMIUM_BROWSERS = {"chrome", "edge", "brave", "opera", "opera_gx",
                      "vivaldi", "yandex", "chromium"}


def _unix_ts_to_iso(ts):
    """Convert a Unix timestamp (seconds, possibly float) to ISO format."""
    return utils.utc_from_seconds(ts)


def extract(browser, path: Path, meta):
    """
    Extract HSTS entries from Chromium's TransportSecurity JSON file.
    Firefox uses a different mechanism and is skipped.
    """
    rows = []

    if browser not in _CHROMIUM_BROWSERS:
        return rows

    ts_file = path.parent / "TransportSecurity"
    if not ts_file.exists():
        return rows

    try:
        raw = ts_file.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as e:
        utils.record_issue("hsts", ts_file, e)
        return rows

    # Current Chromium writes {"sts": [ {host, expiry, ...} ], "version": 2};
    # older builds wrote a host -> entry map.
    if isinstance(data.get("sts"), list):
        entries = [(e.get("host", ""), e) for e in data["sts"] if isinstance(e, dict)]
    else:
        entries = [(d, e) for d, e in data.items() if isinstance(e, dict)]

    for domain, entry in entries:
        expiry = entry.get("expiry")
        sts_observed = entry.get("sts_observed")
        mode = entry.get("mode", "")
        include_subs = entry.get("sts_include_subdomains", False)

        extra = json.dumps({
            "domain": domain,
            "mode": mode,
            "sts_include_subdomains": include_subs,
            "expiry": _unix_ts_to_iso(expiry),
            "sts_observed": _unix_ts_to_iso(sts_observed),
        })

        rows.append({
            **meta,
            "browser": browser,
            "artifact": "hsts_entry",
            "profile": str(path.parent),
            "url": domain,
            "title": mode,
            "visit_count": 0,
            "visit_time_utc": _unix_ts_to_iso(sts_observed),  # the expiry date is not an event
            "extra": extra,
        })

    if rows:
        utils.log_line(f"HSTS extracted {len(rows)} entries from {ts_file}")

    return rows


def summarize(rows):
    """Summarize HSTS extraction results."""
    hsts_rows = [r for r in rows if r.get("artifact") == "hsts_entry"]
    now = datetime.now(timezone.utc)
    expired = 0
    active = 0
    subs_enforced = 0

    for r in hsts_rows:
        extra = json.loads(r.get("extra", "{}"))
        exp_str = extra.get("expiry")
        if exp_str:
            exp_dt = utils.parse_utc(exp_str)
            if exp_dt and exp_dt < now:
                expired += 1
            else:
                active += 1
        else:
            active += 1
        if extra.get("sts_include_subdomains"):
            subs_enforced += 1

    return {
        "total_entries": len(hsts_rows),
        "expired_count": expired,
        "active_count": active,
        "subdomains_enforced": subs_enforced,
    }
