"""
FrostVeil HTML report: one file that opens in any browser, without the internet.

The styles, fonts and logo are those of the dashboard (ui/frost) and are written into the
file. It holds no script. Every value from the case goes through _e() first.
"""
import base64
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from . import utils

LOOK = Path(__file__).resolve().parent.parent / "ui" / "frost"
KINDS = {"woff2": "font/woff2", "png": "image/png", "svg": "image/svg+xml"}


def _look():
    """The shared styles, with their fonts and pictures inside."""
    try:
        css = (LOOK / "frost-tokens.css").read_text("utf-8") + (LOOK / "frost.css").read_text("utf-8")
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)

        def inside(found):
            path = LOOK / found.group(1)
            data = base64.b64encode(path.read_bytes()).decode()
            return f'url("data:{KINDS[path.suffix[1:]]};base64,{data}")'
        return re.sub(r'url\("((?:fonts|marks)/[^"]+)"\)', inside, css)
    except OSError as e:
        # A plain page is better than no report
        utils.log_line(f"HTML report: the styles could not be read ({e})")
        return ""


def _e(value):
    return escape("" if value is None else str(value), quote=True)


def _words(name):
    text = str(name or "").replace("_", " ")
    text = re.sub(r"\b(ip|url|dns|usb|id|pii|hsts)\b", lambda found: found.group().upper(), text)
    return _e(text[:1].upper() + text[1:])


def _n(value):
    return f"{value:,}" if isinstance(value, (int, float)) else _e(value)


def _many(n, one, more=None):
    return f"{_n(n)} {one if n == 1 else more or one + 's'}"


def _when(value):
    """14 October 2026, 21:39:12 UTC. A time that cannot be read is shown as it is stored."""
    moment = utils.parse_utc(value)
    return f"{moment.day} {moment:%B %Y, %H:%M:%S} UTC" if moment else _e(value)


def _level(score):
    score = score if isinstance(score, (int, float)) else 0
    n = 4 if score >= 80 else 3 if score >= 60 else 2 if score >= 40 else 1
    return (f'<span class="fr-level" data-level="{n}"><i></i><i></i><i></i><i></i>'
            f'{("Low", "Medium", "High", "Critical")[n - 1]}</span>')


def _path(value):
    return f'<span class="fr-path">{_e(value)}</span>'


def _table(heads, rows):
    """heads: names, with '#' in front for a column of numbers. rows: cells that are already HTML."""
    right = [h.startswith("#") for h in heads]

    def cells(tag, values):
        return "".join(f'<{tag}{" class=fr-num" if r else ""}>{v}</{tag}>' for v, r in zip(values, right))
    body = "".join(f"<tr>{cells('td', row)}</tr>" for row in rows)
    return (f'<div class="fr-table-wrap"><table class="fr-table"><thead><tr>{cells("th", [h.lstrip("#") for h in heads])}'
            f"</tr></thead><tbody>{body}</tbody></table></div>")


def _panel(title, inside, fact=""):
    fact = f'<p class="fr-note fr-faint">{fact}</p>' if fact else ""
    return f'<section class="fr-panel"><div class="fr-panel-head"><h2>{title}</h2>{fact}</div>{inside}</section>'


def _facts(pairs):
    return ('<div class="fr-panel-body"><dl class="fr-facts">'
            + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in pairs if value) + "</dl></div>")


def _shown(rows, total):
    return f"{len(rows)} of {_n(total)}" if total > len(rows) else _n(total)


def _notice(title, lines):
    return ('<div class="fr-notice fr-notice-warn"><svg class="fr-icon" viewBox="0 0 24 24" aria-hidden="true">'
            '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/>'
            f'<path d="M12 17h.01"/></svg><div class="fr-grow"><h3>{title}</h3>{"".join(f"<p>{x}</p>" for x in lines)}</div></div>')


def _threats(ioc):
    out = []
    for name in ("critical", "high", "medium"):
        found = ioc.get(name + "_findings") or []
        if found:
            out.append(_panel(f"{name.capitalize()} findings", _table(
                ["Severity", "Finding", "Address", "Why"],
                [[_level(f.get("severity")), _words(f.get("type")), _path(f.get("url", "")), _e(f.get("detail", ""))] for f in found]),
                _shown(found, max(ioc.get(name + "_count") or 0, len(found)))))
    other = (ioc.get("time_anomalies") or []) + (ioc.get("exfiltration_indicators") or [])
    if other:
        out.append(_panel("Unusual behaviour", _table(["Severity", "Finding", "Why"], [
            [_level(f.get("severity")), _words(f.get("type")), _e(f.get("detail", ""))] for f in other]), _n(len(other))))
    return out


def _passwords(audit):
    strengths = "".join(f'<li class="fr-row"><span class="fr-grow">{_words(k)}</span><span class="fr-num">{_n(v)}</span></li>'
                        for k, v in (audit.get("strength_distribution") or {}).items())
    out = [_panel("Password check", _facts([
        ("Checked", _n(audit["total_analyzed"])), ("Average strength", f'{_n(audit.get("average_score", 0))} of 100'),
        ("Used again", _n(audit.get("reused_passwords", 0))), ("On the list of common ones", _n(audit.get("common_passwords_found", 0)))])
        + f'<ul class="fr-list fr-panel-body">{strengths}</ul>')]
    weakest = audit.get("weakest_passwords") or []
    if weakest:
        out.append(_panel("Weakest passwords", _table(["Address", "User name", "#Strength", "Why"], [
            [_path(w.get("url", "")), _e(w.get("username", "")), _n(w.get("score", "")), _e(", ".join(map(str, w.get("issues", []))))]
            for w in weakest]), "The passwords themselves are not in this report"))
    return out


def generate(manifest, ioc_report=None, analysis=None, password_audit=None,
             output_path="frostveil_report.html"):
    """Write the report. Steps that were not run are named as not run, never shown as zero."""
    meta = manifest.get("metadata", {})
    counts = manifest.get("counts", {})
    total = manifest.get("total_artifacts", sum(counts.values()))
    analysis = analysis or {}
    domains = analysis.get("domain_intel") or {}
    privacy = analysis.get("privacy_exposure") or {}
    downloads = analysis.get("download_analysis") or {}
    sessions = analysis.get("session_reconstruction") or {}
    logins = analysis.get("credential_analysis") or {}
    not_run = "Not checked"

    if ioc_report:
        found = (sum(max(ioc_report.get(k + "_count") or 0, len(ioc_report.get(k + "_findings") or [])) for k in ("critical", "high", "medium"))
                 + len(ioc_report.get("time_anomalies") or []) + len(ioc_report.get("exfiltration_indicators") or []))
        answer = (f"The threat scan has {_many(found, 'finding')} to look at." if found else "The threat scan found no known pattern.")
        risk = f'{_words(str(ioc_report.get("overall_risk_level", "")).lower())}, {_n(ioc_report.get("overall_risk_score", 0))} of 100'
    else:
        answer, risk = "The threat scan was not run.", not_run

    parts = []
    issues = manifest.get("collection_issues") or []
    if issues:
        parts.append(_notice(f"Results are incomplete: {_many(len(issues), 'source')} could not be fully read",
                             [f'{_words(i.get("status"))}: {_path(i.get("source", ""))}' for i in issues]))
    parts.append(f'<section class="fr-panel fr-panel-main"><h2 class="fr-hero">{_many(total, "record")} of {_many(len(counts), "kind")}.'
                 f'<span>{answer}</span></h2></section>')
    kinds = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    case = _panel("This case", _facts([
        ("Computer", _e(meta.get("hostname", ""))), ("User", _e(meta.get("username", ""))), ("System", _e(meta.get("os", ""))),
        ("Collected", _when(meta.get("acquired_utc"))), ("Risk", risk),
        ("Addresses checked", _n(ioc_report.get("urls_scanned", 0)) if ioc_report else not_run),
        ("Saved logins", _n(logins.get("total_credentials", 0)) if logins else not_run),
        ("Different sites", _n(domains.get("unique_domains", 0)) if domains else not_run),
        ("Browsing sessions", _n(sessions.get("total_sessions", 0)) if sessions else not_run)]))
    exposed = ""
    if privacy.get("category_scores"):
        missing = privacy.get("not_collected")
        exposed = _panel("How much is exposed", _table(["Part", "#0 is nothing, 100 is a lot"], [
            [_words(k), _n(v)] for k, v in sorted(privacy["category_scores"].items(), key=lambda x: x[1], reverse=True)])
            + (f'<p class="fr-panel-foot fr-note fr-quiet">Not collected: {", ".join(map(_words, missing))}</p>' if missing else ""))
    parts.append(f'<div class="fr-columns fr-columns-even">{case}{exposed}</div>' if exposed else case)

    if ioc_report:
        parts += _threats(ioc_report)
    if password_audit and password_audit.get("total_analyzed"):
        parts += _passwords(password_audit)
    top = domains.get("top_50_domains") or []
    if top:
        parts.append(_panel("Most visited sites", _table(["Site", "#Visits", "#Days"], [
            [_path(d.get("domain", "")), _n(d.get("visits", 0)), _n(d.get("active_days", ""))] for d in top[:20]]),
            _shown(top[:20], max(domains.get("unique_domains") or 0, len(top)))))
    risky = [d for d in downloads.get("risky_downloads") or [] if d.get("risk_score", 0) >= 70]
    if risky:
        parts.append(_panel("Risky downloads", _table(["Risk", "File", "From"], [
            [_level(d["risk_score"]), _path(d.get("file", "")), _path(d.get("source", ""))] for d in risky]),
            _shown(risky, max(downloads.get("high_risk_count") or 0, len(risky)))))
    parts.append(_panel("Records by kind", _table(["Kind", "#Records"], [[_words(k), _n(v)] for k, v in kinds])))
    outputs = manifest.get("outputs") or {}
    if outputs:
        parts.append(_panel("Files of this run", _table(["File", "SHA-256"], [[_path(k), _path(v)] for k, v in outputs.items()])))
    errors = manifest.get("errors") or []
    if errors:
        parts.append(_panel("Problems during the run", '<ul class="fr-list fr-panel-body">'
                            + "".join(f'<li class="fr-row"><span class="fr-path">{_e(x)}</span></li>' for x in errors) + "</ul>", _n(len(errors))))

    host = _e(meta.get("hostname") or "this computer")
    page = f"""<!DOCTYPE html>
<html lang="en" data-theme="system" data-app="veil">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:">
<title>Report on {host} - FrostVeil</title>
<style>{_look()}</style>
</head>
<body class="fr"><main class="fr-page fr-report">
<p class="fr-brand"><span class="fr-mark"></span><span>FrostVeil</span></p>
<div class="fr-head"><div><h1>Report on {host}</h1><p>Made on {_when(datetime.now(timezone.utc).isoformat())}, version {utils.VERSION}. All times are UTC.</p></div></div>
{"".join(parts)}
<p class="fr-note fr-quiet">Saved passwords and cookie values are not in this report. A finding is a reason to look, not proof.</p>
</main></body>
</html>"""
    Path(output_path).write_text(page, encoding="utf-8", errors="replace")
    return output_path
