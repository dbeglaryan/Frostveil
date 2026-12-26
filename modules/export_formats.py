"""
FrostVeil — Forensic export format converters.

Converts artifact rows to industry-standard forensic interchange formats:
  - STIX 2.1 Bundle (JSON)
  - Bodyfile / Mactime (Sleuthkit-compatible)
  - CASE / UCO Ontology (JSON-LD)
  - Elasticsearch Bulk API (NDJSON)

All functions accept a list of row dicts with keys:
    browser, artifact, url, title, visit_time_utc, extra, profile
and return the output file path.

Only stdlib imports — no third-party dependencies.
"""

import json
import uuid
from pathlib import Path
from . import utils

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_FROSTVEIL_NAMESPACE = uuid.UUID("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d")
_FROSTVEIL_IDENTITY_ID = f"identity--{uuid.uuid5(_FROSTVEIL_NAMESPACE, 'frostveil')}"


def _stix_id(stype: str, seed: str) -> str:
    """Generate a deterministic STIX-compatible ID: ``type--uuid5(ns, seed)``."""
    return f"{stype}--{uuid.uuid5(_FROSTVEIL_NAMESPACE, seed)}"


def _parse_iso_to_unix(iso_str: str):
    """Parse an ISO-8601 timestamp string to a Unix epoch integer, or None."""
    when = utils.parse_utc(iso_str)
    return int(when.timestamp()) if when else None


# Cookie values, passwords and similar live secrets never go into an interchange file
_SECRET_KEYS = {"password", "value", "field_value", "match", "card_number", "cvv"}


def _safe_extra(extra):
    """The extra field as a dict with live secrets removed."""
    try:
        data = json.loads(extra) if isinstance(extra, str) else dict(extra or {})
    except (ValueError, TypeError):
        return {}
    return {k: v for k, v in data.items() if k not in _SECRET_KEYS}


def _row_id(row: dict) -> str:
    return utils.row_id(row)


def _write_json(data: dict, path: str) -> str:
    p = Path(path)
    p.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------------------
# 1. STIX 2.1 Bundle
# ---------------------------------------------------------------------------

def export_stix(rows: list, output_path: str = "frostveil_stix.json", ioc_data: dict = None) -> str:
    """Export artifact rows as a STIX 2.1 JSON bundle.

    Mapping:
        history   -> url SCO + observed-data SDO
        cookies   -> url SCO with custom extension
        logins    -> user-account SCO
        iocs      -> indicator SDO with STIX pattern
        downloads -> file SCO + url SCO
    """
    objects = []

    # FrostVeil identity
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _FROSTVEIL_IDENTITY_ID,
        "created": "2025-01-01T00:00:00.000Z",
        "modified": "2025-01-01T00:00:00.000Z",
        "name": "FrostVeil Forensic Collector",
        "identity_class": "system",
    }
    objects.append(identity)

    for row in rows:
        artifact = (row.get("artifact") or "").lower()
        url_val = row.get("url") or ""
        title = row.get("title") or ""
        browser = row.get("browser") or ""
        profile = row.get("profile") or ""
        visit_time = row.get("visit_time_utc") or ""
        extra = row.get("extra") or ""
        seed_base = f"{browser}|{artifact}|{url_val}|{title}|{visit_time}|{profile}"

        timestamp = utils.iso_utc(visit_time)  # None when the record has no time

        if artifact in ("history", "urls", "visits"):
            # url SCO
            url_obj = {
                "type": "url",
                "spec_version": "2.1",
                "id": _stix_id("url", seed_base),
                "value": url_val,
            }
            objects.append(url_obj)

            if timestamp:
                objects.append({
                    "type": "observed-data", "spec_version": "2.1",
                    "id": _stix_id("observed-data", seed_base),
                    "created": timestamp, "modified": timestamp,
                    "first_observed": timestamp, "last_observed": timestamp,
                    "number_observed": 1, "created_by_ref": _FROSTVEIL_IDENTITY_ID,
                    "object_refs": [url_obj["id"]],
                    "x_frostveil_browser": browser, "x_frostveil_profile": profile,
                    "x_frostveil_title": title,
                })

        elif artifact in ("cookies", "cookie"):
            host = url_val.lstrip(".")  # cookie hosts are stored as ".example.com"
            objects.append({
                "type": "domain-name", "spec_version": "2.1",
                "id": _stix_id("domain-name", seed_base),
                "value": host or "unknown.invalid",
                "x_frostveil_browser": browser, "x_frostveil_profile": profile,
                "x_frostveil_cookie": _safe_extra(extra),  # value removed
            })

        elif artifact in ("logins", "credentials", "saved_logins", "credential"):
            username = title  # the credential row stores the user name in title

            # Derive domain from url
            domain = ""
            if url_val:
                try:
                    parts = url_val.split("/")
                    if len(parts) >= 3:
                        domain = parts[2]
                except Exception:
                    pass

            acct = {
                "type": "user-account",
                "spec_version": "2.1",
                "id": _stix_id("user-account", seed_base),
                "account_login": username,
                "x_frostveil_domain": domain,
                "x_frostveil_browser": browser,
                "x_frostveil_profile": profile,
            }
            objects.append(acct)

        elif artifact in ("ioc", "iocs", "indicators"):
            pattern = f"[url:value = '{url_val}']" if url_val else "[file:name = 'unknown']"
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _stix_id("indicator", seed_base),
                "created": timestamp,
                "modified": timestamp,
                "created_by_ref": _FROSTVEIL_IDENTITY_ID,
                "name": title or "FrostVeil IOC",
                "description": extra or f"IOC detected by FrostVeil in {browser}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": timestamp,
            }
            objects.append(indicator)

        elif artifact in ("downloads", "download"):
            # file SCO
            filename = title or url_val.rsplit("/", 1)[-1] if url_val else "unknown"
            file_obj = {
                "type": "file",
                "spec_version": "2.1",
                "id": _stix_id("file", seed_base),
                "name": filename,
                "x_frostveil_browser": browser,
                "x_frostveil_profile": profile,
            }
            objects.append(file_obj)

            # url SCO for the download source
            url_obj = {
                "type": "url",
                "spec_version": "2.1",
                "id": _stix_id("url", seed_base + "|dlurl"),
                "value": url_val,
            }
            objects.append(url_obj)

        else:
            # Generic fallback — observed-data with a url ref
            url_obj = {
                "type": "url",
                "spec_version": "2.1",
                "id": _stix_id("url", seed_base),
                "value": url_val,
            }
            objects.append(url_obj)

            obs = {
                "type": "observed-data",
                "spec_version": "2.1",
                "id": _stix_id("observed-data", seed_base),
                "created": timestamp,
                "modified": timestamp,
                "first_observed": timestamp,
                "last_observed": timestamp,
                "number_observed": 1,
                "created_by_ref": _FROSTVEIL_IDENTITY_ID,
                "object_refs": [url_obj["id"]],
                "x_frostveil_artifact": artifact,
                "x_frostveil_browser": browser,
                "x_frostveil_profile": profile,
            }
            objects.append(obs)

    for finding in _ioc_findings(ioc_data):
        url_val = finding.get("url") or ""
        if not url_val:
            continue
        pattern = "[url:value = '%s']" % url_val.replace("\\", "\\\\").replace("'", "\\'")
        objects.append({
            "type": "indicator", "spec_version": "2.1",
            "id": _stix_id("indicator", "ioc|" + url_val + "|" + str(finding.get("type"))),
            "created_by_ref": _FROSTVEIL_IDENTITY_ID,
            "name": finding.get("type", "indicator"),
            "description": finding.get("detail", ""),
            "pattern": pattern, "pattern_type": "stix",
            "indicator_types": ["anomalous-activity"],
            "valid_from": "1970-01-01T00:00:00.000Z",
        })

    bundle = {
        "type": "bundle",
        "id": "bundle--" + str(uuid.uuid4()),
        "objects": objects,
    }
    return _write_json(bundle, output_path)


def _ioc_findings(ioc_data):
    if not ioc_data:
        return []
    out = []
    for key in ("critical_findings", "high_findings", "medium_findings"):
        out.extend(ioc_data.get(key, []))
    return out


# ---------------------------------------------------------------------------
# 2. Bodyfile / Mactime (Sleuthkit)
# ---------------------------------------------------------------------------

def _bodyfile_field(text):
    """mactime splits every line on '|' and decodes %XX, so encode those bytes."""
    return (str(text).replace("%", "%25").replace("|", "%7C")
            .replace("\n", "%0A").replace("\r", "%0D"))


def export_bodyfile(rows: list, output_path: str = "frostveil_bodyfile.txt") -> str:
    """Export timed artifacts to bodyfile format for mactime / Sleuthkit.

    Format per line:
        MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime

    Only rows with a parseable visit_time_utc are included.
    """
    lines = []
    for row in rows:
        ts = _parse_iso_to_unix(row.get("visit_time_utc"))
        if ts is None:
            continue

        browser = row.get("browser") or "unknown"
        artifact = row.get("artifact") or "artifact"
        url_val = row.get("url") or ""
        title = row.get("title") or ""

        name_parts = [f"[{browser}]", f"{artifact}:"]
        if title:
            name_parts.append(title)
        if url_val:
            name_parts.append(url_val)
        name = _bodyfile_field(" ".join(name_parts))

        # MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime
        line = f"0|{name}|0||0|0|0|{ts}|{ts}|{ts}|{ts}"
        lines.append(line)

    p = Path(output_path)
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------------------
# 3. CASE / UCO Ontology (JSON-LD)
# ---------------------------------------------------------------------------

def export_case(rows: list, output_path: str = "frostveil_case.json") -> str:
    """Export artifacts to CASE (Cyber-investigation Analysis Standard Expression)
    JSON-LD format using the UCO ontology vocabulary.
    """
    context = {
        "@context": {
            "case-investigation": "https://ontology.caseontology.org/case/investigation/",
            "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
            "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
            "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
            "kb": "http://example.org/kb/",
            "xsd": "http://www.w3.org/2001/XMLSchema#",
        }
    }

    graph_objects = []

    # Investigation action (provenance)
    investigation = {
        "@id": f"kb:{uuid.uuid5(_FROSTVEIL_NAMESPACE, 'investigation')}",
        "@type": "case-investigation:InvestigativeAction",
        "uco-core:name": "FrostVeil Browser Forensic Collection",
        "uco-core:description": "Automated browser artifact extraction by FrostVeil",
        "uco-core:createdBy": f"kb:{uuid.uuid5(_FROSTVEIL_NAMESPACE, 'frostveil-tool')}",
    }
    graph_objects.append(investigation)

    # Tool identity
    tool = {
        "@id": f"kb:{uuid.uuid5(_FROSTVEIL_NAMESPACE, 'frostveil-tool')}",
        "@type": "uco-core:Tool",
        "uco-core:name": "FrostVeil",
        "uco-core:version": utils.VERSION,
    }
    graph_objects.append(tool)

    for row in rows:
        artifact = (row.get("artifact") or "").lower()
        url_val = row.get("url") or ""
        title = row.get("title") or ""
        browser = row.get("browser") or ""
        profile = row.get("profile") or ""
        visit_time = row.get("visit_time_utc") or ""
        extra = row.get("extra") or ""
        seed_base = f"{browser}|{artifact}|{url_val}|{title}|{visit_time}|{profile}"
        obj_id = f"kb:{uuid.uuid5(_FROSTVEIL_NAMESPACE, seed_base)}"

        if artifact in ("logins", "credentials", "saved_logins", "credential"):
            username = title

            obj = {
                "@id": obj_id,
                "@type": "uco-observable:ObservableObject",
                "uco-core:hasFacet": [
                    {
                        "@type": "uco-observable:AccountFacet",
                        "uco-observable:accountIdentifier": username,
                    },
                    {
                        "@type": "uco-observable:URLFacet",
                        "uco-observable:fullValue": url_val,
                    },
                ],
                "uco-core:description": f"Credential from {browser} (profile: {profile})",
            }
        else:
            facets = [
                {
                    "@type": "uco-observable:URLFacet",
                    "uco-observable:fullValue": url_val,
                }
            ]
            if title:
                facets.append({
                    "@type": "uco-observable:ContentDataFacet",
                    "uco-observable:dataPayload": title,
                })

            obj = {
                "@id": obj_id,
                "@type": "uco-observable:ObservableObject",
                "uco-core:hasFacet": facets,
                "uco-core:description": f"{artifact} from {browser} (profile: {profile})",
            }

        stamp = utils.iso_utc(visit_time)
        if stamp:
            obj["uco-observable:observableCreatedTime"] = {"@type": "xsd:dateTime", "@value": stamp}

        graph_objects.append(obj)

    bundle = {
        **context,
        "@type": "uco-core:Bundle",
        "@id": f"kb:{uuid.uuid5(_FROSTVEIL_NAMESPACE, 'case-bundle')}",
        "@graph": graph_objects,
    }

    return _write_json(bundle, output_path)


# ---------------------------------------------------------------------------
# 4. Elasticsearch Bulk API (NDJSON)
# ---------------------------------------------------------------------------

def export_elasticsearch(rows: list, output_path: str = "frostveil_es_bulk.ndjson",
                         index_name: str = "frostveil") -> str:
    """Export artifacts to Elasticsearch bulk API NDJSON format.

    Each entry consists of two lines:
        {"index": {"_index": "<index>", "_id": "<hash>"}}
        {<row fields with @timestamp>}
    """
    lines = []
    for row in rows:
        doc_id = _row_id(row)
        action = {"index": {"_index": index_name, "_id": doc_id}}

        source = dict(row)
        source["extra"] = json.dumps(_safe_extra(row.get("extra")))  # secrets removed
        source["@timestamp"] = utils.iso_utc(row.get("visit_time_utc"))

        lines.append(json.dumps(action, default=str))
        lines.append(json.dumps(source, default=str))

    p = Path(output_path)
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return str(p)
