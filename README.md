<img src="docs/frostveil-icon.svg" alt="" height="96">

# FrostVeil

**Reads what the browsers on a computer have stored, looks for signs of trouble, and shows the whole case on your own computer.**

![CI](https://github.com/dbeglaryan/Frostveil/actions/workflows/ci.yml/badge.svg)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-2E5478.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-2E5478.svg)

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/overview-light.png">
  <img src="docs/overview-dark.png" width="1280" alt="The FrostVeil dashboard with a made-up case: 5,888 records from 3 browsers, and a button to look at 3 findings">
</picture>

The picture shows a made-up case. Some parts of FrostVeil still have known faults, see Status below.

## Overview

FrostVeil is a pure-Python browser forensics toolkit designed for penetration testers, DFIR analysts, and security researchers. It extracts, correlates, and analyzes browser artifacts across all major Chromium-based and Firefox browsers on Windows, macOS, and Linux. All extraction, analysis, and reporting runs without third-party dependencies.

## Status: what is reliable and what is not

Some parts have been reworked and tested; others have known faults. Do not rely on FrostVeil for a real investigation until
the parts you need are listed as reliable here.

**Reworked and tested (synthetic data, Windows):**
- Collection: records stay with the right profile, the newest records in a `-wal`
  file are read, and any source that could not be read is listed on screen and in
  the manifest instead of looking like "no data".
- Browsing history, bookmark and search *reading* for Chromium, visit-level counts
  and sessions.
- Firefox bookmarks and downloads, Chromium sessions, media history, HSTS,
  extensions, preferences and Top Sites are read from the correct tables and formats.
- The browser cache reader no longer invents visits from links inside cached pages.
- Chromium LocalStorage is read with a real LevelDB reader (log + Snappy tables);
  Firefox LocalStorage is read from both the old and the modern stores.
- The threat scan no longer flags ordinary sites, and night activity uses local time.
- Reports and exports (HTML, PDF, Markdown, STIX, CASE, Elasticsearch, bodyfile):
  valid timestamps, stable record ids, no leaked passwords or cookie values, and a
  signed manifest that covers them.
- The dashboard: it opens only with the link printed at start, shows stored text as
  text, hides secrets until you press Show, never mixes the reports of two runs, and
  says "not checked" instead of zero.

**Known faults, not yet fixed:**
- The Firefox cache2 metadata offset is approximate (the per-chunk hash region is
  not accounted for), so its dates and sizes may be off. Treat them as a lead.
- WAL/journal carving finds URL strings but cannot prove a row was deleted; carved
  rows are labelled as possibly live, and must be confirmed against the live tables.
- Password decryption has not been independently reviewed. Do not present
  decrypted credentials as proof.
- The default manifest checksum is not proof against tampering (see Forensic Integrity); use
  `--sign-key` with a secret key for a real signature.
- Nothing has been tested on macOS or Linux, or against a real browser profile.

## Features

### Artifact Extraction
- Browsing history, bookmarks, downloads, and search terms
- Cookies with Chromium AES-256-GCM decryption (DPAPI on Windows, Keychain on macOS)
- Saved credentials and autofill data (addresses, credit cards)
- LocalStorage and IndexedDB contents
- Installed extensions with manifest parsing
- Active and recent sessions
- Browser preferences and sync account metadata

### Advanced Forensics
- **Deleted record recovery** -- carves SQLite WAL files, journals, and freelist pages to recover erased history, cookies, and credentials
- **Favicon forensics** -- finds pages with a stored icon but no history entry, a lead that history expired or was cleared
- **Cache forensics** -- extracts cached pages, images, and resources
- **Deep extraction** -- top sites, shortcuts, URL predictions, and typed URLs
- **Anti-forensics detection** -- identifies history clearing, timestamp anomalies, selective deletion, and database vacuum indicators
- **Media history** -- extracts Chromium media playback records including watch duration, source origins, and session data
- **HSTS extraction** -- recovers HTTP Strict Transport Security entries from the TransportSecurity file
- **Site engagement scores** -- extracts Chrome's internal site engagement scoring data

### Threat Intelligence and Analysis
- **IOC engine** -- regex-based threat pattern matching, DGA domain detection via Shannon entropy, homoglyph/typosquatting detection, behavioral anomaly analysis, and data exfiltration heuristics
- **Forensic analyzer** -- cross-artifact correlation, session reconstruction, domain frequency analysis, usernames shared between sites, download risk scoring, and privacy exposure assessment
- **Password audit** -- entropy scoring, pattern detection (keyboard walks, sequences, dates), common password matching, and reuse matrix

### Security Assessment
- **PII scanner** -- detects credit card numbers (with Luhn validation), SSNs, API keys (AWS, Google, GitHub, Stripe, Slack, and others), JWT tokens, private keys (RSA, SSH, PGP), cryptocurrency addresses, database connection strings, and environment variable leaks
- **Cloud account enumeration** -- identifies logged-in sessions across 60+ services (Google, Microsoft, AWS, GitHub, Slack, Discord, and more) via cookies, history, credentials, and LocalStorage tokens
- **Browser fingerprint reconstruction** -- rebuilds User-Agent, installed extensions, language/timezone, screen resolution, WebGL renderer, fonts, and hardware info from preferences
- **Session hijack analysis** -- evaluates session token security posture, identifies missing Secure/HttpOnly/SameSite flags, decodes JWTs, and generates session replay commands

### OS-Level Artifact Parsing
- **Windows Jump Lists** -- extracts recent/frequent application destinations from AutomaticDestinations
- **LNK shortcut analysis** -- parses Windows shortcut files for target paths, timestamps, and volume info
- **Recycle Bin forensics** -- recovers deleted file metadata from $Recycle.Bin entries
- **Prefetch correlation** -- identifies browser-related Prefetch entries indicating execution history

### Network Reconnaissance
- WiFi profile extraction (including saved passwords on Windows)
- DNS cache dump
- ARP table capture
- Network interface enumeration

### OPSEC
- Stealth mode with process name masking
- AES-256-GCM encrypted output bundles
- Execution trace cleanup
- Works on private temporary copies, removed when the run ends. The original files are not changed
- Lists every source it could not read, on screen and in the manifest

### Forensic Export Formats
- **STIX 2.1** -- threat intelligence bundle compatible with TAXII feeds and MISP
- **Bodyfile** -- Sleuthkit/mactime-compatible timeline format for integration with forensic suites
- **CASE/UCO** -- Cyber-investigation Analysis Standard Expression ontology format (experimental, not yet validated against the ontology)
- **Elasticsearch** -- bulk NDJSON for Elasticsearch or OpenSearch (Splunk can read the `--format jsonl` output)
- **PDF report** -- a forensic summary report. Review it before relying on it as evidence

### Plugin Architecture
- Community plugin system supporting extractor, analyzer, and exporter plugin types
- Drop-in Python modules in `plugins/` directory with automatic discovery
- Example plugin included for reference

## Supported Browsers

| Browser  | Windows | macOS | Linux |
|----------|---------|-------|-------|
| Chrome   | Yes     | Yes   | Yes   |
| Edge     | Yes     | Yes   | Yes   |
| Firefox  | Yes     | Yes   | Yes   |
| Brave    | Yes     | Yes   | Yes   |
| Opera    | Yes     | --    | --    |
| Safari   | --      | Yes   | --    |
| Vivaldi  | Yes     | Yes   | Yes   |
| Opera GX | Yes     | Yes   | Yes   |
| Chromium | Yes     | Yes   | Yes   |
| Yandex   | Yes     | --    | --    |
| Waterfox | Yes     | Yes   | Yes   |

All Chromium-based browsers sharing the standard profile structure (Vivaldi, Opera GX, etc.) are supported through automatic profile discovery.

## Quick Start

You need Python 3.8 or later and nothing else. FrostVeil has no other dependencies.

### Install from the release

Download `frostveil-2.2.0-py3-none-any.whl` from the [releases page](https://github.com/dbeglaryan/Frostveil/releases) and open a terminal in the folder that holds it.

On Windows:

```bash
python -m venv frostveil-env
frostveil-env\Scripts\python -m pip install frostveil-2.2.0-py3-none-any.whl
frostveil-env\Scripts\frostveil --help
```

On Linux and macOS:

```bash
python3 -m venv frostveil-env
frostveil-env/bin/python -m pip install frostveil-2.2.0-py3-none-any.whl
frostveil-env/bin/frostveil --help
```

Give FrostVeil an environment of its own, as above, because its files have common names such as `main` and `server`.

The installed commands are `frostveil`, which collects a case, and `frostveil-dashboard`, which opens one. The examples below use `python main.py` and `python server.py`, which are the same two programs in the source folder.

### Run from the source

Download and unpack `frostveil-2.2.0.tar.gz` from the same page, or clone the repository. There is nothing to install.

```bash
git clone https://github.com/dbeglaryan/Frostveil.git
cd Frostveil
python main.py --help
```

### Docker

```bash
docker build -t frostveil .
docker run -v /path/to/home/copy:/home/case:ro -v $(pwd)/output:/output \
  frostveil --full --format json --out evidence.json
```

The container looks for browsers in every folder under `/home`, so mount a copy of a Linux home folder there. The folder `output` must be writable for the container's user.

### Basic usage

```bash
# Extract all artifacts from all detected browsers
python main.py --format json --out evidence.json

# Full extraction with all analysis modules
python main.py --full --format json --out evidence.json

# Extract credentials and run IOC scan
python main.py --credentials --ioc-scan --format json --out evidence.json

# Offline DPAPI decryption with known Windows password
python main.py --credentials --user-password "P@ssw0rd" --format json --out evidence.json
```

## CLI Reference

### Output Options

| Flag                | Description                                  |
|---------------------|----------------------------------------------|
| `--format FMT`      | Output format: `csv`, `json`, `jsonl`, `sqlite` (default: `csv`) |
| `--out FILE`        | Output file name (default: `artifacts_export.csv`) |
| `--per-browser`     | Split output files per browser               |
| `--split-artifacts` | Split output files per artifact type         |
| `--compress`        | Gzip compress output files                   |

### Feature Flags

| Flag                | Description                                  |
|---------------------|----------------------------------------------|
| `--cookies`         | Extract cookies (core; always active)        |
| `--history`         | Extract browsing history (core; always active) |
| `--downloads`       | Extract downloads (core; always active)       |
| `--extensions`      | Extract extensions (core; always active)      |
| `--bookmarks`       | Extract bookmarks (core; always active)       |
| `--sessions`        | Extract sessions (core; always active)        |
| `--credentials`     | Extract saved passwords                      |
| `--autofill`        | Extract autofill data, addresses, credit cards |
| `--localstorage`    | Extract LocalStorage and IndexedDB           |
| `--network`         | WiFi profiles, DNS cache, ARP table          |
| `--anti-forensics`  | Detect history clearing and tampering        |
| `--recover`         | Recover deleted records from WAL/freelist    |
| `--favicons`        | Favicons, and icons without a history entry  |
| `--cache`           | Cache forensics (cached pages and images)    |
| `--deep`            | Deep extraction (top sites, shortcuts, predictions) |
| `--prefs`           | Mine browser preferences and settings        |
| `--password-audit`  | Audit password strength and reuse            |
| `--cloud-accounts`  | Enumerate logged-in cloud accounts           |
| `--pii-scan`        | Scan artifacts for PII, API keys, and secrets |
| `--fingerprint`     | Reconstruct browser fingerprint              |
| `--session-hijack`  | Analyze session tokens for hijack potential   |
| `--media-history`   | Extract media playback history               |
| `--hsts`            | Extract HSTS transport security entries      |
| `--site-engagement` | Extract site engagement scores               |
| `--compromised-creds` | Extract compromised credential records     |
| `--windows-artifacts` | Parse Prefetch, Jump Lists, LNK, Recycle Bin |
| `--plugins`         | Run community plugins from plugins/ directory |
| `--user-password PASS` | Windows login password for offline DPAPI decryption |
| `--full`            | Enable ALL feature flags                     |

### Analysis Flags

| Flag          | Description                            |
|---------------|----------------------------------------|
| `--ioc-scan`  | IOC and threat intelligence scan       |
| `--analyze`   | Full forensic analysis engine          |
| `--timeline`  | Export unified event timeline as JSON  |
| `--report`    | Generate Markdown forensic report      |
| `--html-report` | Generate self-contained HTML report  |

### Export Flags

| Flag              | Description                                  |
|-------------------|----------------------------------------------|
| `--pdf-report`    | Generate PDF forensic report                 |
| `--stix`          | Export as STIX 2.1 threat intel bundle       |
| `--bodyfile`      | Export as bodyfile (Sleuthkit/mactime)        |
| `--case`          | Export as CASE/UCO ontology                  |
| `--elasticsearch` | Export as Elasticsearch bulk NDJSON          |

### OPSEC Flags

| Flag                        | Description                              |
|-----------------------------|------------------------------------------|
| `--stealth`                 | Stealth mode: mask process name, suppress output |
| `--encrypt PASS`            | Encrypt all outputs into an AES-256-GCM `.enc` bundle |
| `--decrypt BUNDLE PASS`     | Decrypt a `.enc` bundle                  |
| `--cleanup`                 | Remove all execution traces              |

### Performance Flags

| Flag              | Description                                |
|-------------------|--------------------------------------------|
| `--threads N`     | Extraction thread count (default: 8)       |
| `--sequential`    | Disable parallel extraction                |

### Dashboard

| Flag                  | Description                            |
|-----------------------|----------------------------------------|
| `--dashboard`         | Launch web dashboard after extraction  |
| `--dashboard-port N`  | Dashboard port (default: 8080)         |

## Dashboard

The dashboard shows one case in your browser. Python's built-in web server runs it on this computer only, and it needs no internet.

Open it with the full link printed in the terminal. The link is new each time the dashboard starts, and nothing can be read without it.

```bash
# Launch after extraction
python main.py --full --format json --out evidence.json --dashboard

# Launch standalone against existing data
python server.py --data evidence.json
python server.py --data evidence.json --port 9090 --no-open
```

What you see:
- **Overview**: how much was found, the most serious findings, and any source that could not be fully read
- **Timeline**: every record with a time, newest first, with the activity by hour and by day
- **Threats, Browsing, Accounts, Browser, Computer**: one table for each kind of record, with its count. Pick a row to see everything that is stored about it
- **Search** (Ctrl+K): looks through every record, also in the stored details

Passwords, cookie values, card numbers and stored secrets stay hidden until you press Show. The dashboard works with the keyboard, in a narrow window, and in dark and light.

`--data` takes CSV, JSON and JSON Lines, also compressed. Without it the newest `evidence` or `artifacts_export` file in the folder is opened. Reports such as `ioc_report.json` are shown only when `manifest.json` names both them and the data file, so two cases never mix.

API endpoints are available at `/api/artifacts`, `/api/ioc`, `/api/analysis`, `/api/timeline`, `/api/summary`, `/api/search`, and `/api/domain`.

## Modules

| Module               | Description                                                            |
|----------------------|------------------------------------------------------------------------|
| `history`            | Browsing history extraction with visit counts and timestamps           |
| `bookmarks`          | Bookmark tree extraction                                               |
| `cookies`            | Cookie extraction with Chromium AES-GCM and DPAPI decryption           |
| `downloads`          | Download history with file paths and referrers                         |
| `searches`           | Search term extraction from keyword tables                             |
| `sessions`           | Active and recent session data                                         |
| `extensions`         | Installed extension enumeration and manifest parsing                   |
| `credentials`        | Saved password extraction with platform-native decryption              |
| `autofill`           | Autofill entries, saved addresses, and credit cards                    |
| `localstorage`       | LocalStorage and IndexedDB key-value extraction                        |
| `network_recon`      | WiFi profiles, DNS cache, ARP table, network interfaces                |
| `anti_forensics`     | Detect history clearing, timestamp anomalies, selective deletion       |
| `ioc_engine`         | IOC scanning, DGA detection, homoglyph analysis, behavioral anomalies  |
| `analyzer`           | Cross-artifact correlation, session reconstruction, privacy scoring    |
| `password_audit`     | Password entropy, pattern detection, reuse analysis, breach matching   |
| `pii_scanner`        | PII and secret detection (credit cards, SSNs, API keys, private keys)  |
| `cloud_accounts`     | Cloud account enumeration across 60+ services                         |
| `fingerprint`        | Browser fingerprint reconstruction from preferences and extensions     |
| `session_hijack`     | Session token security analysis and hijack potential assessment         |
| `wal_forensics`      | Deleted record recovery from SQLite WAL files and freelists            |
| `favicon_forensics`  | Favicon analysis and ghost visit detection                             |
| `cache_forensics`    | Browser cache extraction and analysis                                  |
| `visited_links`      | Top sites, shortcuts, typed URLs, and URL predictions                  |
| `preference_mining`  | Browser preference and settings extraction                             |
| `dpapi_offline`      | Offline DPAPI master key decryption using known Windows passwords      |
| `crypto`             | Platform-native cryptographic operations (DPAPI, Keychain, AES-GCM)   |
| `media_history`      | Media playback history extraction                                      |
| `hsts`               | HTTP Strict Transport Security entry extraction                        |
| `site_engagement`    | Chrome site engagement score extraction                                |
| `compromised_creds`  | Compromised credential database extraction                             |
| `windows_artifacts`  | Windows Prefetch, Jump Lists, LNK files, Recycle Bin parsing           |
| `export_formats`     | STIX 2.1, bodyfile, CASE/UCO, and Elasticsearch bulk export            |
| `plugin_manager`     | Community plugin discovery, validation, and execution                   |
| `pdf_report`         | Pure-Python PDF forensic report generation                             |
| `opsec`              | Process masking, trace cleanup, encrypted output bundles               |
| `engine`             | Parallel extraction engine with thread pool                            |
| `report`             | Markdown report generation                                            |
| `html_report`        | HTML report in one file, with styles, fonts and logo inside            |

## Output Formats

| Format   | Description                                                 |
|----------|-------------------------------------------------------------|
| `csv`    | Standard CSV with headers. Default output format.           |
| `json`   | Pretty-printed JSON array.                                  |
| `jsonl`  | Newline-delimited JSON. One record per line.                |
| `sqlite` | SQLite database. Useful for ad-hoc SQL queries on results.  |

Additional outputs generated by analysis flags:

- `timeline.json` -- unified chronological event timeline
- `ioc_report.json` -- IOC scan results with risk scoring
- `analysis_report.json` -- full forensic analysis report
- `password_audit.json` -- password strength and reuse audit
- `cloud_accounts.json` -- cloud account inventory
- `pii_report.json` -- PII and secret scan results
- `fingerprint_report.json` -- reconstructed browser fingerprints
- `session_hijack.json` -- session token security analysis
- `media_history.json` -- media playback summary
- `site_engagement.json` -- site engagement scores
- `compromised_creds.json` -- compromised credential records
- `frostveil_report.pdf` -- PDF forensic report
- `frostveil_stix.json` -- STIX 2.1 threat intelligence bundle
- `frostveil_bodyfile.txt` -- bodyfile timeline (Sleuthkit format)
- `frostveil_case.json` -- CASE/UCO ontology export
- `frostveil_es_bulk.ndjson` -- Elasticsearch bulk import
- `report.md` -- Markdown summary report
- `frostveil_report.html` -- self-contained HTML report

## Forensic Integrity

Every extraction run produces a manifest with an integrity record (`manifest.json` + `manifest.json.sig`) containing:

- SHA-256 hashes of all output files
- Artifact counts by type
- Host metadata (hostname, username, OS, timestamp)
- Error log

By default the manifest gets a SHA-256 integrity checksum (`manifest.json.sig`). This catches accidental change, but it is **not** proof against tampering: anyone who can run the tool can recompute it. For a signature a third party cannot forge, pass `--sign-key FILE` (or set `FROSTVEIL_SIGNING_KEY`) with a secret the examiner keeps off the machine; the manifest is then signed with a keyed HMAC-SHA256.

## Development

### Project structure

```
frostveil/
  main.py              # CLI entry point and orchestration
  server.py            # Dashboard web server
  pyproject.toml       # Package metadata and build config
  Dockerfile           # Container build
  modules/             # All extraction and analysis modules
  plugins/             # Community plugins (drop-in Python modules)
  ui/                  # Dashboard page, and the look it shares with the HTML report
  tests/               # Test suite
```

### Running tests

```bash
python -m pytest tests/ -v
```

The CI pipeline (`.github/workflows/ci.yml`) runs tests across Python 3.8, 3.10, 3.12, and 3.13 on Ubuntu, Windows, and macOS. It also verifies module imports, syntax, and the Docker build.

### Requirements

- Python 3.8 or later
- No third-party dependencies (pure Python, stdlib only)
- OS-native crypto APIs are used where available (Windows DPAPI/bcrypt.dll, macOS Keychain, Linux libcrypto)

## Legal and Ethics

**FrostVeil is intended for authorized security testing, forensic investigations, and incident response only.**

Do not use this tool to access, extract, or analyze browser data belonging to individuals or systems without explicit written authorization. Unauthorized access to computer data is a criminal offense in most jurisdictions.

The authors assume no liability for misuse of this software. Users are solely responsible for ensuring compliance with all applicable laws, regulations, and organizational policies.

## License

MIT License. See [LICENSE](LICENSE) for details.

The fonts Figtree and Geist Mono are under the SIL Open Font License (`ui/frost/fonts/`). The icons are from Lucide, under the ISC License (`ui/LUCIDE-LICENSE.txt`).
