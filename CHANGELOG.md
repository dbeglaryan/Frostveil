# Changelog

All notable changes to FrostVeil are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.2.0] - 2026-12-25

The first published release.

### Fixed
- Records from different browser profiles no longer get mixed or lost when profiles are read in parallel
- The newest records, still held in a database's `-wal` or `-journal` file, are now read
- Sources that are locked, damaged, empty or in an unknown format are listed on screen and under `collection_issues` in the manifest
- One bad value no longer hides the rest of a table
- Firefox profiles are found whatever their folder is called. Cookies and saved logins are still read only from folders with `.default` in the name
- Firefox bookmarks are read from the bookmark table, not the history table, so visited pages are no longer reported as bookmarks and tags are not counted twice
- Firefox downloads are read from the modern annotation store in places.sqlite, with the right dates
- A Chrome download through several redirects is one record showing the file's real source, not one record per hop
- Media history dates were centuries off (counted from 1601, not 1970) and watch time per site was never read; both are fixed
- HSTS entries are read from the current file format, not only the old one
- An extension that can run on all sites is scored as a risk again (Manifest V3 host permissions were ignored), and many narrow hosts no longer add up to critical
- A Firefox theme or language pack no longer stops the extension list, and add-on descriptions are read
- Firefox preferences keep the profile they came from and the whole value, including query strings
- Top Sites rank is no longer shown as a visit count, and the URL-prediction table is read from the right name
- Chromium sessions are parsed from the real command format, so a tab's URL and title are read correctly instead of a regex guess that glued them together
- The browser cache reader no longer reports links found inside cached pages as if they were visits; an unsupported block-file cache is reported, not guessed
- WAL/journal carving no longer calls its results "recovered deleted history": carved rows are labelled as possibly live and must be confirmed against the live tables
- The manifest integrity record no longer poses as a tamper-proof signature. By default it is a labelled SHA-256 checksum; pass --sign-key with a secret for a real keyed HMAC-SHA256 signature
- App-bound (v20) and empty passwords are no longer counted as decrypted; the decrypted count reflects only passwords actually recovered
- LocalStorage is now read properly: a real pure-Python LevelDB reader (write-ahead log and Snappy-compressed tables) decodes Chromium's keys and values instead of guessing, and Firefox's old and modern stores are read with the right origins
- Temporary copies are private to each run and are removed even when a run stops early
- CSV and SQLite output keep every column when record types have different fields
- Half an emoji in a title no longer stops the run
- The dashboard no longer waits for a lookup of the computer's name, which could take half a minute on a Mac
- Page titles and links from visited sites can no longer run code in the dashboard
- Dashboard search works from every view, and its paging works
- The Recovered, Cache and Favicons views show the records the extractors write
- The dashboard says "not checked" instead of zero, and explains when records could not be loaded
- Session cookie values, stored secrets and card numbers in the dashboard stay hidden until clicked
- The dashboard CSV export keeps zeros and nested values and cannot be run as a spreadsheet formula
- Every dashboard view shows the case host and time, and names it in the browser tab
- The menu shows a record count on each view and dims the empty ones
- Empty views explain themselves instead of showing bare table headings
- The dashboard is usable on a narrow window, prints on white paper, and remembers the view on reload
- Secondary text meets the contrast rule, and the risky-downloads list shows only high-risk files
- The installed package now contains the dashboard, so `frostveil-dashboard` works after `pip install`
- Reports, exports, the bundle and the dashboard all show one version number
- `.gitignore` covers every output format and keeps the test fixtures
- CI builds the package and checks it installs and serves the dashboard
- Corrected the Docker example and the dashboard feature list in the README
- The list of browsers matches the code: Safari is found but not read yet, and Opera GX and Waterfox are read on Windows only
- Visits, sessions and active days count every recorded visit, not only the last one per page, and other record types no longer count as visits
- Times with and without a zone no longer stop the threat scan. One failing scan is recorded and the case is still saved
- Expiry dates are no longer treated as activity
- Night activity uses the computer's local time and history only
- A shared username is no longer called password reuse
- An icon without a history entry is reported as a low-confidence lead, compared within its own profile
- Ordinary sites with an l, 1 or 0 in the name are no longer reported as phishing
- STIX, CASE and Elasticsearch exports use valid timestamps, give each record its own stable id, and no longer carry passwords or cookie values
- The bodyfile export survives a pipe or line break in a title
- The PDF report keeps accented letters and shows a visible code for other scripts, instead of question marks
- The signed manifest now covers the reports and exports, which are written before it is signed
- Reports say how many findings exist when a list is shortened
- CSV output is readable in Excel, and `--spreadsheet-safe` writes a copy that spreadsheets cannot run as a formula
- Every file carries one version number
- The dashboard never shows the reports of another run beside your records. Reports count only when the manifest names both files
- `--dashboard` shows the run that just finished, with every output format and file name
- The dashboard opens CSV, JSON and JSON Lines, also compressed, and says in one line why a file cannot be shown
- Search counts every match and finds accents and Windows paths in stored details. Clearing it goes back to the page you were on
- Carved records, bookmarks and every other kind of record have a page
- Long tables have a page number, first and last, and "Go to" a day. The focus stays on the button and the page starts at the top
- The HTML and Markdown reports end with the real version number
- The details of a threat finding show its reason, severity and time
- The dashboard link appears at once when the output goes to a file or a container, and a name the terminal cannot show no longer stops the program
- `--cleanup` no longer deletes files of other programs from the temporary folder
- The Docker image writes to `/output` and can create its log file there. The example mounts a home folder, the only place the program looks
- The source archive holds the tests, the documentation and the checks of the shared look

### Security
- The dashboard opens only with a link that is new each time it starts. Other websites, other users and other host names are refused
- The dashboard warns before it listens on the network

### Changed
- New look for the dashboard, the HTML report and the command line, in dark and light, with the FrostVeil logo. The 26 menu entries are now 8 places
- The dashboard page is built without any HTML from strings, and its content policy no longer allows inline styles
- The HTML report opens without the internet, holds its fonts, lists every source that could not be read, and says how many findings a short list leaves out
- `/api/search` answers with `total`, `truncated` and `rows`
- Privacy exposure is the highest category, not an average, and names what was not collected
- `analysis_report.json`: `reuse_risk` and `reused_usernames` are replaced by `shared_usernames`
- Digits used as letters, such as `g00gle` or `paypa1`, are now checked against the site name, with or without `www`
- Short brand names allow one changed letter, so ordinary words are less likely to be flagged

## [2.1.0] - 2026-03-22

### Added
- **Media history extraction** -- Chromium media playback records with duration and source tracking
- **HSTS extraction** -- HTTP Strict Transport Security entries from TransportSecurity file
- **Site engagement scores** -- Chrome's internal site engagement scoring data
- **Compromised credentials** -- credentials flagged by Chrome as leaked, phished, weak, or reused
- **Windows artifact parsing** -- Prefetch, Jump Lists, LNK shortcut files, Recycle Bin metadata
- **Plugin architecture** -- community plugin system with extractor, analyzer, and exporter types
- **PDF report generation** -- pure-Python court-ready forensic reports (no dependencies)
- **STIX 2.1 export** -- threat intelligence bundles compatible with TAXII/MISP
- **Bodyfile export** -- Sleuthkit/mactime-compatible timeline format
- **CASE/UCO export** -- Cyber-investigation Analysis Standard Expression ontology
- **Elasticsearch export** -- bulk NDJSON for direct import into ES/OpenSearch/Splunk
- **App-Bound Encryption awareness** -- v20 blob detection for Chrome 127+/Edge
- CLI flags: `--cookies`, `--history`, `--downloads`, `--extensions`, `--bookmarks`, `--sessions` (core extractors, always active)
- CLI flags: `--media-history`, `--hsts`, `--site-engagement`, `--compromised-creds`, `--windows-artifacts`, `--plugins`
- CLI flags: `--pdf-report`, `--stix`, `--bodyfile`, `--case`, `--elasticsearch`
- Browser support: Vivaldi, Opera GX, Chromium, Yandex, Waterfox
- Dashboard views: media history, site engagement, compromised credentials, windows artifacts (26 total views)
- Export buttons in dashboard overview (JSON, CSV, Print)
- Hourly/daily activity charts in timeline view
- Example plugin (`plugins/example_plugin.py`)
- Full test suite (99 tests across 6 test files)
- CI pipeline (GitHub Actions: 3 OS x 4 Python versions)
- Docker support with non-root container
- `pyproject.toml` for pip installation
- Professional documentation: README, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, CHANGELOG

### Fixed
- **DPAPI decryption on Python 3.12+** -- `ctypes.string_at()` and `LocalFree()` overflow with 64-bit pointers
- Plugin crash: `plug_analysis.items()` called on list instead of dict
- `outputs` NameError in plugins block (used before assignment)
- `--full` flag now enables ALL features (previously missed `--pdf-report`, `--case`, `--elasticsearch`)
- Dashboard renderers using non-existent `metrics-row` CSS class (changed to `metrics-grid`)
- `exportData` function not window-scoped (broke onclick handlers)
- Duplicate sidebar icons across unrelated views
- Duplicate anti-forensics timestamp analysis producing duplicate rows
- Hardcoded `C:/Users` path (now uses `HOMEDRIVE`/`SystemDrive` env vars)
- Dead `_3des_fallback` import in credentials.py
- `html_report.py` f-string syntax error in password audit section
- `getattr(args, 'case', False)` inconsistency

### Changed
- `--full` now truly enables everything including PDF, CASE, and Elasticsearch exports
- Anti-forensics timestamp analysis now deduplicates before appending
- NSS decryption chain replaced with functional 3DES-CBC implementation via Windows bcrypt.dll
- User home discovery uses environment variables instead of hardcoded paths

## [2.0.0] - 2026-03-20

### Added
- **Offline DPAPI decryption** -- decrypt Chromium passwords using known Windows login password/PIN via `--user-password`
- **Cloud account enumeration** -- 70+ service detection rules for logged-in cloud accounts
- **PII/secret scanning** -- credit cards (Luhn validated), API keys (AWS, GitHub, Stripe, Slack), JWTs, private keys, crypto addresses
- **Browser fingerprint reconstruction** -- rebuilds unique fingerprints from preferences, extensions, and hardware data
- **Session hijack analysis** -- cookie security audit, JWT decoding, risk scoring, curl replay commands
- **Password audit engine** -- entropy scoring, keyboard walk detection, pattern analysis, breach matching, reuse matrix
- **IOC/threat intelligence engine** -- DGA detection, homoglyph analysis, typosquatting, behavioral anomalies, data exfiltration heuristics
- **Forensic analysis engine** -- cross-artifact correlation, session reconstruction, domain intelligence, privacy exposure scoring
- **Network reconnaissance** -- WiFi profiles, DNS cache, ARP table, interface enumeration
- **Anti-forensics detection** -- history clearing, timestamp anomalies, selective deletion, vacuum detection
- **Deleted record recovery** -- WAL file carving, freelist page recovery, journal analysis
- **Favicon forensics** -- ghost visit detection (favicon present, history cleared)
- **Cache forensics** -- cached page and resource extraction
- **Deep extraction** -- top sites, shortcuts, URL predictions, typed URLs
- **Preference mining** -- browser settings, sync accounts, content settings
- **Self-contained HTML report** -- single-file forensic report with embedded CSS/JS
- **Interactive web dashboard** -- 22-view SPA with search, filtering, and drill-down
- **OPSEC features** -- stealth mode, AES-256-GCM encrypted bundles, trace cleanup
- **Manifest signing** -- HMAC-SHA256 signed integrity manifests for chain of custody
- Concurrent extraction engine with configurable thread pool
- Output formats: CSV, JSON, JSONL, SQLite
- Firefox credential extraction with NSS/PKCS#11 support

### Changed
- Complete rewrite from original ~663 line script to 15,000+ line professional toolkit
- All cryptographic operations use OS-native APIs (no third-party dependencies)
- Pure-Python AES-256-GCM implementation for cross-platform credential decryption

## [1.0.0] - 2025-01-01

### Added
- Initial release
- Basic browser history, cookie, and bookmark extraction
- CSV and JSON output
- Chrome and Firefox support
