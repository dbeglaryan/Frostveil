<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-on-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/logo-on-light.svg">
    <img src="docs/images/logo-on-light.svg" width="320" alt="FrostVeil">
  </picture>
</h1>

<p align="center">
  Reads what the browsers on a computer have stored, looks for signs of trouble,<br>
  and shows the whole case on your own computer.
</p>

<p align="center">
  <a href="https://github.com/dbeglaryan/Frostveil/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/dbeglaryan/Frostveil/ci.yml?branch=main&style=flat&label=build" alt="Build"></a>
  <a href="https://github.com/dbeglaryan/Frostveil/releases/latest"><img src="https://img.shields.io/github/v/release/dbeglaryan/Frostveil?style=flat&label=release&color=25507F" alt="Latest release"></a>
  <a href="#good-to-know"><img src="https://img.shields.io/badge/tested%20on-Windows-25507F?style=flat" alt="Tested on Windows"></a>
  <a href="#install"><img src="https://img.shields.io/badge/python-3.8%2B-25507F?style=flat" alt="Python 3.8 or later"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-25507F?style=flat" alt="MIT licence"></a>
</p>

<p align="center">
  <a href="https://github.com/dbeglaryan/Frostveil/releases/latest">Download</a> &nbsp;·&nbsp;
  <a href="#what-it-does">What it does</a> &nbsp;·&nbsp;
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="docs/USAGE.md">Guide</a>
</p>

<p align="center"><strong>Use it only on computers you may examine.</strong></p>

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/overview-light.png">
    <img src="docs/images/overview-dark.png" width="100%" alt="The overview of a case: 5,919 records from 3 browsers, 6 findings to look at, and a note that one source could not be read">
  </picture>
</p>

<p align="center"><sub>All pictures show a made-up case. Some parts still have known faults, see <a href="#good-to-know">Good to know</a>.</sub></p>

## What it does

FrostVeil is a browser forensics tool for incident responders, examiners and security testers. It copies the browser files, reads the copies, and leaves the originals unchanged. It is plain Python and needs nothing else.

### See the whole story in order

Visits, searches, downloads, cookies and more, on one timeline. The bars show the busy hours and days. Pick a row to see everything that is stored about it.

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/timeline-light.png">
    <img src="docs/images/timeline-dark.png" width="100%" alt="Bars for the activity by hour and by day, the list of events, and the details of one visit">
  </picture>
</p>

### Find what deserves a second look

The threat scan points out look-alike addresses, names that look machine-made, bare IP addresses, risky downloads and activity at night. Pick one to see where it was found. A finding is a reason to look, not proof.

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/threats-light.png">
    <img src="docs/images/threats-dark.png" width="100%" alt="The threat scan with six findings, from critical to medium, and the reason for one of them: a Greek letter that looks like an n">
  </picture>
</p>

### Follow one name through everything

Press Ctrl+K and type. Here one word leads from a search to a website, a download, and the time the program ran.

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/search-light.png">
    <img src="docs/images/search-dark.png" width="100%" alt="Search results for the word converter: a search, visits, a cookie, a download and a Windows prefetch record">
  </picture>
</p>

### Keep secrets covered

The accounts view lists saved logins, cookies, cloud accounts and cards. In the dashboard, passwords, cookie values and card numbers stay hidden until you press Show.

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/passwords-light.png">
    <img src="docs/images/passwords-dark.png" width="100%" alt="Saved passwords in a table. The password of the picked login is covered, with a Show button beside it">
  </picture>
</p>

### Hand over one file

The HTML report is a single file that opens without the internet and prints on white paper. It says what could not be read, and it leaves out passwords and cookie values.

<p>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/report-light.png">
    <img src="docs/images/report-dark.png" width="100%" alt="Part of an HTML report: the critical and high findings with their addresses and reasons, and the unusual behaviour">
  </picture>
</p>

**And more:** Windows artifacts, records carved from database logs, private data and password checks, PDF, STIX, CASE and Elasticsearch export, and plugins. The [full list](docs/USAGE.md#features) is in the guide.

## Install

You need Python 3.8 or later.

1. Download `frostveil-2.2.0-py3-none-any.whl` from the [latest release](https://github.com/dbeglaryan/Frostveil/releases/latest) and open a terminal in that folder.
2. Install it into an environment of its own.

   On Windows:

   ```
   python -m venv frostveil-env
   frostveil-env\Scripts\python -m pip install frostveil-2.2.0-py3-none-any.whl
   ```

   On Linux and macOS:

   ```
   python3 -m venv frostveil-env
   frostveil-env/bin/python -m pip install frostveil-2.2.0-py3-none-any.whl
   ```

3. Collect a case and open it. On Linux and macOS the command is `frostveil-env/bin/frostveil`.

   ```
   frostveil-env\Scripts\frostveil --full --format json --out evidence.json --dashboard
   ```

The files it writes can hold passwords in plain text. Keep them as safe as the computer they came from.

To run it without installing, or in Docker, see [the guide](docs/USAGE.md#installation).

## Good to know

> [!WARNING]
> Some parts of FrostVeil still have known faults. Do not rely on it for a real investigation until the parts you need are listed as reliable below.

- **Tested on Windows with made-up data only.** It has not been tested on macOS or Linux, or against a real browser profile.
- **Passwords are not proof.** Nobody else has reviewed the decryption. Passwords under the app-bound protection of newer Chrome and Edge versions, and Firefox passwords, may stay locked.
- **Some Firefox profiles are read only in part.** Cookies and saved logins are read only when the name of the profile folder contains `.default`. Custom names are missed, and the case does not say so.
- **Carved records may still be live data.** Check them against the live tables.
- **Dates and sizes from the Firefox cache may be off.** Treat them as a lead.
- **The manifest has only a checksum** unless you sign it with your own key (`--sign-key`). A checksum does not stop tampering.

<details>
<summary><strong>What is reliable and what is not, in full</strong></summary>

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
- Safari is found but not read yet.
- Firefox cookies and saved logins are read only from profile folders whose name
  contains `.default`. Profiles with another name are skipped for these two, without a
  note in the case. Their other records are read.
- Password decryption has not been independently reviewed. Do not present
  decrypted credentials as proof.
- The default manifest checksum is not proof against tampering (see [Forensic integrity](docs/USAGE.md#forensic-integrity)); use
  `--sign-key` with a secret key for a real signature.
- Nothing has been tested on macOS or Linux, or against a real browser profile.

</details>

<details>
<summary><strong>Which browsers it reads</strong></summary>

<br>

| Browser | Windows | macOS | Linux |
|---|---|---|---|
| Chrome | Yes | Yes | Yes |
| Edge | Yes | Yes | Yes |
| Firefox | Yes | Yes | Yes |
| Brave | Yes | Yes | Yes |
| Vivaldi | Yes | Yes | Yes |
| Chromium | Yes | Yes | Yes |
| Yandex | Yes | No | Yes |
| Opera | Yes | No | No |
| Opera GX | Yes | No | No |
| Waterfox | Yes | No | No |

You do not have to point it to a profile: it looks in the usual folders. For Firefox profiles with a custom folder name, see the known faults above. macOS and Linux are written for, but not yet tested. Safari is found but not read yet.

</details>

## Legal

FrostVeil is for authorized security testing, forensic investigations and incident response only. Do not use it on the data of other people or systems without explicit written authorization. Unauthorized access to computer data is a crime in most countries. You are responsible for following the laws and rules that apply to you. The authors assume no liability for misuse.

## Taking part

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).
- **Security:** please report a weakness in private, as [SECURITY.md](SECURITY.md) explains.
- **Licence:** [MIT](LICENSE). The fonts Figtree and Geist Mono are under the SIL Open Font License (`ui/frost/fonts/`), and the Lucide icons under the ISC License (`ui/LUCIDE-LICENSE.txt`).
