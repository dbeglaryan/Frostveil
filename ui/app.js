/* FrostVeil dashboard: one case, read from the local server.

   Titles, addresses and stored values come from other people's websites. They are only ever
   put on the page as text, through h() below. Nothing here builds HTML from strings. */

"use strict";

const PAGE_SIZE = 100;

// The link printed in the terminal carries the access token after "#".
// Keep it for reloads of this tab and take it out of the address bar.
const TOKEN = (() => {
  const given = new URLSearchParams(location.hash.slice(1)).get("token");
  if (given) {
    sessionStorage.setItem("frostveil-token", given);
    history.replaceState(null, "", location.pathname);
  }
  return given || sessionStorage.getItem("frostveil-token") || "";
})();

const state = {
  rows: [], byType: Object.create(null), ioc: null, analysis: null, manifest: null, summary: {},
  loading: true, error: "", query: "", queryPage: 0, focus: "", open: -1,
};

const $ = id => document.getElementById(id);

/* ---------- building the page ---------- */

function h(tag, attrs, ...inside) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "onclick") el.addEventListener("click", value);
    else if (name === "vars") for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...inside.flat(Infinity).filter(x => x !== null && x !== undefined && x !== false));
  return el;
}

function icon(name, small) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", small ? "fr-icon fr-icon-small" : "fr-icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}

const button = (words, onclick, kind, attrs) => h("button", { type: "button", class: "fr-button " + (kind || ""), onclick, ...attrs }, words);

const panel = (title, fact, ...inside) => h("section", { class: "fr-panel" },
  h("div", { class: "fr-panel-head" }, h("h2", null, title), fact && h("p", { class: "fr-note fr-faint" }, fact)), inside);

const notice = (kind, title, ...inside) => h("div", { class: "fr-notice fr-notice-" + kind },
  icon(kind === "danger" ? "circle-alert" : "triangle-alert"), h("div", { class: "fr-grow" }, h("h3", null, title), inside));

const facts = pairs => h("dl", { class: "fr-facts" }, pairs.filter(([, value]) => value !== "" && value !== null && value !== undefined)
  .map(([name, value, exact]) => [h("dt", null, name), h("dd", { class: exact ? "fr-path" : null }, value)]));

const LEVELS = ["", "Low", "Medium", "High", "Critical"];
function level(score, steps = [40, 60, 80]) {
  const n = 1 + steps.filter(step => Number(score) >= step).length;
  return h("span", { class: "fr-level", "data-level": n }, h("i"), h("i"), h("i"), h("i"), LEVELS[n]);
}

const meter = value => h("div", { class: "fr-progress meter", "aria-hidden": "true" },
  h("i", { vars: { "--value": Math.max(0, Math.min(100, Number(value) || 0)) + "%" } }));

// A finding of the threat scan names the kind of record it came from, but is not a record itself
const isFinding = row => !("extra" in row) && "severity" in row;

/* ---------- words and numbers ---------- */

const count = n => Number(n || 0).toLocaleString("en-US");
const many = (n, one, more) => `${count(n)} ${Number(n) === 1 ? one : more || one + "s"}`;
const words = name => { const text = String(name || "").replace(/_/g, " ").trim(); return text.charAt(0).toUpperCase() + text.slice(1).replace(/\b(ip|url|dns|usb|id|html)\b/g, x => x.toUpperCase()); };
const KINDS = {
  localstorage: "Site storage", indexeddb: "Site database", pii_finding: "Private data", session_hijack: "Sign-in cookie", session: "Open tab",
  ghost_visit: "Icon without history", favicon: "Site icon", anti_forensics: "Sign of clearing", hsts_entry: "HTTPS-only site", url_prediction: "Address suggestion",
  lnk_file: "Shortcut file", wifi_profile: "Wi-Fi network", dns_cache: "Name lookup", arp_entry: "Network neighbour", network_interface: "Network adapter",
  credential: "Saved password", compromised_credential: "Compromised password", preference: "Browser setting", site_engagement: "Site use", autofill: "Form entry",
};
const kindOf = row => Object.hasOwn(KINDS, row.artifact) ? KINDS[row.artifact] : words(row.artifact);
const MONTHS = "January February March April May June July August September October November December".split(" ");

// Times are read from the stored text and never moved to the time zone of this computer
function parts(time) {
  const m = /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d))?)?/.exec(String(time || ""));
  return m && MONTHS[m[2] - 1] ? { day: `${m[1]}-${m[2]}-${m[3]}`, date: [Number(m[3]), MONTHS[m[2] - 1], m[1]], hour: Number(m[4] || 0), clock: m[4] ? `${m[4]}:${m[5]}:${m[6] || "00"}` : "" } : null;
}
function when(time, short) {
  const p = parts(time);
  if (!p) return String(time || "");
  const month = short ? p.date[1].slice(0, 3) : p.date[1];
  return `${p.date[0]} ${month} ${p.date[2]}${p.clock ? ", " + p.clock : ""}`;
}

const parsed = new WeakMap();
function extra(row) {
  if (parsed.has(row)) return parsed.get(row);
  let value = row.extra || {};
  if (typeof value === "string") {
    try { value = JSON.parse(value); } catch { value = { extra: value }; }
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) value = { extra: value };
  parsed.set(row, value);
  return value;
}
const text = value => value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);

/* ---------- the views ----------
   Every record type has one view, and the views stand together in a few places.
   A column is [head, what to show, width in rem, options]. */

const WHEN = ["When (UTC)", r => when(r.visit_time_utc, true), 11.5, { num: true }];
const BROWSER = ["Browser", r => r.browser, 6.5, { quiet: true, wide: true }];
const ADDRESS = ["Address", r => r.url, 0, { path: true }];
const quiet = { quiet: true, wide: true };
const from = key => r => text(extra(r)[key]);
const uses = (head = "Uses") => [head, r => r.visit_count === "" || r.visit_count === null || r.visit_count === undefined ? "" : count(r.visit_count), 5, { num: true, wide: true }];
const fileName = path => String(path || "").split(/[\\/]/).pop();
const folder = path => String(path || "").slice(0, -fileName(path).length || undefined);
const size = n => !n ? "" : n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : count(n) + " bytes";
const yes = value => value ? "Yes" : "";

const VIEWS = {
  overview: { title: "Overview" },
  timeline: { title: "Timeline" },
  ioc: { title: "Threat scan", flag: "--ioc-scan" },
  antiforensics: { title: "Signs of clearing", types: ["anti_forensics"], flag: "--anti-forensics", columns: [
    ["Severity", r => level(extra(r).severity), 6.5], ["Finding", r => words(r.title), 0, { main: true }], ["Why", from("detail"), 0, quiet], BROWSER, WHEN] },
  history: { title: "History", types: ["history"], columns: [["Title", r => r.title || "No title", 0, { main: true }], ADDRESS, uses("Visits"), BROWSER, WHEN] },
  downloads: { title: "Downloads", types: ["download"], columns: [
    ["File", r => fileName(r.title) || r.title, 0, { main: true }], ["Folder", r => folder(r.title), 0, { ...quiet, path: true }], ["From", r => r.url, 0, { path: true, wide: true }], BROWSER, WHEN] },
  search: { title: "Searches", types: ["search"], columns: [["Searched for", r => r.title, 0, { main: true }], ["Where", r => extra(r).search_engine || extra(r).field_name || "", 9, quiet], uses(), BROWSER, WHEN] },
  bookmarks: { title: "Bookmarks", types: ["bookmark"], columns: [["Title", r => r.title || "No title", 0, { main: true }], ADDRESS, BROWSER, WHEN] },
  sessions: { title: "Open tabs", types: ["session"], columns: [["Title", r => r.title || "No title", 0, { main: true }], ADDRESS, ["Found in", r => extra(r).source_file || extra(r).source || extra(r).method || "", 9, quiet], BROWSER] },
  media: { title: "Media", types: ["media_playback", "media_watchtime"], flag: "--media-history", columns: [
    ["Title", r => r.title || (r.artifact === "media_watchtime" ? "Watch time for this site" : "No title"), 0, { main: true }], ADDRESS,
    ["Length", r => { const s = extra(r).duration_ms ? extra(r).duration_ms / 1000 : extra(r).watchtime_s; return s ? `${(s / 60).toFixed(1)} min` : ""; }, 6, { num: true, wide: true }], WHEN] },
  engagement: { title: "Site use", types: ["site_engagement"], flag: "--site-engagement", note: "The browser's own score of how much each site is used, from 0 to 100.",
    sort: (a, b) => (parseFloat(b.title) || 0) - (parseFloat(a.title) || 0), columns: [ADDRESS, ["Score", r => Math.round(parseFloat(r.title) || 0), 5, { num: true }], BROWSER, WHEN] },
  credentials: { title: "Saved passwords", types: ["credential"], flag: "--credentials", columns: [
    ["Site", r => r.url, 0, { main: true }], ["User name", r => r.title, 0],
    ["Password", r => { const p = text(extra(r).password); return !p ? "" : p.startsWith("<") ? words(p.replace(/[<>]/g, "").replace(":", ", ")) : "Hidden"; }, 8, quiet], uses(), BROWSER, WHEN] },
  compromised: { title: "Compromised", types: ["compromised_credential"], flag: "--compromised-creds", note: "Passwords the browser itself has marked as unsafe.", columns: [
    ["Why", r => words(extra(r).insecurity_type), 8], ["Site", r => r.url, 0, { main: true }], ["User name", r => r.title, 0], WHEN] },
  cookies: { title: "Cookies", types: ["cookie"], columns: [
    ["Site", r => r.url, 0, { main: true }], ["Name", r => r.title, 0], ["Kind", r => words(extra(r).classification), 8, quiet],
    ["Secure", r => yes(extra(r).secure), 5, quiet], BROWSER, WHEN] },
  hijack: { title: "Sign-in cookies", types: ["session_hijack"], flag: "--session-hijack", note: "Cookies that keep someone signed in, and how well they are protected.", columns: [
    ["Risk", r => level(extra(r).risk_score, [30, 50, 70]), 6.5], ["Service", r => extra(r).service || r.title, 0, { main: true }], ["Site", r => r.url, 0, { path: true }], ["Cookie", from("cookie_name"), 0, quiet],
    ["Runs out", r => extra(r).is_expired ? "Expired" : extra(r).expires_in || "Not known", 8, quiet], ["Weak points", r => many((extra(r).security_issues || []).length, "point"), 7, { num: true }]] },
  cloud: { title: "Cloud accounts", types: ["cloud_account"], flag: "--cloud-accounts", columns: [
    ["Service", r => r.title, 0, { main: true }], ["Account", r => r.url, 0, { path: true }], ["Signs", r => count(r.visit_count), 5, { num: true, wide: true }],
    ["Signed in", r => extra(r).has_active_session ? "Probably" : "No sign of it", 8, quiet], BROWSER, WHEN] },
  autofill: { title: "Forms and cards", types: ["credit_card", "address", "autofill"], flag: "--autofill", columns: [
    ["Kind", kindOf, 7], ["What", r => r.title, 0, { main: true }], ["Details", r => extra(r).address || (extra(r).expiration ? "Expires " + extra(r).expiration : ""), 0, quiet], uses(), WHEN] },
  pii: { title: "Private data", types: ["pii_finding"], flag: "--pii-scan", columns: [
    ["Severity", r => level(extra(r).severity, [40, 70, 90]), 6.5], ["Finding", r => extra(r).description || r.title, 0, { main: true }], ["Group", r => words(extra(r).category), 8, quiet], ["Found in", r => r.url, 0, { path: true, wide: true }], WHEN] },
  extensions: { title: "Extensions", types: ["extension"], sort: (a, b) => (extra(b).threat_score || 0) - (extra(a).threat_score || 0), columns: [
    ["Risk", r => level(extra(r).threat_score), 6.5], ["Name", r => r.title, 0, { main: true }], ["Version", from("version"), 7, quiet],
    ["May do", r => [].concat(extra(r).flagged_permissions || []).join(", "), 0, quiet], BROWSER] },
  storage: { title: "Site storage", types: ["localstorage", "indexeddb"], flag: "--localstorage", columns: [
    ["Site", r => r.url, 0, { main: true }], ["Name", r => r.title, 0], ["Kind", r => r.artifact === "indexeddb" ? "Database" : "Value", 6, quiet], ["Size", r => size(extra(r).size_bytes), 6, { num: true, wide: true }], BROWSER] },
  favicons: { title: "Site icons", types: ["ghost_visit", "favicon"], flag: "--favicons",
    note: "A page with an icon but no history entry is a lead. History may have been cleared, or it may simply have expired.", columns: [
      ["Page", r => r.url, 0, { path: true }], ["In history", r => r.artifact === "ghost_visit" ? "No entry" : "", 7], ["Icon", r => extra(r).icon_url || r.title || "", 0, { ...quiet, path: true }], BROWSER, WHEN] },
  cache: { title: "Cache", types: ["cache"], flag: "--cache", columns: [ADDRESS, ["Type", r => extra(r).content_type || extra(r).mime || "", 9, quiet],
    ["Size", r => size(extra(r).size || extra(r).content_length), 6, { num: true, wide: true }], ["Answer", r => text(extra(r).response_code || extra(r).status), 5, { num: true, wide: true }], BROWSER, WHEN] },
  recovered: { title: "Carved records", types: ["carved_record", "carved_data"], flag: "--recover",
    note: "Pieces found in spare parts of the database files. They may still be live data, so check them against the live tables.", columns: [
      ["Found", r => r.url || r.title, 0, { path: true }], ["Title", r => r.url ? r.title : "", 0, quiet], ["Found in", from("source"), 9, quiet], BROWSER] },
  prefs: { title: "Browser settings", types: ["preference"], flag: "--prefs", columns: [["Setting", r => words(r.title), 0, { main: true }], ["Value", r => r.url, 0, { path: true }], BROWSER] },
  fingerprint: { title: "Fingerprint", types: ["fingerprint"], flag: "--fingerprint", note: "What makes each browser easy to recognise. 100 is one of a kind.", columns: [
    ["Browser", r => r.browser, 7, { main: true }], ["Profile", r => fileName(r.profile) || "Default", 8, quiet], ["Introduces itself as", from("user_agent"), 0, { path: true }], ["Score", r => text(extra(r).uniqueness_score), 5, { num: true }]] },
  network: { title: "Network", types: ["wifi_profile", "network_interface", "dns_cache", "arp_entry"], flag: "--network", columns: [
    ["Kind", kindOf, 9.5], ["Name", r => r.title, 0, { main: true }], ["Address", r => r.url, 0, { path: true }],
    ["Details", r => extra(r).authentication || extra(r).type || extra(r).record_type || "", 9, quiet]] },
  windows: { title: "Windows files", types: ["prefetch", "jump_list", "lnk_file", "recycle_bin"], flag: "--windows-artifacts", columns: [
    ["Kind", kindOf, 8], ["Name", r => r.title, 0, { main: true }], ["Path", r => r.url, 0, { path: true }], WHEN] },
  other: { title: "Other records", types: [], columns: [["Title", r => r.title || "No title", 0, { main: true }], ["Kind", kindOf, 9.5, quiet], ADDRESS, BROWSER, WHEN] },
};

const PLACES = [
  { name: "Overview", icon: "layout-dashboard", views: ["overview"] },
  { name: "Timeline", icon: "clock", views: ["timeline"] },
  { name: "Threats", icon: "shield-alert", views: ["ioc", "antiforensics"] },
  { name: "Browsing", icon: "history", views: ["history", "downloads", "search", "bookmarks", "sessions", "media", "engagement"] },
  { name: "Accounts", icon: "key-round", views: ["credentials", "compromised", "cookies", "hijack", "cloud", "autofill", "pii"] },
  { name: "Browser", icon: "puzzle", views: ["extensions", "storage", "favicons", "cache", "recovered", "prefs", "fingerprint"] },
  { name: "Computer", icon: "monitor", views: ["network", "windows"] },
  { name: "Other", icon: "archive", views: ["other"] },
];

const RESULTS = [["Title", r => (r.artifact === "download" ? fileName(r.title) : r.title) || "No title", 0, { main: true }], ["Kind", kindOf, 9.5, quiet], ADDRESS, BROWSER, WHEN];

/* ---------- loading ---------- */

async function load(path) {
  let reply;
  try {
    reply = await fetch("/api/" + path, { headers: { "X-Frostveil-Token": TOKEN } });
  } catch {
    throw new Error("The dashboard is not answering. Check that it is still running in the terminal, then reload this page.");
  }
  if (reply.status === 401) throw new Error("This page needs the full link from the terminal where the dashboard was started. Copy it from there and open it again.");
  if (!reply.ok) throw new Error(`The dashboard answered with an error (${reply.status}). The terminal says more.`);
  return reply.json();
}

async function loadCase() {
  try {
    const [rows, ioc, analysis, manifest, summary] = await Promise.all(["artifacts", "ioc", "analysis", "manifest", "summary"].map(load));
    // One sort for every view: newest first, records without a time last
    const time = r => String(r.visit_time_utc || "");
    state.rows = (Array.isArray(rows) ? rows : []).sort((a, b) => time(a) < time(b) ? 1 : time(a) > time(b) ? -1 : 0);
    for (const row of state.rows) (state.byType[row.artifact] = state.byType[row.artifact] || []).push(row);
    Object.assign(state, { ioc, analysis, manifest, summary: summary || {} });
    const claimed = new Set(Object.values(VIEWS).flatMap(view => view.types || []));
    VIEWS.other.types = Object.keys(state.byType).filter(type => !claimed.has(type));
  } catch (error) {
    state.error = error.message;
  }
  viewRows.clear();  // the page was already drawn once, without records
  state.loading = false;
}

const viewRows = new Map();
function rowsOf(name) {
  if (!viewRows.has(name)) {
    const view = VIEWS[name];
    const types = view.types || [];
    let rows = types.length === 1 ? state.byType[types[0]] || [] : types.flatMap(type => state.byType[type] || []);
    if (view.sort) rows = [...rows].sort(view.sort);
    viewRows.set(name, rows);
  }
  return viewRows.get(name);
}

function findings() {
  if (!state.ioc) return [];
  const { critical_findings = [], high_findings = [], medium_findings = [], time_anomalies = [], exfiltration_indicators = [] } = state.ioc;
  return [...critical_findings, ...high_findings, ...medium_findings, ...time_anomalies, ...exfiltration_indicators]
    .sort((a, b) => (b.severity || 0) - (a.severity || 0));
}

function viewCount(name) {
  if (name === "timeline") return state.rows.filter(r => r.visit_time_utc).length;
  return name === "ioc" ? findings().length : rowsOf(name).length;
}

/* ---------- where we are: #view or #view/page. A search never goes into the address. ---------- */

function here() {
  const [name, page] = location.hash.slice(1).split("/");
  const view = Object.hasOwn(VIEWS, name) ? name : "overview";
  return { view, page: Math.max(0, (parseInt(page, 10) || 1) - 1), place: PLACES.find(p => p.views.includes(view)) };
}

const address = (view, page) => "#" + view + (page ? "/" + (page + 1) : "");
const firstView = place => place.views.find(name => !VIEWS[name].types || rowsOf(name).length) || place.views[0];

function goTo(page, focus) {
  state.focus = focus || "";
  if (state.query) { state.queryPage = page; render(); }
  else if (location.hash === address(here().view, page)) render();
  else location.hash = address(here().view, page);
}

function renderPlaces() {
  const current = state.query ? null : here().place;
  const link = (place, kind) => {
    const n = place.views.reduce((sum, name) => sum + (VIEWS[name].types || name === "ioc" ? viewCount(name) : 0), 0);
    return h("a", { class: kind, href: address(firstView(place)), "aria-current": place === current && "page" },
      icon(place.icon, kind === "fr-menu-item"), h("span", null, place.name), n > 0 && h("span", { class: "fr-nav-count" }, count(n)));
  };
  const more = PLACES.slice(4);
  $("places").replaceChildren(...PLACES.map((place, i) => link(place, i < 4 ? "fr-nav-link" : "fr-nav-link fr-nav-extra")),
    h("button", { type: "button", class: "fr-nav-link fr-nav-more", popovertarget: "more", "aria-current": more.includes(current) && "true" }, icon("ellipsis"), h("span", null, "More")));
  $("more").replaceChildren(...more.map(place => link(place, "fr-menu-item")));
}

const caseData = () => ({ ...(state.rows.find(r => r.hostname) || {}), ...(state.summary.metadata || {}) });

function caseLine() {
  const { hostname, acquired_utc } = caseData();
  return [hostname, acquired_utc && `collected ${when(acquired_utc)} UTC`, state.summary.data_file].filter(Boolean).join(", ");
}

function head(title, note, ...end) {
  return h("div", { class: "fr-head" }, h("div", null,
    h("p", { class: "fr-small fr-faint" }, caseLine()), h("h1", { tabindex: "-1", id: "title" }, title), note && h("p", null, note)), end);
}

function tabs(place, view) {
  return place.views.length > 1 && h("div", { class: "fr-tabs case-tabs", role: "group", "aria-label": place.name },
    place.views.map(name => h("button", { type: "button", class: "fr-tab", "aria-pressed": String(name === view), onclick: () => { state.focus = "tab"; location.hash = address(name); } },
      VIEWS[name].title, h("span", null, count(viewCount(name))))));
}

function render() {
  const { view, page, place } = here();
  closeDetails();
  renderPlaces();
  const name = state.query ? "Search" : VIEWS[view].title;
  const { hostname } = caseData();
  document.title = `${hostname ? hostname + ": " : ""}${name} - FrostVeil`;
  let content;
  if (state.loading) content = h("p", { class: "fr-busy", role: "status" }, "Opening the case");
  else if (state.error) content = notice("danger", "The case could not be opened", h("p", null, state.error));
  else if (state.query) content = searchView();
  else if (view === "overview") content = overview();
  else if (view === "timeline") content = timeline(page);
  else if (view === "ioc") content = threats(place, page);
  else content = listView(place, view, page);
  $("page").className = "fr-page" + (view !== "overview" || state.query ? " fr-page-wide" : "");
  $("page").replaceChildren(...[content].flat(Infinity).filter(Boolean));
  $("scroll").scrollTop = 0;
  const tab = $("page").querySelector(".fr-tab[aria-pressed=true]"), strip = tab?.parentElement;
  if (strip) strip.scrollLeft += tab.getBoundingClientRect().left - strip.getBoundingClientRect().left - (strip.clientWidth - tab.offsetWidth) / 2;
  // Put the focus back where the person was working. The search field keeps it while typing.
  const target = { tab: ".fr-tab[aria-pressed=true]", title: "#title" }[state.focus] || `[data-go="${state.focus}"]:not(:disabled)`;
  if (state.focus) ($("page").querySelector(target) || $("page").querySelector("[data-go=page]"))?.focus({ preventScroll: true });
  state.focus = "";
  if (state.open >= 0) {
    const tr = $("page").querySelector("tbody").children[state.open];
    tr.click();
    tr.scrollIntoView({ block: "center" });
    if (!picked.box.open) tr.focus({ preventScroll: true });
    state.open = -1;
  }
}

/* ---------- a table, its pages and the picked record ---------- */

function empty(title, flag) {
  return h("section", { class: "fr-panel" }, h("div", { class: "fr-empty" }, icon("search"), h("h3", null, title),
    h("p", null, "Either there was nothing to find, or this step was not part of the run."),
    flag && h("p", null, "To collect it, run FrostVeil with ", h("code", { class: "fr-code" }, flag))));
}

function table(rows, columns, page, label) {
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  page = Math.min(page, pages - 1);
  const shown = rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  // A narrow window has no room for an address beside a name. The details show it.
  const named = columns.some(column => (column[3] || {}).main);
  const hide = ([, , , o = {}]) => o.wide || (o.path && named);
  const kind = column => (o => [o.num && "fr-num", hide(column) && "fr-hide-narrow", o.quiet && "fr-quiet", o.main && "fr-medium"].filter(Boolean).join(" ") || null)(column[3] || {});
  const end = columns.filter(column => !hide(column)).pop();  // the last one that is always there
  const first = page * PAGE_SIZE + 1, last = first + shown.length - 1;

  const body = h("tbody", null, shown.map((row, i) => {
    const tr = h("tr", { "aria-selected": "false", tabindex: i ? "-1" : "0", "aria-rowindex": first + i + 1 }, columns.map(column => {
      const value = column[1](row);
      return h("td", { class: kind(column), "data-end": column === end }, (column[3] || {}).path ? h("span", { class: "fr-path" }, value) : value instanceof Node ? value : text(value));
    }));
    tr.addEventListener("click", () => pick(tr, row));
    tr.addEventListener("keydown", event => rowKeys(event, tr, row));
    return tr;
  }));

  const jump = h("input", { class: "fr-field", type: "text", inputmode: "numeric", value: page + 1, "aria-label": `Page, of ${pages}`, "data-go": "page" });
  jump.addEventListener("change", () => {
    const wanted = parseInt(jump.value, 10);
    if (wanted >= 1 && wanted <= pages) goTo(wanted - 1, "page"); else jump.value = page + 1;
  });
  const step = (go, words, to, off) => button(words, () => goTo(to, go), "fr-button-quiet fr-button-small", { "data-go": go, disabled: off });
  const byTime = pages > 1 && rows.every((r, i) => !i || String(rows[i - 1].visit_time_utc || "") >= String(r.visit_time_utc || "")) && rows[0].visit_time_utc;
  const day = byTime && h("input", { class: "fr-field", type: "date", "aria-label": "Go to a day", "data-go": "day" });
  if (day) day.addEventListener("change", () => {
    if (!day.value) return;
    const at = rows.findIndex(r => String(r.visit_time_utc || "").slice(0, 10) <= day.value);
    goTo(Math.floor((at < 0 ? rows.length - 1 : at) / PAGE_SIZE), "day");
  });

  const grid = h("div", { class: "case-grid" }, h("section", { class: "fr-panel case-table" },
    h("div", { class: "fr-table-wrap" }, h("table", { class: "fr-table fr-table-fixed", role: "grid", "aria-label": label, "aria-rowcount": rows.length + 1,
      vars: { "--least": columns.filter(c => !hide(c)).reduce((sum, c) => sum + (c[2] || 8), 0) + "rem" } },
      h("colgroup", null, columns.map(column => h("col", { class: hide(column) && "fr-hide-narrow", vars: column[2] ? { width: column[2] + "rem" } : {} }))),
      h("thead", null, h("tr", { "aria-rowindex": 1 }, columns.map(column => h("th", { class: kind(column)?.replace(/fr-(quiet|medium)/g, "").trim() || null }, column[0])))),
      body)),
    h("div", { class: "fr-panel-foot fr-note fr-quiet" }, h("span", null, `${count(first)} to ${count(last)} of ${count(rows.length)}`),
      pages > 1 && h("div", { class: "fr-line pager" },
        day && h("label", { class: "fr-line" }, "Go to", day),
        step("first", "First", 0, !page), step("previous", "Previous", page - 1, !page), h("span", { class: "fr-line" }, jump, `of ${count(pages)}`),
        step("next", "Next", page + 1, page === pages - 1), step("last", "Last", pages - 1, page === pages - 1)))));
  return grid;
}

function rowKeys(event, tr, row) {
  const all = [...tr.parentElement.children], at = all.indexOf(tr);
  const to = { ArrowDown: at + 1, ArrowUp: at - 1, PageDown: at + 10, PageUp: at - 10, Home: 0, End: all.length - 1 }[event.key];
  if (to !== undefined) {
    const next = all[Math.max(0, Math.min(all.length - 1, to))];
    tr.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
  } else if (event.key === "Enter" || event.key === " ") {
    pick(tr, row, event.key === "Enter");
  } else return;
  event.preventDefault();
}

let picked = null;

function closeDetails() {
  if (!picked) return;
  const { tr, box, grid } = picked;
  picked = null;
  if (box.open) box.close();
  box.remove();
  grid.classList.remove("fr-columns", "fr-columns-side");
  tr.setAttribute("aria-selected", "false");
}

function pick(tr, row, enter) {
  closeDetails();
  for (const other of tr.parentElement.children) other.tabIndex = -1;
  tr.tabIndex = 0;
  tr.setAttribute("aria-selected", "true");
  const grid = tr.closest(".case-grid");
  const close = () => { closeDetails(); tr.focus({ preventScroll: true }); };
  const title = h("h2", { id: "details-title", tabindex: "-1" }, (row.artifact === "download" ? fileName(row.title) : row.title) || row.url || (isFinding(row) ? words(row.type) : kindOf(row)));
  const shut = h("button", { type: "button", class: "fr-button fr-button-quiet fr-button-icon fr-button-small", "aria-label": "Close details", onclick: close }, icon("x", true));
  const kind = h("p", { class: "fr-small fr-faint fr-grow" }, isFinding(row) ? "Finding" : kindOf(row));
  let box;
  if (matchMedia("(max-width: 61.25em)").matches) {
    box = h("dialog", { class: "fr-dialog fr-panel fr-panel-clear", "aria-labelledby": "details-title" },
      h("header", { class: "fr-dialog-head" }, h("div", null, kind, title), shut), h("div", { class: "fr-dialog-body" }, recordFacts(row)));
    document.body.append(box);
    box.addEventListener("cancel", event => { event.preventDefault(); close(); });
    box.showModal();
  } else {
    box = h("section", { class: "fr-panel fr-panel-main case-details", "aria-labelledby": "details-title" },
      h("div", null, h("div", { class: "fr-line" }, kind, shut), title), recordFacts(row));
    grid.classList.add("fr-columns", "fr-columns-side");
    grid.append(box);
    if (enter) title.focus({ preventScroll: true });
  }
  picked = { tr, box, grid, close };
}

// These stay hidden, and out of the page, until someone presses Show
const SECRETS = new Set(["password", "value", "card_number", "match", "session_tokens"]);

function secret(value) {
  const dots = () => [h("span", { class: "fr-hidden-text" }, "Hidden"), h("span", { "aria-hidden": "true" }, "\u2022".repeat(10))];
  const box = h("span", { class: "fr-secret fr-path" }, dots());
  const toggle = button("Show", () => {
    const show = !box.dataset.state;
    if (show) { box.dataset.state = "shown"; box.replaceChildren(value); }
    else { delete box.dataset.state; box.replaceChildren(...dots()); }
    toggle.textContent = show ? "Hide" : "Show";
  }, "fr-button-quiet fr-button-small");
  return h("span", { class: "fr-line fr-wrap" }, box, toggle);
}

function recordFacts(row) {
  const time = isFinding(row) ? row.timestamp : row.visit_time_utc;
  const known = [["When", time && `${when(time)}${/(Z|\+00:00)$/.test(time) ? " UTC" : ", no time zone stored"}`],
    ["Address", text(row.url), true], [{ credential: "User name", compromised_credential: "User name", search: "Searched for", download: "Saved as" }[row.artifact] || "Title", text(row.title)], ["Browser", text(row.browser)], ["Profile", text(row.profile), true], ["Count", text(row.visit_count)]];
  const own = !isFinding(row) ? extra(row) : Object.fromEntries(Object.entries(row).filter(([key]) => !["url", "title", "browser", "profile", "timestamp"].includes(key))
    .map(([key, value]) => [{ detail: "why", artifact: "found_in" }[key] || key, key === "artifact" ? kindOf(row) : key === "type" ? words(value) : value]));
  const more = Object.entries(own).filter(([, value]) => text(value) !== "").map(([key, value]) => {
    const shown = typeof value === "boolean" ? (value ? "Yes" : "No") : text(value);
    const hide = !isFinding(row) && !shown.startsWith("<") && (SECRETS.has(key) || (key === "extra" && ["credential", "cookie", "credit_card", "pii_finding"].includes(row.artifact)));
    return [words(key), hide ? secret(shown) : shown, !hide && !isFinding(row) && typeof value !== "number" && typeof value !== "boolean"];
  });
  return facts([...known, ...more]);
}

/* ---------- pages ---------- */

function listView(place, name, page) {
  const view = VIEWS[name], rows = rowsOf(name);
  return [head(view.title, [many(rows.length, "record") + ".", view.note].filter(Boolean).join(" ")), tabs(place, name),
    name === "downloads" && riskyDownloads(rows), name === "credentials" && sharedNames(),
    rows.length ? table(rows, view.columns, page, view.title) : empty(`No records for "${view.title}"`, view.flag)];
}

function riskyDownloads(rows) {
  const { risky_downloads = [], high_risk_count = 0 } = state.analysis?.download_analysis || {};
  const risky = risky_downloads.filter(d => d.risk_score >= 70);
  if (!risky.length) return null;
  const shown = risky.slice(0, 5);
  return h("section", { class: "fr-panel" }, h("div", { class: "fr-panel-head" }, h("h2", null, many(high_risk_count, "download") + " of a risky kind"),
    h("p", { class: "fr-note fr-faint" }, high_risk_count > shown.length ? `The first ${shown.length} of ${count(high_risk_count)}` : "Programs and scripts")),
    h("ul", { class: "fr-list fr-panel-body" }, shown.map(d => {
      const at = rows.findIndex(r => r.visit_time_utc === d.timestamp && String(r.title || "").endsWith(d.file));
      return h("li", { class: "fr-row" }, level(d.risk_score), h("span", { class: "fr-grow fr-medium fr-cut", title: d.file }, fileName(d.file)),
        h("span", { class: "fr-path fr-quiet fr-cut fr-below" }, d.source),
        at >= 0 && button("Show it", () => openAt(at), "fr-button-quiet fr-button-small", { "aria-label": "Show " + fileName(d.file) }));
    })));
}

function openAt(index) {
  state.open = index % PAGE_SIZE;
  goTo(Math.floor(index / PAGE_SIZE));
}

function sharedNames() {
  const shared = Object.entries(state.analysis?.credential_analysis?.shared_usernames || {});
  return shared.length > 0 && panel("Same user name on several sites", "This says nothing about the passwords",
    h("ul", { class: "fr-list fr-panel-body" }, shared.slice(0, 5).map(([user, sites]) => h("li", { class: "fr-row" }, h("span", { class: "fr-grow fr-medium fr-cut" }, user), h("span", { class: "fr-quiet fr-note fr-below" }, [].concat(sites).join(", "))))),
    shared.length > 5 && h("p", { class: "fr-panel-foot fr-note fr-quiet" }, `The first 5 of ${count(shared.length)}`));
}

function threats(place, page) {
  const { ioc } = state, rows = findings();
  const start = title => [head("Threat scan", title), tabs(place, "ioc")];
  if (!ioc) return [start("Not checked."), h("section", { class: "fr-panel" }, h("div", { class: "fr-empty" }, icon("shield-alert"), h("h3", null, "The threat scan was not run"),
    h("p", null, "This says nothing about the case. To check it, run FrostVeil with ", h("code", { class: "fr-code" }, "--ioc-scan"))))];
  const listed = ["critical", "high", "medium"].filter(k => (ioc[k + "_count"] || 0) > (ioc[k + "_findings"] || []).length);
  return [start(`${many(ioc.urls_scanned, "address", "addresses")} checked, ${many(rows.length, "finding")}. A finding is a reason to look, not proof.`),
    listed.map(k => notice("warn", `Showing ${count(ioc[k + "_findings"].length)} of ${count(ioc[k + "_count"])} ${k} findings`, h("p", null, "The scan keeps only the first ones."))),
    rows.length ? table(rows, [["Severity", f => level(f.severity), 6.5], ["Finding", f => words(f.type), 0, { main: true }], ["Why", f => f.detail, 0, quiet], ["Address", f => f.url, 0, { path: true }]], page, "Findings")
      : h("section", { class: "fr-panel" }, h("div", { class: "fr-empty" }, icon("search"), h("h3", null, "No known threat pattern was found"), h("p", null, "The scan knows only some kinds of threat.")))];
}

function searchView() {
  const q = state.query.toLowerCase();
  const rows = state.rows.filter(row => searchText(row).includes(q));
  $("said").textContent = many(rows.length, "record") + " found";
  return [head(`Results for \u201c${state.query}\u201d`, many(rows.length, "record") + " found. Clear the search to go back."),
    rows.length ? table(rows, RESULTS, state.queryPage, "Results")
      : h("section", { class: "fr-panel" }, h("div", { class: "fr-empty" }, icon("search"), h("h3", null, "Nothing in this case matches"), h("p", null, "Try fewer letters, or only the name of a site.")))];
}

const searchTexts = new WeakMap();
function searchText(row) {
  if (!searchTexts.has(row)) {
    const deep = value => value && typeof value === "object" ? Object.values(value).map(deep).join(" ") : text(value);
    searchTexts.set(row, [row.title, row.url, row.browser, row.profile, row.artifact, kindOf(row), deep(extra(row))].map(text).join(" ").toLowerCase());
  }
  return searchTexts.get(row);
}

/* Columns for hours or days. The words beside them say what the picture says. */
function bars(title, values, labels, busiest) {
  const most = Math.max(...values, 1), at = values.indexOf(Math.max(...values));
  const say = `Most at ${busiest(at)}: ${many(values[at], "event")}`;
  return h("div", null, h("div", { class: "fr-line bars-label" }, h("h3", null, title), h("p", { class: "fr-note fr-quiet" }, say)),
    h("div", { class: "fr-timeline" }, h("div", { class: "fr-timeline-bars", role: "img", "aria-label": `${title}. ${say}` }, values.map(n => h("i", { "data-state": "in", vars: { "--value": n ? Math.max(4, n / most * 100) + "%" : "0%" } }))),
      h("div", { class: "fr-timeline-scale", "aria-hidden": "true" }, labels.map((label, i) => h("span", { vars: { "--at": i / (labels.length - 1) * 100 + "%" } }, label)))));
}

// Counted once, not on every page
let events;
function countEvents() {
  const rows = state.rows.filter(r => parts(r.visit_time_utc));
  const hours = new Array(24).fill(0), byDay = {};
  for (const row of rows) {
    const p = parts(row.visit_time_utc);
    hours[p.hour]++;
    byDay[p.day] = (byDay[p.day] || 0) + 1;
  }
  return { rows, hours, byDay };
}

function timeline(page) {
  const { rows, hours, byDay } = events = events || countEvents();
  if (!rows.length) return [head("Timeline", "0 events."), empty("No record in this case has a time")];
  // 60 days up to the newest event. A wrong date after the collection does not count as the newest.
  const collected = (parts(caseData().acquired_utc) || { day: "9999" }).day;
  const all = Object.keys(byDay).sort();
  const end = Date.parse((all.filter(day => day <= collected).pop() || all[all.length - 1]) + "T00:00:00Z");
  const days = Array.from({ length: 60 }, (_, i) => new Date(end - (59 - i) * 86400000).toISOString().slice(0, 10));
  const short = day => when(day, true).replace(/ \d+$/, "");
  return [head("Timeline", `${many(rows.length, "event")}, newest first. All times are UTC.`),
    h("section", { class: "fr-panel" }, h("div", { class: "fr-panel-body fr-columns fr-columns-even" },
      bars("By hour of the day", hours, ["00:00", "06:00", "12:00", "18:00", "24:00"], i => String(i).padStart(2, "0") + ":00"),
      bars("By day, the last 60 days", days.map(day => byDay[day] || 0), [short(days[0]), short(days[30]), short(days[59])], i => short(days[i])))),
    table(rows, RESULTS, page, "Events")];
}

function overview() {
  const { summary, ioc, analysis, manifest } = state;
  const found = findings(), info = caseData();
  const groups = PLACES.slice(3).map(place => [place, place.views.reduce((n, name) => n + rowsOf(name).length, 0)]).filter(([, n]) => n);
  const threat = !ioc ? "The threat scan was not run." : found.length ? `The threat scan has ${many(found.length, "finding")} to look at.` : "The threat scan found no known pattern.";
  const issues = manifest?.collection_issues || [], left = summary.reports_left_out || [];
  const browsers = Object.keys(summary.browsers || {}).filter(name => !["system", "windows", ""].includes(name) && !name.includes(","));
  const privacy = analysis?.privacy_exposure || {};
  const types = Object.entries(summary.artifact_types || {}).sort((a, b) => b[1] - a[1]);
  const viewOf = type => Object.keys(VIEWS).find(name => (VIEWS[name].types || []).includes(type));

  return [head("Overview"),
    left.length > 0 && notice("warn", "Some reports in the folder belong to another run", h("p", null, `Not shown here: ${left.join(", ")}`)),
    issues.length > 0 && notice("warn", `Results are incomplete: ${many(issues.length, "source")} could not be fully read`,
      issues.slice(0, 5).map(i => h("p", null, words(i.status) + ": ", h("span", { class: "fr-path" }, text(i.source)))),
      issues.length > 5 && h("p", null, `${count(issues.length - 5)} more are listed in manifest.json`)),
    h("section", { class: "fr-panel fr-panel-main" },
      h("h2", { class: "fr-hero" }, `${many(state.rows.length, "record")} from ${many(browsers.length, "browser")}.`, h("span", null, threat)),
      h("div", { class: "fr-strip", role: "img", "aria-label": groups.map(([place, n]) => `${place.name} ${n}`).join(", ") }, groups.map(([, n]) => h("i", { vars: { flex: n } }))),
      h("p", { class: "fr-strip-words" }, h("span", null, groups.map(([place, n]) => `${place.name} ${count(n)}`).join(", ") + ". A wider piece holds more records.")),
      h("div", { class: "fr-line fr-wrap" }, h("a", { class: "fr-button fr-button-main fr-button-large", href: found.length ? "#ioc" : "#timeline" }, found.length ? `Look at ${many(found.length, "finding")}` : "Open the timeline"),
        h("p", { class: "fr-quiet" }, "Everything stays on this computer."))),
    h("div", { class: "fr-columns fr-columns-even" },
      h("div", { class: "fr-stack" },
        panel("Records by kind", many(types.length, "kind"), h("ul", { class: "fr-list fr-panel-body" }, types.map(([type, n]) => h("li", { class: "fr-row" },
          h("a", { class: "fr-grow", href: address(viewOf(type) || "other") }, kindOf({ artifact: type })), h("span", { class: "fr-num fr-quiet" }, count(n))))))),
      h("div", { class: "fr-stack" },
        panel("This case", null, h("div", { class: "fr-panel-body" }, facts([["Computer", info.hostname || "Not stored"], ["User", info.username], ["System", info.os],
          ["Collected", info.acquired_utc && when(info.acquired_utc) + " UTC"], ["Browsers", browsers.map(words).join(", ")], ["File", summary.data_file, true],
          ["Risk", ioc ? `${words(String(ioc.overall_risk_level || "").toLowerCase())}, ${Number(ioc.overall_risk_score) || 0} of 100` : "Not checked"]]))),
        found.length > 0 && panel("Most serious findings", `${Math.min(5, found.length)} of ${count(found.length)}`, h("ul", { class: "fr-list fr-panel-body" }, found.slice(0, 5).map(f => h("li", { class: "fr-row" },
          level(f.severity), h("span", { class: "fr-grow fr-cut" }, words(f.type)), h("span", { class: `${f.url ? "fr-path" : "fr-note"} fr-quiet fr-cut fr-below` }, f.url || f.detail || ""))))),
        privacy.category_scores && panel("How much is exposed", "0 is nothing, 100 is a lot", h("ul", { class: "fr-list fr-panel-body" }, Object.entries(privacy.category_scores).sort((a, b) => b[1] - a[1]).map(([name, n]) =>
          h("li", { class: "fr-row" }, h("span", { class: "fr-grow" }, words(name)), meter(n), h("span", { class: "fr-num" }, count(n))))),
          privacy.not_collected?.length > 0 && h("p", { class: "fr-panel-foot fr-note fr-quiet" }, `Not collected: ${privacy.not_collected.map(words).join(", ")}`)),
        h("div", { class: "case-save" }, panel("Take the records with you", null, h("div", { class: "fr-panel-body fr-stack" },
          h("p", { class: "fr-note fr-quiet" }, "Both files hold every value in plain text, saved passwords too. Keep them safe."),
          h("div", { class: "fr-line fr-wrap" }, button("Save as JSON", () => save("json")), button("Save as CSV", () => save("csv")), button("Print this page", () => print()))))))),
  ];
}

/* ---------- saving ---------- */

function save(format) {
  let content, type = "application/json";
  if (format === "json") content = JSON.stringify(state.rows, null, 2);
  else {
    type = "text/csv";
    const keys = [...new Set(state.rows.flatMap(Object.keys))];  // from every record, not only the first
    const cell = value => {
      let v = text(value);
      if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;  // stops a spreadsheet from running a cell as a formula
      return '"' + v.replace(/"/g, '""') + '"';
    };
    // The byte-order mark makes Excel read UTF-8 correctly
    content = "\ufeff" + [keys.map(cell).join(","), ...state.rows.map(r => keys.map(k => cell(r[k])).join(","))].join("\r\n");
  }
  const url = URL.createObjectURL(new Blob([content], { type }));
  h("a", { href: url, download: "frostveil_export." + format }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---------- start ---------- */

function setUpSearch() {
  const input = $("search"), box = $("search-box"), open = $("search-open");
  let wait;
  const search = () => {
    clearTimeout(wait);
    const q = input.value.trim();
    const query = q.length < 2 ? "" : q;
    if (query === state.query) return;
    Object.assign(state, { query, queryPage: 0 });
    if (!query) $("said").textContent = "";
    render();
  };
  const show = on => {
    if (on) box.dataset.state = "open"; else delete box.dataset.state;
    open.setAttribute("aria-expanded", String(on));
    if (on) input.focus();
  };
  input.addEventListener("input", () => { clearTimeout(wait); wait = setTimeout(search, 200); });
  input.addEventListener("keydown", event => { if (event.key === "Enter") search(); });
  open.addEventListener("click", () => show(true));
  $("search-close").addEventListener("click", () => { input.value = ""; search(); show(false); open.focus(); });
  document.addEventListener("keydown", event => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); show(true); input.select(); }
    if (event.key !== "Escape" || event.defaultPrevented) return;
    if (picked && !picked.box.open) picked.close();
    else if (document.activeElement === input) { input.value = ""; search(); show(false); open.focus(); }
  });
  return () => { input.value = ""; state.query = ""; show(false); };
}

document.addEventListener("DOMContentLoaded", async () => {
  const clearSearch = setUpSearch();
  // A link to the place that is already open does not change the address, so it is handled here
  document.addEventListener("click", event => {
    const link = event.target.closest('a[href^="#"]');
    if (!link) return;
    if (link.classList.contains("fr-skip")) { event.preventDefault(); $("title")?.focus(); return; }
    state.focus = "title";
    if ($("more").matches(":popover-open")) $("more").hidePopover();
    if (state.query) { clearSearch(); if (link.hash === location.hash) render(); }
  });
  window.addEventListener("hashchange", () => { if (state.query) clearSearch(); render(); });
  render();
  await loadCase();
  render();
});
