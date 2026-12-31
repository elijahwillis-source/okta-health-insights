"use strict";
/**
 * Sightline — backend
 * Zero dependencies (Node 20+). All secrets come from environment variables.
 *
 *  - Polls the Okta System Log + Apps APIs and keeps a rolling in-memory window
 *  - Serves the dashboard (public/index.html) and a small JSON API
 *  - Proxies the AI assistant to the Anthropic API (key never reaches the browser)
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const { normalizeRule: normalizeGeoRule, cc: geoCountry, placeText: geoPlaceText, allCountries: geoAllCountries, watchlistCountries: geoWatchlist } = require("./geo");
const zlib = require("zlib");
const crypto = require("crypto");

/* ------------------------------------------------------------------ config */
const env = process.env;
const cfg = {
  port: +env.PORT || 8080,
  orgUrl: (env.OKTA_ORG_URL || "").replace(/\/+$/, ""),
  apiToken: env.OKTA_API_TOKEN || "",
  clientId: env.OKTA_CLIENT_ID || "",
  privateKey: (env.OKTA_PRIVATE_KEY || "").replace(/\\n/g, "\n"),
  keyId: env.OKTA_KEY_ID || "",
  scopes: env.OKTA_SCOPES || "okta.logs.read okta.apps.read",
  logFilter: env.OKTA_LOG_FILTER || "",
  pollSec: Math.max(15, +env.POLL_INTERVAL_SECONDS || 60),
  // How fast Sightline may talk to Okta, so it never trips the API token's rate limit (a token gets 50% of an endpoint's limit by default,
  // for example 60 requests a minute on the System Log). Lower this if the token is shared with another tool.
  rpm: Math.max(6, +env.OKTA_MAX_RPM || 30),
  // where shared policy (known-error rules, approved apps, audit log) is kept. In a container this must be a persistent volume.
  dataDir: env.DATA_DIR || path.join(__dirname, "data"),
  // the header your sign-in proxy sets to the signed-in person's email (for example X-Forwarded-Email). ONLY set it when the dashboard
  // sits behind a proxy that sets and protects that header: it is what makes "who changed this" and POLICY_ADMINS trustworthy.
  userHeader: String(env.USER_HEADER || "").trim().toLowerCase(),
  policyAdmins: String(env.POLICY_ADMINS || "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean),
  policyRequireExpiry: /^(1|true|yes)$/i.test(env.POLICY_REQUIRE_EXPIRY || ""),
  assistantRole: ["user", "admin", "owner"].includes(String(env.ASSISTANT_MIN_ROLE || "").toLowerCase()) ? String(env.ASSISTANT_MIN_ROLE).toLowerCase() : "user",
  pageSize: Math.min(1000, Math.max(10, +env.OKTA_PAGE_SIZE || 1000)),
  lookbackDays: +env.LOOKBACK_DAYS || 7,
  maxEvents: +env.MAX_EVENTS || 100000,
  maxPagesPerPoll: Math.max(2, +env.MAX_PAGES_PER_POLL || 50),
  // while old history loads, only this many pages are read per cycle, so a new event is looked at every ~20 seconds instead of waiting for a long
  // history step to end (this is what keeps location alerts quick for the 20 to 30 minutes after every restart)
  backfillPagesPerPoll: Math.max(1, +env.BACKFILL_PAGES_PER_POLL || 10),
  headHours: +env.HEAD_HOURS || 6,                 // newest window loaded first, so the dashboard is current within minutes
  backfillChunkHours: +env.BACKFILL_CHUNK_HOURS || 12,   // older history is then filled in newest-chunk-first
  appsRefreshMin: +env.APPS_REFRESH_MINUTES || 15,
  lookupMaxPages: Math.max(1, +env.LOOKUP_MAX_PAGES || 10),       // per-user lookups: pages of 1000 events fetched per search term
  lookupMaxEvents: Math.max(100, +env.LOOKUP_MAX_EVENTS || 5000),  // ... and the most events returned to the page
  anthropicKey: env.ANTHROPIC_API_KEY || "",
  model: env.ANTHROPIC_MODEL || "claude-sonnet-5-5",
  anthropicUrl: (env.ANTHROPIC_BASE_URL || "https://api.anthropic.com").replace(/\/+$/, ""),
  dashUser: env.DASHBOARD_USER || "admin",
  dashPass: env.DASHBOARD_PASSWORD || ""
};

const log = (...a) => console.log(new Date().toISOString(), ...a);
const google = require("./google").createGoogle(env, log);
const osctrl = require("./osctrl").createOsctrl(env, log);
const audit = require("./audit").createAudit({ dir: cfg.dataDir, log, stdout: !/^(0|false|no|off)$/i.test(env.AUDIT_STDOUT || "") });
const auth = require("./auth").createAuth({ env, dir: cfg.dataDir, log, audit });
const policy = require("./policy").createPolicy({ dir: cfg.dataDir, log, admins: cfg.policyAdmins, requireExpiry: cfg.policyRequireExpiry, verifiedIdentity: !!cfg.userHeader, roleBased: auth.enabled || auth.misconfigured,
  onAudit: (row, a) => audit.write({ cat: /^(alertrule|georule)/.test(row.action) ? "alerts" : "policy", action: row.action, actor: a, ip: a.ip, ua: a.ua, target: row.target, before: row.before, after: row.after, why: row.why }) });
const geo = require("./geo").createGeo({ dir: cfg.dataDir, log, maxAgeMinutes: Math.max(5, +env.GEO_MAX_AGE_MINUTES || 30) });
const slack = require("./slack").createSlack({ env, log });
const SYSTEM_ACTOR = { name: "sightline", role: "system", verified: true, via: "system" };
const alertCore = require("./public/alerts-core.js");
// the event helpers are shared with the page and the alert checks; never redefine them here (test/security-unit.js checks)
const { APP_ACTORS } = alertCore;
const alertsEngine = require("./alerts").createAlerts({ dir: cfg.dataDir, log });
const outbox = require("./outbox").createOutbox({ dir: cfg.dataDir, log, slack, record: row => audit.write({ ...row, actor: SYSTEM_ACTOR }) });      // keeps, records and sends every alert the two engines raise
const SILENT_MS = Math.max(1, +env.SILENT_AFTER_DAYS || 7) * 864e5;
if (cfg.policyAdmins.length && !cfg.userHeader) log("NOTE: POLICY_ADMINS is set but USER_HEADER is not, so roles are NOT enforced (the sign-in name is shared and cannot prove who someone is). Set USER_HEADER only if a sign-in proxy sets it.");

/* ------------------------------------------------------------------- state */
const state = {
  events: [],            // ascending by published
  ids: new Set(),
  cursor: null,          // ISO timestamp of the newest event stored
  apps: [],              // [{id,label,status}]
  appSeen: new Map(),    // appId (or name) -> {id,name,last}; never trimmed with the event buffer
  lastPoll: null, lastPollOk: null, lastError: null,
  lastAppsRefresh: null, catchingUp: true, headCaughtUp: false, polls: 0
};

/* ------------------------------------------------------------ okta */
// Sign-in, the one rate-limit gate, retries, paging and every System Log address live in okta.js (tested in test/okta-unit.js).
// Every Okta call goes through it: readRange (below), the searches, and listApps.
const { createOkta, cleanQ, validAppId } = require("./okta.js");
const okta = createOkta(cfg, { log });
const rateStatus = okta.rateStatus;

/* ------------------------------------------------------------ data polling */
function trim() {
  const cutoff = Date.now() - cfg.lookbackDays * 864e5 - 864e5;
  let drop = 0;
  while (drop < state.events.length && (new Date(state.events[drop].published).getTime() < cutoff || state.events.length - drop > cfg.maxEvents)) drop++;
  if (drop) { for (const e of state.events.splice(0, drop)) state.ids.delete(e.id); }
}

let polling = false;
const byPublished = (a, b) => (a.published < b.published ? -1 : a.published > b.published ? 1 : 0);

// Backfill state: history older than the "head" window, loaded newest chunk first.
const bf = { floor: null, until: null, active: null, done: false };

// Fetch one range of the System Log (ascending) and ingest it. `finished` means the range is exhausted.
async function fetchRange(sinceIso, untilIso, kind = "fg") {
  let pages = 0, last = null, finished = false, outOfOrder = false; const fresh = [];
  for await (const { events, more } of okta.readRange({ since: sinceIso, until: untilIso, kind })) {
    pages++;
    if (!events.length) { finished = true; break; }              // an empty page means we are caught up with this range
    for (const e of events) {
      if (!last || e.published > last) last = e.published;       // resume point, even if every event was a duplicate
      if (!e.id || state.ids.has(e.id)) continue;
      state.ids.add(e.id);
      const tail = state.events[state.events.length - 1];
      if (tail && e.published < tail.published) outOfOrder = true;
      state.events.push(e); noteApp(e); if (kind === "fg") fresh.push(e);
    }
    if (pages >= (kind === "bg" ? Math.min(cfg.maxPagesPerPoll, cfg.backfillPagesPerPoll) : cfg.maxPagesPerPoll)) break;          // yield; resume from `last` next cycle
    if (!more) finished = true;                                   // bounded ranges end without a next link
  }
  if (outOfOrder) state.events.sort(byPublished);                 // older backfill lands before newer events
  if (fresh.length) onFresh(fresh);                               // location alerts: only newly arrived events can raise one
  return { pages, last, finished };
}

// Location alerts are worked out here, as events arrive, so they fire with nobody looking at the page. A failure here must never stop the poll.
function onFresh(fresh) {
  try {
    const rules = policy.geoRulesEnabled(); if (!rules.length) return;
    outbox.raise(geo.evaluate(fresh, state.events, rules));
  } catch (e) { log("Location alerts failed: " + e.message); }
}

// The shared alerts (too many errors, a new kind of error, a silent app, the Google alerts) are checked here too, on the server, with the same
// code the page uses (public/alerts-core.js). Once alerts are shared, the page stops checking them and shows what the server raised.
let supTok = null, supIdx = [], gCk = null, gEvents = [], gApps = [];
function supOf(e) {
  const tok = policy.version() + ":" + Math.floor(Date.now() / 60000);
  if (tok !== supTok) { supTok = tok; supIdx = policy.activeSuppressions().map(r => ({ r, test: alertCore.compileRule(r) })); }
  for (const x of supIdx) if (x.test(e)) return x.r;
  return null;
}
function silentNames() {
  const now = Date.now(), names = new Set(), last = new Map(), active = state.apps.filter(a => a.status === "ACTIVE" || !a.status);
  for (const e of state.events) { const a = alertCore.appOf(e); if (!a) continue; names.add(a); const t = alertCore.ts(e); if (!last.has(a) || t > last.get(a)) last.set(a, t); }
  for (const a of active) names.add(a.label);
  const label = new Map(active.map(x => [x.id, String(x.label || "").trim()]));
  for (const x of state.appSeen.values()) { const nm = label.get(x.id) || String(x.name || "").trim(); if (!nm) continue; names.add(nm); if (!last.has(nm) || x.last > last.get(nm)) last.set(nm, x.last); }
  const out = [];
  for (const nm of names) { const ls = last.get(nm); if ((ls == null ? Infinity : now - ls) > SILENT_MS) out.push(nm); }
  return out;
}
function runAlerts() {
  try {
    const rules = policy.sharedAlertRules(); if (!rules || !rules.some(r => r.enabled)) return;
    const gst = google.configured ? google.status() : null;
    if (!state.events.length && !(gst && gst.events)) return;
    if (gst) { const ck = gst.events + ":" + gst.seq + ":" + gst.epoch; if (ck !== gCk) { gCk = ck; gEvents = google.events({}); gApps = alertCore.googleAppsFrom(gEvents); } }
    else { gEvents = []; gApps = []; gCk = null; }
    outbox.raise(alertsEngine.evaluate({ rules, events: state.events, catchingUp: state.catchingUp, supOf, silentNames, google: { configured: !!gst, events: gEvents, approvals: policy.approvals() }, googleApps: () => gApps }));
  } catch (e) { log("Shared alerts failed: " + e.message); }
}

async function pollHead() {
  const r = await fetchRange(state.cursor, null);
  if (r.last && r.last > state.cursor) state.cursor = r.last;
  state.headCaughtUp = r.finished;
}

async function stepBackfill() {
  if (bf.done) return;
  if (!bf.active) {
    const sinceMs = Math.max(Date.parse(bf.floor), Date.parse(bf.until) - cfg.backfillChunkHours * 36e5);
    const since = new Date(sinceMs).toISOString();
    bf.active = { since, until: bf.until, cursor: since };
  }
  const a = bf.active;
  const r = await fetchRange(a.cursor, a.until, "bg");
  if (r.last && r.last > a.cursor) a.cursor = r.last;
  if (r.finished) {                                               // chunk done: move the boundary back
    bf.until = a.since; bf.active = null;
    if (Date.parse(bf.until) <= Date.parse(bf.floor)) bf.done = true;
  }
}

function initIngest() {
  const now = Date.now();
  const headMs = Math.min(cfg.headHours, cfg.lookbackDays * 24) * 36e5;
  state.cursor = new Date(now - headMs).toISOString();
  bf.floor = new Date(now - cfg.lookbackDays * 864e5).toISOString();
  bf.until = state.cursor; bf.active = null;
  bf.done = Date.parse(bf.until) <= Date.parse(bf.floor);
}

function catchUpInfo() {
  const now = Date.now(), floor = Date.parse(bf.floor), until = bf.done ? floor : Date.parse(bf.until);
  const span = Math.max(1, now - floor);
  return {
    headCaughtUp: state.headCaughtUp, historyDone: bf.done,
    loadedBack: new Date(until).toISOString(), lookbackStart: bf.floor,
    pct: bf.done ? 100 : Math.max(0, Math.min(99, Math.floor(100 * (now - until) / span)))
  };
}

// Two loops, on purpose. The first looks for NEW events on a steady beat and is what location alerts depend on; the second fills in old history
// in the background. They were one loop, so a history step waiting for the Okta rate limit (up to a minute) held up the newest events too.
// The rate limiter already serves both at once, and keeps a reserve of requests that only the newest events can use.
async function pollLogs() {
  if (polling) return; polling = true;
  state.lastPoll = new Date().toISOString();
  let again = false;
  try {
    await pollHead();                       // stay current: the newest events
    trim();
    runAlerts();
    state.lastPollOk = new Date().toISOString(); state.lastError = null; state.polls++;
    state.catchingUp = !state.headCaughtUp || !bf.done;
    again = !state.headCaughtUp;            // quick follow-ups only while the newest events are still being caught up
  } catch (err) {
    state.lastError = String(err.message || err); log("poll error:", state.lastError);
  } finally {
    polling = false;
    setTimeout(pollLogs, again ? 1000 : cfg.pollSec * 1000);
  }
}
let backfilling = false;
async function backfillLoop() {
  if (backfilling || bf.done) { state.catchingUp = !state.headCaughtUp || !bf.done; return; }
  backfilling = true;
  try { await stepBackfill(); trim(); }     // older history, newest chunk first; and keep the memory cap
  catch (err) { state.lastError = String(err.message || err); log("history error:", state.lastError); }
  finally {
    backfilling = false; state.catchingUp = !state.headCaughtUp || !bf.done;
    if (!bf.done) setTimeout(backfillLoop, 1000);
  }
}

async function refreshApps() {
  try { state.apps = await okta.listApps(); state.lastAppsRefresh = new Date().toISOString(); }
  catch (err) { log("apps refresh error:", String(err.message || err)); }
}

/* ------------------------------------------------------- one person, one app */
// Asks Okta directly, so it works right after a deploy and reaches back up to 90 days, whatever is loaded here. The pages, Iris and
// the security sweep all ask through this one object, which never asks Okta the same thing twice (lookups.js).
const lookups = require("./lookups.js").createLookups(okta);

/* ------------------------------------------------- org-wide suspicious activity (a security sweep, not one person) */
// The org-wide security scan (security-scan.js): the Overview page's "Security signals" card and Iris use this one. It costs many Okta
// calls (each through the gate in okta.js), so it only ever starts when somebody asks for it.
const placeBefore = (user, place, since, until) => okta.firstSignInAt(user, place, { since, until });      // had this person signed in from there before? Iris asks it too
const scans = require("./security-scan.js").createScans({ failures: (days, onPage) => okta.searchSignInFailures(days, { onPage }), lookupUser: (user, since, until) => okta.searchSignIns(user, { since, until }),
  lookupAddress: (ip, since, until) => okta.searchSignInsFrom(ip, { since, until }), placeBefore });
// Remember the last time each app was seen. Keyed by app id so renames, stray whitespace and duplicate
// names cannot split one app in two, and kept apart from the capped event buffer so old-but-in-window
// activity is never forgotten when MAX_EVENTS trims the oldest events.
function noteApp(e) {
  let id = null, name = null;
  const t = (e.target || []).find(x => x.type === "AppInstance");
  if (t) { id = t.id; name = t.displayName || t.alternateId; }
  else if (e.actor && APP_ACTORS.test(e.actor.type || "")) { id = e.actor.id; name = e.actor.displayName || e.actor.alternateId; }
  if (!name) return;
  const key = id || ("name:" + name), ms = Date.parse(e.published);
  const cur = state.appSeen.get(key);
  if (!cur || ms > cur.last) state.appSeen.set(key, { id: id || null, name, last: ms });
}

/* -------------------------------------------------------------------- iris */
// Her instructions, her tools and the loop that talks to Claude live in iris.js (tested in test/iris-unit.js). This is all she can reach.
const { createIris, createTools, createClaude } = require("./iris.js");
const irisTools = createTools({ events: () => state.events, apps: () => state.apps, appsSeen: () => state.appSeen.values(), searchUser: lookups.user, searchApp: lookups.app, sweep: days => scans.run(days), placeBefore,
  googleEvents: () => google.events({}), approvals: () => policy.approvals(), supOf, osctrl, onDeviceCheck: recordDeviceCheck, checkSlackApp });
// A Slack app held against Security's rules (slack-apps.js): the page and Iris's chat use the same check, admins only, and every check is written down
const { createAppCheck, readStandard } = require("./slack-apps.js");
const appChecks = createAppCheck({ standard: () => policy.slackStandard(), judge: q => iris.reviewSlackApp(q),
  record: x => audit.write({ cat: "policy", action: "slackapp.check", actor: x.actor, ip: x.actor && x.actor.ip, ua: x.actor && x.actor.ua, target: x.app, detail: x.title + ". Asks for " + x.scopes.join(", ") }) });
async function checkSlackApp(form, actor) {
  if ((auth.enabled || auth.misconfigured) && !auth.roleAtLeast(actor, "admin")) return { error: "Only admins can check Slack apps." };
  return appChecks.check(form, actor);
}
// The requests that wait in Slack come in by themselves and are held against the same rules. Approving and denying is a person's click (the route below), and
// every one is written down, also one that did not work
function recordSlackAnswer(x) {
  audit.write({ cat: "policy", action: x.answer === "approve" ? "slackapp.approve" : "slackapp.deny", ok: x.ok, actor: x.actor, ip: x.actor.ip, ua: x.actor.ua, target: x.app, why: x.why,
    detail: (x.note ? x.note + " " : "") + "For " + x.where + ". Asks for " + x.scopes.join(", ") + (x.iris ? ". Iris said: " + x.iris : ". Iris had not checked it") });
}
const slackRequests = require("./slack-requests.js").createRequests({ env, dir: cfg.dataDir, log, standard: () => policy.slackStandard(), check: appChecks.check, by: SYSTEM_ACTOR, record: recordSlackAnswer, workspace: slack.workspace });
// Every live check of a Mac is written down, by whoever asked and whichever way: the answer shows which programs someone has open
function recordDeviceCheck({ actor, device, check, by }) { audit.write({ cat: "device", action: "device.check", actor, ip: actor && actor.ip, ua: actor && actor.ua, target: device, detail: "Looked at: " + check + (by ? ", through " + by : "") }); }
const iris = createIris({ claude: createClaude({ key: cfg.anthropicKey, url: cfg.anthropicUrl, model: cfg.model, log }), tools: irisTools, log });

/* ------------------------------------------------------------- diagnostics */
function diagnostics() {
  const nrm = s => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const active = state.apps.filter(a => a.status === "ACTIVE" || !a.status);
  const seen = [...state.appSeen.values()];
  const seenIds = new Set(seen.map(s => s.id).filter(Boolean));
  const seenByName = new Map(seen.map(s => [nrm(s.name), s]));
  const invIds = new Set(active.map(a => a.id));
  const noEvents = active.filter(a => !seenIds.has(a.id));
  const first = state.events[0], last = state.events[state.events.length - 1];
  return {
    poll: { cursor: state.cursor, catchingUp: state.catchingUp, catchUp: catchUpInfo(), lastPollOk: state.lastPollOk, lastError: state.lastError, lastAppsRefresh: state.lastAppsRefresh },
    events: { held: state.events.length, cap: cfg.maxEvents, oldest: first && first.published, newest: last && last.published, lookbackDays: cfg.lookbackDays },
    inventory: {
      activeApps: active.length, withEvents: active.length - noEvents.length, withoutEvents: noEvents.length,
      // same name seen under a different id means a duplicate/renamed app, not a quiet one
      withoutEventsSample: noEvents.slice(0, 40).map(a => ({ id: a.id, label: a.label, sameNameSeenUnderOtherId: seenByName.has(nrm(a.label)) }))
    },
    eventAppsNotInInventory: seen.filter(s => !s.id || !invIds.has(s.id)).slice(0, 25).map(s => ({ id: s.id, name: s.name, last: new Date(s.last).toISOString() }))
  };
}

/* ------------------------------------------------------------------- http */
const INDEX = path.join(__dirname, "public", "index.html");
const SEC_HEADERS = {
  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY",
  "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "cache-control": "no-store",
  // ignored by browsers over plain http, so safe to always send; a proxy in front of the app usually terminates the real https anyway
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  // clipboard-write stays on for this page's own "copy" buttons; everything else this app never asks for is off
  "permissions-policy": "geolocation=(), camera=(), microphone=(), payment=(), usb=(), clipboard-write=(self)",
  "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin"
};

function send(req, res, status, body, type = "application/json; charset=utf-8", extraHeaders) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  const headers = { ...SEC_HEADERS, "content-type": type, ...extraHeaders };
  if (/gzip/.test(req.headers["accept-encoding"] || "") && buf.length > 1024) {
    headers["content-encoding"] = "gzip"; res.writeHead(status, headers); return res.end(zlib.gzipSync(buf));
  }
  res.writeHead(status, headers); res.end(buf);
}


// Per-actor rate limits (one signed-in person or IP cannot use up another's share), each its own bucket of timestamps per key.
function makeLimiter(max) {
  const hits = new Map();
  return key => { const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < 60000); if (a.length >= max) { hits.set(key, a); return false; } a.push(now); hits.set(key, a); if (hits.size > 5000) hits.clear(); return true; };
}
const lookupRateOk = makeLimiter(30);
const osctrlRateOk = makeLimiter(20);   // device lookups can themselves be slow (a live recipe waits up to 2 minutes), so a shared cap is the backstop against piling up calls to osctrl
const osctrlListRateOk = makeLimiter(90);   // the page asks for the list again while scores come in; osctrl itself is asked at most every ten seconds (osctrl.js)
const checkRateOk = makeLimiter(6);     // "Check this Mac" sends eight queries to one Mac
const securityRateOk = makeLimiter(10);   // an org-wide, up-to-90-day security sweep is the most expensive live lookup in the app
const rateOk = makeLimiter(20);    // the assistant
const policyRateOk = makeLimiter(60);
// the key for these limiters: the session (one person, even if several share an office IP), otherwise the IP
const rateKeyOf = req => (req.user && req.user.sid) || auth.clientIp(req);
// who is making this request: the trusted proxy header if one is configured; otherwise the name the person typed (unverified)
function actorOf(req) {
  const u = req.user, base = { ip: auth.clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 160) };
  const typedName = () => String(req.headers["x-sightline-name"] || "").replace(/[^\p{L}\p{N} .@_'+-]/gu, "").trim().slice(0, 80);
  if (u && u.via === "oidc") return { ...base, name: u.email, email: u.email, role: u.role, verified: true, via: "oidc" };
  if (cfg.userHeader) { const h = String(req.headers[cfg.userHeader] || "").trim().slice(0, 120); if (h) return { ...base, name: h, verified: true, via: "header" }; }
  const typed = String(req.headers["x-sightline-name"] || "").replace(/[^\p{L}\p{N} .@_'+-]/gu, "").trim().slice(0, 80);
  return { ...base, name: typed || "unknown", verified: false, via: "typed" };
}
function readBody(req, limit = 200000) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on("data", c => { n += c.length; if (n > limit) { reject(Object.assign(new Error("Body too large"), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}")); } catch { reject(Object.assign(new Error("Invalid JSON"), { status: 400 })); } });
    req.on("error", reject);
  });
}

// the logo files: public (no password), a fixed list so nothing else in public/ can be reached
const BRAND = {
  "/favicon.svg": ["sightline-mark.svg", "image/svg+xml"], "/favicon-32.png": ["favicon-32.png", "image/png"], "/favicon.ico": ["favicon-32.png", "image/png"],
  "/apple-touch-icon.png": ["apple-touch-icon.png", "image/png"]
};
// the page's typeface (IBM Plex, SIL Open Font License, see public/fonts/LICENSE.txt): public too, and also a fixed list
const FONTS = new Set(["IBMPlexSans-Regular.woff2", "IBMPlexSans-Medium.woff2", "IBMPlexSans-SemiBold.woff2", "IBMPlexMono-Regular.woff2", "IBMPlexMono-Medium.woff2"]);
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    if (url.pathname === "/healthz") return send(req, res, 200, { ok: true });
    if ((req.method === "GET" || req.method === "HEAD") && BRAND[url.pathname]) {
      try { const [f, type] = BRAND[url.pathname]; const buf = fs.readFileSync(path.join(__dirname, "public", "brand", f)); res.writeHead(200, { ...SEC_HEADERS, "content-type": type, "content-length": buf.length, "cache-control": "public, max-age=86400" }); return res.end(req.method === "HEAD" ? undefined : buf); }
      catch { res.writeHead(404, SEC_HEADERS); return res.end(); }
    }
    if ((req.method === "GET" || req.method === "HEAD") && url.pathname.startsWith("/fonts/")) {
      const f = url.pathname.slice(7);
      if (!FONTS.has(f)) { res.writeHead(404, SEC_HEADERS); return res.end(); }
      try { const buf = fs.readFileSync(path.join(__dirname, "public", "fonts", f)); res.writeHead(200, { ...SEC_HEADERS, "content-type": "font/woff2", "content-length": buf.length, "cache-control": "public, max-age=604800" }); return res.end(req.method === "HEAD" ? undefined : buf); }
      catch { res.writeHead(404, SEC_HEADERS); return res.end(); }
    }
    if (await auth.handle(req, res, url)) return;                                                    // /login /callback /logout /logged-out
    const who = auth.identify(req);
    if (!who) {
      if (auth.enabled || auth.misconfigured) {
        if (url.pathname.startsWith("/api/")) return send(req, res, 401, { error: "Sign in required", login: "/login" });
        res.writeHead(302, { ...SEC_HEADERS, location: "/login?next=" + encodeURIComponent(url.pathname + url.search) }); return res.end();
      }
      res.writeHead(401, { ...SEC_HEADERS, "www-authenticate": 'Basic realm="Sightline"' }); return res.end("Authentication required");
    }
    req.user = who;
    // a page on another site must not be able to make this browser change anything
    if (auth.enabled && !["GET", "HEAD", "OPTIONS"].includes(req.method) && (req.headers["sec-fetch-site"] === "cross-site" || (req.headers.origin && auth.origin && req.headers.origin !== auth.origin))) {
      audit.write({ cat: "access", action: "access.denied", ok: false, actor: actorOf(req), ip: auth.clientIp(req), target: req.method + " " + url.pathname, detail: "request from another site" });
      return send(req, res, 403, { error: "Cross-site request refused." });
    }
    const forbid = need => { const a = actorOf(req); audit.write({ cat: "access", action: "access.denied", ok: false, actor: a, ip: a.ip, ua: a.ua, target: req.method + " " + url.pathname, detail: "needs the " + need + " role" }); return send(req, res, 403, { error: "You need the " + need + " role for that." }); };
    if (req.method === "GET" && url.pathname === "/api/me") return send(req, res, 200, { authenticated: true, name: who.name, email: who.email || "", role: who.role, via: who.via, roleBased: auth.enabled || auth.misconfigured, expires: who.expires || null, logoutUrl: who.via === "oidc" ? "/logout" : null, assistantRole: cfg.assistantRole });
    if (req.method === "GET" && url.pathname === "/api/audit") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      const q = url.searchParams; return send(req, res, 200, { rows: audit.read({ limit: q.get("limit"), cat: q.get("cat"), actor: q.get("actor"), action: q.get("action"), since: q.get("since") }), persistent: audit.persistent() });
    }
    if (req.method === "GET" && url.pathname === "/api/access") {
      if (!auth.roleAtLeast(who, "owner")) return forbid("owner");
      return send(req, res, 200, { ...auth.describe(), sessions: auth.sessionList().map(s => ({ id: s.id, email: s.email, name: s.name, role: s.role, created: s.created, last: s.last, ip: s.ip, ua: s.ua, current: s.sid === who.sid })), auditPersistent: audit.persistent() });
    }
    { const m = req.method === "DELETE" && /^\/api\/sessions\/([0-9a-f]{16})$/.exec(url.pathname);
      if (m) {
        if (!auth.roleAtLeast(who, "owner")) return forbid("owner");
        const s = auth.revoke(m[1]); if (!s) return send(req, res, 404, { error: "That session is already gone." });
        const a = actorOf(req); audit.write({ cat: "auth", action: "auth.session.revoked", actor: a, ip: a.ip, ua: a.ua, target: s.email, detail: "ended the session of " + s.email + " (" + s.role + ")" }); return send(req, res, 200, { ended: s.email });
      } }
    if (req.method === "GET" && url.pathname === "/hairline.js") return send(req, res, 200, fs.readFileSync(path.join(__dirname, "public", "hairline.js")), "application/javascript; charset=utf-8");   // the line drawing on the Overview's all-clear card
    if (req.method === "GET" && url.pathname === "/alerts-core.js") return send(req, res, 200, fs.readFileSync(path.join(__dirname, "public", "alerts-core.js")), "application/javascript; charset=utf-8");   // the alert logic the page shares with the server
    if (req.method === "GET" && url.pathname === "/view-core.js") return send(req, res, 200, fs.readFileSync(path.join(__dirname, "public", "view-core.js")), "application/javascript; charset=utf-8");   // which errors are in view: the rules every page counts by
    if (req.method === "GET" && url.pathname === "/drawer-core.js") return send(req, res, 200, fs.readFileSync(path.join(__dirname, "public", "drawer-core.js")), "application/javascript; charset=utf-8");   // the slide-out panel: one item at a time
    if (req.method === "GET" && url.pathname === "/lookup-core.js") return send(req, res, 200, fs.readFileSync(path.join(__dirname, "public", "lookup-core.js")), "application/javascript; charset=utf-8");   // looking up one person or one app
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      // a fresh nonce per request lets the one inline script run while 'unsafe-inline' is dropped from the CSP, so an injected <script> tag is blocked
      const nonce = crypto.randomBytes(16).toString("base64");
      const html = fs.readFileSync(INDEX, "utf8").replace("<script>", `<script nonce="${nonce}">`);
      const csp = SEC_HEADERS["content-security-policy"].replace("script-src 'self' 'unsafe-inline'", `script-src 'self' 'nonce-${nonce}'`);
      return send(req, res, 200, html, "text/html; charset=utf-8", { "content-security-policy": csp });
    }

    if (req.method === "GET" && url.pathname === "/api/status")
      return send(req, res, 200, {
        live: true, org: (() => { try { return new URL(cfg.orgUrl).host; } catch { return ""; } })(), assistant: !!cfg.anthropicKey, serverTime: Date.now(), eventCount: state.events.length, appCount: state.apps.length,
        cursor: state.cursor, lastPollOk: state.lastPollOk, lastError: state.lastError, catchingUp: state.catchingUp, lookbackDays: cfg.lookbackDays,
        catchUp: catchUpInfo(), lookup: true, appLookup: true, google: google.status(), osctrl: osctrl.status(), rateLimit: rateStatus(), geo: geo.status(), alerts: alertsEngine.status(), outbox: outbox.status(), slack: { configured: slack.configured }
      });

    if (req.method === "GET" && url.pathname === "/api/google/events") {
      if (!google.configured) return send(req, res, 404, { error: "Google Workspace is not connected (GOOGLE_SA_KEY and GOOGLE_ADMIN_EMAIL are not set)." });
      const ev = google.events({ since: url.searchParams.get("since"), after: url.searchParams.get("after") });
      const status = google.status();
      return send(req, res, 200, { events: ev, total: status.events, seq: status.seq, epoch: status.epoch, serverTime: Date.now(), status });
    }

    if (req.method === "GET" && url.pathname === "/api/osctrl/devices") {
      if (!osctrl.configured) return send(req, res, 404, { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." });
      if (!osctrlListRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many device lookups — try again in a minute." });
      try { return send(req, res, 200, await osctrl.devices(url.searchParams.get("q") || "")); }
      catch (err) { return send(req, res, 502, { error: "osctrl lookup failed: " + String(err.message || err).slice(0, 200) }); }
    }
    // "Check this Mac" (mac-checkup.js): POST asks the Mac, GET tells how far it is. The answer shows which programs someone has open, so it takes the same
    // role as Iris, everyone who asks is written in the audit log, and a result is given only to the people who asked for it.
    { const m = /^\/api\/osctrl\/devices\/([^/]+)\/check$/.exec(url.pathname);
      if (m && (req.method === "POST" || req.method === "GET")) {
        if (!osctrl.configured) return send(req, res, 404, { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." });
        if (!auth.roleAtLeast(who, cfg.assistantRole)) return forbid(cfg.assistantRole);
        if (req.method === "POST" && !checkRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many checks — try again in a minute." });
        try {
          const key = decodeURIComponent(m[1]), a = actorOf(req), asker = a.verified ? a.name : rateKeyOf(req);
          if (req.method === "GET") return send(req, res, 200, osctrl.checkup(key, asker) || { state: "none" });
          const r = await osctrl.startCheckup(key, asker);
          if (r.error) return send(req, res, r.busy ? 429 : 404, { error: r.error });
          recordDeviceCheck({ actor: a, device: r.device, check: "everything (Check this Mac)" });
          return send(req, res, 200, r);
        } catch (err) { return send(req, res, 502, { error: "osctrl did not answer: " + String(err.message || err).slice(0, 200) }); }
      } }
    { const m = req.method === "GET" && /^\/api\/osctrl\/devices\/(.+)$/.exec(url.pathname);
      if (m) {
        if (!osctrl.configured) return send(req, res, 404, { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." });
        if (!osctrlRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many device lookups — try again in a minute." });
        try {
          const d = await osctrl.deviceDetail(decodeURIComponent(m[1]));
          return send(req, res, d.error ? 404 : 200, d);
        } catch (err) { return send(req, res, 502, { error: "osctrl lookup failed: " + String(err.message || err).slice(0, 200) }); }
      } }

    if (req.method === "GET" && url.pathname === "/api/events") {
      const since = +url.searchParams.get("since") || 0;
      let out = state.events;
      if (since) { let lo = 0, hi = out.length; while (lo < hi) { const m = (lo + hi) >> 1; if (new Date(out[m].published).getTime() < since) lo = m + 1; else hi = m; } out = out.slice(lo); }
      return send(req, res, 200, { serverTime: Date.now(), total: state.events.length, events: out });
    }

    if (req.method === "GET" && url.pathname === "/api/apps")
    {
      const active = state.apps.filter(a => a.status === "ACTIVE" || !a.status);
      return send(req, res, 200, { apps: active.map(a => a.label), items: active.map(a => ({ id: a.id, label: a.label })), seen: [...state.appSeen.values()] });
    }

    if (req.method === "GET" && url.pathname === "/api/diagnostics") return send(req, res, 200, diagnostics());

    if (req.method === "GET" && url.pathname === "/api/user-events") {
      if (!lookupRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many lookups — try again in a minute." });
      const qs = [...new Set(url.searchParams.getAll("q").map(cleanQ).filter(q => q.length >= 2))].slice(0, 3);
      if (!qs.length) return send(req, res, 400, { error: "Provide ?q=<email, username or name> (at least 2 characters)." });
      const days = Math.min(90, Math.max(1, Math.floor(+url.searchParams.get("days")) || 7));
      return send(req, res, 200, await lookups.user(qs, days, { fresh: url.searchParams.has("fresh") }));
    }

    if (req.method === "GET" && url.pathname === "/api/app-events") {
      if (!lookupRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many lookups — try again in a minute." });
      const ids = [...new Set(url.searchParams.getAll("id").filter(validAppId))].slice(0, 3);
      if (!ids.length) return send(req, res, 400, { error: "Provide ?id=<app id> (one to three)." });
      const days = Math.min(90, Math.max(1, Math.floor(+url.searchParams.get("days")) || 7));
      return send(req, res, 200, await lookups.app(ids, days, { fresh: url.searchParams.has("fresh") }));
    }

    // the security scan across the whole org: password-spray addresses, and accounts whose failures were followed by a success somewhere new.
    // It is the most expensive live lookup in the app, hence its own tighter limit on starting one. The page starts it (POST) and then asks how
    // far it is (GET, which costs Okta nothing); /suspicious-activity waits for the whole answer.
    if (url.pathname === "/api/security/scan" && req.method === "GET") return send(req, res, 200, scans.look(url.searchParams.get("days")));
    if ((url.pathname === "/api/security/scan" && req.method === "POST") || (url.pathname === "/api/security/suspicious-activity" && req.method === "GET")) {
      if (!securityRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many security sweeps — try again in a minute." });
      if (req.method === "POST") { const b = await readBody(req); return send(req, res, 200, scans.start(b.days, { fresh: b.fresh === true })); }
      try { return send(req, res, 200, await scans.run(url.searchParams.get("days"))); }
      catch (err) { return send(req, res, 502, { error: String(err.message || err).slice(0, 200) }); }
    }

    if (req.method === "POST" && (url.pathname === "/api/explain-error" || url.pathname === "/api/chat") && !auth.roleAtLeast(who, cfg.assistantRole)) return forbid(cfg.assistantRole);
    if (req.method === "POST" && url.pathname === "/api/explain-error") {
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many assistant requests — try again in a minute." });
      return send(req, res, 200, await iris.explain(await readBody(req)));
    }

    if (req.method === "POST" && url.pathname === "/api/chat") {
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many assistant requests — try again in a minute." });
      const body = await readBody(req);
      return send(req, res, 200, { text: await iris.chat(body, { actor: actorOf(req) }) });
    }

    // ---- policy: shared known-error rules and Google app decisions
    if (url.pathname === "/api/policy" && req.method === "GET") return send(req, res, 200, policy.snapshot(actorOf(req)));
    if (url.pathname === "/api/policy/audit" && req.method === "GET") {                             // the audit log is for admins and owners, the same as the page says
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      return send(req, res, 200, { rows: policy.audit(url.searchParams.get("limit")) });
    }
    // ---- location alerts and Slack
    if ((url.pathname === "/api/alerts/feed" || url.pathname === "/api/geo/alerts") && req.method === "GET") {
      return send(req, res, 200, { serverTime: Date.now(), alerts: outbox.recent(url.searchParams.get("since")) });
    }
    if (url.pathname === "/api/geo/places" && req.method === "GET") return send(req, res, 200, { ...geo.places(state.events), all: geoAllCountries(), watchlist: geoWatchlist() });
    if (url.pathname === "/api/geo/preview" && req.method === "POST") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      if (!lookupRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many tries in a minute. Wait a moment." });
      const b = await readBody(req), rule = normalizeGeoRule(Object.assign({ name: "Preview" }, b.rule));
      const seenIn = new Set(geo.places(state.events).countries.map(c => geoCountry(c.country)));       // which of these places have ever appeared in the data held
      return send(req, res, 200, { ...geo.simulate(rule, state.events), held: state.events.length, heldFrom: state.events.length ? state.events[0].published : null, rule,
        placesSeen: rule.places.map(p => ({ text: geoPlaceText(p), seen: seenIn.has(geoCountry(p.country)) })) });
    }
    if (url.pathname === "/api/slack" && req.method === "GET") { if (!auth.roleAtLeast(who, "admin")) return forbid("admin"); const { waiting, failed, summarized } = outbox.status(); return send(req, res, 200, { ...slack.info(), waiting, failed, summarized }); }
    if (url.pathname === "/api/slack/manifest" && req.method === "GET") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      const body = Buffer.from(JSON.stringify(slack.manifest(), null, 2) + "\n"); res.writeHead(200, { ...SEC_HEADERS, "content-type": "application/json; charset=utf-8", "content-length": body.length, "content-disposition": "attachment; filename=\"sightline-slack-app-manifest.json\"" }); return res.end(body);
    }
    if (url.pathname === "/api/slack/test" && req.method === "POST") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      if (!policyRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many tests in a minute. Wait a moment." });
      const a = actorOf(req), r = await slack.sendTest(a.name);
      audit.write({ cat: "alerts", action: "slack.test", ok: !!r.ok, actor: a, ip: a.ip, ua: a.ua, target: slack.info().channel, detail: r.ok ? "Test message posted" : "Test message failed: " + r.error });
      return send(req, res, 200, { ok: !!r.ok, error: r.error || null, hint: r.ok ? null : (r.error === "not_configured" ? "Set SLACK_BOT_TOKEN and SLACK_CHANNEL first." : slack.hint(r.error)) });
    }
    // ---- Slack apps against Security's rules. The document itself is never sent back, only what was found in it
    if (url.pathname === "/api/slack-apps" && req.method === "GET") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      const s = policy.slackStandard(), r = s && readStandard(s.text);
      const requests = slackRequests.look(); requests.decide = requests.decide && auth.enabled;      // without sign-in nobody can prove who they are
      return send(req, res, 200, s ? { configured: true, requests, from: s.from, savedBy: s.savedBy, savedAt: s.savedAt, tiers: r.tiers.map(t => ({ name: t.name, refused: t.refused, permissions: t.scopes.length })), never: r.never.map(x => x.name), problems: r.problems } : { configured: false, requests });
    }
    if (url.pathname === "/api/slack-apps/requests/check" && req.method === "POST") {      // one that waits, once more
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many checks in a minute. Wait a moment." });
      return send(req, res, 200, slackRequests.again(String((await readBody(req)).id || ""), actorOf(req)));
    }
    if (url.pathname === "/api/slack-apps/requests/decide" && req.method === "POST") {      // approve or deny one in Slack: a person's click, never anything else
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin"); if (!auth.enabled) return send(req, res, 403, { error: "Only someone who is signed in can answer a request." });
      return send(req, res, 200, await slackRequests.decide(await readBody(req), actorOf(req)));
    }
    if (url.pathname === "/api/slack-apps/check" && req.method === "POST") {
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many checks in a minute. Wait a moment." });
      return send(req, res, 200, await appChecks.check(await readBody(req), actorOf(req)));
    }
    if (url.pathname.startsWith("/api/policy/") && ["POST", "PUT", "DELETE"].includes(req.method)) {
      if (!policyRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many changes in a minute. Slow down." });
      const actor = actorOf(req), v = url.searchParams.get("v");
      let m;
      if (req.method === "PUT" && url.pathname === "/api/policy/geo-rules") { const b = await readBody(req); return send(req, res, 200, policy.setGeoRules(actor, b.baseVersion, b.rules, b.why)); }
      if (req.method === "PUT" && url.pathname === "/api/policy/slack-rules") { const b = await readBody(req), saved = policy.saveSlackStandard(actor, b.baseVersion, b); slackRequests.wake(); return send(req, res, 200, saved); }
      if (req.method === "DELETE" && url.pathname === "/api/policy/slack-rules") return send(req, res, 200, policy.removeSlackStandard(actor, v, url.searchParams.get("why")));
      if (req.method === "PUT" && url.pathname === "/api/policy/alert-rules") { const b = await readBody(req); return send(req, res, 200, policy.setAlertRules(actor, b.baseVersion, b.rules, b.why)); }
      if (req.method === "POST" && url.pathname === "/api/policy/suppressions") { const b = await readBody(req); return send(req, res, 201, policy.createSuppression(actor, b.baseVersion, b.rule)); }
      if (req.method === "PUT" && (m = /^\/api\/policy\/suppressions\/([\w-]+)$/.exec(url.pathname))) { const b = await readBody(req); return send(req, res, 200, policy.updateSuppression(actor, b.baseVersion, m[1], b.patch)); }
      if (req.method === "DELETE" && (m = /^\/api\/policy\/suppressions\/([\w-]+)$/.exec(url.pathname))) return send(req, res, 200, policy.deleteSuppression(actor, v, m[1], url.searchParams.get("why")));
      if (req.method === "POST" && url.pathname === "/api/policy/approvals") { const b = await readBody(req); return send(req, res, 200, policy.upsertApproval(actor, b.baseVersion, b.approval)); }
      if (req.method === "DELETE" && (m = /^\/api\/policy\/approvals\/(.+)$/.exec(url.pathname))) return send(req, res, 200, policy.deleteApproval(actor, v, decodeURIComponent(m[1]), url.searchParams.get("why")));
    }
    send(req, res, 404, { error: "Not found" });
  } catch (err) {
    if (!err.status || err.status >= 500) log("request error:", err.message);
    else if (err.status === 403) { const a = actorOf(req); audit.write({ cat: "access", action: "access.denied", ok: false, actor: a, ip: a.ip, ua: a.ua, target: req.method + " " + String(req.url).split("?")[0], detail: err.message }); }
    send(req, res, err.status || 500, Object.assign({ error: err.status ? err.message : "Internal error" }, err.current ? { current: err.current } : {}));
  }
});

/* ------------------------------------------------------------------- start */
function start() {
  if (!cfg.orgUrl) { console.error("OKTA_ORG_URL is required (e.g. https://yourco.okta.com)"); process.exit(1); }
  if (!cfg.apiToken && !(cfg.clientId && cfg.privateKey)) console.error("WARNING: no Okta credentials set; polling will fail until OKTA_API_TOKEN or OKTA_CLIENT_ID/OKTA_PRIVATE_KEY is provided.");
  if (auth.enabled) log("Sign-in: Okta single sign-on (" + auth.describe().issuerHost + "); roles from groups");
  else if (!cfg.dashPass && !auth.misconfigured) log("NOTE: neither single sign-on nor DASHBOARD_PASSWORD is set — make sure access is restricted by your platform (SSO/VPN).");
  if (!cfg.anthropicKey) log("NOTE: ANTHROPIC_API_KEY is not set — the assistant will be disabled.");
  server.listen(cfg.port, () => log(`Sightline listening on :${cfg.port} for ${cfg.orgUrl}`));
  let leaving = false;
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, async () => {
    if (leaving) process.exit(0); leaving = true;                                          // asked twice: go now
    const keep = () => { try { auth.flush(); geo.flush(); alertsEngine.flush(); } catch { /* shutting down */ } };          // a redeploy must not sign anyone out
    keep(); try { slackRequests.close(); await outbox.close(5000); } catch { /* shutting down */ } keep(); process.exit(0);
  });
  outbox.start(); slackRequests.start();
  initIngest(); pollLogs(); backfillLoop(); setInterval(runAlerts, 30000); refreshApps(); setInterval(refreshApps, cfg.appsRefreshMin * 60000);
  google.start();
}
if (require.main === module) start();
module.exports = { server, irisTools, state, google, policy, auth, audit };
