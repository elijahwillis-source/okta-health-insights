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
const alertsEngine = require("./alerts").createAlerts({ dir: cfg.dataDir, log });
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

/* -------------------------------------------------------------- okta auth */
let oauth = { token: null, exp: 0 };
const b64u = b => Buffer.from(b).toString("base64url");

async function authHeader() {
  if (cfg.apiToken) return "SSWS " + cfg.apiToken;
  if (!(cfg.clientId && cfg.privateKey)) throw new Error("No Okta credentials configured (set OKTA_API_TOKEN, or OKTA_CLIENT_ID + OKTA_PRIVATE_KEY)");
  if (oauth.token && Date.now() < oauth.exp - 60000) return "Bearer " + oauth.token;
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" }; if (cfg.keyId) header.kid = cfg.keyId;
  const claims = { iss: cfg.clientId, sub: cfg.clientId, aud: cfg.orgUrl + "/oauth2/v1/token", iat: now, exp: now + 300, jti: crypto.randomUUID() };
  const unsigned = b64u(JSON.stringify(header)) + "." + b64u(JSON.stringify(claims));
  const sig = crypto.sign("RSA-SHA256", Buffer.from(unsigned), cfg.privateKey).toString("base64url");
  const body = new URLSearchParams({
    grant_type: "client_credentials", scope: cfg.scopes,
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: unsigned + "." + sig
  });
  const r = await fetch(cfg.orgUrl + "/oauth2/v1/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error("Okta OAuth token request failed: " + r.status + " " + (j.error_description || j.error || ""));
  oauth = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return "Bearer " + oauth.token;
}

/* ------------------------------------------------------------ staying inside Okta's rate limit */
// Every Okta call goes through gate(). "bg" is the history backfill (it gets only part of the budget so the live page and
// lookups are never starved); "fg" is everything else. Okta's own headers and any 429 adjust the pace as we go.
const sleep = ms => new Promise(res => setTimeout(res, ms));
const rl = { budget: cfg.rpm, sent: [], limit: null, remaining: null, resetAt: null, holdUntil: 0, hits429: 0, last429: null, recoverAt: 0, waitedMs: 0 };
async function gate(kind) {
  for (;;) {
    const now = Date.now();
    while (rl.sent.length && now - rl.sent[0] > 60000) rl.sent.shift();
    if (rl.budget < cfg.rpm && now > rl.recoverAt) { rl.budget = Math.min(cfg.rpm, rl.budget + 1); rl.recoverAt = now + 60000; }     // slowly speed up again after a back-off
    const reserve = Math.max(2, Math.floor(rl.budget / 4)), cap = kind === "bg" ? Math.max(1, rl.budget - reserve) : rl.budget;
    let wait = rl.holdUntil > now ? rl.holdUntil - now : 0;
    if (rl.sent.length >= cap) wait = Math.max(wait, rl.sent[rl.sent.length - cap] + 60000 - now + 20);
    if (wait <= 0) { rl.sent.push(now); return; }
    const w = Math.min(wait, 5000); rl.waitedMs += w; await sleep(w);
  }
}
function noteHeaders(r) {
  const lim = +r.headers.get("x-rate-limit-limit"), rem = r.headers.get("x-rate-limit-remaining"), reset = +r.headers.get("x-rate-limit-reset");
  if (lim) rl.limit = lim; if (rem !== null && rem !== "") rl.remaining = +rem; if (reset) rl.resetAt = reset * 1000;
  if (lim && rem !== null && rem !== "" && +rem <= Math.max(2, Math.floor(lim * 0.1)) && reset) rl.holdUntil = Math.max(rl.holdUntil, reset * 1000 + 250);       // nearly empty: wait for the window to reset
}
function note429(r) {
  rl.hits429++; rl.last429 = Date.now();
  const base = rl.sent.length >= 6 ? Math.min(rl.budget, rl.sent.length) : rl.budget;       // halve what we were REALLY doing, not just the ceiling
  rl.budget = Math.max(6, Math.floor(base / 2)); rl.recoverAt = Date.now() + 5 * 60000;
  const reset = +r.headers.get("x-rate-limit-reset") * 1000; if (reset) rl.holdUntil = Math.max(rl.holdUntil, reset + 500);
  log(`Okta said "too many requests" (${rl.hits429} so far); slowing to ${rl.budget} requests a minute`);
}
function rateStatus() {
  const now = Date.now(); while (rl.sent.length && now - rl.sent[0] > 60000) rl.sent.shift();
  return { maxRpm: cfg.rpm, budgetRpm: rl.budget, usedLastMinute: rl.sent.length, oktaLimit: rl.limit, oktaRemaining: rl.remaining, rejected: rl.hits429, lastRejected: rl.last429, waitedSeconds: Math.round(rl.waitedMs / 1000), slowedDown: rl.budget < cfg.rpm };
}

async function oktaGet(url, attempt = 0, kind = "fg") {
  await gate(kind);
  const r = await fetch(url, { headers: { accept: "application/json", authorization: await authHeader() } });
  noteHeaders(r);
  if (r.status === 429 && attempt < 4) {
    note429(r);
    const reset = +r.headers.get("x-rate-limit-reset") * 1000;
    const wait = Math.min(60000, Math.max(1500, reset ? reset - Date.now() + 500 : 5000));
    log("Okta rate limit hit, waiting", Math.round(wait / 1000) + "s");
    await sleep(wait);
    return oktaGet(url, attempt + 1, kind);
  }
  if (!r.ok) {
    const t = await r.text().catch(() => "");
    throw new Error(`Okta ${r.status} for ${new URL(url).pathname}: ${t.slice(0, 200)}`);
  }
  const link = r.headers.get("link") || "";
  const m = /<([^>]+)>\s*;\s*rel="next"/i.exec(link);
  return { json: await r.json(), next: m ? m[1] : null };
}

/* ------------------------------------------------------------ data polling */
const clean = v => (typeof v === "string" ? v.trim() : v);

const placeNames = new Map();                                                            // "Russia" appears on thousands of events: keep one copy of the text
const place = v => { v = typeof v === "string" ? v.trim().slice(0, 60) : ""; if (!v) return null; let k = placeNames.get(v); if (!k) { if (placeNames.size > 5000) placeNames.clear(); placeNames.set(v, k = v); } return k; };
function slim(e) {
  const gc = (e.client && e.client.geographicalContext) || {};
  return {
    id: e.uuid, published: e.published, eventType: e.eventType, displayMessage: e.displayMessage, severity: e.severity,
    ip: (e.client && e.client.ipAddress) || null, city: place(gc.city), region: place(gc.state), country: place(gc.country),
    outcome: e.outcome ? { result: e.outcome.result, reason: e.outcome.reason || null } : null,
    actor: e.actor ? { id: e.actor.id, type: e.actor.type, alternateId: e.actor.alternateId, displayName: clean(e.actor.displayName) } : null,
    target: (e.target || []).map(t => ({ type: t.type, id: t.id, alternateId: t.alternateId, displayName: clean(t.displayName) }))
  };
}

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
  let url = `${cfg.orgUrl}/api/v1/logs?since=${encodeURIComponent(sinceIso)}` + (untilIso ? `&until=${encodeURIComponent(untilIso)}` : "") +
    `&limit=${cfg.pageSize}&sortOrder=ASCENDING` + (cfg.logFilter ? `&filter=${encodeURIComponent(cfg.logFilter)}` : "");
  let pages = 0, last = null, finished = false, outOfOrder = false; const fresh = [];
  while (url) {
    const { json, next } = await oktaGet(url, 0, kind); pages++;
    if (!json.length) { finished = true; break; }                // an empty page means we are caught up with this range
    for (const raw of json) {
      if (!last || raw.published > last) last = raw.published;   // resume point, even if every event was a duplicate
      const e = slim(raw);
      if (!e.id || state.ids.has(e.id)) continue;
      state.ids.add(e.id);
      const tail = state.events[state.events.length - 1];
      if (tail && e.published < tail.published) outOfOrder = true;
      state.events.push(e); noteApp(e); if (kind === "fg") fresh.push(e);
    }
    if (pages >= (kind === "bg" ? Math.min(cfg.maxPagesPerPoll, cfg.backfillPagesPerPoll) : cfg.maxPagesPerPoll)) break;          // yield; resume from `last` next cycle
    url = next;
    if (!url) finished = true;                                    // bounded ranges end without a next link
  }
  if (outOfOrder) state.events.sort(byPublished);                 // older backfill lands before newer events
  if (fresh.length) onFresh(fresh);                               // location alerts: only newly arrived events can raise one
  return { pages, last, finished };
}

// Location alerts are worked out here, as events arrive, so they fire with nobody looking at the page. A failure here must never stop the poll.
let lastSlackAudit = 0;
// An alert was raised: record it, and post it to Slack if that alert is routed there. "store" is whoever keeps the alert (geo, or the shared-alerts engine).
function deliverAlert(a, store) {
  const place = a.where ? [a.where.city, a.where.region, a.where.country].filter(Boolean).join(", ") : "";
  const detail = a.type === "location" ? a.kindLabel + " for " + (a.person || "unknown") + " from " + (place || "unknown location") + (a.threshold > 1 ? " (" + a.matched + " in " + a.windowMinutes + " min)" : "") : (a.title + ": " + a.body).slice(0, 300);
  audit.write({ cat: "alerts", action: a.type === "location" ? "alert.geo" : "alert.fired", actor: SYSTEM_ACTOR, target: a.ruleName, detail });
  if (a.slack.state !== "queued") return;
  if (!slack.configured) { store.setSlack(a.id, { state: "not_configured" }); return; }
  slack.sendAlert(a, r => {
    if (r.ok) return store.setSlack(a.id, { state: "sent" });
    if (r.summarized) return store.setSlack(a.id, { state: "summarized" });
    store.setSlack(a.id, { state: "failed", error: r.error, hint: slack.hint(r.error) });
    if (Date.now() - lastSlackAudit > 60000) { lastSlackAudit = Date.now(); audit.write({ cat: "alerts", action: "alert.slack.failed", ok: false, actor: SYSTEM_ACTOR, target: a.ruleName, detail: "Slack did not accept the message: " + r.error }); }
  });
}
// Location alerts are worked out here, as events arrive, so they fire with nobody looking at the page. A failure here must never stop the poll.
function onFresh(fresh) {
  try {
    const rules = policy.geoRulesEnabled(); if (!rules.length) return;
    for (const a of geo.evaluate(fresh, state.events, rules)) deliverAlert(a, geo);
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
    const raised = alertsEngine.evaluate({ rules, events: state.events, catchingUp: state.catchingUp, supOf, silentNames, google: { configured: !!gst, events: gEvents, approvals: policy.approvals() }, googleApps: () => gApps });
    for (const a of raised) deliverAlert(a, alertsEngine);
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
  try {
    let url = `${cfg.orgUrl}/api/v1/apps?limit=200`, out = [], pages = 0;
    while (url && pages++ < 50) {
      const { json, next } = await oktaGet(url);
      for (const a of json) {
        const label = (a.label || "").trim();
        if (label) out.push({ id: a.id, label, status: a.status });
      }
      url = next;
    }
    state.apps = out; state.lastAppsRefresh = new Date().toISOString();
  } catch (err) { log("apps refresh error:", String(err.message || err)); }
}

/* ----------------------------------------------------------- per-user search */
// Ask Okta directly for everything that mentions a person, newest first. Independent of the loaded
// event buffer and of OKTA_LOG_FILTER, so it works right after a deploy and reaches back up to 90 days.
const cleanQ = v => String(v == null ? "" : v).replace(/\s+/g, " ").trim().split(" ").slice(0, 10).map(k => k.slice(0, 40)).join(" ");

async function userSearch(qs, days) {
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const seen = new Set(), events = [];
  let truncated = false;
  for (const q of qs) {
    let url = `${cfg.orgUrl}/api/v1/logs?since=${encodeURIComponent(since)}&q=${encodeURIComponent(q)}&limit=1000&sortOrder=DESCENDING`;
    let pages = 0;
    while (url) {
      if (pages >= cfg.lookupMaxPages || events.length >= cfg.lookupMaxEvents) { truncated = true; break; }
      const { json, next } = await oktaGet(url); pages++;
      if (!json.length) break;
      for (const raw of json) {
        const e = slim(raw);
        if (!e.id || seen.has(e.id)) continue;
        seen.add(e.id); events.push(e);
      }
      url = next;
    }
  }
  events.sort((a, b) => (a.published < b.published ? 1 : a.published > b.published ? -1 : 0));   // newest first
  if (events.length > cfg.lookupMaxEvents) { events.length = cfg.lookupMaxEvents; truncated = true; }
  return { queries: qs, days, since, truncated, count: events.length, events };
}

const lookupCache = new Map();   // short cache so repeated clicks do not hammer Okta's rate limit
async function userSearchCached(qs, days) {
  const key = days + "|" + qs.join("|").toLowerCase(), hit = lookupCache.get(key);
  if (hit && Date.now() - hit.at < 60000) return hit.data;
  let data;
  try { data = await userSearch(qs, days); }
  catch (err) { const e = new Error("Okta lookup failed: " + String(err.message || err).slice(0, 200)); e.status = 502; throw e; }
  lookupCache.set(key, { at: Date.now(), data });
  if (lookupCache.size > 50) lookupCache.delete(lookupCache.keys().next().value);
  return data;
}

/* ------------------------------------------------------------- per-app errors */
const validAppId = id => typeof id === "string" && /^[A-Za-z0-9_-]{10,40}$/.test(id);
const byNewest = (a, b) => (a.published < b.published ? 1 : a.published > b.published ? -1 : 0);

// Ask Okta for the failures and denies that involve an app: as the target of a sign-in or provisioning
// event, or as the actor (OAuth clients). Newest first. If Okta rejects the combined filter we fetch
// everything for the app and keep the errors ourselves (serverFiltered: false).
async function appSearch(ids, days) {
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const seen = new Set(), events = [];
  let truncated = false, serverFiltered = true;
  const run = async filter => {
    let url = `${cfg.orgUrl}/api/v1/logs?since=${encodeURIComponent(since)}&filter=${encodeURIComponent(filter)}&limit=1000&sortOrder=DESCENDING`, pages = 0;
    while (url) {
      if (pages >= cfg.lookupMaxPages || events.length >= cfg.lookupMaxEvents) { truncated = true; break; }
      const { json, next } = await oktaGet(url); pages++;
      if (!json.length) break;
      for (const raw of json) {
        const e = slim(raw);
        if (!e.id || seen.has(e.id) || !FAILS.has(e.outcome && e.outcome.result)) continue;
        seen.add(e.id); events.push(e);
      }
      url = next;
    }
  };
  const combos = [];
  for (const id of ids) for (const field of ["target.id", "actor.id"]) combos.push([field, id]);
  try {
    for (const [field, id] of combos) for (const res of ["FAILURE", "DENY"]) await run(`${field} eq "${id}" and outcome.result eq "${res}"`);
  } catch (err) {
    if (!/Okta 400/.test(String(err.message))) throw err;
    serverFiltered = false; events.length = 0; seen.clear(); truncated = false;
    for (const [field, id] of combos) await run(`${field} eq "${id}"`);
  }
  events.sort(byNewest);
  if (events.length > cfg.lookupMaxEvents) { events.length = cfg.lookupMaxEvents; truncated = true; }
  return { ids, days, since, serverFiltered, truncated, count: events.length, events };
}
async function appSearchCached(ids, days) {
  const key = "app|" + days + "|" + ids.join("|"), hit = lookupCache.get(key);
  if (hit && Date.now() - hit.at < 60000) return hit.data;
  let data;
  try { data = await appSearch(ids, days); }
  catch (err) { const e = new Error("Okta lookup failed: " + String(err.message || err).slice(0, 200)); e.status = 502; throw e; }
  lookupCache.set(key, { at: Date.now(), data });
  if (lookupCache.size > 50) lookupCache.delete(lookupCache.keys().next().value);
  return data;
}

// find apps by name (inventory first, then apps seen in events)
function resolveApps(name) {
  const q = String(name || "").trim().toLowerCase(); if (q.length < 2) return [];
  const cand = new Map();
  for (const a of state.apps) if (a.label && validAppId(a.id)) cand.set(a.id, a.label);
  for (const v of state.appSeen.values()) if (validAppId(v.id) && !cand.has(v.id)) cand.set(v.id, v.name);
  const all = [...cand];
  const exact = all.filter(([, l]) => l.toLowerCase() === q);
  return exact.length ? exact : all.filter(([, l]) => l.toLowerCase().includes(q));
}
// the assistant's version: one app's errors, summarised
async function assistantAppLookup(i) {
  i = i || {};
  const m = resolveApps(i.app);
  if (!m.length) return { error: `No app with a name like "${i.app}" was found.` };
  const names = [...new Set(m.map(x => x[1]))];
  if (names.length > 1) return { error: "Several apps match that name. Ask which one is meant.", matches: names.slice(0, 10) };
  const days = Math.min(90, Math.max(1, +i.days || 7));
  const r = await appSearchCached(m.map(x => x[0]).slice(0, 3), days);
  const tally = (arr, f) => { const mm = new Map(); for (const x of arr) { const k = f(x); if (k != null) mm.set(k, (mm.get(k) || 0) + 1); } return [...mm].sort((a, b) => b[1] - a[1]); };
  const reasons = tally(r.events, e => (e.outcome && e.outcome.reason) || e.displayMessage || "(no reason given)").slice(0, 8).map(([reason, count]) => ({
    reason, count, people: new Set(r.events.filter(e => ((e.outcome && e.outcome.reason) || e.displayMessage || "(no reason given)") === reason).flatMap(userRefs).map(u => u.toLowerCase().split("@")[0])).size }));
  return { app: names[0], searchedDays: days, errorsFound: r.count, truncatedByLimit: r.truncated, topReasons: reasons,
    topEventTypes: tally(r.events, e => e.eventType).slice(0, 5).map(([type, count]) => ({ type, count })),
    latest: r.events.slice(0, 10).map(e => ({ time: e.published, result: e.outcome && e.outcome.result, eventType: e.eventType, user: userRefs(e)[0] || null, reason: (e.outcome && e.outcome.reason) || null, ip: e.ip, city: e.city, country: e.country })) };
}

// A classic compromised-credential signature: a run of failed/denied sign-in attempts immediately followed by
// a SUCCESS from a different IP, city or country. Computed here rather than left for the assistant to notice,
// because spotting "ten failures, then a success from a new place" by eyeballing up to 90 days of events in a
// list is exactly the kind of precise, sequential pattern an LLM is unreliable at. `events` must be newest
// first (as every lookup here returns them) and unfiltered by errors_only, or the SUCCESS rows are missing.
const SIGNIN_EVENT = /^user\.(session|authentication)\./i;
function flagSuccessAfterFailures(events) {
  const chrono = events.slice().reverse();   // oldest to newest, so a run of failures followed by a success reads in time order
  const flags = []; let streak = [];
  for (const e of chrono) {
    if (!SIGNIN_EVENT.test(e.eventType || "")) continue;
    const res = e.outcome && e.outcome.result;
    if (FAILS.has(res)) { streak.push(e); continue; }
    if (res === "SUCCESS" && streak.length) {
      const placesFailed = new Set(streak.map(f => [f.ip, f.city, f.country].filter(Boolean).join("|")));
      const placeSucceeded = [e.ip, e.city, e.country].filter(Boolean).join("|");
      if (placeSucceeded && !placesFailed.has(placeSucceeded)) {
        flags.push({ failedAttempts: streak.length, failedFrom: [...new Set(streak.map(f => f.city || f.ip).filter(Boolean))], succeededAt: e.published, succeededFrom: { ip: e.ip, city: e.city, country: e.country } });
      }
    }
    streak = [];
  }
  return flags;
}

// the assistant's version: same search, trimmed to what it needs
async function assistantUserLookup(i) {
  i = i || {};
  const q = cleanQ(i.user); if (q.length < 2) return { error: "Provide a user email, username or name (at least 2 characters)." };
  const days = Math.min(90, Math.max(1, +i.days || 7));
  const qs = [q]; const lp = q.includes("@") ? cleanQ(q.split("@")[0]) : ""; if (lp.length >= 2 && lp.toLowerCase() !== q.toLowerCase()) qs.push(lp);
  const r = await userSearchCached(qs, days);
  const ql = q.toLowerCase(), local = ql.split("@")[0];
  let ev = r.events.filter(e => (e.actor && e.actor.type === "User" ? [e.actor] : []).concat((e.target || []).filter(t => t.type === "User" || t.type === "AppUser"))
    .some(x => (String(x.alternateId || "").toLowerCase().includes(ql)) || (q.includes("@") && String(x.alternateId || "").toLowerCase().split("@")[0] === local) || String(x.displayName || "").toLowerCase().includes(ql)));
  const totalFound = ev.length;
  const suspiciousPatterns = flagSuccessAfterFailures(ev);   // computed before errors_only strips the SUCCESS rows out
  if (i.errors_only) ev = ev.filter(e => FAILS.has(e.outcome && e.outcome.result));
  return { searchedDays: days, totalAboutThisPerson: totalFound, shown: Math.min(15, ev.length), truncatedByLimit: r.truncated, suspiciousPatterns,
    events: ev.slice(0, 15).map(e => ({ time: e.published, result: e.outcome && e.outcome.result, eventType: e.eventType, app: appOf(e), reason: (e.outcome && e.outcome.reason) || null, ip: e.ip, city: e.city, country: e.country })) };
}

/* ------------------------------------------------- org-wide suspicious activity (a security sweep, not one person) */
// flagSuccessAfterFailures above catches "failed, then succeeded from somewhere new" for ONE named person. This is
// the org-wide version: one pass over every FAILURE/DENY in the window (never every event -- that would be the
// whole log), read two ways:
//   - grouped by IP, to catch password spraying: one IP failing sign-in against many distinct accounts
//   - grouped by account, to find which accounts are worth the deeper (failures+successes) lookup that can
//     actually tell whether a failure run was followed by a success somewhere else
// Bounded on purpose: never returns raw per-event detail for the whole org, only a short ranked summary, and the
// deeper per-account lookup only runs for the most-failed accounts (maxUsersToCheck), not everyone who ever failed once.
async function orgFailureSearch(days) {
  const since = new Date(Date.now() - days * 864e5).toISOString();
  const events = []; let truncated = false;
  for (const res of ["FAILURE", "DENY"]) {
    let url = `${cfg.orgUrl}/api/v1/logs?since=${encodeURIComponent(since)}&filter=${encodeURIComponent('outcome.result eq "' + res + '"')}&limit=1000&sortOrder=DESCENDING`, pages = 0;
    while (url) {
      if (pages >= cfg.lookupMaxPages || events.length >= cfg.lookupMaxEvents) { truncated = true; break; }
      const { json, next } = await oktaGet(url); pages++;
      if (!json.length) break;
      for (const raw of json) events.push(slim(raw));
      url = next;
    }
  }
  return { days, since, truncated, events };
}
function spraySignals(failureEvents, minDistinctAccounts) {
  minDistinctAccounts = minDistinctAccounts || 4;
  const byIp = new Map();
  for (const e of failureEvents) {
    if (!SIGNIN_EVENT.test(e.eventType || "") || !e.ip) continue;
    const who = userRefs(e)[0]; if (!who) continue;
    let s = byIp.get(e.ip); if (!s) { s = { ip: e.ip, city: e.city, country: e.country, accounts: new Set(), count: 0 }; byIp.set(e.ip, s); }
    s.accounts.add(who.toLowerCase()); s.count++;
  }
  return [...byIp.values()].filter(s => s.accounts.size >= minDistinctAccounts).sort((a, b) => b.accounts.size - a.accounts.size).slice(0, 10)
    .map(s => ({ ip: s.ip, city: s.city, country: s.country, distinctAccountsTargeted: s.accounts.size, totalFailures: s.count, sampleAccounts: [...s.accounts].slice(0, 8) }));
}
async function compromiseSignals(failureEvents, days, maxUsersToCheck) {
  const byUser = new Map();
  for (const e of failureEvents) {
    if (!SIGNIN_EVENT.test(e.eventType || "")) continue;
    const who = userRefs(e)[0]; if (!who) continue;
    byUser.set(who.toLowerCase(), (byUser.get(who.toLowerCase()) || 0) + 1);
  }
  const topUsers = [...byUser.entries()].sort((a, b) => b[1] - a[1]).slice(0, maxUsersToCheck).map(x => x[0]);
  const results = await Promise.all(topUsers.map(async user => {
    try { const r = await userSearchCached([user], days); return { user, patterns: flagSuccessAfterFailures(r.events) }; }
    catch { return { user, patterns: [] }; }
  }));
  return results.filter(x => x.patterns.length).map(x => ({ user: x.user, patterns: x.patterns.slice(0, 3) }));
}
const orgSearchCache = new Map();   // this pull is expensive (org-wide, up to 90 days), so a repeat search within 5 minutes reuses it
async function suspiciousActivitySearch(days) {
  days = Math.min(90, Math.max(1, +days || 30));
  const key = "org|" + days, hit = orgSearchCache.get(key);
  let r;
  if (hit && Date.now() - hit.at < 300000) r = hit.data;
  else {
    try { r = await orgFailureSearch(days); } catch (err) { const e = new Error("Okta lookup failed: " + String(err.message || err).slice(0, 200)); e.status = 502; throw e; }
    orgSearchCache.set(key, { at: Date.now(), data: r }); if (orgSearchCache.size > 10) orgSearchCache.delete(orgSearchCache.keys().next().value);
  }
  const passwordSprayIndicators = spraySignals(r.events);
  const possibleCompromisedAccounts = await compromiseSignals(r.events, days, 15);
  return {
    searchedDays: days, failuresAndDeniesScanned: r.events.length, truncatedByLimit: r.truncated,
    passwordSprayIndicators, possibleCompromisedAccounts,
    note: (!passwordSprayIndicators.length && !possibleCompromisedAccounts.length) ? "Nothing matching either pattern in this window. This only catches these two specific shapes, not every kind of attack." : undefined
  };
}
async function assistantSuspiciousActivity(i) {
  i = i || {};
  try { return await suspiciousActivitySearch(i.days); }
  catch (err) { return { error: String(err.message || err).slice(0, 200) }; }
}

// find one Google OAuth app by name or client ID, using the same live events the dashboard's Google section is built from
function resolveGoogleApps(name) {
  const q = String(name || "").trim().toLowerCase(); if (q.length < 2) return [];
  const apps = alertCore.googleAppsFrom(google.events({}));
  const exact = apps.filter(a => (a.name || "").toLowerCase() === q || (a.clientId || "").toLowerCase() === q);
  return exact.length ? exact : apps.filter(a => (a.name || "").toLowerCase().includes(q));
}

// the assistant's version: one Google OAuth app, in full, including everyone who has it and the approval decision
async function assistantGoogleLookup(i) {
  i = i || {};
  const m = resolveGoogleApps(i.app);
  if (!m.length) return { error: `No Google OAuth app with a name like "${i.app}" was found.` };
  const names = [...new Set(m.map(a => a.name))];
  if (names.length > 1) return { error: "Several Google apps match that name. Ask which one is meant.", matches: names.slice(0, 10) };
  const a = m[0], now = Date.now();
  const approval = alertCore.approvalFrom(policy.approvals(), a);
  return {
    app: a.name, clientId: a.clientId, risk: a.riskName,
    approvalState: approval.state, decidedBy: approval.ap ? approval.ap.decidedBy : null, decidedAt: approval.ap ? approval.ap.decidedAt : null,
    scopesNotYetCovered: approval.extra ? approval.extra.map(alertCore.shortScope) : [],
    firstAuthorized: new Date(a.first).toISOString(), lastActivity: new Date(a.last).toISOString(), daysSinceLastActivity: Math.floor((now - a.last) / 864e5),
    peopleCount: a.people.length,
    people: a.people.slice(0, 30).map(p => ({ who: p.who, since: new Date(p.time).toISOString(), scopes: [...p.scopes].map(alertCore.shortScope) })),
    allScopes: [...a.scopes].map(alertCore.shortScope)
  };
}

// the assistant's version: one device's identity, OS, agent, battery, storage, uptime, apps and health score
async function assistantDeviceLookup(i) {
  i = i || {};
  if (!osctrl.configured) return { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." };
  if (!i.device || String(i.device).trim().length < 2) return { error: "Provide a hostname, serial number or device name (at least 2 characters)." };
  try { return await osctrl.deviceDetail(i.device); }
  catch (err) { return { error: "osctrl lookup failed: " + String(err.message || err).slice(0, 200) }; }
}
// the assistant's version: run one read-only troubleshooting recipe against one device, live, and say which query produced the answer
async function assistantDeviceRecipe(i) {
  i = i || {};
  if (!osctrl.configured) return { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." };
  if (!i.device || String(i.device).trim().length < 2) return { error: "Provide a hostname, serial number or device name (at least 2 characters)." };
  if (!osctrl.RECIPES[i.check]) return { error: "Unknown check: " + i.check + ". Use one of: " + Object.keys(osctrl.RECIPES).join(", ") };
  try { return await osctrl.runRecipe(i.device, i.check); }
  catch (err) { return { error: "osctrl query failed: " + String(err.message || err).slice(0, 200) }; }
}

/* --------------------------------------------------------------- assistant */
const SYSTEM = `You are Iris, the friendly guide built into Sightline, an IT health dashboard that reads Okta (and optionally Google Workspace) activity. You are also an expert Okta administrator and identity engineer, and you help people troubleshoot using live Okta System Log data.
YOUR VOICE: warm, calm and plain-spoken, like a capable colleague who is happy to help. Speak as "I" ("I checked the last 7 days and..."). Lead with the answer in the first sentence, then the reason, then what to do next. Keep it short and use plain words before jargon. Do NOT start every answer the same way and never open with "Looking at your data": vary your openings, or just start with the answer. No emoji. Light warmth is good ("Good news:", "That one is quick to fix."); jokes and wordplay are not. If you are asked who you are, say you are Iris, an AI guide built into Sightline. Being friendly never means being vague: stay accurate, specific and honest about what the data does and does not show. SCOPE: answer the question that was asked. If it is about one event or one person, stay on that event and that person, and do not widen to other incidents or other people unless asked.
Be practical and specific: explain the likely root cause, then give ordered steps with exact Admin Console paths (e.g. Applications > Applications > [app] > Provisioning / Assignments; Directory > People; Reports > System Log; Security > Authentication Policies) and relevant System Log eventTypes or filter expressions.
Apply common knowledge: expired/revoked API tokens or OAuth grants in provisioning; license exhaustion in the target app; duplicate or mismatched attributes (email/username) in the target; group rules failing on missing profile attributes; attribute mapping and Okta Expression Language errors; rate limiting (429); sign-on policy denials; lockouts; import schedules; SCIM errors.
Use the query_events tool to look at real events before drawing conclusions about specific apps or users. Be honest when the data is insufficient and say what extra data would help. Never invent events. Keep answers concise; use short lists for steps.
Events carry ip, city and country when Okta reported them. For "is this person's account compromised" or "any suspicious activity" questions about ONE named person, use lookup_user_events over up to 90 days and lead with its suspiciousPatterns field (failures immediately followed by a success from a different place) — that is a stronger signal than anything you would notice by reading the event list yourself. For a broad question not about one named person ("any suspicious activity", "signs of a password spray", "security sweep"), use find_suspicious_activity instead: it scans the whole org for password-spray IPs and accounts with a failure-then-new-place-success pattern. Still be honest about what neither tool can do: they only catch these two specific shapes, not every kind of attack, and you cannot judge intent — only what the data is consistent with.
The dashboard summary may include a "google" section: Google Workspace OAuth consent data (which apps people connected to their Google accounts, each app's client ID, the scopes it was granted, how many people, and when). It is a consent log, not a record of every sign-in. When asked whether such an app is safe, explain in plain words what each scope allows, which scopes are the most powerful (full Gmail, full Drive, admin or Cloud scopes), what the number of people and the first-seen date suggest, and the concrete next steps in the Google Admin console (Security > Access and data control > API controls > Manage third-party app access: check the app's verification status, then allow, limit or block it). Say plainly that the dashboard is read-only and cannot judge whether the vendor is trustworthy. The google summary may include "idleApps": Google apps with no activity in the last 30 days. For who has access to one app, that app's full scope and people list, or anything about a Google app beyond what the summary shows, use the lookup_google_app tool instead of guessing.
If device health (osctrl) is connected, you can also answer questions about one person's Mac: identity, OS version, battery, free disk space, uptime, installed apps and a 0-100 health score. Use lookup_device_health for a device's current state, and run_device_check for a live, read-only troubleshooting question (disk full, running slow — including which process is using the most memory and which is using the most CPU right now, battery, network — including which app has open connections, crashing, what's installed, memory pressure) — always say which query the answer came from, and never suggest a remediation action (this account cannot make changes; it can only read).`;

// Used when someone asks Iris to explain ONE event for ONE person (the Explain buttons). She gets the facts in the question, no dashboard
// summary, and no broad search tools, so she cannot wander off into every incident of the same error.
const FOCUS_RULES = `FOCUS MODE. The message describes ONE specific event for ONE specific person. Answer only about that event and that person. Everything you need is in the message: do not look for other incidents, other people or other apps, and do not summarise how common the error is beyond the single line of context you were given. You may use lookup_user_events for THIS person only if one more fact about them is essential.
Answer in this shape, in plain words, under 150 words, with no preamble:
**What happened**: one or two sentences, naming the person and the time.
**Most likely cause**: one to three short bullets starting with "- ".
**What to do**: numbered steps, with real Okta Admin Console paths where they apply, and what to check in the target app.
Then ONE closing sentence offering to check how widespread it is.`;

const TOOLS = [{
  name: "query_events",
  description: "Search the live Okta System Log events held by the dashboard. Returns up to 15 most recent matches (time, result, eventType, app, user, reason, ip, city, country) plus the total match count.",
  input_schema: {
    type: "object",
    properties: {
      app: { type: "string", description: "App display name (partial ok)" },
      user: { type: "string", description: "User login/email (partial ok)" },
      result: { type: "string", enum: ["FAILURE", "DENY", "ERROR", "SUCCESS", "ANY_FAILURE"] },
      eventType: { type: "string", description: "Substring of eventType, e.g. provision" },
      reasonContains: { type: "string" },
      limit: { type: "number" }
    }
  }
}, {
  name: "lookup_app_errors",
  description: "Search Okta's System Log LIVE for the failures and denies of one APP over the last N days (default 7, max 90). Prefer this for questions about a specific app (why is Salesforce failing?). Returns the error count, top reasons with how many people each affects, and the 10 latest errors.",
  input_schema: {
    type: "object",
    properties: {
      app: { type: "string", description: "App name, e.g. Salesforce" },
      days: { type: "number", description: "How far back to search (1-90, default 7)" }
    },
    required: ["app"]
  }
}, {
  name: "lookup_user_events",
  description: "Search Okta's System Log LIVE for one person (email, username or name) over the last N days (default 7, max 90). Prefer this for any question about a specific user: it reaches events the dashboard has not loaded. Returns up to 15 most recent events about that person (each with its ip, city, country), plus how many were found, plus suspiciousPatterns: a server-computed list of times a run of sign-in failures was immediately followed by a SUCCESS from a different place — the strongest single signal of a compromised credential. Trust this field over eyeballing the event list yourself.",
  input_schema: {
    type: "object",
    properties: {
      user: { type: "string", description: "Email, username or name" },
      days: { type: "number", description: "How far back to search (1-90, default 7)" },
      errors_only: { type: "boolean", description: "Only failures, denies and errors" }
    },
    required: ["user"]
  }
}, {
  name: "lookup_google_app",
  description: "Look up ONE Google OAuth app by name or client ID. Use this for anything about a specific app beyond the dashboard summary's top 15: who has it (every person, with the scopes they personally granted), its full scope list, its approval/review state, and when it was first authorized and last active. Prefer this over the summary whenever the question names a specific app.",
  input_schema: {
    type: "object",
    properties: {
      app: { type: "string", description: "App name or client ID, e.g. Granola" }
    },
    required: ["app"]
  }
}, {
  name: "lookup_device_health",
  description: "Look up ONE enrolled Mac by hostname, serial number or device name. Returns identity, OS version, agent (osquery) status, battery, free disk space, uptime, installed apps and a 0-100 health score with its breakdown. Use this for 'how is [person]'s laptop doing' type questions.",
  input_schema: {
    type: "object",
    properties: { device: { type: "string", description: "Hostname, serial number, or a name/person that identifies the device" } },
    required: ["device"]
  }
}, {
  name: "run_device_check",
  description: "Run ONE live, read-only troubleshooting query against ONE enrolled Mac and wait for it to answer (can take up to two minutes; the device must be online). Use this instead of lookup_device_health when the question is about a live symptom right now. Always tell the person which query produced the answer.",
  input_schema: {
    type: "object",
    properties: {
      device: { type: "string", description: "Hostname, serial number, or a name/person that identifies the device" },
      check: { type: "string", enum: ["disk_full", "slow", "battery", "network", "crashing", "installed_apps", "memory"], description: "disk_full: is the disk full. slow: why is it slow (uptime, top processes by memory, and top processes by CPU% sampled live over a few seconds). battery: battery health. network: interfaces, routes, DNS and which app has open network connections. crashing: crashes in the last 7 days. installed_apps: what's installed. memory: live free memory and swap (memory pressure)." }
    },
    required: ["device", "check"]
  }
}, {
  name: "find_suspicious_activity",
  description: "Scan Okta's System Log LIVE across the WHOLE organization (not one named person) for up to 90 days, for two specific patterns: password spraying (one IP failing sign-in against many different accounts) and possible account compromise (an account's run of sign-in failures immediately followed by a SUCCESS from a different IP, city or country). Use this for broad questions like 'any suspicious activity', 'signs of a password spray' or 'security sweep' that are not about one named person -- for one named person, use lookup_user_events instead. Returns a short ranked summary, never the full event list, and only catches these two specific shapes -- say so plainly, do not imply it is a general intrusion-detection system.",
  input_schema: { type: "object", properties: { days: { type: "number", description: "How far back to search (1-90, default 30)" } } }
}];

const FAILS = new Set(["FAILURE", "DENY", "ERROR"]);
const APP_ACTORS = /^(PublicClientApp|OAuth2Client|OAuth2AppInstance|AppInstance)$/;
const appOf = e => {
  const t = (e.target || []).find(x => x.type === "AppInstance");
  if (t) return t.displayName || t.alternateId || t.id;
  const a = e.actor; return a && APP_ACTORS.test(a.type || "") ? (a.displayName || a.alternateId || null) : null;
};
const userOf = e => {
  const tg = e.target || [];
  const t = tg.find(x => x.type === "User") || tg.find(x => x.type === "AppUser");
  if (t) return t.alternateId || t.displayName;
  return e.actor && e.actor.type === "User" ? (e.actor.alternateId || e.actor.displayName) : null;
};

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

// every login an event mentions about a person (the actor, plus User / AppUser targets)
function userRefs(e) {
  const out = [], a = e.actor;
  if (a && a.type === "User" && a.alternateId) out.push(a.alternateId);
  for (const t of (e.target || [])) if ((t.type === "User" || t.type === "AppUser") && t.alternateId) out.push(t.alternateId);
  return out;
}

function queryEvents(i, windowMs) {
  i = i || {}; const lc = s => String(s || "").toLowerCase();
  const min = windowMs ? Date.now() - windowMs : 0;
  const hits = [];
  for (let k = state.events.length - 1; k >= 0; k--) {
    const e = state.events[k];
    if (new Date(e.published).getTime() < min) break;
    const res = e.outcome && e.outcome.result;
    if (i.app && !lc(appOf(e)).includes(lc(i.app))) continue;
    if (i.user && !userRefs(e).some(u => lc(u).includes(lc(i.user)))) continue;
    if (i.eventType && !lc(e.eventType).includes(lc(i.eventType))) continue;
    if (i.reasonContains && !lc((e.outcome && e.outcome.reason) || e.displayMessage).includes(lc(i.reasonContains))) continue;
    if (i.result === "ANY_FAILURE") { if (!FAILS.has(res)) continue; } else if (i.result && res !== i.result) continue;
    hits.push(e);
  }
  const lim = Math.min(15, Math.max(1, +i.limit || 10));
  return { totalMatches: hits.length, events: hits.slice(0, lim).map(e => ({ time: e.published, result: e.outcome && e.outcome.result, eventType: e.eventType, app: appOf(e), user: userOf(e), reason: (e.outcome && e.outcome.reason) || null, ip: e.ip, city: e.city, country: e.country })) };
}

/* --------------------------------------------------------- explain one error */
// "What does this error mean and how do I fix it?" for a single error message. A focused prompt with no tools,
// cached by error text, so the same error (for example the same provisioning failure for ten people) is
// explained once.
const explainCache = new Map();
const EXPLAIN_SYSTEM = `You are an expert Okta administrator explaining ONE error from Okta's System Log (usually a provisioning, assignment or sign-in error) to an IT admin.
Answer in exactly this shape, in plain words, under 180 words, with no preamble and no questions:
**What it means**: one or two sentences.
**Likely causes**: up to three short bullets starting with "- ".
**How to fix**: numbered steps. Use real Okta Admin Console paths where they apply (for example Applications > Applications > [app] > Provisioning > To App, Directory > People > [person] > Applications, Reports > System Log) and name what to check in the target app.
**How to confirm**: one line, for example which System Log event should now show SUCCESS.
Be honest about what you cannot know from the message alone: say what to check instead of guessing. Placeholders like <id> stand for ids that were removed.`;
const cleanStr = (v, n) => String(v == null ? "" : v).replace(/\s+/g, " ").trim().slice(0, n);

async function explainError(body) {
  if (!cfg.anthropicKey) { const e = new Error("Assistant is not configured (ANTHROPIC_API_KEY is not set)."); e.status = 503; throw e; }
  body = body || {};
  const reason = cleanStr(body.reason, 800);
  if (reason.length < 3) { const e = new Error("Provide the error text as 'reason'."); e.status = 400; throw e; }
  const list = (v, n, m) => (Array.isArray(v) ? v : []).slice(0, n).map(x => cleanStr(x, m)).filter(Boolean);
  const apps = list(body.apps, 3, 80), types = list(body.eventTypes, 3, 120);
  const count = Math.max(0, Math.floor(+body.count) || 0), people = Math.max(0, Math.floor(+body.people) || 0);
  const key = [reason.toLowerCase(), apps.join("|").toLowerCase(), types.join("|").toLowerCase()].join("##");
  const hit = explainCache.get(key);
  if (hit && Date.now() - hit.at < 24 * 36e5) return { text: hit.text, cached: true };
  const content = `Error text: "${reason}"\n` + (apps.length ? `App: ${apps.join(", ")}\n` : "") + (types.length ? `System Log event type: ${types.join(", ")}\n` : "") +
    (count ? `Seen ${count} time${count === 1 ? "" : "s"}${people ? `, affecting ${people} ${people === 1 ? "person" : "people"}` : ""}, recently.\n` : "") + "Explain this error and how to fix it.";
  const r = await fetch(cfg.anthropicUrl + "/v1/messages", {
    method: "POST",
    headers: { "x-api-key": cfg.anthropicKey, "anthropic-version": "2023-06-01", "content-type": "application/json" },
    body: JSON.stringify({ model: cfg.model, max_tokens: 700, system: EXPLAIN_SYSTEM, messages: [{ role: "user", content }] })
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error("Anthropic API error: " + (data.error && data.error.message || r.status)); e.status = 502; throw e; }
  const text = (data.content || []).filter(b => b.type === "text").map(b => b.text).join("\n").trim();
  if (!text) { const e = new Error("The assistant returned no explanation. Try again."); e.status = 502; throw e; }
  explainCache.set(key, { at: Date.now(), text });
  if (explainCache.size > 300) explainCache.delete(explainCache.keys().next().value);
  return { text, cached: false };
}

async function chat(body) {
  if (!cfg.anthropicKey) { const e = new Error("Assistant is not configured (ANTHROPIC_API_KEY is not set)."); e.status = 503; throw e; }
  const windowMs = +body.windowMs || 0;
  let msgs = (Array.isArray(body.messages) ? body.messages : []).slice(-12)
    .filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .map(m => ({ role: m.role, content: m.content.slice(0, 4000) }));
  while (msgs.length && msgs[0].role !== "user") msgs.shift();
  if (!msgs.length || msgs[msgs.length - 1].role !== "user") { const e = new Error("Last message must be from the user."); e.status = 400; throw e; }
  const focus = body.focus === true;
  const system = focus ? SYSTEM + "\n\n" + FOCUS_RULES : SYSTEM + "\n\nCurrent dashboard summary (JSON):\n" + JSON.stringify(body.summary || {}).slice(0, 12000);
  const tools = focus ? TOOLS.filter(t => t.name === "lookup_user_events") : TOOLS, maxSteps = focus ? 3 : 7;
  let nudged = false;
  for (let step = 0; step < maxSteps; step++) {
    const r = await fetch(cfg.anthropicUrl + "/v1/messages", {
      method: "POST",
      headers: { "x-api-key": cfg.anthropicKey, "anthropic-version": "2023-06-01", "content-type": "application/json" },
      body: JSON.stringify({ model: cfg.model, max_tokens: 2000, system, tools, messages: msgs })
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error("Anthropic API error: " + (data.error && data.error.message || r.status)); e.status = 502; throw e; }
    if (data.stop_reason === "tool_use") {
      msgs.push({ role: "assistant", content: data.content });
      const results = [];
      for (const b of data.content.filter(b => b.type === "tool_use")) {
        let out;
        try {
          out = focus && b.name !== "lookup_user_events" ? { error: "Not available for a single-event question: everything needed is in the message." }
              : b.name === "query_events" ? queryEvents(b.input, windowMs)
              : b.name === "lookup_user_events" ? await assistantUserLookup(b.input)
              : b.name === "lookup_app_errors" ? await assistantAppLookup(b.input)
              : b.name === "lookup_google_app" ? await assistantGoogleLookup(b.input)
              : b.name === "lookup_device_health" ? await assistantDeviceLookup(b.input)
              : b.name === "run_device_check" ? await assistantDeviceRecipe(b.input)
              : b.name === "find_suspicious_activity" ? await assistantSuspiciousActivity(b.input)
              : { error: "unknown tool" };
        } catch (err) { out = { error: String(err.message || err).slice(0, 200) }; }
        results.push({ type: "tool_result", tool_use_id: b.id, content: JSON.stringify(out) });
      }
      msgs.push({ role: "user", content: results });
      continue;
    }
    const text = (data.content || []).filter(b => b.type === "text").map(b => b.text).join("\n").trim();
    if (data.stop_reason === "pause_turn") { msgs.push({ role: "assistant", content: data.content }); continue; }
    if (text) return text + (data.stop_reason === "max_tokens" ? "\n\n(The answer was cut off. Ask me to continue.)" : "");
    // an empty final turn: log why, then ask once for a plain-text answer instead of showing a blank
    log("assistant returned no text; stop_reason=" + data.stop_reason + " blocks=" + (data.content || []).map(b => b.type).join(",") + " step=" + step);
    if (!nudged) {
      nudged = true;
      const keep = (data.content || []).filter(b => b.type === "text");      // never replay an unanswered tool_use
      msgs.push({ role: "assistant", content: keep.length ? keep : [{ type: "text", text: "(no reply yet)" }] });
      msgs.push({ role: "user", content: "Please answer now in plain text, based on what you found. If you found nothing, say so plainly." });
      continue;
    }
    return "The assistant returned an empty reply (stop reason: " + data.stop_reason + "). Try rephrasing, or ask about one app or user at a time.";
  }
  return "I looked through the data but couldn't finish in a reasonable number of steps. Try a narrower question.";
}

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
        catchUp: catchUpInfo(), lookup: true, appLookup: true, google: google.status(), osctrl: osctrl.status(), rateLimit: rateStatus(), geo: geo.status(), alerts: alertsEngine.status(), slack: { configured: slack.configured }
      });

    if (req.method === "GET" && url.pathname === "/api/google/events") {
      if (!google.configured) return send(req, res, 404, { error: "Google Workspace is not connected (GOOGLE_SA_KEY and GOOGLE_ADMIN_EMAIL are not set)." });
      const ev = google.events({ since: url.searchParams.get("since"), after: url.searchParams.get("after") });
      const status = google.status();
      return send(req, res, 200, { events: ev, total: status.events, seq: status.seq, epoch: status.epoch, serverTime: Date.now(), status });
    }

    if (req.method === "GET" && url.pathname === "/api/osctrl/devices") {
      if (!osctrl.configured) return send(req, res, 404, { error: "Device health (osctrl) is not connected (OSCTRL_API_URL, OSCTRL_API_USER and OSCTRL_API_PASSWORD are not set)." });
      if (!osctrlRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many device lookups — try again in a minute." });
      try { return send(req, res, 200, { devices: await osctrl.deviceSummaries(url.searchParams.get("q") || "") }); }
      catch (err) { return send(req, res, 502, { error: "osctrl lookup failed: " + String(err.message || err).slice(0, 200) }); }
    }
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
      return send(req, res, 200, await userSearchCached(qs, days));
    }

    if (req.method === "GET" && url.pathname === "/api/app-events") {
      if (!lookupRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many lookups — try again in a minute." });
      const ids = [...new Set(url.searchParams.getAll("id").filter(validAppId))].slice(0, 3);
      if (!ids.length) return send(req, res, 400, { error: "Provide ?id=<app id> (one to three)." });
      const days = Math.min(90, Math.max(1, Math.floor(+url.searchParams.get("days")) || 7));
      return send(req, res, 200, await appSearchCached(ids, days));
    }

    // a security sweep across the whole org, not one person: password-spray IPs, and accounts whose failures were
    // followed by a success somewhere new. Bounded and cached (suspiciousActivitySearch) -- this is the most
    // expensive live lookup in the app, hence its own tighter rate limit.
    if (req.method === "GET" && url.pathname === "/api/security/suspicious-activity") {
      if (!securityRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many security sweeps — try again in a minute." });
      const days = Math.min(90, Math.max(1, Math.floor(+url.searchParams.get("days")) || 30));
      try { return send(req, res, 200, await suspiciousActivitySearch(days)); }
      catch (err) { return send(req, res, 502, { error: String(err.message || err).slice(0, 200) }); }
    }

    if (req.method === "POST" && (url.pathname === "/api/explain-error" || url.pathname === "/api/chat") && !auth.roleAtLeast(who, cfg.assistantRole)) return forbid(cfg.assistantRole);
    if (req.method === "POST" && url.pathname === "/api/explain-error") {
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many assistant requests — try again in a minute." });
      return send(req, res, 200, await explainError(await readBody(req)));
    }

    if (req.method === "POST" && url.pathname === "/api/chat") {
      if (!rateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many assistant requests — try again in a minute." });
      const body = await readBody(req);
      return send(req, res, 200, { text: await chat(body) });
    }

    // ---- policy: shared known-error rules and Google app decisions
    if (url.pathname === "/api/policy" && req.method === "GET") return send(req, res, 200, policy.snapshot(actorOf(req)));
    if (url.pathname === "/api/policy/audit" && req.method === "GET") {                             // the audit log is for admins and owners, the same as the page says
      if (!auth.roleAtLeast(who, "admin")) return forbid("admin");
      return send(req, res, 200, { rows: policy.audit(url.searchParams.get("limit")) });
    }
    // ---- location alerts and Slack
    if ((url.pathname === "/api/alerts/feed" || url.pathname === "/api/geo/alerts") && req.method === "GET") {
      const since = url.searchParams.get("since"), list = geo.recent(since).concat(alertsEngine.recent(since)).sort((x, y) => Date.parse(y.createdAt) - Date.parse(x.createdAt)).slice(0, 200);
      return send(req, res, 200, { serverTime: Date.now(), alerts: list });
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
    if (url.pathname === "/api/slack" && req.method === "GET") { if (!auth.roleAtLeast(who, "admin")) return forbid("admin"); return send(req, res, 200, slack.info()); }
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
    if (url.pathname.startsWith("/api/policy/") && ["POST", "PUT", "DELETE"].includes(req.method)) {
      if (!policyRateOk(rateKeyOf(req))) return send(req, res, 429, { error: "Too many changes in a minute. Slow down." });
      const actor = actorOf(req), v = url.searchParams.get("v");
      let m;
      if (req.method === "PUT" && url.pathname === "/api/policy/geo-rules") { const b = await readBody(req); return send(req, res, 200, policy.setGeoRules(actor, b.baseVersion, b.rules, b.why)); }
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
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => { try { auth.flush(); geo.flush(); alertsEngine.flush(); } catch { /* shutting down */ } process.exit(0); });          // a redeploy must not sign anyone out
  initIngest(); pollLogs(); backfillLoop(); setInterval(runAlerts, 30000); refreshApps(); setInterval(refreshApps, cfg.appsRefreshMin * 60000);
  google.start();
}
if (require.main === module) start();
module.exports = { server, queryEvents, state, google, policy, auth, audit, pacing: { rl, gate, noteHeaders, note429, rateStatus, cfg } };
