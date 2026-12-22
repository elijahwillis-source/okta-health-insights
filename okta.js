"use strict";
/*
 * The Okta client. Everything that knows how to talk to Okta lives here: signing in (an API token, or a service app that
 * signs a client assertion), the ONE rate-limit gate that paces every call, retries on 429, paging links, and turning a raw
 * System Log event into the slim shape the rest of Sightline uses.
 *
 * It also knows the System Log's query language, so server.js never builds an Okta address or filter. What it offers:
 *   readRange({ since, until, kind })   the live poll and the history load: one page of slimmed events at a time, oldest first
 *   searchUser(queries, days)           everything that mentions a person, newest first
 *   searchAppFailures(ids, days)        the failures and denies that involve an app, newest first
 *   searchFailures(days)                every FAILURE and DENY in the org (the security sweep)
 *   listApps()                          the app inventory
 *   rateStatus()                        how the gate is doing
 * server.js makes one client with createOkta(cfg, { log }) and never calls Okta any other way (test/okta-unit.js checks).
 * Tests pass a fake fetch (and sleep) instead of a server.
 */
const crypto = require("crypto");
const { isFail } = require("./public/alerts-core.js");
const b64u = b => Buffer.from(b).toString("base64url");

/* ------------------------------------------------------------ the event shape */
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

function createOkta(cfg, opts = {}) {
  const log = opts.log || (() => {});
  const fetchFn = opts.fetch || ((url, init) => fetch(url, init));
  const sleep = opts.sleep || (ms => new Promise(res => setTimeout(res, ms)));

  /* ------------------------------------------------------------ sign-in */
  let oauth = { token: null, exp: 0 };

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
    const r = await fetchFn(cfg.orgUrl + "/oauth2/v1/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new Error("Okta OAuth token request failed: " + r.status + " " + (j.error_description || j.error || ""));
    oauth = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
    return "Bearer " + oauth.token;
  }

  /* ------------------------------------------------------------ staying inside Okta's rate limit */
  // Every Okta call goes through gate(). "bg" is the history backfill (it gets only part of the budget so the live page and
  // lookups are never starved); "fg" is everything else. Okta's own headers and any 429 adjust the pace as we go.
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
    const r = await fetchFn(url, { headers: { accept: "application/json", authorization: await authHeader() } });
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

  /* ------------------------------------------------------------ the System Log */
  // an address on the System Log; empty values are left out, the rest keep their order
  const logsUrl = params => cfg.orgUrl + "/api/v1/logs?" + params.filter(([, v]) => v).map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&");
  const daysAgo = days => new Date(Date.now() - days * 864e5).toISOString();
  const byNewest = (a, b) => (a.published < b.published ? 1 : a.published > b.published ? -1 : 0);

  // The live poll and the history load. "bg" (history) gets only part of the rate budget. The caller decides when to stop
  // (it keeps its own page budget); a page with no events means the range is caught up.
  async function* readRange({ since, until, kind = "fg" }) {
    let url = logsUrl([["since", since], ["until", until], ["limit", String(cfg.pageSize)], ["sortOrder", "ASCENDING"], ["filter", cfg.logFilter]]);
    while (url) {
      const { json, next } = await oktaGet(url, 0, kind);
      yield { events: json.map(slim), more: !!next };
      if (!json.length) return;
      url = next;
    }
  }

  // The lookups' shared loop: page through one address into `into` until there is no next page, Okta sends an empty page,
  // or the page or event cap is reached (then into.truncated). With into.seen, events without an id or seen before are
  // skipped, and so is any event `keep` rejects.
  async function collect(url, into, keep) {
    let pages = 0;
    while (url) {
      if (pages >= cfg.lookupMaxPages || into.events.length >= cfg.lookupMaxEvents) { into.truncated = true; break; }
      const { json, next } = await oktaGet(url); pages++;
      if (!json.length) break;
      for (const raw of json) {
        const e = slim(raw);
        if (into.seen) {
          if (!e.id || into.seen.has(e.id) || (keep && !keep(e))) continue;
          into.seen.add(e.id);
        }
        into.events.push(e);
      }
      url = next;
    }
  }
  const capNewest = into => {
    into.events.sort(byNewest);
    if (into.events.length > cfg.lookupMaxEvents) { into.events.length = cfg.lookupMaxEvents; into.truncated = true; }
  };

  // Everything that mentions a person (Okta's full-text q=), newest first. Independent of the loaded buffer and of
  // OKTA_LOG_FILTER, so it works right after a deploy and reaches back up to 90 days.
  async function searchUser(qs, days) {
    const since = daysAgo(days), into = { events: [], seen: new Set(), truncated: false };
    for (const q of qs) await collect(logsUrl([["since", since], ["q", q], ["limit", "1000"], ["sortOrder", "DESCENDING"]]), into);
    capNewest(into);
    return { queries: qs, days, since, truncated: into.truncated, count: into.events.length, events: into.events };
  }

  // The failures and denies that involve an app: as the target of a sign-in or provisioning event, or as the actor
  // (OAuth clients). If Okta rejects the combined filter, fetch everything for the app and keep the errors here
  // (serverFiltered: false).
  async function searchAppFailures(ids, days) {
    const since = daysAgo(days), url = filter => logsUrl([["since", since], ["filter", filter], ["limit", "1000"], ["sortOrder", "DESCENDING"]]);
    let into = { events: [], seen: new Set(), truncated: false }, serverFiltered = true;
    const combos = [];
    for (const id of ids) for (const field of ["target.id", "actor.id"]) combos.push([field, id]);
    try {
      for (const [field, id] of combos) for (const res of ["FAILURE", "DENY"]) await collect(url(`${field} eq "${id}" and outcome.result eq "${res}"`), into, isFail);
    } catch (err) {
      if (!/Okta 400/.test(String(err.message))) throw err;
      serverFiltered = false; into = { events: [], seen: new Set(), truncated: false };
      for (const [field, id] of combos) await collect(url(`${field} eq "${id}"`), into, isFail);
    }
    capNewest(into);
    return { ids, days, since, serverFiltered, truncated: into.truncated, count: into.events.length, events: into.events };
  }

  // Every FAILURE and DENY in the org (never every event: that would be the whole log), for the security sweep.
  // Kept as Okta sent them, not de-duplicated or re-sorted.
  async function searchFailures(days) {
    const since = daysAgo(days), into = { events: [], seen: null, truncated: false };
    for (const res of ["FAILURE", "DENY"]) await collect(logsUrl([["since", since], ["filter", 'outcome.result eq "' + res + '"'], ["limit", "1000"], ["sortOrder", "DESCENDING"]]), into);
    return { days, since, truncated: into.truncated, events: into.events };
  }

  /* ------------------------------------------------------------ the app inventory */
  async function listApps() {
    let url = `${cfg.orgUrl}/api/v1/apps?limit=200`, pages = 0; const out = [];
    while (url && pages++ < 50) {
      const { json, next } = await oktaGet(url);
      for (const a of json) {
        const label = (a.label || "").trim();
        if (label) out.push({ id: a.id, label, status: a.status });
      }
      url = next;
    }
    return out;
  }

  return { readRange, searchUser, searchAppFailures, searchFailures, listApps, rateStatus, _pacing: { rl, gate, noteHeaders, note429, get: oktaGet } };   // _pacing: for the tests only
}

// what may go into a search: a person's name or login as Okta's q takes it (at most 10 words of 40 characters), and an app id
const cleanQ = v => String(v == null ? "" : v).replace(/\s+/g, " ").trim().split(" ").slice(0, 10).map(k => k.slice(0, 40)).join(" ");
const validAppId = id => typeof id === "string" && /^[A-Za-z0-9_-]{10,40}$/.test(id);

module.exports = { createOkta, slim, cleanQ, validAppId };
