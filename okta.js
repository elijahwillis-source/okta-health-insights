"use strict";
/*
 * The Okta client. Everything that knows how to talk to Okta lives here: signing in (an API token, or a service app that
 * signs a client assertion), the ONE rate-limit gate that paces every call, retries on 429, paging links, and turning a raw
 * System Log event into the slim shape the rest of Sightline uses.
 *
 * server.js makes one client with createOkta(cfg, { log }) and never calls Okta any other way (test/okta-unit.js checks).
 * Tests pass a fake fetch (and sleep) instead of a server.
 */
const crypto = require("crypto");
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

  return { get: oktaGet, rateStatus, _pacing: { rl, gate, noteHeaders, note429 } };   // _pacing: for the pacing tests only
}

module.exports = { createOkta, slim };
