/*
 * The security sweep's detection rules, as plain logic: no network, no settings, no clock.
 *
 * Two shapes, and only these two:
 *   - password spray: one IP address failing sign-ins against many different accounts
 *   - success after failures: a run of failed sign-ins for one person, immediately followed by a success from a
 *     place (ip | city | country) none of the failures came from. The strongest single sign of a stolen password.
 *     A success Okta logged without any place is skipped: it is never flagged and does not end the run.
 *
 * Okta is never called from here. server.js fetches the failures (through the one rate-limit gate) and passes in
 * `lookupUser(user, days)`, which returns { events } for one person, newest first. Tests pass a fake.
 */
"use strict";
const { idRefs, isFail } = require("./public/alerts-core.js");

const SIGNIN_EVENT = /^user\.(session|authentication)\./i;
const DEFAULTS = Object.freeze({
  minDistinctAccounts: 4,   // a spray: one address failing against at least this many accounts
  maxSprays: 10,            // report at most this many, widest first
  sampleAccounts: 8,        // accounts listed per spray
  maxUsersToCheck: 15,      // the most-failed accounts get the deeper per-person lookup; each one costs Okta calls
  maxPatternsPerUser: 3
});

const isSignIn = e => SIGNIN_EVENT.test(e.eventType || "");
const loginOf = e => { const r = idRefs(e)[0]; return r ? r[0].toLowerCase() : null; };
const placeOf = e => [e.ip, e.city, e.country].filter(Boolean).join("|");

// One person's events, NEWEST FIRST and including the successes (not filtered to errors only).
function successAfterFailures(events) {
  const flags = []; let streak = [];
  for (const e of events.slice().reverse()) {   // oldest to newest, so a run reads in time order
    if (!isSignIn(e)) continue;
    if (isFail(e)) { streak.push(e); continue; }
    const res = e.outcome && e.outcome.result;
    if (res === "SUCCESS" && streak.length) {
      const failedFrom = new Set(streak.map(placeOf)), here = placeOf(e);
      if (!here) continue;   // Okta gave no place, so it proves nothing: not flagged, and the run stays open for the next success
      if (!failedFrom.has(here)) {
        flags.push({ failedAttempts: streak.length, failedFrom: [...new Set(streak.map(f => f.city || f.ip).filter(Boolean))], succeededAt: e.published, succeededFrom: { ip: e.ip, city: e.city, country: e.country } });
      }
    }
    streak = [];   // any other sign-in result ends the run
  }
  return flags;
}

function sprays(failureEvents, o) {
  const byIp = new Map();
  for (const e of failureEvents) {
    if (!isSignIn(e) || !e.ip) continue;
    const who = loginOf(e); if (!who) continue;
    let s = byIp.get(e.ip); if (!s) { s = { ip: e.ip, city: e.city, country: e.country, accounts: new Set(), count: 0 }; byIp.set(e.ip, s); }
    s.accounts.add(who); s.count++;
  }
  return [...byIp.values()].filter(s => s.accounts.size >= o.minDistinctAccounts).sort((a, b) => b.accounts.size - a.accounts.size).slice(0, o.maxSprays)
    .map(s => ({ ip: s.ip, city: s.city, country: s.country, distinctAccountsTargeted: s.accounts.size, totalFailures: s.count, sampleAccounts: [...s.accounts].slice(0, o.sampleAccounts) }));
}

async function compromised(failureEvents, o) {
  const byUser = new Map();
  for (const e of failureEvents) {
    if (!isSignIn(e)) continue;
    const who = loginOf(e); if (!who) continue;
    byUser.set(who, (byUser.get(who) || 0) + 1);
  }
  const top = [...byUser.entries()].sort((a, b) => b[1] - a[1]).slice(0, o.maxUsersToCheck).map(x => x[0]);
  const results = await Promise.all(top.map(async user => {
    try { const r = await o.lookupUser(user, o.days); return { user, patterns: successAfterFailures((r && r.events) || []) }; }
    catch { return { user, patterns: [] }; }   // one failed lookup must not sink the whole sweep
  }));
  return results.filter(x => x.patterns.length).map(x => ({ user: x.user, patterns: x.patterns.slice(0, o.maxPatternsPerUser) }));
}

// failureEvents: the org's FAILURE/DENY events for the window. opts: { lookupUser, days } plus any DEFAULTS to override.
async function sweep(failureEvents, opts) {
  const o = Object.assign({}, DEFAULTS, opts);
  if (typeof o.lookupUser !== "function") throw new TypeError("sweep needs opts.lookupUser(user, days)");
  return { passwordSprayIndicators: sprays(failureEvents, o), possibleCompromisedAccounts: await compromised(failureEvents, o) };
}

module.exports = { sweep, successAfterFailures, DEFAULTS };
