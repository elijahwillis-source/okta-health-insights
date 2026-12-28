/*
 * The security sweep's detection rules, as plain logic: no network, no settings, no clock.
 *
 * Two shapes, and only these two:
 *   - password spray: one IP address failing sign-ins against many different accounts
 *   - success after failures: a run of failed sign-ins for one person, immediately followed by a success from a
 *     place (ip | city | country) none of the failures came from. The strongest single sign of a stolen password.
 *     A success Okta logged without any place is skipped: it is never flagged and does not end the run.
 *
 * Okta is never called from here. security-scan.js runs it: it is given the failures and `lookupUser(user, since)`, which returns
 * { events, more }: one person's sign-ins from that moment, oldest first, as many as fit in one answer. Tests pass a fake.
 */
"use strict";
const { idRefs, isFail } = require("./public/alerts-core.js");

const SIGNIN_EVENT = /^user\.(session|authentication)\./i;
const DEFAULTS = Object.freeze({
  minDistinctAccounts: 4,   // a spray: one address failing against at least this many accounts
  maxSprays: 10,            // report at most this many, widest first
  sampleAccounts: 8,        // accounts listed per spray
  maxUsersToCheck: 15,      // the most-failed accounts get the deeper per-person lookup; each one costs Okta calls
  latelyDays: 3,            // ... half of them for who failed most in the last days, so that old noise cannot hide what happened yesterday
  atOnce: 6,                // accounts looked at side by side: finishing some beats starting all when the minute's Okta calls run out
  maxQuestionsPerUser: 10,  // ... at most this many (1000 sign-ins each); then the account counts as not checked completely
  maxPatternsPerUser: 3
});

const isSignIn = e => SIGNIN_EVENT.test(e.eventType || "");
const loginOf = e => { const r = idRefs(e)[0]; return r ? r[0].toLowerCase() : null; };
const placeOf = e => [e.ip, e.city, e.country].filter(Boolean).join("|");

// Follows one person's events in time order, oldest first, successes included. `open()`: a run of failures is waiting for what comes next.
function follow() {
  const flags = []; let streak = [];
  function see(e) {
    if (!isSignIn(e)) return;
    if (isFail(e)) { streak.push(e); return; }
    const res = e.outcome && e.outcome.result;
    if (res === "SUCCESS" && streak.length) {
      const failedFrom = new Set(streak.map(placeOf)), here = placeOf(e);
      if (!here) return;   // Okta gave no place, so it proves nothing: not flagged, and the run stays open for the next success
      if (!failedFrom.has(here)) {
        flags.push({ failedAttempts: streak.length, failedFrom: [...new Set(streak.map(f => f.city || f.ip).filter(Boolean))], succeededAt: e.published, succeededFrom: { ip: e.ip, city: e.city, country: e.country } });
      }
    }
    streak = [];   // any other sign-in result ends the run
  }
  return { see, flags, open: () => streak.length > 0 };
}
// One person's events, NEWEST FIRST and including the successes (not filtered to errors only).
function successAfterFailures(events) {
  const f = follow(); for (const e of events.slice().reverse()) f.see(e);
  return f.flags;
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

// The same for one account, asking for as little as possible. Someone can sign in to apps thousands of times a month, but only what follows
// a failure matters: so it starts at the first one, and when a run has ended it goes on from the next failure. `fails`: this account's
// failures, oldest first.
async function checkAccount(user, fails, o) {
  const f = follow(), seen = new Set(), before = t => new Date(Date.parse(t) - 1000).toISOString(); let from = before(fails[0].published);
  for (let n = 0; n < o.maxQuestionsPerUser; n++) {
    const { events, more } = await o.lookupUser(user, from);
    for (const e of events) if (!seen.has(e.id)) { seen.add(e.id); f.see(e); }
    if (!more || !events.length || f.flags.length >= o.maxPatternsPerUser) return { patterns: f.flags, all: true };
    from = events[events.length - 1].published;
    if (f.open()) continue;
    const next = fails.find(e => e.published >= from && !seen.has(e.id)); if (!next) return { patterns: f.flags, all: true };
    if (before(next.published) > from) from = before(next.published);
  }
  return { patterns: f.flags, all: false };
}

async function compromised(failureEvents, o) {
  const byUser = new Map(), lately = new Map(), fails = new Map();      // login -> how many failures, how many in the last days, and which
  const newest = failureEvents.reduce((a, e) => (e.published > a ? e.published : a), ""), recent = newest && new Date(Date.parse(newest) - o.latelyDays * 864e5).toISOString();
  for (const e of failureEvents) {
    if (!isSignIn(e)) continue;
    for (const login of new Set(idRefs(e).map(r => r[0].toLowerCase()))) { if (!fails.has(login)) fails.set(login, []); fails.get(login).push(e); }
    const who = loginOf(e); if (!who) continue;
    byUser.set(who, (byUser.get(who) || 0) + 1); if (e.published >= recent) lately.set(who, (lately.get(who) || 0) + 1);
  }
  const most = m => [...m.entries()].sort((a, b) => b[1] - a[1]).map(x => x[0]), all = most(byUser), late = most(lately), byTime = (a, b) => (a.published < b.published ? -1 : a.published > b.published ? 1 : 0);
  const top = [...new Set(all.flatMap((u, i) => i < late.length ? [u, late[i]] : [u]))].slice(0, o.maxUsersToCheck);      // one from each list in turn
  const found = new Map(); let checked = 0, unsure = 0;
  const now = () => ({ possibleCompromisedAccounts: top.filter(u => found.has(u)).map(u => ({ user: u, patterns: found.get(u) })), accountsToCheck: top.length, accountsChecked: checked, accountsNotChecked: unsure });
  const tell = () => { if (o.onProgress) o.onProgress(now()); };
  tell();
  const waiting = top.slice(), one = async user => {
    try {
      const { patterns, all } = await checkAccount(user, fails.get(user).sort(byTime), o);
      if (patterns.length) found.set(user, patterns.slice(0, o.maxPatternsPerUser)); else if (!all) unsure++;
    } catch { unsure++; }   // one failed lookup must not sink the whole sweep, but it is counted: not checked is not the same as fine
    checked++; tell();
  };
  await Promise.all(Array.from({ length: o.atOnce }, async () => { while (waiting.length) await one(waiting.shift()); }));
  return now();
}

// failureEvents: the org's failed and blocked sign-ins for the window. opts: { lookupUser }, onProgress (hears about
// the accounts after each one) plus any DEFAULTS to override. accountsNotChecked: no answer, or too much to read it all.
async function sweep(failureEvents, opts) {
  const o = Object.assign({}, DEFAULTS, opts);
  if (typeof o.lookupUser !== "function") throw new TypeError("sweep needs opts.lookupUser(user, since)");
  return Object.assign({ passwordSprayIndicators: sprays(failureEvents, o) }, await compromised(failureEvents, o));
}
const spraysIn = failureEvents => sprays(failureEvents, DEFAULTS);

module.exports = { sweep, spraysIn, successAfterFailures, DEFAULTS };
