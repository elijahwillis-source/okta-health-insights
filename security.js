/*
 * The security sweep's detection rules, as plain logic: no network, no settings, no clock.
 *
 * Two shapes, and only these two:
 *   - password spray: one IP address failing sign-ins against many different accounts
 *   - success after failures: a run of failed sign-ins for one person, immediately followed by a success from a
 *     place (ip | city | country) none of the failures came from. The strongest single sign of a stolen password.
 *     A success Okta logged without any place is skipped: it is never flagged and does not end the run.
 *
 * Both shapes also happen every day without any attack, so each find is held against what is normal before it is called one (in December 2026 the
 * scan had an office with 155 people down as an attacker, and people who then signed in from their usual place as hacked):
 *   - whose address is it?  Where many of our own people signed in before the failures began, it is an office, a VPN or a server: probablyOurs
 *   - been there before?    A success from an address or a city this person had already signed in from: usedBefore, and the account probablyHarmless
 * Such finds are marked and come last. They are never left out: a mark must not be able to hide an attack.
 *
 * Okta is never called from here. security-scan.js runs it: it is given the failures and three questions, and tests pass fakes:
 *   lookupUser(user, since)                    { events, more }: one person's sign-ins from that moment, oldest first, as many as fit in one answer
 *   lookupAddress(ip, since)                   { events, more }: the same for the successful sign-ins from one address, whoever it was
 *   placeBefore(user, place, since, until)     { since, same: "address" | "city" }: when this person first signed in from there, or null
 */
"use strict";
const { idRefs, isFail } = require("./public/alerts-core.js");
const { localPart } = require("./public/view-core.js");

const SIGNIN_EVENT = /^user\.(session|authentication)\./i;
const DEFAULTS = Object.freeze({
  minDistinctAccounts: 4,   // a spray: one address failing against at least this many accounts
  maxSprays: 10,            // report at most this many, widest first
  maxOurs: 5,               // ... and after them this many addresses that are probably our own
  maxAddressesToCheck: 20,  // who else signs in from there? One question each, the widest first
  daysBefore: 14,           // ... from this long before the first failure there
  minPeopleOurs: 3,         // ours: at least this many people signed in there before the failures began, and at least half as many people as failed there
  sampleAccounts: 8,        // accounts listed per spray
  maxGotIn: 50,             // ... but whoever signed in from an attacker's address is named: nearly always nobody
  maxUsersToCheck: 15,      // the most-failed accounts get the deeper per-person lookup; each one costs Okta calls
  latelyDays: 3,            // ... half of them for who failed most in the last days, so that old noise cannot hide what happened yesterday
  atOnce: 6,                // accounts looked at side by side: finishing some beats starting all when the minute's Okta calls run out
  maxQuestionsPerUser: 10,  // ... at most this many (1000 sign-ins each); then the account counts as not checked completely
  maxPatternsPerUser: 3,
  daysUsual: 30,            // had they been there before? Looked up this far back from the first failure
  maxPlacesPerUser: 5       // ... for at most this many places
});

const isSignIn = e => SIGNIN_EVENT.test(e.eventType || "");
const loginOf = e => { const r = idRefs(e)[0]; return r ? r[0].toLowerCase() : null; };
const placeOf = e => [e.ip, e.city, e.country].filter(Boolean).join("|");

const signedIn = e => isSignIn(e) && !!e.outcome && e.outcome.result === "SUCCESS";
const nameKnown = e => !(e.actor && e.actor.id === "unknown");      // Okta writes a failed sign-in with a name it has no account for as actor "unknown"

// ONE WRONG PASSWORD IS ONE ATTEMPT. When Active Directory checks it, Okta logs it twice, a moment apart: what AD said, and the failed sign-in. The
// second one names the person as they typed it, so that one is kept.
const byAD = e => /auth_via_AD_agent$/i.test(e.eventType || ""), TWIN_MS = 5000;
const who = e => localPart(loginOf(e) || ""), near = (a, b) => Math.abs(Date.parse(a.published) - Date.parse(b.published)) <= TWIN_MS;
const twins = (a, b) => byAD(a) !== byAD(b) && a.ip === b.ip && who(a) === who(b) && near(a, b);
function attempts(events) {
  const typed = new Map(), key = e => e.ip + "|" + who(e);
  for (const e of events) if (!byAD(e)) { const k = key(e); if (!typed.has(k)) typed.set(k, []); typed.get(k).push(e); }
  return events.filter(e => !byAD(e) || !(typed.get(key(e)) || []).some(x => near(x, e)));
}

// The places someone signed in from, and since when. A place where a success was flagged is not a usual one: whoever got in once would be excused the next time.
const placesOf = p => [p.ip && "ip " + p.ip, p.city && "city " + p.city + "|" + (p.country || "")].filter(Boolean);
function places() {
  const since = new Map(), flagged = new Set();
  return {
    flag: p => placesOf(p).forEach(k => { flagged.add(k); since.delete(k); }),
    isFlagged: p => placesOf(p).some(k => flagged.has(k)),
    learn(p, t) { const ks = placesOf(p); ks.forEach(k => flagged.delete(k)); this.add(p, t); },
    add(p, t) { if (this.isFlagged(p)) return; for (const k of placesOf(p)) if (!since.has(k) || t < since.get(k)) since.set(k, t); },
    before(p, t) { if (this.isFlagged(p)) return null; for (const k of placesOf(p)) if (since.has(k) && since.get(k) < t) return { since: since.get(k), same: k.startsWith("ip ") ? "address" : "city" }; return null; }
  };
}

// Follows one person's events in time order, oldest first, successes included. `open()`: a run of failures is waiting for what comes next.
function follow() {
  const flags = [], been = places(); let streak = [];
  function see(e) {
    if (!isSignIn(e)) return;
    if (isFail(e)) {
      const i = streak.findIndex(x => twins(x, e));
      if (i < 0) streak.push(e); else if (byAD(streak[i])) streak[i] = e;
      return;
    }
    const res = e.outcome && e.outcome.result, here = placeOf(e);
    if (res === "SUCCESS" && streak.length) {
      if (!here) return;   // Okta gave no place, so it proves nothing: not flagged, and the run stays open for the next success
      if (!new Set(streak.map(placeOf)).has(here)) {
        const failedSince = streak[0].published, usedBefore = been.before(e, failedSince);
        flags.push({ failedAttempts: streak.length, failedFrom: [...new Set(streak.map(f => f.city || f.ip).filter(Boolean))], failedSince, succeededAt: e.published, succeededFrom: { ip: e.ip, city: e.city, country: e.country }, usedBefore });
        if (!usedBefore) been.flag(e);
      }
    }
    if (res === "SUCCESS" && here) been.add(e, e.published);
    streak = [];   // any other sign-in result ends the run
  }
  return { see, flags, been, open: () => streak.length > 0 };
}
// One person's events, NEWEST FIRST and including the successes (not filtered to errors only).
function successAfterFailures(events) {
  const f = follow(); for (const e of events.slice().reverse()) f.see(e);
  return f.flags;
}
// What needs a look first, then the ones from a usual place.
const worstFirst = (flags, max = Infinity) => [...flags.filter(p => !p.usedBefore), ...flags.filter(p => p.usedBefore)].slice(0, max);

/* ------------------------------------------------------------ one address, many accounts */
function sprays(tries, o) {
  const byIp = new Map();
  for (const e of tries) {
    if (!isSignIn(e) || !e.ip) continue;
    const login = loginOf(e); if (!login) continue;
    let s = byIp.get(e.ip); if (!s) { s = { ip: e.ip, city: e.city, country: e.country, accounts: new Map(), count: 0, first: e.published }; byIp.set(e.ip, s); }
    s.accounts.set(login, s.accounts.get(login) || nameKnown(e)); s.count++; if (e.published < s.first) s.first = e.published;
  }
  return [...byIp.values()].filter(s => s.accounts.size >= o.minDistinctAccounts).sort((a, b) => b.accounts.size - a.accounts.size)
    .map(s => ({ ip: s.ip, city: s.city, country: s.country, distinctAccountsTargeted: s.accounts.size, unknownNames: [...s.accounts.values()].filter(known => !known).length, totalFailures: s.count, firstFailure: s.first,
      sampleAccounts: [...s.accounts.keys()].slice(0, o.sampleAccounts), signedIn: null, probablyOurs: false, gotIn: [] }));
}
// The attacks first (those that got in before all), our own addresses last and with places of their own, so they cannot push an attack off the list.
function ranked(found, o) {
  const attacks = found.filter(s => !s.probablyOurs).sort((a, b) => b.gotIn.length - a.gotIn.length || b.distinctAccountsTargeted - a.distinctAccountsTargeted);
  return [...attacks.slice(0, o.maxSprays), ...found.filter(s => s.probablyOurs).slice(0, o.maxOurs)];
}
async function checkAddress(s, o) {
  const { events, more } = await o.lookupAddress(s.ip, new Date(Date.parse(s.firstFailure) - o.daysBefore * 864e5).toISOString()), people = new Map(), before = new Set();
  for (const e of events) {
    const login = loginOf(e), p = login && localPart(login); if (!p || !signedIn(e)) continue;
    if (e.published < s.firstFailure) before.add(p); else if (!people.get(p)) people.set(p, login);      // people: who signed in there, with the login once it was after the failures began
    if (!people.has(p)) people.set(p, null);
  }
  s.signedIn = { people: people.size, atLeast: !!more };
  s.probablyOurs = people.size >= Math.max(o.minPeopleOurs, s.distinctAccountsTargeted / 2) && before.size >= o.minPeopleOurs;
  if (!s.probablyOurs) s.gotIn = [...people.values()].filter(Boolean).slice(0, o.maxGotIn);
  return s.probablyOurs || s.gotIn.length > 0 || !more;      // not everything read and nobody found: that is not "nobody got in"
}

/* ------------------------------------------------------------ one account */
// The same for one account, asking for as little as possible. Someone can sign in to apps thousands of times a month, but only what follows
// a failure matters: so it starts at the first one, and when a run has ended it goes on from the next failure. `fails`: this account's
// failures, oldest first.
async function checkAccount(user, fails, o) {
  const f = follow(), seen = new Set(), before = t => new Date(Date.parse(t) - 1000).toISOString(); let from = before(fails[0].published), places = 0;
  const answer = all => ({ patterns: worstFirst(f.flags, o.maxPatternsPerUser), all }), settled = new Set(), news = new Set(), usual = [];
  // The reading starts at the first failure, so whether someone had been at a flagged place before is asked separately, once per place.
  async function settle() {
    for (const p of f.flags) {
      if (p.usedBefore || settled.has(p) || !o.placeBefore) continue;
      settled.add(p); const at = p.succeededFrom, keys = placesOf(at), known = usual.find(u => u.keys.some(k => keys.includes(k)));
      if (known) { p.usedBefore = { since: known.since, same: at.ip === known.ip ? "address" : "city" }; continue; }
      if (keys.some(k => news.has(k))) continue;
      if (places++ >= o.maxPlacesPerUser) { p.notChecked = true; continue; }
      try {
        const had = await o.placeBefore(user, at, new Date(Date.parse(p.failedSince) - o.daysUsual * 864e5).toISOString(), p.failedSince);
        if (!had) { keys.forEach(k => news.add(k)); continue; }
        p.usedBefore = had; usual.push({ keys, ip: at.ip, since: had.since }); f.been.learn(at, had.since);
      } catch { p.notChecked = true; }      // not known is not harmless
    }
  }
  for (let n = 0; n < o.maxQuestionsPerUser; n++) {
    const { events, more } = await o.lookupUser(user, from);
    for (const e of events) if (!seen.has(e.id)) { seen.add(e.id); f.see(e); }
    await settle();
    if (!more || !events.length || f.flags.filter(p => !p.usedBefore).length >= o.maxPatternsPerUser) return answer(true);
    from = events[events.length - 1].published;
    if (f.open()) continue;
    const next = fails.find(e => e.published >= from && !seen.has(e.id)); if (!next) return answer(true);
    if (before(next.published) > from) from = before(next.published);
  }
  return answer(false);
}

// Which accounts get a closer look, most-failed first. `now()`: what is known so far; `todo`: one job per account.
function accountsIn(tries, o) {
  const byUser = new Map(), lately = new Map(), fails = new Map(), real = new Set();      // login -> how many failures, how many in the last days, and which
  const newest = tries.reduce((a, e) => (e.published > a ? e.published : a), ""), recent = newest && new Date(Date.parse(newest) - o.latelyDays * 864e5).toISOString();
  for (const e of tries) {
    if (!isSignIn(e)) continue;
    for (const login of new Set(idRefs(e).map(r => r[0].toLowerCase()))) { if (!fails.has(login)) fails.set(login, []); fails.get(login).push(e); }
    const login = loginOf(e); if (!login) continue;
    if (nameKnown(e)) real.add(login);
    byUser.set(login, (byUser.get(login) || 0) + 1); if (e.published >= recent) lately.set(login, (lately.get(login) || 0) + 1);
  }
  const most = m => [...m.entries()].filter(([login]) => real.has(login)).sort((a, b) => b[1] - a[1]).map(x => x[0]);      // nobody can break into an account that does not exist
  const all = most(byUser), late = most(lately), byTime = (a, b) => (a.published < b.published ? -1 : a.published > b.published ? 1 : 0);
  const top = [...new Set(all.flatMap((u, i) => i < late.length ? [u, late[i]] : [u]))].slice(0, o.maxUsersToCheck);      // one from each list in turn
  const found = new Map(); let checked = 0, unsure = 0;
  const now = () => {
    const list = top.filter(u => found.has(u)).map(u => ({ user: u, probablyHarmless: found.get(u).every(p => !!p.usedBefore), patterns: found.get(u) }));
    return { possibleCompromisedAccounts: [...list.filter(a => !a.probablyHarmless), ...list.filter(a => a.probablyHarmless)], accountsToCheck: top.length, accountsChecked: checked, accountsNotChecked: unsure };
  };
  const todo = top.map(user => async () => {
    try {
      const { patterns, all } = await checkAccount(user, fails.get(user).sort(byTime), o);
      if (patterns.length) found.set(user, patterns);
      if (!all && !patterns.some(p => !p.usedBefore)) unsure++;      // a harmless find in the part that was read says nothing about the rest
    } catch { unsure++; }   // one failed lookup must not sink the whole sweep, but it is counted: not checked is not the same as fine
    checked++;
  });
  return { now, todo };
}

function addressesIn(tries, o) {
  const found = sprays(tries, o), all = o.lookupAddress ? found : [], check = all.slice(0, o.maxAddressesToCheck), rest = all.slice(o.maxAddressesToCheck);
  let checked = rest.length, unsure = 0; const lost = s => { s.notChecked = true; unsure++; }; rest.forEach(lost);
  const now = () => { const list = ranked(found, o); return { passwordSprayIndicators: list.map(s => ({ ...s })), addressesToCheck: all.length, addressesChecked: checked, addressesNotChecked: unsure, addressesNotListed: found.length - list.length }; };
  const todo = check.map(s => async () => { try { if (!await checkAddress(s, o)) lost(s); } catch { lost(s); } checked++; });
  return { now, todo };
}

// failureEvents: the org's failed and blocked sign-ins for the window. opts: the three questions (above), onProgress (hears what is known after each
// address and each account) plus any DEFAULTS to override. ...NotChecked: no answer, or too much to read it all.
async function sweep(failureEvents, opts) {
  const o = Object.assign({}, DEFAULTS, opts);
  if (typeof o.lookupUser !== "function") throw new TypeError("sweep needs opts.lookupUser(user, since)");
  const tries = attempts(failureEvents), addresses = addressesIn(tries, o), accounts = accountsIn(tries, o), now = () => Object.assign(addresses.now(), accounts.now());
  const waiting = [...addresses.todo, ...accounts.todo], tell = () => { if (o.onProgress) o.onProgress(now()); };
  tell();
  await Promise.all(Array.from({ length: o.atOnce }, async () => { while (waiting.length) { await waiting.shift()(); tell(); } }));
  return now();
}
const spraysIn = failureEvents => ranked(sprays(attempts(failureEvents), DEFAULTS), DEFAULTS);

module.exports = { sweep, spraysIn, successAfterFailures, worstFirst, isSignIn, DEFAULTS };
