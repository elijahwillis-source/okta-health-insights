"use strict";
/*
 * The live lookups, asked once: what Okta knows about one person or one app, for the pages and for Iris. (The security scan has its own: security-scan.js.)
 *   user(queries, days, { fresh })   okta.searchUser
 *   app(ids, days, { fresh })        okta.searchAppFailures
 * Every question costs part of the few calls a minute Sightline allows itself (the gate in okta.js), so none is asked twice:
 * who asks what is already on its way gets that answer too, and an answer is good for a minute. `fresh` (the "Refresh" and
 * "Try again" buttons) does not take a kept answer. A failure is passed on and never kept.
 */
const KEEP_MS = 60000, KEEP_MAX = 50;

function createLookups(okta, { now = Date.now } = {}) {
  const kept = new Map(), asking = new Map();      // key -> { at, data }, key -> the promise of the answer
  function ask(key, fresh, run) {
    if (asking.has(key)) return asking.get(key);
    const hit = kept.get(key); if (hit && !fresh && now() - hit.at < KEEP_MS) return Promise.resolve(hit.data);
    const p = run().then(data => {
      kept.delete(key); kept.set(key, { at: now(), data }); if (kept.size > KEEP_MAX) kept.delete(kept.keys().next().value);
      return data;
    }, err => { throw Object.assign(new Error("Okta lookup failed: " + String((err && err.message) || err).slice(0, 200)), { status: 502 }); }).finally(() => asking.delete(key));
    asking.set(key, p); return p;
  }
  return {
    user: (qs, days, o = {}) => ask("user|" + days + "|" + qs.join("|").toLowerCase(), o.fresh, () => okta.searchUser(qs, days)),
    app: (ids, days, o = {}) => ask("app|" + days + "|" + ids.join("|"), o.fresh, () => okta.searchAppFailures(ids, days))
  };
}

module.exports = { createLookups };
