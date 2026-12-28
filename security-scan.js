"use strict";
/*
 * The security scan as it runs: read the failed sign-ins, look at the accounts, and tell how far it is while it works.
 * What counts as suspicious is in security.js; how Okta is asked is in okta.js. This is given both:
 *   createScans({ failures(days, onPage), lookupUser(user, since, until), now })
 *     start(days, { fresh })   begins a scan and answers at once with what is known. Whoever asks while one runs gets that one,
 *                              and a finished one is good for five minutes, unless fresh ("Scan again")
 *     look(days)               how far it is, or { state: "none" }. Never asks Okta anything
 *     run(days)                the whole answer (Iris, scripts)
 * A scan costs many of the few calls a minute Sightline allows itself, so it only starts when somebody asks for it.
 */
const { sweep, spraysIn } = require("./security.js");
const KEEP_MS = 5 * 60000;
const NOTHING = "Nothing matching either pattern", ONLY = "This only catches these two specific shapes, not every kind of attack.";
const day = iso => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

function createScans({ failures, lookupUser, now = Date.now }) {
  const jobs = new Map(), iso = t => t === null ? null : new Date(t).toISOString();      // days -> the scan that runs, or the last one
  const cleanDays = d => Math.min(90, Math.max(1, Math.floor(+d) || 30));

  // What could not be read is never "nothing found".
  function note(j) {
    const v = j.view, missing = [];
    if (v.truncatedByLimit) missing.push("There were too many failed sign-ins to read them all: this goes back to " + day(v.reachesBackTo) + ", not the whole " + v.searchedDays + " days. Choose fewer days to see all of them.");
    if (v.accountsNotChecked) missing.push(v.accountsNotChecked + " of the " + v.accountsToCheck + " accounts could not be checked completely.");
    const nothing = !v.passwordSprayIndicators.length && !v.possibleCompromisedAccounts.length;
    if (!missing.length) return nothing ? NOTHING + " in this window. " + ONLY : undefined;
    return (nothing ? [NOTHING + " in what could be read.", ...missing, ONLY] : missing).join(" ");
  }
  const oldest = events => events.reduce((a, e) => !a || e.published < a ? e.published : a, null);
  const read = (v, events) => Object.assign(v, { failuresAndDeniesScanned: events.length, reachesBackTo: oldest(events), passwordSprayIndicators: spraysIn(events) });

  function begin(days) {
    const j = { doneAt: null, view: { state: "running", step: "failures", searchedDays: days, startedAt: iso(now()), finishedAt: null, failuresAndDeniesScanned: 0, truncatedByLimit: false, reachesBackTo: null,
      passwordSprayIndicators: [], possibleCompromisedAccounts: [], accountsToCheck: 0, accountsChecked: 0, accountsNotChecked: 0 } }, v = j.view;
    const end = o => { j.doneAt = now(); Object.assign(v, { finishedAt: iso(j.doneAt) }, o); };
    j.done = (async () => {
      const r = await failures(days, x => read(v, x.events));
      read(v, r.events); v.truncatedByLimit = !!r.truncated; if (!r.truncated) v.reachesBackTo = r.since;
      v.step = "accounts"; Object.assign(v, await sweep(r.events, { lookupUser: (user, since) => lookupUser(user, since, v.startedAt), onProgress: x => Object.assign(v, x) }));
      end({ state: "done", note: note(j) });
    })().catch(err => { const error = "Okta lookup failed: " + String((err && err.message) || err).slice(0, 200); end({ state: "failed", error }); throw Object.assign(new Error(error), { status: 502 }); });
    j.done.catch(() => {});      // who waits for it hears about it; a page that only looks reads it in the view
    jobs.set(days, j); return j;
  }
  const tidy = () => { for (const [d, j] of jobs) if (j.doneAt !== null && now() - j.doneAt > KEEP_MS) jobs.delete(d); };
  function job(d, fresh) {
    const days = cleanDays(d); tidy(); const j = jobs.get(days);
    return j && (j.doneAt === null || (!fresh && j.view.state === "done")) ? j : begin(days);
  }
  return {
    start: (days, { fresh = false } = {}) => ({ ...job(days, fresh).view }),
    look: days => { tidy(); const j = jobs.get(cleanDays(days)); return j ? { ...j.view } : { state: "none" }; },
    run: async days => { const j = job(days, false); await j.done; return { ...j.view }; }
  };
}

module.exports = { createScans };
