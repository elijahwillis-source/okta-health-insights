"use strict";
/*
 * Looking one thing up in Okta (a person, an app), in one place, so both pages follow the same rules:
 *   const L = create({ ask, changed, now })      ask(query, days, fresh) -> a promise of { events, truncated }; changed() = draw again
 *   L.open(query)      this is what is open now. Asks nothing yet: the page may not even be on screen
 *   L.want(days)       called every time the page is drawn: asks Okta only when the answer in hand does not cover that many days
 *   L.again(days)      the person clicked "Refresh" or "Try again": asks, whatever is in hand
 *   L.close()
 *   L.state()          null, or { query, got: null | { days, at, truncated, events, ... }, asking: 0 | days, since, error: "" | why }
 *   cover(state, { ref, win, oldest })           which days the numbers on the page can speak for
 * The rules: one thing is open at a time, and an answer (or an error) to an older question is thrown away. What was answered stays
 * until something better comes. A question that failed is not asked again by itself, only by a click or for another number of days.
 * Pure: no page, no network. The page loads it as SightlineLookup; test/lookup-unit.js requires it. The server's side is lookups.js.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.SightlineLookup = api;
})(typeof self !== "undefined" ? self : this, function () {
const DAY = 864e5, MOST = 90;      // as far back as Okta keeps its log

// does this answer say everything about the last `days` days? A cut-off answer holds the newest events only, so then it depends on how far back those go
function covers(got, days, now) {
  if (!got || got.days < days) return false;
  if (!got.truncated || got.days === days) return true;
  return got.events.some(e => Date.parse(e.published) <= now - days * DAY);
}

function create({ ask, changed, now = Date.now }) {
  let open = null, turn = 0;         // turn: only the answer to the newest question counts
  function start(days, fresh) {
    const it = open, mine = ++turn; it.asking = days; it.since = now(); it.error = ""; it.failed = 0;
    ask(it.query, days, fresh).then(r => { if (mine !== turn) return; it.got = { ...r, days, at: now() }; it.asking = 0; changed(); },
      err => { if (mine !== turn) return; it.asking = 0; it.failed = days; it.error = String((err && err.message) || err); changed(); });
  }
  return {
    open(query) { turn++; open = { query, got: null, asking: 0, since: 0, error: "", failed: 0 }; },
    close() { turn++; open = null; },
    want(days) {
      if (!open || open.asking >= days || open.failed === days) return;
      if (covers(open.got, days, now())) { if (!open.asking) { open.error = ""; open.failed = 0; } return; }
      start(days, false);
    },
    again(days) { if (!open || open.asking >= days) return; start(days, true); changed(); },
    state: () => open && { query: open.query, got: open.got, asking: open.asking, since: open.since, error: open.error }
  };
}

// from: "okta" or "loaded" (the events the page already has). win: the days shown, in ms (0 = everything there is).
// short: fewer days than the Window asks for. since: what is loaded starts later than the Window does
function cover(state, { ref, win, oldest }) {
  const got = state && state.got;
  if (!got) return { from: "loaded", win, short: false, since: oldest && (!win || oldest > ref - win) ? oldest : null };
  const wanted = Math.min(win || Infinity, MOST * DAY), have = got.days * DAY;
  return have < wanted ? { from: "okta", win: have, short: true, since: null } : { from: "okta", win, short: false, since: null };
}

return { create, cover };
});
