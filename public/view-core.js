"use strict";
/*
 * Sightline's "which errors are in view" rules, in one place, so every page counts the same way:
 *   the time window      inWindow(events, { ref, win })            win = how far back, in ms (0 or null = everything loaded)
 *   known errors         splitKnown(fails, { supOf, showKnown })   errors a policy rule marks as expected are set aside and counted, never dropped
 *   the filters          slice(events, { ref, win, supOf, showKnown, filter })   the window, then the known-errors rule, then the filters, in that order
 *   one person           localPart(login), personOf(e)              a person is the part of their login before the @, in lower case
 *   the week before      prevWindow(events, { ref, win, supOf, showKnown, catchingUp, filterOn })
 * Pure: it works only on what it is given (no page state, no network). The page loads it as SightlineView; the tests require it.
 * The alert checks live in alerts-core.js, not here (CLAUDE.md: alert logic lives there and only there).
 */
(function (root, factory) {
  const core = typeof module === "object" && module.exports ? require("./alerts-core.js") : root.SightlineAlerts;
  const api = factory(core);
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.SightlineView = api;
})(typeof self !== "undefined" ? self : this, function (core) {
const { ts, isFail, userOf, compileFilter } = core;

// the oldest time in view (-Infinity when the window is "everything loaded")
const since = (ref, win) => win ? ref - win : -Infinity;
function inWindow(events, o) { if (!o.win) return events; const a = o.ref - o.win; return events.filter(e => ts(e) >= a); }

// KNOWN ERRORS: `hidden` is every error a rule matches, always (so the page can say how many and by what);
// `shown` leaves them out, unless the person switched "show known errors" on
function splitKnown(fails, o) {
  const supOf = o && o.supOf; if (!supOf) return { shown: fails, hidden: [] };
  const keep = [], hidden = []; for (const e of fails) (supOf(e) ? hidden : keep).push(e);
  return { shown: o.showKnown ? fails : keep, hidden };
}

// the errors in view: events = everything in the window; failsAll = its errors after the known-errors rule; hidden = the known ones;
// fails = failsAll narrowed by the filters (a filter object, as alerts-core's compileFilter takes, or null for none)
function slice(events, o) {
  const inWin = inWindow(events, o), k = splitKnown(inWin.filter(isFail), o), pred = o.filter ? compileFilter(o.filter) : null;
  return { events: inWin, failsAll: k.shown, hidden: k.hidden, fails: pred ? k.shown.filter(pred) : k.shown };
}

// a person, however Okta wrote their login (Jordan@x.com, jordan@x.com, jordan)
const localPart = x => String(x).trim().toLowerCase().split("@")[0];
function personOf(e) { const u = userOf(e); return u ? localPart(u) || null : null; }
function countPeople(events) { const s = new Set(); for (const e of events) { const p = personOf(e); if (p) s.add(p); } return s.size; }

// the same length of time just before this window, only when the history held really covers it and no filter is on
function prevWindow(events, o) {
  if (!o.win || o.catchingUp || !events.length || o.filterOn) return null;
  const a = o.ref - 2 * o.win, b = o.ref - o.win; let oldest = Infinity, n = 0, f = 0;
  for (const e of events) { const t = ts(e); if (t < oldest) oldest = t; if (t >= a && t < b) { n++; if (isFail(e) && (o.showKnown || !(o.supOf && o.supOf(e)))) f++; } }
  return oldest <= a + 36e5 && n ? { n, f } : null;
}

return { since, inWindow, splitKnown, slice, localPart, personOf, countPeople, prevWindow };
});
