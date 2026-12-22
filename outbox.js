"use strict";
/*
 * The outbox: every alert that is raised goes in here, whoever raised it (geo.js for places, alerts.js for the shared rules). It keeps the alert,
 * writes it in the audit log, sends it to Slack if that alert goes there, and remembers what happened to the message. Those two decide WHEN an alert
 * fires; everything after that is here, once.
 *
 * What a message can be (alert.slack.state): off (this alert does not go to Slack), queued (waiting), sent, summarized (named in a message about
 * several), failed (with the reason), not_configured (Slack is not set up).
 */
const { createStore } = require("./store");
const KEEP = 1000, FEED = 200;
const byNewest = (a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt);

// what the audit log says about an alert
function inWords(a) {
  if (a.type !== "location") return (a.title + ": " + a.body).slice(0, 300);
  const w = a.where || {}, place = [w.city, w.region, w.country].filter(Boolean).join(", ");
  return a.kindLabel + " for " + (a.person || "unknown") + " from " + (place || "unknown location") + (a.threshold > 1 ? " (" + a.matched + " in " + a.windowMinutes + " min)" : "");
}

// slack: see slack.js. record(row): the audit log, already signed as Sightline itself.
function createOutbox({ dir, log, slack, record }) {
  let alerts = [], lastFailRecorded = 0;
  const store = createStore({ dir, file: "outbox.json", what: "Alerts", log, snapshot: () => ({ alerts }) });
  {
    // Until December 2026 each engine kept its own list, in its own file. Whatever is still in there comes along; the engines drop it at their next save.
    // Looked at on every start, so going back to an older version for a while loses nothing.
    const list = o => (Array.isArray(o.alerts) ? o.alerts : []).filter(a => a && a.id && a.slack), older = f => list(createStore({ dir, file: f, what: "Older alerts", log }).load());
    alerts = list(store.load()); const have = new Set(alerts.map(a => a.id)), more = older("geo-alerts.json").concat(older("alerts-state.json")).filter(a => !have.has(a.id));
    if (more.length) { alerts = alerts.concat(more).sort(byNewest); store.saveNow(); }
    if (alerts.length) log("Alerts loaded: " + alerts.length + (more.length ? " (" + more.length + " from the older files)" : ""));
  }

  function mark(a, patch) { a.slack = Object.assign({}, a.slack, patch); store.save(); }
  function raise(list) {
    for (const a of list) alerts.unshift(a);
    if (alerts.length > KEEP) alerts.length = KEEP;
    if (list.length) store.saveNow();                    // before the engine saves that it fired: after a crash an alert may come twice, never not at all
    for (const a of list) { record({ cat: "alerts", action: a.type === "location" ? "alert.geo" : "alert.fired", target: a.ruleName, detail: inWords(a) }); deliver(a); }
  }
  function deliver(a) {
    if (a.slack.state !== "queued") return;
    if (!slack.configured) return mark(a, { state: "not_configured" });
    slack.sendAlert(a, r => {
      if (r.ok) return mark(a, { state: "sent" });
      if (r.summarized) return mark(a, { state: "summarized" });
      mark(a, { state: "failed", error: r.error, hint: slack.hint(r.error) });
      if (Date.now() - lastFailRecorded > 60000) { lastFailRecorded = Date.now(); record({ cat: "alerts", action: "alert.slack.failed", ok: false, target: a.ruleName, detail: "Slack did not accept the message: " + r.error }); }
    });
  }

  const recent = since => { const t = since ? Date.parse(since) : 0; return alerts.filter(a => !t || Date.parse(a.createdAt) > t).slice(0, FEED); };
  const status = () => ({ alerts: alerts.length, persistent: store.persistent() });
  return { raise, recent, status, flush: store.flush };
}
module.exports = { createOutbox, inWords };
