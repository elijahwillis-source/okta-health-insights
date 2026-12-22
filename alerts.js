"use strict";
/*
 * The shared alerts (too many errors, a new kind of error, an app goes silent, and the Google alerts), checked on the SERVER around the clock,
 * so they fire with nobody looking at the page, once for everyone, and can be posted to Slack.
 *
 * The checks themselves are not here. They are in public/alerts-core.js, the same file the page loads, so the page and the server can never
 * disagree about when an alert fires. This file only gives those checks the server's data and remembers what already fired (the cooldowns and the
 * baseline of silent apps), so a restart never repeats an alert. The alerts it raises are kept and sent by the outbox (outbox.js).
 *
 * Location alerts are separate (geo.js): they look at each new sign-in event as it arrives, which is a different job.
 */
const crypto = require("crypto"), { createStore } = require("./store");
const core = require("./public/alerts-core.js");

function createAlerts({ dir, log }) {
  const store = createStore({ dir, file: "alerts-state.json", what: "Shared alerts", log, snapshot: () => ({ astate }) }), saved = store.load().astate;
  let astate = { fired: {}, silent: null }, lastRun = null, lastCount = 0;
  if (saved && typeof saved === "object") {
    astate = { fired: saved.fired && typeof saved.fired === "object" ? saved.fired : {}, silent: Array.isArray(saved.silent) ? saved.silent : null };
    log("Shared alerts: " + Object.keys(astate.fired).length + " cooldowns remembered");
  }

  // input: { rules, events, catchingUp, supOf, silentNames, google: {configured, events, approvals}, googleApps, now }
  function evaluate(input) {
    const now = input.now || Date.now(), rules = input.rules || [];
    lastRun = new Date(now).toISOString();
    const ctx = { events: input.events, supOf: input.supOf, catchingUp: !!input.catchingUp, astate, silentNames: input.silentNames, google: input.google, googleApps: input.googleApps,
      onError: (r, err) => log("Alert \"" + r.name + "\" could not be checked: " + (err && err.message)) };
    const notifs = core.runRules(rules, ctx, now), byId = new Map(rules.map(r => [r.id, r])), out = [];
    for (const n of notifs) {
      const r = byId.get(n.ruleId) || {};
      const a = { id: "sa_" + crypto.randomBytes(5).toString("hex"), createdAt: new Date(now).toISOString(), ts: now, ruleId: n.ruleId, ruleName: n.ruleName, type: n.type, severity: n.sev,
        title: n.title, body: n.body, link: n.link, slack: r.slack ? { state: "queued", channel: r.channel || "" } : { state: "off" } };
      out.push(a);
    }
    lastCount = out.length; store.save();                       // the cooldowns and the silent baseline change on every run, so they are saved too
    return out;
  }

  const status = () => ({ lastRun, raisedLastRun: lastCount, cooldowns: Object.keys(astate.fired).length, persistent: store.persistent() });
  return { evaluate, status, flush: store.flush };
}
module.exports = { createAlerts };
