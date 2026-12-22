"use strict";
/*
 * The outbox: every alert that is raised goes in here, whoever raised it (geo.js for places, alerts.js for the shared rules). It keeps the alert,
 * writes it in the audit log, sends it to Slack if that alert goes there, and remembers what happened to the message. Those two decide WHEN an alert
 * fires; everything after that is here, once.
 *
 * What a message can be (alert.slack.state): off (this alert does not go to Slack), queued (waiting; error and hint say why, once a try went wrong),
 * sent, summarized (named in a message about several), failed (with the reason), not_configured (Slack is not set up).
 *
 * Everything that waits is in the saved list itself, not in a queue beside it, so a restart forgets nothing. A message that may or may not have arrived
 * is sent again: twice is better than never. High alerts go before the others and have a limit per minute of their own, so noise never hides one.
 *
 * When a channel does not work (renamed, archived), the default channel is told so, at most once an hour, without names or details.
 */
const { createStore } = require("./store"), { keepEach } = require("./public/alerts-core.js");
const SEC = 1000, MIN = 60 * SEC, HR = 60 * MIN;
const KEEP = 500, FEED = 200;                            // of each kind of alert: how many are kept, and how many the page gets
const GAP = 1100;                                        // between two messages in one channel: Slack takes about one a second
const DOWN = [5 * SEC, 15 * SEC, MIN, 5 * MIN];          // Slack is away: how long until the next try, after the first, second... failure
const UNSURE = [MIN, 10 * MIN, HR, 2 * HR];              // no answer in time: each try may be a double, so these are far apart
const GIVE_UP = 6 * HR, LATE = 10 * MIN, TELL_AGAIN = HR;
const nth = (list, n) => list[Math.min(n, list.length) - 1];
const byNewest = (a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt);

// what the audit log says about an alert
function inWords(a) {
  if (a.type !== "location") return (a.title + ": " + a.body).slice(0, 300);
  const w = a.where || {}, place = [w.city, w.region, w.country].filter(Boolean).join(", ");
  return a.kindLabel + " for " + (a.person || "unknown") + " from " + (place || "unknown location") + (a.threshold > 1 ? " (" + a.matched + " in " + a.windowMinutes + " min)" : "");
}

const realClock = { now: () => Date.now(), after(ms, fn) { const t = setTimeout(fn, ms); if (t.unref) t.unref(); return () => clearTimeout(t); } };
const isHigh = a => a.severity === "bad";
const born = a => Date.parse(a.createdAt) || 0;
const laneOf = channel => String(channel || "").replace(/^#/, "").toLowerCase();

// slack: see slack.js. clock: so tests need not wait. record(row): the audit log, already signed as Sightline itself.
function createOutbox({ dir, log, slack, record, clock = realClock }) {
  let alerts = [], lastFailRecorded = -Infinity;
  const store = createStore({ dir, file: "outbox.json", what: "Alerts", log, snapshot: () => ({ alerts }) });
  {
    // Until December 2026 each engine kept its own list, in its own file. Whatever is still in there comes along; the engines drop it at their next save.
    // Looked at on every start, so going back to an older version for a while loses nothing.
    const list = o => (Array.isArray(o.alerts) ? o.alerts : []).filter(a => a && a.id && a.slack), older = f => list(createStore({ dir, file: f, what: "Older alerts", log }).load());
    alerts = list(store.load()); const have = new Set(alerts.map(a => a.id)), more = older("geo-alerts.json").concat(older("alerts-state.json")).filter(a => !have.has(a.id));
    if (more.length) { alerts = alerts.concat(more).sort(byNewest); store.saveNow(); }
    if (alerts.length) log("Alerts loaded: " + alerts.length + (more.length ? " (" + more.length + " from the older files)" : ""));
  }

  function raise(list) {
    for (const a of list) { if (a.slack.state === "queued" && !slack.configured) a.slack = { ...a.slack, state: "not_configured" }; alerts.unshift(a); }
    alerts = keepEach(alerts, KEEP, a => a.slack.state === "queued" || a.slack.tell);
    if (list.length) store.saveNow();                    // before the engine saves that it fired: after a crash an alert may come twice, never not at all
    for (const a of list) record({ cat: "alerts", action: a.type === "location" ? "alert.geo" : "alert.fired", target: a.ruleName, detail: inWords(a) });
    pump();
  }

  /* ---- sending. Every channel has its own lane: one message at a time, and a lane that must wait holds up nobody else. */
  const home = laneOf(slack.channel);                   // the default channel
  const lanes = new Map(), told = new Map(), flying = new Set(), air = new Set(), counts = { failed: 0, summarized: 0 };
  let posted = [], cancelWake = null, closing = false;
  const lane = key => { let l = lanes.get(key); if (!l) lanes.set(key, l = { key, busy: false, readyAt: 0, down: 0 }); return l; };
  const isWaiting = a => a.slack.state === "queued" && !flying.has(a);

  // look at what waits, start what can go now, and wake up again when the next one can
  function pump() {
    if (cancelWake) { cancelWake(); cancelWake = null; } if (closing || !slack.configured) return;
    const t = clock.now(), byLane = new Map(); let wake = Infinity; const at = ms => { wake = Math.min(wake, ms); };
    const old = alerts.filter(a => isWaiting(a) && t - born(a) >= GIVE_UP);
    if (old.length) { for (const a of old) failed(a, a.slack.error || "too_late", ((a.slack.hint || "") + " Sightline stopped trying after 6 hours.").trim()); store.saveNow(); }
    for (let i = alerts.length - 1; i >= 0; i--) {       // oldest first
      const a = alerts[i]; if (!isWaiting(a)) continue; at(born(a) + GIVE_UP);
      const key = laneOf(a.slack.channel || slack.channel); if (!byLane.has(key)) byLane.set(key, []); byLane.get(key).push(a);
    }
    const owed = new Map();                              // alerts whose own channel did not work and that the default channel has not heard of, by channel
    for (const a of alerts) {
      if (!a.slack.tell) continue; const key = laneOf(a.slack.channel), from = told.get(key) || 0;
      if (from > t) at(from); else if (owed.has(key)) owed.get(key).push(a); else owed.set(key, [a]);
    }
    if (owed.size && !byLane.has(home)) byLane.set(home, []);
    for (const [key, list] of byLane) {
      const l = lane(key); if (l.busy) continue;         // it looks again when its answer is in
      if (l.readyAt > t) { at(l.readyAt); continue; }
      const job = choose(list, t, key === home ? [...owed.values()][0] : null); if (job) send(l, job, t); else for (const a of list) at(a.slack.bundle || a.slack.nextAt || t);
    }
    if (wake < Infinity) cancelWake = clock.after(Math.max(0, wake - t), pump);
  }

  // the next message of a lane: one alert, several that go in one message together, or the notice about another channel (owed)
  function choose(list, t, owed) {
    posted = posted.filter(x => t - x.t < MIN);
    const room = high => posted.filter(x => x.high === high).length < slack.limits.perMinute;          // what is on its way counts too
    const one = high => {
      for (const a of list) {
        if (isHigh(a) !== high || a.slack.bundle || (a.slack.nextAt || 0) > t) continue;
        if (room(high)) return { what: "alert", batch: [a] };
        const open = list.find(x => x.slack.bundle && !x.slack.unsure);                   // too many this minute: from here on they go in one message, a little later
        a.slack = { ...a.slack, bundle: open ? open.slack.bundle : t + slack.limits.summaryMs }; store.save();
      }
      return null;
    };
    const job = one(true) || (owed ? { what: "notice", batch: owed } : one(false)); if (job) return job;
    const due = list.filter(a => a.slack.bundle && a.slack.bundle <= t); return due.length ? { what: due.length > 1 ? "several" : "alert", batch: due } : null;
  }

  function write(what, batch, late) {
    const a = batch[0]; if (what === "notice") return slack.notice(a.slack.channel, batch.length, told.has(laneOf(a.slack.channel)), a.slack.error);      // no channel: the default one
    return { channel: a.slack.channel, ...(what === "alert" ? slack.message(a, late) : slack.bundle(batch, late)) };
  }
  function send(l, { what, batch }, t) {
    const place = { t, high: isHigh(batch[0]) }, late = t - Math.min(...batch.map(born)) > LATE;
    l.busy = true; if (what === "alert") posted.push(place); for (const a of batch) flying.add(a);
    const p = Promise.resolve().then(() => slack.post(write(what, batch, late))).catch(e => ({ ok: false, why: "refused", error: "message_error: " + e.message })).then(r => {
      l.busy = false; for (const a of batch) flying.delete(a);
      if (r.ok || r.why === "unsure") place.t = clock.now(); else posted = posted.filter(x => x !== place);          // only what may have reached the channel counts
      answered(l, what, batch, r, clock.now()); store.saveNow(); pump();
    });
    air.add(p); p.then(() => air.delete(p));
  }

  function answered(l, what, batch, r, t) {
    l.readyAt = t + (r.why === "busy" ? r.retryAfter * SEC : GAP);
    if (r.why === "down") { if (!l.down++) log("Slack: a message could not be delivered (" + r.error + "); trying again until it can."); l.readyAt = t + nth(DOWN, l.down); }
    else if (r.ok && l.down) { l.down = 0; log("Slack: posting works again."); }
    const again = r.why === "busy" || r.why === "down" || r.why === "unsure";
    if (what === "notice") {
      if (again && r.why !== "unsure") return;           // still owed: the lane tries again
      told.set(laneOf(batch[0].slack.channel), t + (again ? nth(UNSURE, 2) : TELL_AGAIN)); if (!again) for (const a of batch) { const { tell, ...rest } = a.slack; a.slack = rest; }
      return;
    }
    if (r.ok && what === "several") counts.summarized += batch.length;
    for (const a of batch) {
      if (r.ok) a.slack = { state: what === "alert" ? "sent" : "summarized", channel: a.slack.channel, at: new Date(t).toISOString() };
      else if (!again) { failed(a, r.error, slack.hint(r.error)); if (r.why === "channel" && l.key !== home) a.slack.tell = true; }
      else {
        a.slack = { ...a.slack, error: r.error, hint: slack.hint(r.error) };
        if (r.why === "unsure") { a.slack.unsure = (a.slack.unsure || 0) + 1; a.slack[a.slack.bundle ? "bundle" : "nextAt"] = t + nth(UNSURE, a.slack.unsure); }
      }
    }
  }

  function failed(a, error, hint) {
    a.slack = { state: "failed", channel: a.slack.channel, error, hint }; counts.failed++; log("Slack: a message was not delivered (" + error + ")");
    if (clock.now() - lastFailRecorded > MIN) { lastFailRecorded = clock.now(); record({ cat: "alerts", action: "alert.slack.failed", ok: false, target: a.ruleName, detail: "The message was not posted to Slack: " + error }); }
  }

  // messages that were still waiting when Sightline stopped go out now
  function start() {
    if (!slack.configured) { const left = alerts.filter(isWaiting); for (const a of left) a.slack = { ...a.slack, state: "not_configured" }; if (left.length) store.saveNow(); }
    pump();
  }
  // before Sightline stops: nothing new goes out, and the answers to what is on its way are waited for a moment, so those are not posted again after the restart
  async function close(ms) {
    closing = true; if (cancelWake) cancelWake(); store.flush();
    if (air.size) await Promise.race([Promise.all([...air]), new Promise(done => clock.after(ms, done))]);
    store.flush();
  }

  const recent = since => { const t = since ? Date.parse(since) : 0; return keepEach(alerts.filter(a => !t || Date.parse(a.createdAt) > t), FEED); };
  const status = () => ({ alerts: alerts.length, waiting: alerts.filter(a => a.slack.state === "queued").length, ...counts, persistent: store.persistent() });
  return { raise, recent, status, start, close };
}
module.exports = { createOutbox, inWords };
