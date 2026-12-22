// The outbox: what is kept, recorded and sent when an alert is raised. The real Slack sender with a made-up network behind it, no servers.   node test/outbox-unit.js
const fs = require("fs"), os = require("os"), path = require("path");
const { createOutbox } = require("../outbox"), { createSlack } = require("../slack"), { createStore } = require("../store");
let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { console.log((cond ? "  PASS  " : "  FAIL  ") + name + (cond ? "" : "  " + extra)); cond ? pass++ : fail++; };
const dirs = [], tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), "outbox-")); dirs.push(d); return d; };
const read = (dir, f = "outbox.json") => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")), put = (dir, f, o) => fs.writeFileSync(path.join(dir, f), JSON.stringify(o));
const HR = 36e5, MIN = 60000, SEC = 1000, OK = { json: { ok: true, ts: "1" } }, no = error => ({ json: { ok: false, error } }), DOWN = { fails: "TypeError" }, LATE_ANSWER = { fails: "AbortError", arrived: true };

// A clock the test moves by hand: six hours of waiting take no time, and nothing depends on how busy this computer is.
function pretendClock(t = Date.parse("2026-12-22T09:00:00Z")) {
  let timers = [], n = 0; const settle = async () => { for (let i = 0; i < 4; i++) await new Promise(r => setImmediate(r)); };
  return { now: () => t, after(ms, fn) { const x = { at: t + ms, n: n++, fn }; timers.push(x); return () => { timers = timers.filter(y => y !== x); }; },
    async run(ms) { const end = t + ms; await settle(); for (;;) { timers.sort((a, b) => a.at - b.at || a.n - b.n); if (!timers.length || timers[0].at > end) break; const x = timers.shift(); t = Math.max(t, x.at); x.fn(); await settle(); } t = end; await settle(); } };
}

// answer(body, n, time) says what Slack does with the n-th call; what reached the channel is in posts, each with its time
function world({ dir = tmp(), env = {}, answer = () => OK, clock = pretendClock() } = {}) {
  const posts = [], calls = [], audit = [], logs = [];
  const fetchFn = async (url, opt) => {
    const body = Object.assign(JSON.parse(opt.body), { at: clock.now() }), n = calls.push(body) - 1, a = await answer(body, n, clock.now());
    if (a.arrived || (a.json && a.json.ok)) posts.push(body);
    if (a.fails) throw Object.assign(new Error("made up"), { name: a.fails });
    return { status: a.status || 200, headers: { get: () => a.retryAfter || null }, json: async () => a.json || {} };
  };
  const slack = createSlack({ env: Object.assign({ SLACK_BOT_TOKEN: "xoxb-secret", SLACK_CHANNEL: "#it", SLACK_API_BASE: "http://slack.test/api", SLACK_LINK_URL: "https://sl.example.com" }, env), log: m => logs.push(m), fetchFn });
  const box = createOutbox({ dir, log: m => logs.push(m), slack, record: r => audit.push(r), clock }); box.start();
  const alert = o => { const t = new Date(clock.now()).toISOString(); return Object.assign({ id: "sa_" + (++seq), createdAt: t, ts: Date.parse(t), ruleId: "r1", ruleName: "Too many errors", type: "spike", severity: "warn", title: "Too many errors", body: "12 errors in the last hour", link: { view: "errors" }, slack: { state: "queued", channel: "" } }, o); };
  const place = o => alert(Object.assign({ id: "ga_" + (++seq), type: "location", ts: new Date(clock.now()).toISOString(), ruleId: "g1", ruleName: "Sign-ins from watched places", title: "Sign-ins from watched places", kindLabel: "Failed sign-ins", person: "ann@example.com", where: { city: "Oslo", region: "", country: "Norway" }, ip: "192.0.2.7", matched: 1, threshold: 1, windowMinutes: 60, link: { view: "alerts" } }, o));
  return { dir, posts, calls, audit, logs, slack, box, clock, alert, place, run: ms => clock.run(ms), state: id => (box.recent().find(a => a.id === id) || { slack: {} }).slack, to: channel => ({ state: "queued", channel }) };
}
let seq = 0;
const soon = async (cond, ms = 3000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise(r => setTimeout(r, 5)); return cond(); };

(async () => {
  console.log("--- one place for every alert ---");
  {
    const w = world(), old = w.alert({ slack: { state: "off" } }); w.box.raise([old]); await w.run(HR); const a = w.place({ slack: { state: "off" } }); w.box.raise([a]);
    ok("both kinds of alert are in one list, newest first", w.box.recent().map(x => x.id).join() === a.id + "," + old.id);
    ok("... and it can give only what is new since a time", w.box.recent(new Date(w.clock.now() - MIN).toISOString()).map(x => x.id).join() === a.id);
    ok("an alert that does not go to Slack is not sent there", w.calls.length === 0 && w.state(a.id).state === "off");
    ok("each alert is written in the audit log once, in words: who, from where", w.audit.length === 2 && w.audit[1].action === "alert.geo" && w.audit[1].target === "Sign-ins from watched places" && w.audit[1].detail === "Failed sign-ins for ann@example.com from Oslo, Norway");
    ok("... or what happened", w.audit[0].action === "alert.fired" && w.audit[0].detail === "Too many errors: 12 errors in the last hour" && w.audit.every(r => r.cat === "alerts"));
    w.box.raise([w.place({ matched: 4, threshold: 3, windowMinutes: 30, person: "", where: { city: "", region: "", country: "" }, slack: { state: "off" } })]);
    ok("... with the count when the rule needs several, and 'unknown' for what is not known", w.audit[2].detail === "Failed sign-ins for unknown from unknown location (4 in 30 min)");
  }

  console.log("--- what happens to the message ---");
  {
    const w = world(), a = w.place(); w.box.raise([a]); await w.run(SEC);
    ok("posted: the alert says so, and it went to the default channel", w.state(a.id).state === "sent" && w.posts.length === 1 && w.posts[0].channel === "#it");
    const v = world({ answer: () => no("channel_not_found") }), b = v.alert({ slack: v.to("#gone") }); v.box.raise([b]); await v.run(HR);
    ok("refused: it is not tried again, and the alert says why, in Slack's word and in plain words", v.calls.filter(c => c.channel === "#gone").length === 1 && v.state(b.id).state === "failed" && v.state(b.id).error === "channel_not_found" && /channel was not found/i.test(v.state(b.id).hint));
    ok("... and the audit log has it", v.audit.some(r => r.action === "alert.slack.failed" && r.ok === false && r.target === "Too many errors" && /channel_not_found/.test(r.detail)));
    const n = world({ env: { SLACK_BOT_TOKEN: "" } }), c = n.alert(); n.box.raise([c]);
    ok("Slack is not set up: the alert says that, and nothing is sent", n.state(c.id).state === "not_configured" && n.calls.length === 0);
  }

  console.log("--- it survives a restart ---");
  {
    const w = world(), a = w.alert(), b = w.place({ slack: { state: "off" } }); w.box.raise([a, b]); await w.run(SEC);
    const w2 = world({ dir: w.dir, clock: w.clock }); await w2.run(MIN);
    ok("the alerts and what happened to their messages are still there", w2.box.recent().length === 2 && w2.state(a.id).state === "sent" && w2.state(b.id).state === "off");
    ok("... and a message that was posted is not posted again", w2.calls.length === 0);
    ok("the file is private (readable only by its owner)", (fs.statSync(path.join(w.dir, "outbox.json")).mode & 0o077) === 0);
    ok("its status says how many alerts it holds", w2.box.status().alerts === 2 && w2.box.status().persistent === true);
  }

  console.log("--- the first start after the update ---");
  {
    const dir = tmp(), clock = pretendClock(), make = world({ clock }), g = make.place({ slack: { state: "sent" } }); await clock.run(5 * MIN); const s = make.alert({ slack: { state: "off" } }); await clock.run(5 * MIN);
    put(dir, "geo-alerts.json", { alerts: [g], fired: { "cool|g1|ann": 1 } }); put(dir, "alerts-state.json", { alerts: [s], astate: { fired: { "r1|": 1 }, silent: ["Old app"] } });
    const w = world({ dir });
    ok("the alerts from the two older files are taken over, in order", w.box.recent().map(x => x.id).join() === s.id + "," + g.id);
    ok("... and saved at once, so nothing depends on the older files any more", read(dir).alerts.length === 2);
    ok("... without touching what those files remember about cooldowns", read(dir, "geo-alerts.json").fired["cool|g1|ann"] === 1 && read(dir, "alerts-state.json").astate.silent[0] === "Old app");
    const later = make.place({ slack: { state: "off" } }); put(dir, "geo-alerts.json", { alerts: [later, g], fired: {} });
    ok("going back to the older version for a while, then forward again, loses nothing and doubles nothing", world({ dir, clock }).box.recent().map(x => x.id).join() === later.id + "," + s.id + "," + g.id);
    const bad = tmp(); fs.writeFileSync(path.join(bad, "outbox.json"), "{ not json"); const b = world({ dir: bad });
    ok("a file that cannot be read does not stop Sightline: it starts empty and says so", b.box.recent().length === 0 && b.logs.some(l => /could not be read/.test(l)));
  }

  console.log("--- Slack is away ---");
  {
    let back = Infinity; const w = world({ answer: (b, n, t) => t < back ? DOWN : OK }), a = w.alert(); w.box.raise([a]); back = w.clock.now() + 2 * HR; await w.run(MIN);
    ok("Slack cannot be reached: the alert waits, and says why", w.state(a.id).state === "queued" && w.state(a.id).error === "network_error" && /could not be reached/.test(w.state(a.id).hint));
    await w.run(2 * HR + 5 * MIN); ok("two hours later Slack is back: it is posted, once", w.state(a.id).state === "sent" && w.posts.length === 1 && !w.state(a.id).error);
    ok("... within five minutes, without having asked all the time", w.posts[0].at - back <= 5 * MIN && w.calls.length < 40, w.calls.length + " calls");
    ok("... and the message says it is late, and from when it is", /Sent late/.test(JSON.stringify(w.posts[0].blocks)) && JSON.stringify(w.posts[0].blocks).includes("<!date^" + Date.parse(a.createdAt) / 1000) && /^Late: /.test(w.posts[0].text));
    const p = w.place(); w.box.raise([p]); await w.run(MIN); ok("a message that is on time does not", w.posts.length === 2 && !/late/i.test(JSON.stringify(w.posts[1])));
    ok("the log hears about it once, and once more when it works again", w.logs.filter(l => /trying again/i.test(l)).length === 1 && w.logs.filter(l => /works again/.test(l)).length === 1);
    for (const [what, first] of [["is broken for a moment (503)", { status: 503 }], ["says 'internal_error'", no("internal_error")], ["asks to slow down", { status: 429, retryAfter: "30" }]]) {
      const v = world({ answer: (b, n) => n ? OK : first }), c = v.alert(); v.box.raise([c]); await v.run(MIN);
      ok("Slack " + what + ": tried again and posted once", v.state(c.id).state === "sent" && v.posts.length === 1 && v.calls.length === 2 && !/_|\d/.test(v.slack.info().lastErrorHint) && (first.status !== 429 || v.posts[0].at - v.calls[0].at >= 30 * SEC));
    }
    const g = world({ answer: () => DOWN }), d = g.alert(); g.box.raise([d]); await g.run(6 * HR - MIN); const still = g.state(d.id).state; await g.run(2 * MIN);
    ok("after six hours it stops trying, and says so", still === "queued" && g.state(d.id).state === "failed" && g.state(d.id).error === "network_error" && /stopped trying after 6 hours/.test(g.state(d.id).hint));
    let arrives; const m = world({ answer: (b, n, t) => t < edge ? DOWN : new Promise(r => { arrives = r; }) }), edge = m.clock.now() + 6 * HR - 6 * MIN, f = m.alert(); m.box.raise([f]); await m.run(6 * HR + MIN); const mid = m.state(f.id).state; arrives(OK); await m.run(SEC);
    ok("a message that is on its way at that very moment is not given up", mid === "queued" && m.state(f.id).state === "sent" && !m.audit.some(r => r.action === "alert.slack.failed"));
    const n = g.calls.length; await g.run(3 * HR); ok("... for good", g.calls.length === n && g.audit.some(r => r.action === "alert.slack.failed"));
  }

  console.log("--- Slack does not say whether it got the message ---");
  {
    const w = world({ answer: (b, n) => n ? OK : { fails: "AbortError" } }), a = w.alert(); w.box.raise([a]); await w.run(30 * SEC);
    ok("no answer in time: it waits, and says so", w.state(a.id).state === "queued" && w.state(a.id).error === "timeout");
    await w.run(5 * MIN); ok("... then tries again, because a message twice is better than never", w.state(a.id).state === "sent" && w.posts.length === 1);
    const v = world({ answer: () => LATE_ANSWER }), b = v.alert(); v.box.raise([b]); await v.run(7 * HR);
    ok("if every answer stays out for six hours, there are only a handful of doubles", v.posts.length <= 6 && v.posts.length > 1, v.posts.length + " posts");
    const o = world({ answer: b => b.text.includes("First") ? LATE_ANSWER : OK }); o.box.raise([o.alert({ title: "First" })]); await o.run(SEC); const c = o.alert({ title: "Second" }); o.box.raise([c]); await o.run(10 * SEC);
    ok("... and the next message does not wait for it", o.state(c.id).state === "sent");
  }

  console.log("--- one slow channel ---");
  {
    let let_go; const held = new Promise(r => { let_go = r; }), w = world({ answer: b => b.channel === "#slow" ? held : OK }), a = w.alert({ slack: w.to("#slow") }), b = w.alert({ slack: w.to("#security") });
    w.box.raise([a]); await w.run(SEC); w.box.raise([b]); await w.run(SEC);
    ok("while one channel is waiting for its answer, another channel gets its message", w.state(b.id).state === "sent" && w.state(a.id).state === "queued"); let_go(OK); await w.run(SEC); ok("... and the slow one follows", w.state(a.id).state === "sent");
    const v = world({ answer: (b, n) => b.channel === "#busy" && n < 1 ? { status: 429, retryAfter: "50" } : OK }), c = v.alert({ slack: v.to("#busy") }), d = v.alert({ slack: v.to("#security") }); v.box.raise([c, d]); await v.run(5 * SEC);
    ok("a channel that must slow down does not slow down the others", v.state(d.id).state === "sent" && v.state(c.id).state === "queued");
    const e = world(); e.box.raise([1, 2, 3].map(i => e.alert({ title: "T" + i }))); await e.run(10 * SEC);
    ok("in one channel they go one at a time, in the order they were raised, a second apart (Slack's own limit)", e.posts.map(p => p.text.match(/T\d/)[0]).join() === "T1,T2,T3" && e.posts[1].at - e.posts[0].at >= SEC && e.posts[2].at - e.posts[1].at >= SEC);
  }

  console.log("--- a restart with messages waiting ---");
  {
    const w = world({ answer: () => DOWN }), a = w.alert(), b = w.place({ slack: w.to("#security") }); w.box.raise([a, b]); await w.run(20 * MIN);
    const w2 = world({ dir: w.dir, clock: w.clock }); await w2.run(MIN);
    ok("the messages that were waiting are posted after the restart, each in its channel", w2.state(a.id).state === "sent" && w2.state(b.id).state === "sent" && w2.posts.map(p => p.channel).sort().join() === "#it,#security");
    ok("... and say they are late", w2.posts.every(p => /Sent late/.test(JSON.stringify(p.blocks))));
    const dir = tmp(), clock = pretendClock(), old = world({ clock }).alert(); await clock.run(9 * HR); put(dir, "outbox.json", { alerts: [old] });
    const w3 = world({ dir, clock }); await w3.run(HR); ok("one that waited longer than six hours is not posted any more, and says so", w3.calls.length === 0 && w3.state(old.id).state === "failed" && /after 6 hours/.test(w3.state(old.id).hint));
    let answer; const w4 = world({ answer: () => new Promise(r => { answer = r; }) }), c = w4.alert(), d = w4.alert(); w4.box.raise([c, d]); await w4.run(SEC);
    let closed = false; const bye = w4.box.close(5000).then(() => { closed = true; }); await w4.run(SEC); const early = closed; answer(OK); await w4.run(MIN); await bye;
    ok("stopping waits a moment for the answer to a message that is on its way, so it is not posted again", !early && closed && read(w4.dir).alerts.find(x => x.id === c.id).slack.state === "sent");
    ok("... starts no new one, and keeps the rest for after the restart", w4.calls.length === 1 && read(w4.dir).alerts.find(x => x.id === d.id).slack.state === "queued");
    const w5 = world({ answer: () => new Promise(() => {}) }); w5.box.raise([w5.alert()]); await w5.run(SEC); let gone = false; w5.box.close(5000).then(() => { gone = true; }); await w5.run(4 * SEC); const no5 = gone; await w5.run(2 * SEC);
    ok("... but not for ever: after five seconds it goes anyway", !no5 && gone);
    const w6 = world({ dir: w5.dir, env: { SLACK_BOT_TOKEN: "" } }); ok("if Slack is no longer set up after the restart, the alert says that", w6.box.recent()[0].slack.state === "not_configured");
  }

  console.log("--- a flood ---");
  {
    const w = world({ env: { SLACK_MAX_PER_MINUTE: "3", SLACK_SUMMARY_SECONDS: "30" } }), list = Array.from({ length: 7 }, (_, i) => w.alert({ title: "Alert " + i })); w.box.raise(list); await w.run(20 * SEC);
    ok("more than the limit in a minute: the first ones are posted one by one", w.posts.length === 3 && list.slice(0, 3).every(a => w.state(a.id).state === "sent"));
    ok("... the rest wait to be named in one message", list.slice(3).every(a => w.state(a.id).state === "queued"));
    await w.run(MIN); ok("... which is posted a moment later, and only then do they say so", w.posts.length === 4 && /4 more alerts/.test(w.posts[3].text) && list.slice(3).every(a => w.state(a.id).state === "summarized"));
    await w.run(2 * MIN); const x = w.alert(); w.box.raise([x]); await w.run(5 * SEC); ok("once it is quiet again, alerts are posted one by one again", w.state(x.id).state === "sent" && w.posts.length === 5);
    let bad = true; const v = world({ env: { SLACK_MAX_PER_MINUTE: "1", SLACK_SUMMARY_SECONDS: "5" }, answer: b => /more alerts/.test(b.text) && bad ? DOWN : OK }), l2 = [1, 2, 3].map(() => v.alert()); v.box.raise(l2); await v.run(MIN);
    ok("if that one message cannot be delivered, its alerts do not claim it was", v.state(l2[2].id).state === "queued" && v.state(l2[2].id).error === "network_error");
    bad = false; await v.run(10 * MIN); ok("... and it is tried again like any other", v.state(l2[2].id).state === "summarized" && v.posts.length === 2);
    const o = world({ env: { SLACK_MAX_PER_MINUTE: "1", SLACK_SUMMARY_SECONDS: "5" } }), l3 = [o.alert(), o.alert({ title: "Only one left" })]; o.box.raise(l3); await o.run(MIN);
    ok("if only one is left over, it is simply posted as itself", o.posts.length === 2 && /Only one left/.test(o.posts[1].text) && o.state(l3[1].id).state === "sent");
    const s = w.box.status(); ok("the status counts what is waiting and what was summed up", s.waiting === 0 && s.summarized === 4 && s.failed === 0);
  }

  console.log("--- serious alerts first ---");
  {
    const env = { SLACK_MAX_PER_MINUTE: "3", SLACK_SUMMARY_SECONDS: "30" }, low = (w, n, o) => Array.from({ length: n }, (_, i) => w.alert(Object.assign({ severity: "info", title: "Low " + i, ruleName: "Low rule" }, o)));
    const w = world({ env }), high = w.alert({ severity: "bad", title: "HIGH", ruleName: "Break-in", slack: w.to("#security") }); w.box.raise(low(w, 6, { slack: w.to("#noise") })); await w.run(10 * SEC); high.createdAt = new Date(w.clock.now()).toISOString(); w.box.raise([high]); await w.run(SEC);
    ok("a High alert is posted at once, although the limit for this minute is used up", w.state(high.id).state === "sent" && w.posts.some(p => p.channel === "#security" && /HIGH/.test(p.text)));
    const v = world({ env }), h2 = v.alert({ severity: "bad", title: "HIGH" }); v.box.raise([...low(v, 3), h2]); await v.run(10 * SEC);
    ok("in one channel it goes before the others that wait", v.posts.map(p => p.text.match(/HIGH|Low \d/)[0]).join() === "HIGH,Low 0,Low 1,Low 2");
    const x = world({ env }), many = Array.from({ length: 5 }, (_, i) => x.alert({ severity: "bad", title: "HIGH " + i, ruleName: "Break-in" })); x.box.raise(many); await x.run(20 * SEC); const l = x.alert({ title: "Low one", severity: "info" }); x.box.raise([l]); await x.run(5 * SEC);
    ok("High alerts have a limit of their own, so a flood of them stays readable too", x.posts.filter(p => /HIGH/.test(p.text)).length === 3 && many.slice(3).every(a => x.state(a.id).state === "queued"));
    ok("... and does not use up the limit of the others", x.state(l.id).state === "sent");
  }

  console.log("--- the message about several alerts ---");
  {
    const env = { SLACK_MAX_PER_MINUTE: "1", SLACK_SUMMARY_SECONDS: "10" }, w = world({ env }), mk = (name, severity, channel) => w.alert({ ruleName: name, title: name, severity, slack: w.to(channel) });
    w.box.raise([mk("Too many errors", "warn", "#a"), mk("Too many errors", "warn", "#a"), mk("A new <Google> app", "info", "#a"), mk("Too many errors", "warn", "#a"), mk("Payroll went silent", "warn", "#b"), mk("Payroll went silent", "warn", "#b")]); await w.run(MIN);
    const several = w.posts.filter(p => /more alerts/.test(p.text)), a = several.find(p => p.channel === "#a"), b = several.find(p => p.channel === "#b"), t = a && a.blocks[0].text.text;
    ok("it goes to the channel its alerts belong to, one for each", several.length === 2 && !!a && !!b && !w.posts.some(p => p.channel === "#it"), several.map(p => p.channel).join());
    ok("it names the alerts, and how often each", !!t && /3 more alerts/.test(t) && /Too many errors \(2\)/.test(t) && /Payroll went silent \(2\)/.test(b.blocks[0].text.text), t);
    ok("... with names from outside made harmless", !!t && t.includes("A new &lt;Google&gt; app") && !t.includes("<Google>"));
    ok("... and never calls them location alerts when they are not", !/location/i.test(JSON.stringify(several)));
    const v = world({ env }), n = (name, severity) => v.alert({ ruleName: name, title: name, severity }); v.box.raise([n("H0", "bad"), n("L0", "info"), n("Quiet thing", "info"), n("Serious thing", "bad"), ...Array.from({ length: 14 }, (_, i) => n("Thing " + i, "info"))]); await v.run(MIN);
    const big = v.posts.find(p => /more alerts/.test(p.text)).blocks[0].text.text;
    ok("serious ones come first and are marked", big.indexOf("Serious thing") > 0 && big.indexOf("Serious thing") < big.indexOf("Quiet thing") && /Serious thing.*High/.test(big));
    ok("a long list is cut short, and says how many kinds are not shown", big.split("\u2022").length - 1 === 10 && /and 6 other/.test(big), big);
    ok("the short text (the notification) names the most serious one", /Serious thing/.test(v.posts.find(p => /more alerts/.test(p.text)).text));
  }

  console.log("--- a channel that does not work ---");
  {
    const broken = (error, b) => /^#security$/i.test(b.channel) ? no(error) : OK, notices = w => w.posts.filter(p => p.channel === "#it" && /could not be posted/.test(p.text));
    const w = world({ answer: b => broken("channel_not_found", b) }), a = w.place({ severity: "bad", ruleName: "Break-in", slack: w.to("#security") }); w.box.raise([a]); await w.run(10 * SEC); const all = JSON.stringify(notices(w));
    ok("the default channel is told that an alert could not be posted, where, and why", notices(w).length === 1 && /An alert could not be posted in #security/.test(notices(w)[0].text) && /was not found/.test(all) && /Open Sightline/.test(all));
    ok("... without names or details, because more people may read that channel", !/ann@|Oslo|Norway|192\.0\.2|Break-in|Failed sign-ins/.test(all));
    ok("... and the alert itself still says it was not posted", w.state(a.id).state === "failed" && w.state(a.id).error === "channel_not_found");
    w.box.raise([1, 2, 3].map(() => w.alert({ slack: w.to("#Security") }))); await w.run(10 * MIN); ok("more alerts for that channel do not each make a notice", notices(w).length === 1);
    await w.run(HR); const n = notices(w); ok("... they are counted in the next one, an hour later", n.length === 2 && /3 more alerts could not be posted in #security/i.test(n[1].text) && n[1].at - n[0].at >= HR, n.map(p => p.text).join(" | "));
    await w.run(5 * HR); ok("... and then it is quiet, until another alert fails", notices(w).length === 2);
    for (const e of ["not_in_channel", "is_archived"]) { const v = world({ answer: b => broken(e, b) }); v.box.raise([v.alert({ slack: v.to("#security") })]); await v.run(10 * SEC); ok("the same for '" + e + "'", notices(v).length === 1); }
    const d = world({ answer: () => no("channel_not_found") }); d.box.raise([d.alert(), d.alert({ slack: d.to("it") })]); await d.run(2 * HR); ok("when the default channel itself does not work, nothing goes round in circles", d.calls.length === 2);
    const t = world({ answer: b => broken("invalid_auth", b) }); t.box.raise([t.alert({ slack: t.to("#security") })]); await t.run(HR); ok("a refusal that is not about the channel makes no notice about the channel", notices(t).length === 0);
    let away = true; const x = world({ answer: b => b.channel === "#security" ? no("is_archived") : away ? DOWN : OK }); x.box.raise([x.alert({ slack: x.to("#security") })]); await x.run(MIN); await x.box.close(1);
    const x2 = world({ dir: x.dir, clock: x.clock }); await x2.run(MIN); ok("a notice that could not be sent yet is kept too, also through a restart", notices(x2).length === 1 && x.posts.length === 0);
    await x2.box.close(1); const y = world({ dir: x.dir, clock: x.clock }); await y.run(2 * HR); ok("... and is not repeated after the next one", y.calls.length === 0);
  }

  console.log("--- room for every kind ---");
  {
    const off = { slack: { state: "off" } }, w = world(), high = w.alert({ severity: "bad", ...off }); w.box.raise([high]); await w.run(MIN); w.box.raise(Array.from({ length: 700 }, () => w.place(off)));
    ok("hundreds of location alerts do not push another alert off the list", w.box.recent().some(a => a.id === high.id) && w.box.recent().filter(a => a.type === "location").length === 200);
    ok("... nor out of the saved list, which keeps 500 of each kind", w.box.status().alerts === 501 && read(w.dir).alerts.length === 501);
    const v = world({ answer: () => DOWN }), waiting = v.place({ severity: "bad" }); v.box.raise([waiting]); await v.run(MIN); v.box.raise(Array.from({ length: 600 }, () => v.place(off)));
    ok("an alert whose message still waits is never dropped", read(v.dir).alerts.some(a => a.id === waiting.id && a.slack.state === "queued"));
  }

  console.log("--- the disk refuses for a moment ---");
  {
    const dir = tmp(), logs = [], tmpFile = path.join(dir, "x.json." + process.pid + ".tmp"); let n = 1;
    const s = createStore({ dir, file: "x.json", what: "Things", log: m => logs.push(m), snapshot: () => ({ n }), retryMs: 30 });
    s.saveNow(); ok("a change is on disk", read(dir, "x.json").n === 1 && s.persistent());
    fs.mkdirSync(tmpFile); n = 2; s.saveNow();                       // a folder where the file should go: writing fails
    ok("when saving fails it says so, and the last good file stays as it was", !s.persistent() && read(dir, "x.json").n === 1 && logs.length === 1 && /could not save/.test(logs[0]));
    await new Promise(r => setTimeout(r, 120)); ok("... it keeps trying, without filling the log", !s.persistent() && logs.length === 1);
    fs.rmdirSync(tmpFile); await soon(() => s.persistent(), 1000);
    ok("once the disk works again everything is saved, by itself, and the log says so", read(dir, "x.json").n === 2 && s.persistent() && logs.length === 2 && /saving works again/.test(logs[1]));
    n = 3; s.saveNow(); ok("... and later changes are saved as before", read(dir, "x.json").n === 3);
  }

  console.log("--- nobody else keeps a copy ---");
  {
    const src = f => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
    ok("only store.js writes these files", ["geo.js", "alerts.js", "outbox.js"].every(f => !/writeFileSync|renameSync/.test(src(f))));
    ok("geo.js and alerts.js decide when an alert fires, and nothing about Slack messages or the list", ["geo.js", "alerts.js"].every(f => !/setSlack|\brecent\b.*=>|alerts\.unshift/.test(src(f))));
    ok("server.js hands alerts to the outbox and never to Slack itself, except the test message", !/slack\.(post|enqueue|message|bundle)\b|setSlack/.test(src("server.js")));
  }

  dirs.forEach(d => fs.rmSync(d, { recursive: true, force: true }));
  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
