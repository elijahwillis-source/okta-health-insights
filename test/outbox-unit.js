// The outbox: what is kept, recorded and sent when an alert is raised. The real Slack sender with a made-up network behind it, no servers.   node test/outbox-unit.js
const fs = require("fs"), os = require("os"), path = require("path");
const { createOutbox } = require("../outbox"), { createSlack } = require("../slack"), { createStore } = require("../store");
let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { console.log((cond ? "  PASS  " : "  FAIL  ") + name + (cond ? "" : "  " + extra)); cond ? pass++ : fail++; };
const dirs = [], tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), "outbox-")); dirs.push(d); return d; };
const read = (dir, f = "outbox.json") => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")), put = (dir, f, o) => fs.writeFileSync(path.join(dir, f), JSON.stringify(o));
const HR = 36e5, MIN = 60000, OK = { json: { ok: true, ts: "1" } }, no = error => ({ json: { ok: false, error } });

// answer(body, n) says what Slack does with the n-th call; what it accepted is in posts
function world({ dir = tmp(), env = {}, answer = () => OK } = {}) {
  const posts = [], calls = [], audit = [], logs = [];
  const fetchFn = async (url, opt) => { const body = JSON.parse(opt.body), a = answer(body, calls.length); calls.push(body); if (a.json && a.json.ok) posts.push(body); return { status: a.status || 200, headers: { get: () => a.retryAfter || null }, json: async () => a.json || {} }; };
  const slack = createSlack({ env: Object.assign({ SLACK_BOT_TOKEN: "xoxb-secret", SLACK_CHANNEL: "#it", SLACK_API_BASE: "http://slack.test/api", SLACK_LINK_URL: "https://sl.example.com" }, env), log: m => logs.push(m), fetchFn });
  const box = createOutbox({ dir, log: m => logs.push(m), slack, record: r => audit.push(r) });
  return { dir, posts, calls, audit, logs, slack, box, state: id => (box.recent().find(a => a.id === id) || { slack: {} }).slack };
}
let seq = 0;
const alert = o => { const t = new Date((o && o.now) || Date.now()).toISOString(); return Object.assign({ id: "sa_" + (++seq), createdAt: t, ts: Date.parse(t), ruleId: "r1", ruleName: "Too many errors", type: "spike", severity: "warn", title: "Too many errors", body: "12 errors in the last hour", link: { view: "errors" }, slack: { state: "queued", channel: "" } }, o); };
const place = o => alert(Object.assign({ id: "ga_" + (++seq), type: "location", ruleId: "g1", ruleName: "Sign-ins from watched places", title: "Sign-ins from watched places", kindLabel: "Failed sign-ins", person: "ann@example.com", where: { city: "Oslo", region: "", country: "Norway" }, ip: "192.0.2.7", matched: 1, threshold: 1, windowMinutes: 60, link: { view: "alerts" } }, o));
const soon = async (cond, ms = 3000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise(r => setTimeout(r, 5)); return cond(); };

(async () => {
  console.log("--- one place for every alert ---");
  {
    const w = world(), old = alert({ createdAt: new Date(Date.now() - HR).toISOString(), slack: { state: "off" } }), a = place({ slack: { state: "off" } });
    w.box.raise([old]); w.box.raise([a]);
    ok("both kinds of alert are in one list, newest first", w.box.recent().map(x => x.id).join() === a.id + "," + old.id);
    ok("... and it can give only what is new since a time", w.box.recent(new Date(Date.now() - MIN).toISOString()).map(x => x.id).join() === a.id);
    ok("an alert that does not go to Slack is not sent there", w.calls.length === 0 && w.state(a.id).state === "off");
    ok("each alert is written in the audit log once, in words: who, from where", w.audit.length === 2 && w.audit[1].action === "alert.geo" && w.audit[1].target === "Sign-ins from watched places" && w.audit[1].detail === "Failed sign-ins for ann@example.com from Oslo, Norway");
    ok("... or what happened", w.audit[0].action === "alert.fired" && w.audit[0].detail === "Too many errors: 12 errors in the last hour" && w.audit.every(r => r.cat === "alerts"));
    w.box.raise([place({ matched: 4, threshold: 3, windowMinutes: 30, person: "", where: { city: "", region: "", country: "" }, slack: { state: "off" } })]);
    ok("... with the count when the rule needs several, and 'unknown' for what is not known", w.audit[2].detail === "Failed sign-ins for unknown from unknown location (4 in 30 min)");
  }

  console.log("--- what happens to the message ---");
  {
    const w = world(), a = place(); w.box.raise([a]); await soon(() => w.state(a.id).state !== "queued");
    ok("posted: the alert says so, and it went to the default channel", w.state(a.id).state === "sent" && w.posts.length === 1 && w.posts[0].channel === "#it");
    const v = world({ answer: () => no("channel_not_found") }), b = alert({ slack: { state: "queued", channel: "#gone" } }); v.box.raise([b]); await soon(() => v.state(b.id).state === "failed");
    ok("refused: the alert says why, in Slack's word and in plain words", v.state(b.id).state === "failed" && v.state(b.id).error === "channel_not_found" && /channel was not found/i.test(v.state(b.id).hint));
    ok("... and the audit log has it", v.audit.some(r => r.action === "alert.slack.failed" && r.ok === false && r.target === "Too many errors" && /channel_not_found/.test(r.detail)));
    const n = world({ env: { SLACK_BOT_TOKEN: "" } }), c = alert(); n.box.raise([c]);
    ok("Slack is not set up: the alert says that, and nothing is sent", n.state(c.id).state === "not_configured" && n.calls.length === 0);
  }

  console.log("--- it survives a restart ---");
  {
    const w = world(), a = alert(), b = place({ slack: { state: "off" } }); w.box.raise([a, b]); await soon(() => w.state(a.id).state === "sent"); w.box.flush();
    const w2 = world({ dir: w.dir });
    ok("the alerts and what happened to their messages are still there", w2.box.recent().length === 2 && w2.state(a.id).state === "sent" && w2.state(b.id).state === "off");
    ok("... and a message that was posted is not posted again", w2.calls.length === 0);
    ok("the file is private (readable only by its owner)", (fs.statSync(path.join(w.dir, "outbox.json")).mode & 0o077) === 0);
    ok("its status says how many alerts it holds", w2.box.status().alerts === 2 && w2.box.status().persistent === true);
  }

  console.log("--- the first start after the update ---");
  {
    const dir = tmp(), g = place({ slack: { state: "sent" }, createdAt: new Date(Date.now() - 5 * MIN).toISOString() }), s = alert({ slack: { state: "off" }, createdAt: new Date(Date.now() - 2 * MIN).toISOString() });
    put(dir, "geo-alerts.json", { alerts: [g], fired: { "cool|g1|ann": 1 } }); put(dir, "alerts-state.json", { alerts: [s], astate: { fired: { "r1|": 1 }, silent: ["Old app"] } });
    const w = world({ dir });
    ok("the alerts from the two older files are taken over, in order", w.box.recent().map(x => x.id).join() === s.id + "," + g.id);
    ok("... and saved at once, so nothing depends on the older files any more", read(dir).alerts.length === 2);
    ok("... without touching what those files remember about cooldowns", read(dir, "geo-alerts.json").fired["cool|g1|ann"] === 1 && read(dir, "alerts-state.json").astate.silent[0] === "Old app");
    const later = place({ slack: { state: "off" } }); put(dir, "geo-alerts.json", { alerts: [later, g], fired: {} });
    ok("going back to the older version for a while, then forward again, loses nothing and doubles nothing", world({ dir }).box.recent().map(x => x.id).join() === later.id + "," + s.id + "," + g.id);
    const bad = tmp(); fs.writeFileSync(path.join(bad, "outbox.json"), "{ not json"); const b = world({ dir: bad });
    ok("a file that cannot be read does not stop Sightline: it starts empty and says so", b.box.recent().length === 0 && b.logs.some(l => /could not be read/.test(l)));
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
    ok("server.js hands alerts to the outbox and never to Slack itself", !/sendAlert|setSlack/.test(src("server.js")));
  }

  dirs.forEach(d => fs.rmSync(d, { recursive: true, force: true }));
  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
