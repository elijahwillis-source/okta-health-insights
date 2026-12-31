// Talking to osctrl (osctrl-session.js): signing in, one live token per user, what a refusal means, and giving up on an osctrl that does not answer.
// Against the fake osctrl (fake-osctrl.js), with a clock the test moves by hand.   node test/osctrl-session-unit.js
const fs = require("fs"), path = require("path"), fake = require("./fake-osctrl"), { createSession } = require("../osctrl-session");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 400) + ")" : "")); } };
const NODES = "/api/v1/nodes/corp", QUERIES = "/api/v1/queries/corp";
const why = p => p.then(() => "it worked", e => e.message);

const TESTS = {
  async "the normal way"() {
    const s = await fake({ macs: 2, password: "pw" }), c = client(s);
    const [a, b, d] = await Promise.all([c.get(NODES), c.get(NODES), c.get(NODES)]);
    ok("three calls at the same moment share one sign-in", a.items.length === 2 && b.items.length === 2 && d.items.length === 2 && s.logins === 1, s.logins);
    const q = await c.post(QUERIES, { query: "SELECT 1", uuid_list: ["UUID-001"] }); ok("a POST carries its fields", !!q.query_name && s.queries[0].asked.join() === "mac-001", s.queries);
    ok("status: when it last worked, and no error", c.status().lastOk > 0 && c.status().lastError === "" && c.status().loginFailures === 0, c.status());
    c.clock.t += 24 * 3600e3; await c.get(NODES); ok("a token that is a day old is not used any more", s.logins === 2, s.logins); s.close();
  },
  async "somebody else signs in with the same account"() {
    const s = await fake({ macs: 2 }), c = client(s); await c.get(NODES); s.evict();
    const all = await Promise.all(Array.from({ length: 8 }, () => c.get(NODES)));
    ok("every call still gets its answer", all.every(x => x.items.length === 2)); ok("... with one new sign-in for all of them, so they do not throw each other out", s.logins === 2, s.logins);
    const real = c.get; let n = 0; s.trouble = (m, p) => { if (p !== "/api/v1/login" && n++ < 9) { s.evict(); return 401; } }; const m = await why(real(NODES));
    ok("thrown out twice in a row: it stops, and says what is probably going on", /same account/.test(m) && s.logins === 3, [m, s.logins]);
    s.trouble = null; ok("... and the next call works again", (await c.get(NODES)).items.length === 2); s.close();
  },
  async "an osctrl that sends you to a web page instead of saying 401"() {      // what osctrl does when a caller does not say that it reads JSON, or a proxy in front of it
    const http = require("http"); let logins = 0, good = "t1";
    const srv = http.createServer((q, r) => { if (q.url === "/forbidden") { r.writeHead(200, { "content-type": "text/html" }); return r.end("<html>Forbidden</html>"); }
      if (/login/.test(q.url)) { r.writeHead(200); return r.end(JSON.stringify({ token: "t" + (++logins) })); } if (q.headers.authorization !== "Bearer " + good) { r.writeHead(302, { location: "/forbidden" }); return r.end(); } r.writeHead(200); r.end('{"items":[1]}'); });
    await new Promise(r => srv.listen(0, "127.0.0.1", r)); const c = client({ url: "http://127.0.0.1:" + srv.address().port }); await c.get(NODES); good = "t2";
    ok("a page that is not an answer counts as thrown out, not as an empty list", (await c.get(NODES)).items.length === 1 && logins === 2, logins); srv.closeAllConnections(); srv.close();
  },
  async "one refusal"() {
    const s = await fake({ macs: 2 }), c = client(s); await c.get(NODES); s.trouble = m => m === "POST" ? 403 : 0;
    const m = await why(c.post(QUERIES, { query: "SELECT 1", uuid_list: ["UUID-001"] })); ok("not allowed to do something: said in so many words", /not allowed/.test(m), m);
    ok("... and everything else goes on working, without signing in again", (await c.get(NODES)).items.length === 2 && s.logins === 1, s.logins);
    s.trouble = () => 500; const e = await c.get(NODES).catch(x => x); ok("a fault at osctrl keeps its number and osctrl's own words", e.status === 500 && /500/.test(e.message) && /trouble/.test(e.message), e.message);
    ok("... and shows in the status", /500/.test(c.status().lastError)); s.trouble = null; await c.get(NODES); ok("... until something works again", c.status().lastError === ""); s.close();
  },
  async "a wrong password"() {
    const s = await fake({ macs: 2, password: "new" }), c = client(s); const m = []; for (let i = 0; i < 14; i++) m.push(await why(c.get(NODES)));
    ok("it says that the name or password is wrong, and which settings to look at", m.every(x => /user name or password/.test(x) && /OSCTRL_API_PASSWORD/.test(x)), m[0]);
    ok("14 pages opened, one sign-in tried: osctrl does not lock us out as well", s.logins === 1 && c.status().loginFailures === 1, s.logins);
    ok("the password itself is never in the message or the status", !JSON.stringify([m, c.status()]).includes("pw"));
    c.clock.t += 61000; await why(c.get(NODES)); ok("after a minute it tries again", s.logins === 2, s.logins);
    c.clock.t += 61000; s.trouble = () => 500; const x = await why(c.get(NODES)); ok("... and a different problem by then is not called a wrong password", /500/.test(x) && !/password/i.test(x), x); s.close();
  },
  async "too many sign-ins"() {
    const s = await fake({ macs: 2 }), c = client(s); s.trouble = (m, p) => /login/.test(p) ? 429 : 0; const m = await why(c.get(NODES)); await why(c.get(NODES));
    ok("osctrl asks for patience: said so, and it waits", /too many/i.test(m) && s.logins === 1, [m, s.logins]); s.trouble = null; c.clock.t += 61000; ok("... and then it works again", (await c.get(NODES)).items.length === 2); s.close();
  },
  async "no answer"() {
    const s = await fake({ macs: 2 }), c = client(s, { timeoutMs: 200 }); await c.get(NODES); s.trouble = () => "hang"; const t = Date.now(), m = await why(c.get(NODES));
    ok("osctrl does not answer: it gives up after the time that was set", /did not answer/.test(m) && Date.now() - t < 1500, [m, Date.now() - t]);
    s.close(); const e = await why(c.get(NODES)); ok("osctrl cannot be reached at all: said so", /cannot be reached \((ECONN|UND_ERR_SOCKET)/.test(e), e);      // which code it is depends on whether the connection was still open
  },
  async "one place"() {
    const read = f => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
    ok("osctrl-session.js is the only file that talks to osctrl", !/\bfetch\s*\(/.test(read("osctrl.js")) && !/api\/v1\/login/.test(read("osctrl.js")) && /\bfetch\s*\(/.test(read("osctrl-session.js")));
  }
};
function client(s, more) { const clock = { t: Date.now() }, c = createSession({ apiUrl: s.url, user: "ai-readonly", password: "pw", timeoutMs: 5000, ...more }, { now: () => clock.t }); return Object.assign({ clock }, c); }

(async () => {
  for (const [name, f] of Object.entries(TESTS)) { console.log("--- " + name + " ---"); await f().catch(e => ok("no crash", false, e.stack)); }
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
