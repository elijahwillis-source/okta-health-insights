// Logic tests for the Okta client (okta.js): sign-in header, the rate-limit gate, retries, paging links, the event shape.
// No servers: Okta is a fake fetch in memory.   node test/okta-unit.js
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const { createOkta, slim } = require("../okta");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra ? "  (" + extra + ")" : "")); } };
const ORG = "https://example.okta.test";
const base = { orgUrl: ORG, apiToken: "t0ken", rpm: 30, pageSize: 1000, logFilter: "", maxPagesPerPoll: 50, backfillPagesPerPoll: 10, lookupMaxPages: 10, lookupMaxEvents: 5000, scopes: "okta.logs.read" };

// a fake Okta: routes(url) returns { status, body, headers }; every call is recorded
function fakeOkta(routes) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    const r = routes(String(url), init, calls.length) || { status: 404, body: { errorSummary: "nope" } };
    const headers = new Map(Object.entries(r.headers || {}));
    return { ok: r.status >= 200 && r.status < 300, status: r.status || 200, headers: { get: k => (headers.has(k) ? headers.get(k) : null) },
      json: async () => r.body, text: async () => JSON.stringify(r.body) };
  };
  return { fetch, calls };
}
const pending = async p => Promise.race([p.then(() => "done"), new Promise(r => setTimeout(() => r("waiting"), 250))]);
const noSleep = async () => {};

(async () => {
  console.log("--- the event shape ---");
  { const e = slim({ uuid: "u1", published: "2026-12-20T10:00:00.000Z", eventType: "user.session.start", displayMessage: "m", severity: "INFO",
      client: { ipAddress: "203.0.113.10", geographicalContext: { city: " Austin ", state: "Texas", country: "United States" } },
      outcome: { result: "FAILURE" }, actor: { id: "a", type: "User", alternateId: "jordan@example.com", displayName: " Jordan ", extra: "x" },
      target: [{ type: "AppInstance", id: "0oa1", alternateId: "box", displayName: "Box ", detailEntry: { big: 1 } }], debugContext: { lots: "of data" } });
    ok("slim keeps the fields Sightline uses, trims names and places, and drops the rest",
      e.id === "u1" && e.ip === "203.0.113.10" && e.city === "Austin" && e.region === "Texas" && e.outcome.reason === null && e.actor.displayName === "Jordan" &&
      e.target[0].displayName === "Box" && !("debugContext" in e) && !("extra" in e.actor) && !("detailEntry" in e.target[0]));
    ok("slim gives null place fields when Okta has none", (s => s.ip === null && s.city === null && s.country === null && s.outcome === null && s.actor === null)(slim({ uuid: "u2" }))); }

  console.log("\n--- sign-in ---");
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    await createOkta(base, { fetch: f.fetch }).get(ORG + "/api/v1/logs");
    ok("an API token is sent as SSWS", f.calls[0].init.headers.authorization === "SSWS t0ken"); }
  { const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
    const f = fakeOkta(url => url.endsWith("/oauth2/v1/token") ? { status: 200, body: { access_token: "AT1", expires_in: 3600 } } : { status: 200, body: [] });
    const o = createOkta(Object.assign({}, base, { apiToken: "", clientId: "cid", privateKey }), { fetch: f.fetch });
    await o.get(ORG + "/api/v1/logs"); await o.get(ORG + "/api/v1/apps");
    const tok = f.calls.filter(c => c.url.endsWith("/oauth2/v1/token")), api = f.calls.filter(c => !c.url.endsWith("/oauth2/v1/token"));
    ok("with a service app, a signed client assertion buys a token once and it is reused", tok.length === 1 && api.every(c => c.init.headers.authorization === "Bearer AT1"));
    const form = new URLSearchParams(String(tok[0].init.body));
    ok("the client assertion is a JWT for this client, aimed at the org's token URL", (() => { const [, p] = form.get("client_assertion").split("."); const c = JSON.parse(Buffer.from(p, "base64url")); return c.iss === "cid" && c.aud === ORG + "/oauth2/v1/token"; })()); }
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    const err = await createOkta(Object.assign({}, base, { apiToken: "" }), { fetch: f.fetch }).get(ORG + "/api/v1/logs").then(() => null, e => e.message);
    ok("no credentials: a clear error, and nothing is sent", /No Okta credentials/.test(err || "") && f.calls.length === 0); }

  console.log("\n--- answers, paging and errors ---");
  { const f = fakeOkta(() => ({ status: 200, body: [{ a: 1 }], headers: { link: `<${ORG}/api/v1/logs?after=1>; rel="self", <${ORG}/api/v1/logs?after=2>; rel="next"` } }));
    const r = await createOkta(base, { fetch: f.fetch }).get(ORG + "/api/v1/logs");
    ok("the next page's address comes from the link header", r.next === ORG + "/api/v1/logs?after=2" && r.json[0].a === 1); }
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    ok("no next link means no next page", (await createOkta(base, { fetch: f.fetch }).get(ORG + "/api/v1/logs")).next === null); }
  { const f = fakeOkta(() => ({ status: 403, body: { errorSummary: "You do not have permission" } }));
    const err = await createOkta(base, { fetch: f.fetch }).get(ORG + "/api/v1/logs?since=x").then(() => null, e => e.message);
    ok("an error names the status and the path, not the query", /^Okta 403 for \/api\/v1\/logs: .*permission/.test(err || "") && !/since=/.test(err), err); }
  { const f = fakeOkta((url, init, n) => n === 1 ? { status: 429, body: {} } : { status: 200, body: [{ ok: true }] });
    const o = createOkta(base, { fetch: f.fetch, sleep: noSleep });
    const r = await o.get(ORG + "/api/v1/logs");
    ok("a 429 is retried and the answer comes back", r.json[0].ok === true && f.calls.length === 2);
    ok("... and the pace is halved (30 to 15) and the rejection counted", o.rateStatus().budgetRpm === 15 && o.rateStatus().rejected === 1 && o.rateStatus().slowedDown === true); }
  { const f = fakeOkta(() => ({ status: 429, body: {} }));
    const err = await createOkta(base, { fetch: f.fetch, sleep: noSleep }).get(ORG + "/api/v1/logs").then(() => null, e => e.message);
    ok("a 429 that keeps coming gives up after 5 tries", f.calls.length === 5 && /^Okta 429/.test(err || ""), f.calls.length); }

  console.log("\n--- the gate: every call waits its turn ---");
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    const o = createOkta(base, { fetch: f.fetch }), p = o._pacing;
    for (let i = 0; i < 7; i++) await o.get(ORG + "/api/v1/logs?n=" + i);
    ok("every request to Okta is counted by the gate (7 sent, 7 counted)", p.rl.sent.length === 7 && f.calls.length === 7); }
  { const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch }), { rl, gate } = o._pacing, now = Date.now();
    rl.sent = Array.from({ length: 30 }, (_, i) => now - 10000 + i);
    ok("with the budget spent, live requests wait", await pending(gate("fg")) === "waiting");
    rl.sent = Array.from({ length: 30 }, (_, i) => now - 10000 + i);
    ok("... and so does the history backfill", await pending(gate("bg")) === "waiting");
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const fg = await pending(gate("fg"));
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const bg = await pending(gate("bg"));
    ok("the live poll can still go when the backfill has to wait (a reserve of a quarter)", fg === "done" && bg === "waiting");
    rl.sent = []; ok("with room to spare, nothing waits", await pending(gate("bg")) === "done"); }
  { const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [], headers: { "x-rate-limit-limit": "60", "x-rate-limit-remaining": "2", "x-rate-limit-reset": String(Math.floor(Date.now() / 1000) + 4) } })).fetch });
    await o.get(ORG + "/api/v1/logs");
    ok("Okta saying 'almost out' holds every request until its window resets", o._pacing.rl.holdUntil > Date.now() + 3000 && o.rateStatus().oktaRemaining === 2 && o.rateStatus().oktaLimit === 60); }
  { const o = createOkta(Object.assign({}, base, { rpm: 30 }), { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch }), { rl, note429 } = o._pacing;
    const r429 = { headers: new Map([["x-rate-limit-reset", String(Math.floor(Date.now() / 1000) + 2)]]) };
    note429(r429); note429(r429); const two = rl.budget; for (let i = 0; i < 6; i++) note429(r429);
    ok("repeated 429s keep halving, but never below 6 a minute", two === 7 && rl.budget === 6); }

  console.log("\n--- one way to Okta ---");
  const src = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  ok("server.js has no Okta sign-in or rate-limit code of its own (it lives in okta.js)", !/function (gate|authHeader|oktaGet|noteHeaders|note429)\b|x-rate-limit/.test(src));
  ok("server.js gives its Okta settings to okta.js once", (src.match(/createOkta\(/g) || []).length === 1);

  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
