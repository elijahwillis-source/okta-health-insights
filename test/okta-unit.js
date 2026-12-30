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
    await createOkta(base, { fetch: f.fetch })._pacing.get(ORG + "/api/v1/logs");
    ok("an API token is sent as SSWS", f.calls[0].init.headers.authorization === "SSWS t0ken"); }
  { const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
    const f = fakeOkta(url => url.endsWith("/oauth2/v1/token") ? { status: 200, body: { access_token: "AT1", expires_in: 3600 } } : { status: 200, body: [] });
    const o = createOkta(Object.assign({}, base, { apiToken: "", clientId: "cid", privateKey }), { fetch: f.fetch });
    await o._pacing.get(ORG + "/api/v1/logs"); await o._pacing.get(ORG + "/api/v1/apps");
    const tok = f.calls.filter(c => c.url.endsWith("/oauth2/v1/token")), api = f.calls.filter(c => !c.url.endsWith("/oauth2/v1/token"));
    ok("with a service app, a signed client assertion buys a token once and it is reused", tok.length === 1 && api.every(c => c.init.headers.authorization === "Bearer AT1"));
    const form = new URLSearchParams(String(tok[0].init.body));
    ok("the client assertion is a JWT for this client, aimed at the org's token URL", (() => { const [, p] = form.get("client_assertion").split("."); const c = JSON.parse(Buffer.from(p, "base64url")); return c.iss === "cid" && c.aud === ORG + "/oauth2/v1/token"; })()); }
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    const err = await createOkta(Object.assign({}, base, { apiToken: "" }), { fetch: f.fetch })._pacing.get(ORG + "/api/v1/logs").then(() => null, e => e.message);
    ok("no credentials: a clear error, and nothing is sent", /No Okta credentials/.test(err || "") && f.calls.length === 0); }

  console.log("\n--- answers, paging and errors ---");
  { const f = fakeOkta(() => ({ status: 200, body: [{ a: 1 }], headers: { link: `<${ORG}/api/v1/logs?after=1>; rel="self", <${ORG}/api/v1/logs?after=2>; rel="next"` } }));
    const r = await createOkta(base, { fetch: f.fetch })._pacing.get(ORG + "/api/v1/logs");
    ok("the next page's address comes from the link header", r.next === ORG + "/api/v1/logs?after=2" && r.json[0].a === 1); }
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    ok("no next link means no next page", (await createOkta(base, { fetch: f.fetch })._pacing.get(ORG + "/api/v1/logs")).next === null); }
  { const f = fakeOkta(() => ({ status: 403, body: { errorSummary: "You do not have permission" } }));
    const err = await createOkta(base, { fetch: f.fetch })._pacing.get(ORG + "/api/v1/logs?since=x").then(() => null, e => e.message);
    ok("an error names the status and the path, not the query", /^Okta 403 for \/api\/v1\/logs: .*permission/.test(err || "") && !/since=/.test(err), err); }
  { const f = fakeOkta((url, init, n) => n === 1 ? { status: 429, body: {} } : { status: 200, body: [{ ok: true }] });
    const o = createOkta(base, { fetch: f.fetch, sleep: noSleep });
    const r = await o._pacing.get(ORG + "/api/v1/logs");
    ok("a 429 is retried and the answer comes back", r.json[0].ok === true && f.calls.length === 2);
    ok("... and the pace is halved (30 to 15) and the rejection counted", o.rateStatus().budgetRpm === 15 && o.rateStatus().rejected === 1 && o.rateStatus().slowedDown === true); }
  { const f = fakeOkta(() => ({ status: 429, body: {} }));
    const err = await createOkta(base, { fetch: f.fetch, sleep: noSleep })._pacing.get(ORG + "/api/v1/logs").then(() => null, e => e.message);
    ok("a 429 that keeps coming gives up after 5 tries", f.calls.length === 5 && /^Okta 429/.test(err || ""), f.calls.length); }

  console.log("\n--- the gate: every call waits its turn ---");
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    const o = createOkta(base, { fetch: f.fetch }), p = o._pacing;
    for (let i = 0; i < 7; i++) await o._pacing.get(ORG + "/api/v1/logs?n=" + i);
    ok("every request to Okta is counted by the gate (7 sent, 7 counted)", p.rl.sent.length === 7 && f.calls.length === 7); }
  { const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch }), { rl, gate } = o._pacing, now = Date.now();
    rl.sent = Array.from({ length: 30 }, (_, i) => now - 10000 + i);
    ok("with the budget spent, live requests wait", await pending(gate("fg")) === "waiting");
    rl.sent = Array.from({ length: 30 }, (_, i) => now - 10000 + i);
    ok("... and so does the history backfill", await pending(gate("bg")) === "waiting");
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const fg = await pending(gate("fg"));
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const bg = await pending(gate("bg"));
    ok("the live poll can still go when the backfill has to wait (room is kept for it)", fg === "done" && bg === "waiting");
    rl.sent = []; ok("with room to spare, nothing waits", await pending(gate("bg")) === "done"); }
  { const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [], headers: { "x-rate-limit-limit": "60", "x-rate-limit-remaining": "2", "x-rate-limit-reset": String(Math.floor(Date.now() / 1000) + 4) } })).fetch });
    await o._pacing.get(ORG + "/api/v1/logs");
    ok("Okta saying 'almost out' holds every request until its window resets", o._pacing.rl.holdUntil > Date.now() + 3000 && o.rateStatus().oktaRemaining === 2 && o.rateStatus().oktaLimit === 60); }
  { const o = createOkta(Object.assign({}, base, { rpm: 30 }), { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch }), { rl, note429 } = o._pacing;
    const r429 = { headers: new Map([["x-rate-limit-reset", String(Math.floor(Date.now() / 1000) + 2)]]) };
    note429(r429); note429(r429); const two = rl.budget; for (let i = 0; i < 6; i++) note429(r429);
    ok("repeated 429s keep halving, but never below 6 a minute", two === 7 && rl.budget === 6); }

  console.log("\n--- who goes first: live watching, then a question somebody clicked for, then history ---");
  // a clock the test moves by hand: five minutes of a busy dashboard take no time
  const world = async (minutes, start) => {
    const real = Date.now; let t = 1.8e12, q = []; const t0 = t, tick = () => new Promise(r => setImmediate(r)), sleep = ms => new Promise(r => q.push({ at: t + ms, r }));
    Date.now = () => t; const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch, sleep }), waits = { fg: [], ask: [], bg: [] };
    const go = async kind => { const s = t; await o._pacing.gate(kind); waits[kind].push((t - s) / 1000); }; let most = 0;
    try { start({ go, sleep }); for (;;) { await tick(); await tick(); most = Math.max(most, o._pacing.rl.sent.filter(x => t - x < 60000).length); q.sort((a, b) => a.at - b.at); if (!q.length || q[0].at > t0 + minutes * 60000) break; const n = q.shift(); t = Math.max(t, n.at); n.r(); } } finally { Date.now = real; }
    return { waits, most, max: k => Math.max(0, ...waits[k]) };
  };
  const live = async ({ go, sleep }) => { for (;;) { go("fg"); await sleep(15000); } }, history = async ({ go }) => { for (;;) await go("bg"); };
  { const r = await world(5, w => { live(w); (async () => { for (const at of [1000, 60000, 90000]) { await w.sleep(at); for (let i = 0; i < 40; i++) w.go("ask"); } })(); });
    ok("120 questions from clicks: the live watching never waits, not once in five minutes", r.waits.fg.length >= 20 && r.max("fg") === 0, JSON.stringify(r.waits.fg)); ok("... the clicks do get their answers", r.waits.ask.length >= 100, r.waits.ask.length); ok("... and Okta never gets more than 30 a minute", r.most <= 30, r.most); }
  { const r = await world(5, w => { live(w); history(w); (async () => { await w.sleep(125000); for (let i = 0; i < 3; i++) w.go("ask"); })(); });
    ok("while the history loads: live watching does not wait, and neither do three clicks", r.max("fg") === 0 && r.waits.ask.length === 3 && r.max("ask") === 0, JSON.stringify([r.max("fg"), r.waits.ask])); ok("... and the history keeps loading at about the old speed", r.waits.bg.length >= 85, r.waits.bg.length); }
  { const r = await world(3, w => { live(w); history(w); (async () => { await w.sleep(61000); for (let i = 0; i < 12; i++) w.go("ask"); })(); }), alone = await world(3, w => { live(w); history(w); });
    ok("more clicks than there is room for: they go before the history, which waits", r.waits.ask.length === 12 && r.max("ask") <= 60 && r.waits.bg.length < alone.waits.bg.length, JSON.stringify([r.waits.ask, r.waits.bg.length, alone.waits.bg.length])); }
  { const f = fakeOkta(() => ({ status: 200, body: [] })), o = createOkta(base, { fetch: f.fetch }), full = () => { const now = Date.now(); o._pacing.rl.sent = Array.from({ length: 26 }, (_, i) => now - 10000 + i); };
    const held = []; for (const [n, p] of [["person", () => o.searchUser(["ann"], 7)], ["app", () => o.searchAppFailures(["0oaAPP00001"], 7)], ["sweep", () => o.searchSignInFailures(7)], ["one account in the sweep", () => o.searchSignIns("ann", { since: "x", until: "y" })]]) { full(); held.push(n + " " + await pending(p())); }
    full(); const it = o.readRange({ since: "x" })[Symbol.asyncIterator](); held.push("live " + await pending(it.next())); ok("a person, an app and the security sweep are questions; the live poll is not", held.join() === "person waiting,app waiting,sweep waiting,one account in the sweep waiting,live done", held.join()); o._pacing.rl.sent = []; }

  console.log("\n--- reading the System Log: the live poll and history ---");
  const raw = (id, mins, result = "SUCCESS", o = {}) => Object.assign({ uuid: id, published: new Date(Date.parse("2026-12-20T12:00:00Z") + mins * 60000).toISOString(), eventType: "user.session.start",
    outcome: { result }, actor: { id: "a", type: "User", alternateId: o.user || "jordan@example.com", displayName: "J" }, target: o.target || [] }, o.extra || {});
  const qp = url => new URL(url).searchParams;
  { const f = fakeOkta(url => { const after = qp(url).get("after");
      return after ? { status: 200, body: [raw("e3", 3)] } : { status: 200, body: [raw("e1", 1), raw("e2", 2)], headers: { link: `<${ORG}/api/v1/logs?after=2>; rel="next"` } }; });
    const o = createOkta(Object.assign({}, base, { pageSize: 500, logFilter: 'eventType sw "user."' }), { fetch: f.fetch }), pages = [];
    for await (const pg of o.readRange({ since: "2026-12-20T00:00:00.000Z", until: "2026-12-20T06:00:00.000Z" })) pages.push(pg);
    const q = qp(f.calls[0].url);
    ok("readRange asks for the range oldest first, a page at a time, with the configured filter", q.get("since") === "2026-12-20T00:00:00.000Z" && q.get("until") === "2026-12-20T06:00:00.000Z" &&
      q.get("sortOrder") === "ASCENDING" && q.get("limit") === "500" && q.get("filter") === 'eventType sw "user."');
    ok("... hands back slimmed events per page and says whether there is another", pages.length === 2 && pages[0].events.map(e => e.id).join() === "e1,e2" && pages[0].more === true && pages[1].more === false && !("uuid" in pages[0].events[0])); }
  { const f = fakeOkta(() => ({ status: 200, body: [] }));
    for await (const pg of createOkta(base, { fetch: f.fetch }).readRange({ since: "2026-12-20T00:00:00.000Z" })) void pg;
    ok("readRange with no end and no filter leaves both out of the request", !qp(f.calls[0].url).has("until") && !qp(f.calls[0].url).has("filter")); }
  { const o = createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch }), { rl } = o._pacing, now = Date.now();
    const first = it => it[Symbol.asyncIterator]().next();
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const fg = await pending(first(o.readRange({ since: "x" })));
    rl.sent = Array.from({ length: 24 }, (_, i) => now - 10000 + i); const bg = await pending(first(o.readRange({ since: "x", kind: "bg" })));
    ok("history reading (kind bg) is held back by the reserve while the live poll is not", fg === "done" && bg === "waiting"); rl.sent = []; }

  console.log("\n--- searches: a person, an app, the whole org ---");
  { const f = fakeOkta(url => { const q = qp(url).get("q");
      if (q === "jordan") return { status: 200, body: [raw("e1", 1), raw("e3", 3)] };
      return { status: 200, body: [raw("e2", 2), raw("e3", 3)] }; });
    const r = await createOkta(base, { fetch: f.fetch }).searchUser(["jordan", "jordan@example.com"], 7);
    const q = qp(f.calls[0].url);
    ok("searchUser asks Okta's full-text search, newest first, 1000 a page, from N days ago", q.get("q") === "jordan" && q.get("sortOrder") === "DESCENDING" && q.get("limit") === "1000" &&
      Math.abs(Date.parse(q.get("since")) - (Date.now() - 7 * 864e5)) < 5000);
    ok("... runs every query, drops duplicates, and returns newest first", r.events.map(e => e.id).join() === "e3,e2,e1" && r.count === 3 && r.truncated === false && r.days === 7 &&
      JSON.stringify(r.queries) === '["jordan","jordan@example.com"]' && r.since === q.get("since")); }
  { const f = fakeOkta(() => ({ status: 200, body: [raw("x" + Math.random(), 1), raw("y" + Math.random(), 2)], headers: { link: `<${ORG}/api/v1/logs?after=z>; rel="next"` } }));
    const r = await createOkta(Object.assign({}, base, { lookupMaxPages: 3 }), { fetch: f.fetch }).searchUser(["jordan"], 7);
    ok("a search stops at the page cap and says it was cut short", f.calls.length === 3 && r.count === 6 && r.truncated === true); }
  { const f = fakeOkta(() => ({ status: 200, body: Array.from({ length: 4 }, (_, i) => raw("m" + Math.random(), i)), headers: { link: `<${ORG}/api/v1/logs?after=z>; rel="next"` } }));
    const r = await createOkta(Object.assign({}, base, { lookupMaxEvents: 5 }), { fetch: f.fetch }).searchUser(["jordan"], 7);
    ok("... and at the event cap (5), keeping the newest", r.count === 5 && r.events.length === 5 && r.truncated === true && f.calls.length === 2); }
  { const filters = [];
    const f = fakeOkta(url => { filters.push(qp(url).get("filter"));
      return { status: 200, body: [raw("f-" + filters.length, filters.length, "FAILURE"), raw("s-" + filters.length, 0, "SUCCESS")] }; });
    const r = await createOkta(base, { fetch: f.fetch }).searchAppFailures(["0oaAPP00001"], 30);
    ok("searchAppFailures asks one question: FAILURE or DENY, with the app as target or as actor", JSON.stringify(filters) === JSON.stringify([
      '(target.id eq "0oaAPP00001" or actor.id eq "0oaAPP00001") and (outcome.result eq "FAILURE" or outcome.result eq "DENY")']), filters.join(" | "));
    ok("... keeps only failures, newest first, and says Okta did the filtering", r.events.every(e => e.outcome.result === "FAILURE") && r.count === 1 && r.events[0].id === "f-1" &&
      r.serverFiltered === true && JSON.stringify(r.ids) === '["0oaAPP00001"]' && r.days === 30);
    filters.length = 0; await createOkta(base, { fetch: f.fetch }).searchAppFailures(["0oaAPP00001", "0oaAPP00002", "0oaAPP00003"], 30); ok("... still one for an app that is in Okta three times (it was twelve)", filters.length === 1 && (filters[0].match(/0oaAPP0000[123]/g) || []).length === 6, filters.join(" | ")); }
  { const filters = [];
    const f = fakeOkta(url => { const fl = qp(url).get("filter"); filters.push(fl);
      if (/outcome/.test(fl)) return { status: 400, body: { errorSummary: "Invalid search criteria" } };
      return { status: 200, body: [raw("f-" + filters.length, filters.length, "DENY"), raw("s-" + filters.length, 0, "SUCCESS")] }; });
    const r = await createOkta(base, { fetch: f.fetch }).searchAppFailures(["0oaAPP00001"], 30);
    ok("if Okta rejects the combined filter (400), it asks for everything about the app and keeps the failures itself",
      r.serverFiltered === false && filters.slice(1).join("|") === 'target.id eq "0oaAPP00001"|actor.id eq "0oaAPP00001"' && r.count === 2 && r.events.every(e => e.outcome.result === "DENY")); }
  { const f = fakeOkta(() => ({ status: 500, body: { errorSummary: "boom" } }));
    const err = await createOkta(base, { fetch: f.fetch }).searchAppFailures(["0oaAPP00001"], 30).then(() => null, e => e.message);
    ok("... but any other error is passed on, not hidden by the fallback", /^Okta 500/.test(err || "")); }
  // the security scan: sign-ins only, so it does not read the whole log to find a few of them
  const SIGNINS = '(eventType sw "user.session." or eventType sw "user.authentication.")';
  { const asked = [], f = fakeOkta(url => { asked.push(qp(url)); return { status: 200, body: [raw("a", 1, "FAILURE"), raw("b", 2, "DENY")] }; });
    const r = await createOkta(base, { fetch: f.fetch }).searchSignInFailures(30);
    ok("the scan asks one question for the failed and the blocked sign-ins, and for nothing else", asked.length === 1 && asked[0].get("filter") === SIGNINS + ' and (outcome.result eq "FAILURE" or outcome.result eq "DENY")' && asked[0].get("sortOrder") === "DESCENDING", asked.map(String));
    ok("... over the whole window, newest first", r.days === 30 && Math.abs(Date.parse(r.since) - (Date.now() - 30 * 864e5)) < 5000 && r.events.length === 2 && r.truncated === false); }
  { const pages = n => fakeOkta(url => { const at = +(qp(url).get("after") || 0); return { status: 200, body: Array.from({ length: 100 }, (_, i) => raw("p" + at + "-" + i, at * 100 + i, "FAILURE")), headers: at + 1 < n ? { link: `<${ORG}/api/v1/logs?after=${at + 1}>; rel="next"` } : {} }; });
    const seen = [], r = await createOkta({ ...base, rpm: 600, lookupMaxPages: 10, lookupMaxEvents: 100 }, { fetch: pages(4).fetch }).searchSignInFailures(30, { onPage: x => seen.push(x.events.length) });
    ok("the scan is not stopped by the limit for what goes to the page: only the number of questions counts", r.events.length === 400 && r.truncated === false, r.events.length + " " + r.truncated);
    ok("... and it tells after every page what it has so far", seen.join() === "100,200,300,400", seen.join());
    const cut = await createOkta({ ...base, rpm: 600, lookupMaxPages: 3, lookupMaxEvents: 100 }, { fetch: pages(9).fetch }).searchSignInFailures(30);
    ok("... and says so when it had to stop", cut.truncated === true && cut.events.length === 300); }
  { const asked = [], f = fakeOkta(url => { asked.push(qp(url)); return { status: 200, body: [raw("a", 1, "SUCCESS")], headers: asked.length === 1 ? { link: `<${ORG}/api/v1/logs?after=2>; rel="next"` } : {} }; }), o = createOkta(base, { fetch: f.fetch });
    const r = await o.searchSignIns("ann@example.com", { since: "2026-12-10T08:00:00.000Z", until: "2026-12-20T08:00:00.000Z" }), q = asked[0], r2 = await o.searchSignIns("ann", { since: "x", until: "y" });
    ok("one person's sign-ins: found by name as Okta's search does it (capitals do not matter), sign-ins only, between two moments, oldest first", q.get("q") === "ann@example.com" && q.get("filter") === SIGNINS && q.get("since") === "2026-12-10T08:00:00.000Z" && q.get("until") === "2026-12-20T08:00:00.000Z" && q.get("sortOrder") === "ASCENDING", asked.map(String));
    ok("... one question at a time, and whether there is more: who asks decides from when to go on", asked.length === 2 && r.events.length === 1 && r.more === true && r2.more === false); }
  { const asked = [], at = (id, user, ip, city, min) => { const e = raw(id, min, "SUCCESS"); e.actor = { type: "User", id: "00u", alternateId: user, displayName: user }; e.client = { ipAddress: ip, geographicalContext: { city, country: "United States" } }; return e; };
    let body = []; const o = createOkta({ ...base, rpm: 600 }, { fetch: fakeOkta(url => { asked.push(qp(url)); return { status: 200, body }; }).fetch }), when = { since: "2026-12-01T00:00:00.000Z", until: "2026-12-20T00:00:00.000Z" };
    const OK = SIGNINS + ' and outcome.result eq "SUCCESS"', home = { ip: "203.0.113.10", city: "Austin", country: "United States" };
    body = [at("a", "ann@example.com", "203.0.113.10", "Austin", 5)]; const r = await o.searchSignInsFrom("203.0.113.10", when), q = asked[0];
    ok("who signs in from an address: one question, only the ones that worked, oldest first", asked.length === 1 && q.get("filter") === OK + ' and client.ipAddress eq "203.0.113.10"' && q.get("since") === when.since && q.get("until") === when.until && q.get("sortOrder") === "ASCENDING" && r.events.length === 1 && r.more === false, asked.map(String));
    const bad = await o.searchSignInsFrom('1.1.1.1" or eventType sw "', when).then(() => null, e => e); ok("... and nothing but an address gets into the question", bad && asked.length === 1);
    body = [at("s", "joann@example.com", "203.0.113.10", "Austin", 90), at("c", "ann@example.com", "203.0.113.99", "Austin", 80), at("a", "Ann@example.com", "203.0.113.10", "Austin", 70)]; const p = await o.firstSignInAt("ann@example.com", home, when), f = asked[1];
    ok("had someone been there before: asked by name, for the address or the city", f.get("q") === "ann@example.com" && f.get("filter") === OK + ' and (client.ipAddress eq "203.0.113.10" or client.geographicalContext.city eq "Austin")' && f.get("until") === when.until && f.get("sortOrder") === "ASCENDING", String(f));
    ok("... the address counts most, and somebody with a longer name is somebody else", p && p.same === "address" && p.since === body[2].published, JSON.stringify(p));
    body = body.slice(0, 2); const c = await o.firstSignInAt("ann@example.com", home, when); ok("... else the city", c && c.same === "city" && c.since === body[1].published, JSON.stringify(c));
    body = body.slice(0, 1); ok("... else no", await o.firstSignInAt("ann@example.com", home, when) === null);
    const n = asked.length; await o.firstSignInAt("ann@example.com", { ip: "203.0.113.10", city: 'X" or eventType sw "' }, when); ok("... a city that could change the question is left out of it", asked[n].get("filter") === OK + ' and (client.ipAddress eq "203.0.113.10")', String(asked[n]));
    ok("... and with no place there is no question", await o.firstSignInAt("ann@example.com", { ip: null, city: null }, when) === null && asked.length === n + 1); }

  console.log("\n--- the app list ---");
  { const f = fakeOkta(url => qp(url).get("after") ? { status: 200, body: [{ id: "0oa3", label: "Workday", status: "INACTIVE" }] }
      : { status: 200, body: [{ id: "0oa1", label: " Box ", status: "ACTIVE" }, { id: "0oa2", label: "  ", status: "ACTIVE" }], headers: { link: `<${ORG}/api/v1/apps?after=1>; rel="next"` } });
    const apps = await createOkta(base, { fetch: f.fetch }).listApps();
    ok("listApps follows every page, trims labels and skips apps with no label", JSON.stringify(apps) === JSON.stringify([{ id: "0oa1", label: "Box", status: "ACTIVE" }, { id: "0oa3", label: "Workday", status: "INACTIVE" }]) &&
      qp(f.calls[0].url).get("limit") === "200"); }
  { const f = fakeOkta(() => ({ status: 200, body: [{ id: "0oa", label: "A" }], headers: { link: `<${ORG}/api/v1/apps?after=z>; rel="next"` } }));
    await createOkta({ ...base, rpm: 600 }, { fetch: f.fetch }).listApps();
    ok("... but never more than 50 pages", f.calls.length === 50); }

  console.log("\n--- one way to Okta ---");
  const src = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  ok("server.js has no Okta sign-in or rate-limit code of its own (it lives in okta.js)", !/function (gate|authHeader|oktaGet|noteHeaders|note429)\b|x-rate-limit/.test(src));
  ok("server.js gives its Okta settings to okta.js once", (src.match(/createOkta\(/g) || []).length === 1);
  ok("server.js builds no Okta address and asks Okta nothing directly (every call is okta.js's readRange / search* / listApps)", !/\/api\/v1\/|oktaGet|okta\.get\b|\bslim\(/.test(src), (src.match(/.*(\/api\/v1\/|oktaGet|okta\.get\b|\bslim\().*/) || [""])[0].trim().slice(0, 90));
  ok("okta.js does not hand out its raw GET (only the reader, the searches and the app list)", !("get" in createOkta(base, { fetch: fakeOkta(() => ({ status: 200, body: [] })).fetch })));

  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
