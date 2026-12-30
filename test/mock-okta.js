"use strict";
// Minimal fake Okta org for local development: node test/mock-okta.js
// Then run the app with OKTA_ORG_URL=http://localhost:4010 OKTA_API_TOKEN=test
// Env: MOCK_PORT (default 4010), MOCK_GEO=1 (give events a location and add some Okta sign-ins from several countries; /_inject?... adds one on demand), MOCK_NO_RESULT_FILTER=1 (reject filters that use outcome.result, like an Okta that does not support them)
const http = require("http");
const crypto = require("crypto");

const APPS = ["Salesforce", "Slack", "Workday", "ServiceNow", "GitHub Enterprise", "Zoom", "Box", "Jira Cloud"];
const USERS = Array.from({ length: 25 }, (_, i) => `user${String(i + 1).padStart(2, "0")}@example.com`);
const LONG = "Bad Request. Errors reported by remote server: " + Array.from({ length: 14 }, (_, i) => `member ID "${(0x65a1939f412e490f + i * 7919).toString(16).padStart(24, "0")}" does not exist`).join("; ");
const REASONS = [LONG, "Automatic provisioning of user to app failed: Insufficient licenses available",
  "Automatic provisioning of user to app failed: 401 Unauthorized — API token expired", "INVALID_CREDENTIALS", "User is not assigned to the application"];
const PORT = +process.env.MOCK_PORT || 4010;
const pick = a => a[Math.floor(Math.random() * a.length)];
const appId = app => "0oaMOCK" + String(APPS.indexOf(app)).padStart(6, "0");   // stable id per app, like the real API
const extraId = n => "0oaMOCK" + String(n).padStart(6, "0");   // stable id per app, like the real API

function makeEvent(t, live) {
  let app = pick(APPS);
  // Zoom only has OLD activity (3+ days back): it falls out of a small event buffer, like a rarely-used real app
  if (app === "Zoom") { if (live) app = "Slack"; else t = Math.min(t, Date.now() - 3 * 864e5); }
  // event-side display names sometimes carry stray whitespace
  const shown = Math.random() < 0.15 ? app + " " : app;
  const bad = Math.random() < (app === "ServiceNow" ? 0.25 : 0.06), prov = Math.random() < 0.25;
  return {
    uuid: crypto.randomUUID(), published: new Date(t).toISOString(), severity: bad ? "WARN" : "INFO",
    eventType: prov ? pick(["application.provision.user.push", "application.user_membership.add"]) : "user.authentication.sso",
    displayMessage: prov ? "Automatic provisioning" : "User single sign on to app",
    outcome: { result: bad ? "FAILURE" : "SUCCESS", reason: bad ? pick(REASONS) : null },
    actor: { type: prov ? "SystemPrincipal" : "User", alternateId: prov ? "system@okta.com" : pick(USERS), displayName: "x" },
    target: prov ? [{ type: "User", alternateId: pick(USERS) }, { type: "AppInstance", displayName: shown, id: appId(app) }] : [{ type: "AppInstance", displayName: shown, id: appId(app) }]
  };
}

const events = [];
const now = Date.now();
const N = +process.env.MOCK_EVENTS || 3000;
for (let i = 0; i < N; i++) events.push(makeEvent(now - Math.random() * 3 * 864e5));
// a deterministic burst of RECENT errors, so alert rules have something to match every time:
// 14 provisioning failures for ServiceNow over the last half hour, and 3 failed sign-ins for Slack
const burst = (minAgo, app, user, reason, type) => ({ uuid: crypto.randomUUID(), published: new Date(now - minAgo * 60000).toISOString(), severity: "WARN", eventType: type, displayMessage: "burst",
  outcome: { result: "FAILURE", reason }, actor: type.startsWith("application.") ? { type: "SystemPrincipal", alternateId: "system@okta.com", displayName: "x" } : { type: "User", alternateId: user, displayName: "x" },
  target: type.startsWith("application.") ? [{ type: "User", alternateId: user, displayName: user }, { type: "AppInstance", displayName: app, id: appId(app) }] : [{ type: "AppInstance", displayName: app, id: appId(app) }] });
for (let i = 0; i < 14; i++) events.push(burst(2 + i * 2, "ServiceNow", `burst${String(i % 7 + 1).padStart(2, "0")}@example.com`, "Automatic provisioning of user to app failed: Insufficient licenses available", "application.provision.user.push"));
for (let i = 0; i < 3; i++) events.push(burst(3 + i * 3, "Slack", `burst0${i + 1}@example.com`, "INVALID_CREDENTIALS", "user.authentication.sso"));
// one fixed person with the very long "member ID ... does not exist" error, so tests about tidying it never depend on chance
events.push(burst(20, "ServiceNow", "longerr01@example.com", LONG, "application.user_membership.add"));
// MOCK_GEO=1: locations on the sign-in events, plus a spread of Okta sign-ins (user.session.start) from several countries, all 1 to 33 hours old
// (older than the 30 minutes a location alert treats as news, so starting the app never raises one)
const GEO = [["United States", "Texas", "Austin", "203.0.113.10"], ["United States", "California", "San Jose", "203.0.113.11"], ["Canada", "Ontario", "Toronto", "203.0.113.20"],
  ["United Kingdom", "England", "London", "203.0.113.30"], ["Germany", "Berlin", "Berlin", "203.0.113.40"], ["Brazil", "Sao Paulo", "Sao Paulo", "203.0.113.50"],
  ["Russia", "Moscow", "Moscow", "203.0.113.60"], ["China", "Beijing", "Beijing", "203.0.113.70"], ["Iran", "Tehran", "Tehran", "203.0.113.80"]];
const withGeo = (e, g) => { e.client = { ipAddress: g[3], geographicalContext: { city: g[2], state: g[1], country: g[0] } }; return e; };
const session = (minAgo, user, result, reason, g) => withGeo({ uuid: crypto.randomUUID(), published: new Date(now - minAgo * 60000).toISOString(), severity: result === "SUCCESS" ? "INFO" : "WARN", eventType: "user.session.start",
  displayMessage: result === "SUCCESS" ? "User login to Okta" : "User login to Okta (failed)", outcome: { result, reason }, actor: { type: "User", id: "00u" + user.length, alternateId: user, displayName: user.split("@")[0] }, target: [] }, g);
if (process.env.MOCK_GEO) {
  for (const e of events) if (e.eventType === "user.authentication.sso") withGeo(e, GEO[Math.floor(Math.random() * 6)]);
  for (let i = 0; i < 60; i++) events.push(session(60 + i * 30, USERS[i % USERS.length], "SUCCESS", null, GEO[i % 6]));
  for (let i = 0; i < 9; i++) events.push(session(90 + i * 100, `target0${i % 3}@example.com`, "FAILURE", "INVALID_CREDENTIALS", GEO[6 + (i % 3)]));
}
events.sort((a, b) => (a.published < b.published ? -1 : 1));
setInterval(() => events.push(makeEvent(Date.now(), true)), 5000);   // a new event every 5s

// Okta's filter, the part Sightline uses: eq and sw, and, or, brackets. Returns a test for one event, or null when it is not understood
// (the real one answers 400). Values are compared with their capitals, as the real one does.
function filterOf(text) {
  const t = text.match(/"[^"]*"|[()]|[^\s()"]+/g) || []; let i = 0;
  const values = (e, field) => { const [a, b] = field.split("."); const v = a === "eventType" ? e.eventType : a === "client" ? (b === "ipAddress" ? (e.client || {}).ipAddress : ((e.client || {}).geographicalContext || {}).city) : a === "target" ? (e.target || []).map(x => x[b]) : (e[a] || {})[b]; return [].concat(v); };
  const one = () => { if (t[i] === "(") { i++; const f = or(); if (t[i++] !== ")") throw 0; return f; }
    const [field, op, value] = t.slice(i, i += 3); if (!/^(eventType|(actor|target)\.(id|alternateId|type)|outcome\.result|client\.ipAddress|client\.geographicalContext\.city)$/.test(field) || !/^(eq|sw)$/.test(op) || !/^".*"$/.test(value)) throw 0;
    const want = value.slice(1, -1); return e => values(e, field).some(v => v != null && (op === "eq" ? v === want : String(v).startsWith(want))); };
  const and = () => { const fs = [one()]; while (t[i] === "and") { i++; fs.push(one()); } return e => fs.every(f => f(e)); };
  const or = () => { const fs = [and()]; while (t[i] === "or") { i++; fs.push(and()); } return e => fs.some(f => f(e)); };
  try { const f = or(); return i === t.length ? f : null; } catch { return null; }
}

const RL = +process.env.MOCK_RL || 0, rlHits = [], rlStats = { requests: 0, rejected: 0, maxPerMinute: 0 };
http.createServer((req, res) => {
  const u = new URL(req.url, `http://localhost:${PORT}`);
  const json = (o, h = {}) => { res.writeHead(200, { "content-type": "application/json", ...h }); res.end(JSON.stringify(o)); };
  if (u.pathname === "/_rlstats") return json({ ...rlStats, limit: RL });
  // /_inject?type=user.session.start&result=FAILURE&reason=INVALID_CREDENTIALS&user=a@x.test&country=Russia&region=Moscow&city=Moscow&ip=198.51.100.7&minutesAgo=0&n=1&distinct=1&app=Slack
  if (u.pathname === "/_inject") {
    const q = u.searchParams, n = Math.min(500, +q.get("n") || 1), type = q.get("type") || "user.session.start", result = q.get("result") || "FAILURE", ago = +q.get("minutesAgo") || 0;
    for (let i = 0; i < n; i++) {
      const user = q.get("distinct") ? q.get("user").replace("@", i + "@") : (q.get("user") || "someone@x.test"), g = q.get("country") ? [q.get("country"), q.get("region") || "", q.get("city") || "", q.get("ip") || "198.51.100.7"] : null;
      const e = { uuid: crypto.randomUUID(), published: new Date(Date.now() - ago * 60000 + i).toISOString(), severity: result === "SUCCESS" ? "INFO" : "WARN", eventType: type, displayMessage: q.get("message") || type,
        outcome: { result, reason: q.get("reason") || null }, actor: { type: "User", id: "00uINJ", alternateId: user, displayName: q.get("name") || user.split("@")[0] }, target: q.get("app") ? [{ type: "AppInstance", displayName: q.get("app"), id: appId(q.get("app")) }] : [] };
      if (g) withGeo(e, g); events.push(e);
    }
    events.sort((a, b) => (a.published < b.published ? -1 : 1)); return json({ injected: n });
  }
  if (u.pathname === "/api/v1/logs") {
    // optional: MOCK_RL=24 makes the System Log behave like a token limited to 24 requests a minute (headers, then 429)
    let rlHeaders = {};
    if (RL) {
      const now = Date.now(); while (rlHits.length && now - rlHits[0] > 60000) rlHits.shift(); rlStats.requests++;
      const reset = Math.ceil(((rlHits[0] || now) + 60000) / 1000);
      if (rlHits.length >= RL) { rlStats.rejected++; res.writeHead(429, { "content-type": "application/json", "x-rate-limit-limit": RL, "x-rate-limit-remaining": 0, "x-rate-limit-reset": reset }); return res.end(JSON.stringify({ errorCode: "E0000047", errorSummary: "API call exceeded rate limit due to too many requests." })); }
      rlHits.push(now); rlStats.maxPerMinute = Math.max(rlStats.maxPerMinute, rlHits.length);
      if (!process.env.MOCK_RL_NOHEADERS) rlHeaders = { "x-rate-limit-limit": RL, "x-rate-limit-remaining": RL - rlHits.length, "x-rate-limit-reset": Math.ceil((rlHits[0] + 60000) / 1000) };     // MOCK_RL_NOHEADERS=1: only the 429 tells you
    }
    const since = u.searchParams.get("since") || "1970-01-01T00:00:00.000Z";
    const until = u.searchParams.get("until");
    const q = (u.searchParams.get("q") || "").toLowerCase().split(/\s+/).filter(Boolean);   // keyword search: every keyword must appear somewhere
    const desc = u.searchParams.get("sortOrder") === "DESCENDING";
    const after = +u.searchParams.get("after") || 0, limit = Math.min(1000, +u.searchParams.get("limit") || 100);
    let pool = events.filter(e => e.published >= since && (!until || e.published < until));
    if (q.length) pool = pool.filter(e => { const blob = JSON.stringify([e.actor, e.target, e.displayMessage, e.outcome]).toLowerCase(); return q.every(k => blob.includes(k)); });
    const fl = u.searchParams.get("filter") || "";
    const f = fl ? filterOf(fl) : () => true;
    if (!f || (/outcome\.result/.test(fl) && process.env.MOCK_NO_RESULT_FILTER)) { res.writeHead(400, { "content-type": "application/json" }); return res.end(JSON.stringify({ errorCode: "E0000031", errorSummary: "Invalid filter" })); }
    pool = pool.filter(f);
    if (desc) pool = pool.slice().reverse();
    const page = pool.slice(after, after + limit);
    const next = `http://localhost:${PORT}/api/v1/logs?since=${encodeURIComponent(since)}${until ? "&until=" + encodeURIComponent(until) : ""}${q.length ? "&q=" + encodeURIComponent(q.join(" ")) : ""}${fl ? "&filter=" + encodeURIComponent(fl) : ""}${desc ? "&sortOrder=DESCENDING" : ""}&limit=${limit}&after=${after + page.length}`;
    // like the real API: polling queries always get a next link; bounded queries lose it at the end
    if ((until || desc) && after + page.length >= pool.length) return json(page, rlHeaders);
    return json(page, { link: `<${next}>; rel="next"`, ...rlHeaders });
  }
  if (u.pathname === "/api/v1/apps") {
    // labels with stray whitespace (as the real API sometimes returns) plus one blank label
    const messy = { Slack: "Slack ", Zoom: "  Zoom" };
    const labels = APPS.map(a => messy[a] || a).concat(["Legacy HR Portal", "   "]);
    return json(labels.map((l, i) => ({ id: extraId(i), label: l, status: "ACTIVE" })));   // index i == APPS.indexOf for the real apps
  }
  res.writeHead(404); res.end("{}");
}).listen(PORT, () => console.log(`Mock Okta on http://localhost:${PORT}`));
