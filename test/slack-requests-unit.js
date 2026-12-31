// Logic tests for the Slack app requests that come in by themselves (slack-requests.js): reading them from Slack, one check each, what is kept.
// No servers: a made-up Slack, a made-up check, and a clock the test moves by hand.   node test/slack-requests-unit.js
const fs = require("fs"), os = require("os"), path = require("path"), { createRequests } = require("../slack-requests");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 600) + ")" : "")); } };
const TOKEN = "xoxp-test-token", MIN = 60000, HR = 60 * MIN, T0 = Date.parse("2026-12-30T12:00:00Z");
const tick = async () => { for (let i = 0; i < 60; i++) await new Promise(r => setImmediate(r)); };

function clockOf() {
  let now = T0, waiting = [];
  return { now: () => now, after(ms, fn) { const w = { at: now + ms, fn }; waiting.push(w); return () => { waiting = waiting.filter(x => x !== w); }; },
    async forward(ms) { const end = now + ms; for (;;) { const next = waiting.filter(w => w.at <= end).sort((a, b) => a.at - b.at)[0]; if (!next) break; waiting = waiting.filter(w => w !== next); now = Math.max(now, next.at); next.fn(); await tick(); } now = end; await tick(); } };
}
const request = (n, more = {}) => ({ id: "Ar" + n, app: Object.assign({ id: "A" + n, name: "App " + n, description: "Posts a line when build " + n + " fails.", app_homepage_url: "https://app" + n + ".example.com", app_directory_url: "https://slack.com/apps/A" + n, is_app_directory_approved: true, is_internal: false, developer_type: "third_party", additional_info: "" }, more.app),
  previous_resolution: null, user: { id: "U" + n, name: "Dana " + n, email: "dana" + n + "@example.com" }, team: { id: "T1", name: "Example", domain: "example" }, scopes: [{ name: "chat:write", description: "Send messages", is_sensitive: false, token_type: "bot" }],
  message: "We need this for the builds.", date_created: T0 / 1000 - 1000 + n, ...Object.fromEntries(Object.entries(more).filter(([k]) => k !== "app")) });
const answer = (over = {}) => ({ app: "x", verdict: "ok", light: "green", title: "Good to approve", say: "Fine.", breaks: [], unsure: [], scopes: [], group: null, needs: [], whatItIs: "", knownFrom: "request", summary: "", toFix: [], otherWay: [], irisProblem: null, rules: { from: "v1", savedAt: "2026-12-01" }, ...over });

// a whole setup: w.slack(method, query) answers for Slack, w.judge(form, actor, known) for the check
function setup(over = {}) {
  const w = { dir: over.dir || fs.mkdtempSync(path.join(os.tmpdir(), "sareq-")), clock: over.clock || clockOf(), calls: [], checks: [], logs: [], list: [], rules: { text: "x", from: "v1", savedAt: "2026-12-01" }, ...over };
  w.slack = over.slack || (() => ({ ok: true, app_requests: w.list, response_metadata: { next_cursor: "" } })); w.judge = over.judge || (() => answer());
  const fetchFn = async (url, o) => {
    const u = new URL(url), method = u.pathname.split("/").pop(), q = Object.fromEntries(u.searchParams), key = (o.headers.authorization || "").replace("Bearer ", ""); w.calls.push({ method, q, key, url });
    const r = await w.slack(method, q); if (r instanceof Error) throw r;
    return { status: r.status || 200, headers: { get: h => (h.toLowerCase() === "retry-after" ? r.retryAfter : null) }, json: async () => { if (r.notJson) throw new Error("not json"); return r; } };
  };
  w.requests = createRequests({ env: { SLACK_REQUESTS_TOKEN: TOKEN, ...over.env }, dir: w.dir, log: s => w.logs.push(s), standard: () => w.rules, clock: w.clock, fetchFn, by: { name: "Sightline" }, workspace: async () => { if (over.home instanceof Error) throw over.home; return over.home || null; },
    check: async (form, actor, known) => { w.checks.push({ form, actor, known }); return w.judge(form, actor, known); } });
  w.look = () => w.requests.look(); w.go = async () => { w.requests.start(); await tick(); return w.look(); };
  return w;
}
const by = (look, id) => look.items.find(i => i.id === id);

(async () => {
  console.log("--- reading them from Slack ---");
  { const w = setup({ env: { SLACK_REQUESTS_TOKEN: "" } }), l = await w.go();
    ok("without a key nothing is asked, and it says that it is not connected", w.calls.length === 0 && l.connected === false && l.items.length === 0, l); }
  { const w = setup(); w.list = [request(1), request(2)]; const l = await w.go(), i = by(l, "Ar2");
    ok("what waits in Slack is listed, the newest first", l.connected && l.items.map(x => x.id).join() === "Ar2,Ar1" && l.problem === null, l);
    ok("... with the app, who asked, when and why", i.name === "App 2" && i.by.name === "Dana 2" && i.by.email === "dana2@example.com" && i.askedAt === new Date(T0 - 998000).toISOString() && i.message === "We need this for the builds." && i.team === "Example", i);
    ok("the key goes in the header, never in the address", w.calls.every(c => c.key === TOKEN && !c.url.includes(TOKEN)));
    ok("only the list is asked for: nothing that could approve or refuse", w.calls.every(c => c.method === "admin.apps.requests.list"), w.calls.map(c => c.method)); }
  { const w = setup(); w.list = [request(1)]; await w.go(); const n = w.calls.length; w.list = [request(2), request(1)]; await w.clock.forward(2 * MIN + 1000);
    ok("a new one is there within two minutes, by itself", w.calls.length === n + 1 && w.look().items.length === 2, w.look());
    w.list = [request(2)]; await w.clock.forward(2 * MIN + 1000); ok("one that was answered in Slack goes from the list", w.look().items.map(x => x.id).join() === "Ar2", w.look()); }
  { const all = Array.from({ length: 450 }, (_, i) => request(i + 1)), w = setup({ slack: (m, q) => { const from = +(q.cursor || 0), n = +q.limit; return { ok: true, app_requests: all.slice(from, from + n), response_metadata: { next_cursor: from + n < all.length ? String(from + n) : "" } }; }, judge: () => new Promise(() => {}) });
    const l = await w.go(); ok("a long list is read page by page", l.items.length === 450 && w.calls.length === 3 && l.more === false, [l.items.length, w.calls.length]); }
  { let n = 0; const w = setup({ slack: () => ({ ok: true, app_requests: [request(++n)], response_metadata: { next_cursor: "again" } }), judge: () => new Promise(() => {}) }), l = await w.go();
    ok("a list without an end stops, and says that there is more", n === 10 && l.more === true, [n, l.more]); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T1, E9" }, slack: (m, q) => ({ ok: true, app_requests: q.team_id === "T1" ? [request(1), request(2)] : q.enterprise_id === "E9" ? [request(2), request(3)] : [], response_metadata: {} }) }), l = await w.go();
    ok("named workspaces and the organization are asked one by one, and nothing is listed twice", l.items.map(x => x.id).join() === "Ar3,Ar2,Ar1" && w.calls.every(c => !(c.q.team_id && c.q.enterprise_id)), w.calls.map(c => c.q)); }
  for (const error of ["no_team_or_enterprise_provided", "missing_argument", "team_not_found"]) {
    const w = setup({ slack: (m, q) => m === "auth.teams.list" ? { ok: true, teams: [{ id: "T1", name: "Example" }] } : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "T1" } : q.team_id ? { ok: true, app_requests: [request(1)] } : q.enterprise_id ? { ok: true, app_requests: [request(2)] } : { ok: false, error } }), l = await w.go();
    ok(error + ": it finds the workspaces itself", l.items.length === 2 && l.problem === null, l); const n = w.calls.length; await w.clock.forward(2 * MIN + 1000);
    ok("... and only once", w.calls.slice(n).every(c => c.method === "admin.apps.requests.list" && (c.q.team_id || c.q.enterprise_id)), w.calls.slice(n)); }
  { const w = setup({ slack: m => (m === "admin.apps.requests.list" ? { ok: false, error: "no_team_or_enterprise_provided" } : { ok: false, error: "not_allowed_token_type" }) }), l = await w.go();
    ok("when it cannot find them, it says which setting helps", /SLACK_REQUESTS_TEAMS/.test(l.problem), l); }

  // what the real Slack did on 30 December 2026: a key for the whole organization, no workspace named, "team_not_found"
  { const w = setup({ slack: (m, q) => m === "auth.teams.list" ? { ok: true, teams: [] } : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : q.enterprise_id === "E9" ? { ok: true, app_requests: [request(1)] } : { ok: false, error: "team_not_found" } }), l = await w.go();
    ok("a key that only knows the organization: its requests are listed, and it says that a workspace is missing", l.items.length === 1 && /SLACK_REQUESTS_TEAMS/.test(l.problem || ""), l); await w.clock.forward(11 * MIN); ok("... also the next time", /SLACK_REQUESTS_TEAMS/.test(w.look().problem || ""), w.look().problem); }
  for (const [says, teams, home] of [["the workspace that Sightline's own alerts go to is asked too", [], "T7"], ["... once, when Slack names it as well", [{ id: "T7" }], "T7"]]) {
    const w = setup({ home, slack: (m, q) => m === "auth.teams.list" ? { ok: true, teams } : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : q.team_id === "T7" ? { ok: true, app_requests: [request(1)] } : q.enterprise_id ? { ok: true, app_requests: [] } : { ok: false, error: "team_not_found" } }), l = await w.go();
    ok(says, l.items.length === 1 && l.problem === null && w.calls.filter(c => c.q.team_id === "T7").length === 1, [l.problem, w.calls.map(c => c.q)]); }
  { const over = { home: null, slack: (m, q) => m === "auth.teams.list" ? { ok: true, teams: [] } : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : q.team_id === "T7" ? { ok: true, app_requests: [request(1)] } : q.enterprise_id ? { ok: true, app_requests: [] } : { ok: false, error: "team_not_found" } };
    const w = setup(over); await w.go(); const first = w.look().problem; over.home = "T7"; await w.clock.forward(11 * MIN); ok("a workspace that was not known the first time is looked for again", /SLACK_REQUESTS_TEAMS/.test(first || "") && w.look().problem === null && w.look().items.length === 1, [first, w.look().problem]); }
  { const w = setup({ home: new Error("x"), slack: m => (m.startsWith("auth") ? { ok: false, error: "x" } : { ok: false, error: "team_not_found" }) }), l = await w.go(); ok("nobody knows the workspace: it says which setting helps", /SLACK_REQUESTS_TEAMS/.test(l.problem), l.problem); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T5" }, slack: () => ({ ok: false, error: "team_not_found" }) }), l = await w.go(); ok("a wrong workspace ID is said as that", /T5/.test(l.problem) && /does not know/.test(l.problem), l.problem); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T5" }, slack: () => ({ ok: false, error: "team_access_not_granted" }) }), l = await w.go(); ok("a workspace the app may not look at: it says who can change that", /T5/.test(l.problem) && /admin/.test(l.problem), l.problem); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T5,E9" } }); await w.go(); ok("the log says that reading works, and where", /reading works/.test(w.logs.join()) && /T5, E9/.test(w.logs.join()), w.logs); }

  { const over = { home: "T1", broken: true }, w = setup({ slack: (m, q) => m === "auth.teams.list" ? (over.broken ? new Error("down") : { ok: true, teams: [{ id: "T1" }, { id: "T2" }] }) : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : q.team_id ? { ok: true, app_requests: [request(q.team_id === "T1" ? 1 : 2)] } : q.enterprise_id ? { ok: true, app_requests: [] } : { ok: false, error: "team_not_found" }, home: "T1" });
    const l = await w.go(); ok("asking for the workspaces failed: what was found is shown, with the trouble", l.items.length === 1 && !!l.problem, l.problem); over.broken = false; await w.clock.forward(3 * MIN); ok("... and it asks again the next time, so no workspace is forgotten", w.look().items.length === 2 && w.look().problem === null, w.look()); }
  { const over = { teams: [{ id: "T1" }] }, w = setup({ slack: (m, q) => m === "auth.teams.list" ? { ok: true, teams: over.teams } : m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : q.team_id ? { ok: true, app_requests: [request(q.team_id === "T1" ? 1 : 2)] } : q.enterprise_id ? { ok: true, app_requests: [] } : { ok: false, error: "team_not_found" } });
    await w.go(); over.teams = [{ id: "T1" }, { id: "T2" }]; await w.clock.forward(10 * MIN); const asked = w.calls.filter(c => c.method === "auth.teams.list").length; await w.clock.forward(HR); ok("a workspace the app is added to later is found within an hour, without asking every time", asked === 1 && w.look().items.length === 2, [asked, w.look().items.length]); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T1" }, slack: (m, q) => m === "auth.test" ? { ok: true, enterprise_id: "E9", team_id: "E9" } : { ok: true, app_requests: [request(q.team_id ? 1 : 2)] } }), l = await w.go();
    ok("workspaces named in the settings: the organization itself is still asked", l.items.length === 2 && l.problem === null && w.calls.some(c => c.q.enterprise_id === "E9"), l.items.map(i => i.id)); }
  { const w = setup(); w.list = [request(1)]; await w.go(); w.list = undefined; await w.clock.forward(2 * MIN + 1000); ok("an answer without a list is trouble, not an empty list", w.look().items.length === 1 && !!w.look().problem, w.look()); }
  { const w = setup(); w.list = [request(1, { message: "m".repeat(3900) + " THE END" }), request(2, { message: "m".repeat(9000) })]; await w.go(); await w.clock.forward(1000); const c = n => w.checks.find(x => x.form.name === "App " + n);
    ok("a long message reaches the check whole; one that is too long is marked", c(1).form.purpose.includes("THE END") && !c(1).known.cut && c(2).known.cut === true, [c(1).form.purpose.length, c(2).known.cut]); }
  { let on = false; const w = setup({ judge: () => { if (!on) throw new Error("Claude is busy"); return answer(); } }); w.list = [request(1)]; await w.go(); await w.clock.forward(3 * 24 * HR); const n = w.checks.length; on = true; await w.clock.forward(25 * HR);
    ok("a check that keeps failing is still tried once a day, not given up", n >= 5 && n <= 8 && by(w.look(), "Ar1").state === "done", [n, by(w.look(), "Ar1").state]); }
  { const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sareq-")), clock = clockOf(), all = Array.from({ length: 60 }, (_, i) => request(i + 1)); let n = 0;
    for (let i = 0; i < 3; i++) { const w = setup({ dir, clock }); w.list = all; await w.go(); await clock.forward(3 * MIN); n += w.checks.length; await w.requests.close(); }
    ok("a restart does not start the count of the hour again", n === 20, n); }

  console.log("--- Slack in trouble ---");
  for (const [error, says] of [["missing_scope", /admin\.apps:read/], ["not_an_admin", /owner or admin/], ["token_revoked", /SLACK_REQUESTS_TOKEN/], ["invalid_auth", /SLACK_REQUESTS_TOKEN/], ["token_expired", /expired/], ["app_management_app_not_installed_on_org", /whole organization/], ["feature_not_enabled", /plan/], ["something_new", /something_new/]]) {
    const w = setup({ slack: () => ({ ok: false, error }) }), l = await w.go(); ok(error + " is said in plain words", says.test(l.problem || "") && l.items.length === 0, l.problem); }
  { const w = setup(); w.list = [request(1)]; await w.go(); for (const bad of [() => new Error("no line"), () => ({ status: 503, notJson: true }), () => ({ ok: false, error: "token_revoked" })]) { w.slack = bad; await w.clock.forward(11 * MIN); const l = w.look(); ok("trouble never empties the list, and never looks like \"nothing waits\"", l.items.length === 1 && !!l.problem && l.lastRead === new Date(T0).toISOString(), l); }
    w.slack = () => ({ ok: true, app_requests: [request(1), request(2)] }); await w.clock.forward(11 * MIN); ok("... and when Slack answers again, it goes on by itself", w.look().items.length === 2 && w.look().problem === null, w.look()); }
  { const w = setup(); w.list = [request(1)]; await w.go(); w.slack = () => ({ status: 429, retryAfter: "1500", ok: false, error: "ratelimited" }); await w.clock.forward(2 * MIN + 1000); const n = w.calls.length; await w.clock.forward(24 * MIN);
    ok("asked to slow down, it waits as long as Slack says", w.calls.length === n, w.calls.length - n); await w.clock.forward(2 * MIN); ok("... and no longer", w.calls.length > n); }
  { const w = setup({ env: { SLACK_REQUESTS_TEAMS: "T1,T2" }, slack: (m, q) => (q.team_id === "T1" ? { ok: true, app_requests: [request(1)] } : { ok: false, error: "team_access_not_granted" }) }), l = await w.go();
    ok("one workspace that cannot be read is said, the other is still listed", l.items.length === 1 && /T2/.test(l.problem), l); }
  { const w = setup({ slack: () => ({ ok: false, error: "<b>x</b> " + TOKEN }) }), l = await w.go(); ok("what Slack answers cannot bring in anything but a code", !/[<>]|xoxp/.test(l.problem + w.logs.join()), [l.problem, w.logs]);
    const n = w.logs.length; await w.clock.forward(HR); ok("the log hears of the same trouble once", w.logs.length === n, w.logs); }
  { const w = setup(); w.list = [request(1, { app: { name: "Bad\nname " + "x".repeat(500), app_homepage_url: "javascript:alert(1)", app_directory_url: "https://slack.com.evil.example/apps" } }), { id: "ArX" }, null, { app: { name: "no id" } }]; const l = await w.go(), i = by(l, "Ar1");
    ok("odd things from Slack do no harm: long names are cut, only real web addresses are kept, and only Slack's own count as Slack", i.name.length <= 120 && !/\n/.test(i.name) && i.homepage === null && i.directory === null && l.items.length === 2, l.items.map(x => [x.id, x.homepage, x.directory])); }

  console.log("--- Iris looks at each one ---");
  { const w = setup(); w.list = [request(1, { scopes: [{ name: "chat:write", token_type: "bot" }, { name: "identity.basic", token_type: "user" }] })]; const l = await w.go(), c = w.checks[0], i = by(l, "Ar1");
    ok("a new request is checked by itself, once", w.checks.length === 1 && i.state === "done" && i.answer.title === "Good to approve" && i.checkedAt === new Date(T0).toISOString(), i);
    ok("every permission goes along, also one that does not look like the others", JSON.stringify(c.known.scopes) === JSON.stringify([{ scope: "chat:write", as: "bot" }, { scope: "identity.basic", as: "user" }]), c);
    ok("... and what the app says about itself, and what the person wrote", c.form.name === "App 1" && /Posts a line when build 1 fails/.test(c.form.purpose) && /We need this for the builds/.test(c.form.purpose) && c.known.unstated === false, c.form);
    ok("who asked stays here: the check does not get a name or an address", !/dana/i.test(JSON.stringify([c.form, c.known])), c.form);
    ok("the audit log will say that Sightline did it", c.actor.name === "Sightline"); await w.clock.forward(HR); ok("it is not checked again and again", w.checks.length === 1, w.checks.length); }
  { const w = setup(); w.list = [request(1, { message: "", app: { description: "" } })]; await w.go(); ok("a request without a word about the use says so", w.checks[0].known.unstated === true && w.checks[0].form.purpose.length >= 10, w.checks[0]); }
  { const w = setup(); w.list = [request(1, { scopes: [] })]; const l = await w.go(); ok("a request without permissions is not called fine: nobody can check it", w.checks.length === 0 && by(l, "Ar1").state === "problem" && /no permissions/.test(by(l, "Ar1").problem), l); }
  { const w = setup({ rules: null }); w.list = [request(1)]; let l = await w.go(); ok("without Security's rules it waits", w.checks.length === 0 && by(l, "Ar1").state === "waiting", l);
    w.rules = { text: "x", from: "v1", savedAt: "2026-12-30" }; await w.clock.forward(2 * MIN + 1000); ok("... and is checked once they are there", w.checks.length === 1 && by(w.look(), "Ar1").state === "done");
    w.rules = { text: "y", from: "v2", savedAt: "2026-12-31" }; ok("newer rules: the old answer still shows, marked as old", by(w.look(), "Ar1").old === true && !!by(w.look(), "Ar1").answer, by(w.look(), "Ar1"));
    w.requests.wake(); await tick(); ok("... until it has been checked against the new ones, at once when the server says so", w.checks.length === 2 && by(w.look(), "Ar1").old === false); }
  { const w = setup(); w.list = [request(1)]; await w.go(); w.list = [request(1, { scopes: [{ name: "admin", token_type: "user" }] })]; await w.clock.forward(2 * MIN + 1000); ok("a request that asks for something else now is checked again", w.checks.length === 2 && w.checks[1].known.scopes[0].scope === "admin", w.checks); }
  { let live = 0, most = 0; const w = setup({ judge: async () => { live++; most = Math.max(most, live); await new Promise(r => setImmediate(r)); live--; return answer(); } }); w.list = Array.from({ length: 60 }, (_, i) => request(i + 1)); await w.go(); await tick(); await tick();
    ok("a big backlog: one at a time, twenty in an hour, the newest first", most === 1 && w.checks.length === 20 && w.checks[0].form.name === "App 60" && w.checks[19].form.name === "App 41", [most, w.checks.length]);
    ok("... the others say that they wait", w.look().items.filter(i => i.state === "waiting").length === 40); await w.clock.forward(HR + 3 * MIN); await tick(); ok("... and the next twenty come an hour later", w.checks.length === 40, w.checks.length); }
  { const w = setup({ judge: () => answer({ verdict: "ask", title: "Ask Security", irisProblem: "Iris is busy" }) }); w.list = [request(1)]; const l = await w.go();
    ok("Iris away: what the rules say is shown, with the problem", by(l, "Ar1").state === "done" && by(l, "Ar1").answer.irisProblem === "Iris is busy", l); w.judge = () => answer(); await w.clock.forward(13 * MIN); ok("... and it is tried again by itself", w.checks.length === 2 && by(w.look(), "Ar1").answer.irisProblem === null, w.checks.length); }
  { const w = setup({ judge: () => { throw new Error("boom"); } }); w.list = [request(1)]; await w.go(); ok("a check that fails says why", by(w.look(), "Ar1").state === "problem" && /boom/.test(by(w.look(), "Ar1").problem), w.look()); await w.clock.forward(48 * HR); ok("... and is tried again, but ever more seldom", w.checks.length === 5, w.checks.length); }

  console.log("--- a person asks for it again ---");
  { const w = setup(); w.list = [request(1), request(2)]; await w.go(); const n = w.checks.length; const r = w.requests.again("Ar1", { name: "Dana Admin" }); ok("it says at once that it is on it", by(r, "Ar1").state === "checking", r); await tick();
    ok("... checks that one, in the person's name", w.checks.length === n + 1 && w.checks[n].form.name === "App 1" && w.checks[n].actor.name === "Dana Admin" && by(w.look(), "Ar1").state === "done", w.checks[n]);
    let e = null; try { w.requests.again("nope", {}); } catch (x) { e = x; } ok("one that is not there any more: a clear answer", e && e.status === 404, e && e.message);
    w.rules = null; e = null; try { w.requests.again("Ar1", {}); } catch (x) { e = x; } ok("no rules: a clear answer", e && e.status === 409, e && e.message); }
  { let free; const w = setup({ judge: () => new Promise(r => { free = () => r(answer()); }) }); w.list = [request(1), request(2)]; await w.go(); w.requests.again("Ar1", { name: "Dana Admin" }); w.requests.again("Ar1", { name: "Dana Admin" }); free(); await tick(); free(); await tick();
    ok("two clicks are one check", w.checks.length === 2, w.checks.map(c => c.form.name)); }

  console.log("--- after a restart ---");
  { const w = setup(); w.list = [request(1)]; await w.go(); w.requests.close(); const again = setup({ dir: w.dir, clock: w.clock, slack: () => new Error("no line") }); let l = again.look();
    ok("the answers are still there", l.items.length === 1 && l.items[0].answer.title === "Good to approve", l); await again.go(); again.slack = () => ({ ok: true, app_requests: [request(1)] }); await again.clock.forward(11 * MIN); ok("... and nothing is paid for twice", again.checks.length === 0 && again.look().items[0].state === "done");
    again.requests.close(); const file = path.join(w.dir, "slack-requests.json"); ok("the key is never on the disk, in the log or in what the page gets", !fs.readFileSync(file, "utf8").includes(TOKEN) && !(JSON.stringify(l) + w.logs + again.logs).includes(TOKEN)); ok("only its owner can read the file", (fs.statSync(file).mode & 0o77) === 0);
    fs.writeFileSync(file, "{\"items\":[null,{\"id\":5},{\"id\":\"ArQ\"}]}"); const odd = setup({ dir: w.dir, slack: () => new Error("x") }); let fine = true; try { await odd.go(); } catch { fine = false; } ok("a damaged file does not stop it", fine); }

  console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})();
