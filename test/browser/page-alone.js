// The page on its own, in a real browser: made-up answers instead of a server, and a clock that stands still. Nothing to start, no ports.
//   const { page, w, calls, refresh, close } = await require("./page-alone.js").open({ world: {...} });
// w is what the "server" knows; change it, then refresh(), and the page sees the new answers. PAGE_DIR=<folder> runs another version of public/.
const { chromium } = require("playwright"), fs = require("fs"), path = require("path");
const PUB = path.resolve(process.env.PAGE_DIR || path.join(__dirname, "../../public"));
const TYPES = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon" };
const NOW = Date.parse("2026-12-22T12:00:00.000Z");

// one Okta error about one person, the shape the server sends
let n = 0;
const fail = (minutesAgo, login, app, reason, more) => Object.assign({ id: "e" + (++n), published: new Date(NOW - minutesAgo * 6e4).toISOString(), eventType: "application.provision.user.push", displayMessage: "Automatic provisioning", severity: "WARN",
  ip: "192.0.2.1", city: null, region: null, country: null, outcome: { result: "FAILURE", reason }, actor: { id: "sys", type: "SystemPrincipal", alternateId: "system@okta.com", displayName: "Okta System" },
  target: [{ type: "User", id: "u-" + login, alternateId: login, displayName: login }, { type: "AppInstance", id: "0oa" + app, alternateId: app, displayName: app }] }, more);
// one Google grant
const grant = (minutesAgo, who, app, scopes, more) => Object.assign({ id: "g" + (++n), time: NOW - minutesAgo * 6e4, actor: who, ip: "192.0.2.9", type: "authorize", app, clientId: app.toLowerCase().replace(/\W/g, "") + ".apps.example.com", scopes, rejection: "", api: "", method: "", count: 1 }, more);
// how far a security scan is, the shape the server sends
const scanned = more => Object.assign({ state: "done", step: "accounts", searchedDays: 30, startedAt: new Date(NOW - 9000).toISOString(), finishedAt: new Date(NOW).toISOString(), failuresAndDeniesScanned: 1240, truncatedByLimit: false, reachesBackTo: new Date(NOW - 30 * 864e5).toISOString(),
  passwordSprayIndicators: [], possibleCompromisedAccounts: [], accountsToCheck: 15, accountsChecked: 15, accountsNotChecked: 0 }, more);
const device = (hostname, serial, more) => Object.assign({ hostname, serial, uuid: "uuid-" + serial, platform: "darwin", platformVersion: "15.1", lastSeen: new Date(NOW - 6e5).toISOString(), health: { score: 92, band: "healthy" } }, more);

async function open({ world = {}, view = "overview", width = 1440, height = 900, reducedMotion = "reduce" } = {}) {
  const w = Object.assign({ events: [], google: [], devices: [], spray: [], compromised: [], approvals: [], suppressions: [], alerts: [], slack: null, assistant: true, deviceWait: () => null, check: () => ({ status: 200, json: { state: "none" } }), me: {}, explain: () => "What it means.", apps: [], user: () => ({ events: [] }), app: () => ({ events: [] }) }, world), calls = [];
  const browser = await chromium.launch(), ctx = await browser.newContext({ viewport: { width, height }, colorScheme: "light", reducedMotion }), page = await ctx.newPage(), errors = [];
  await ctx.addInitScript(() => { try { localStorage.setItem("okta.pname", JSON.stringify("Dana Admin")); } catch (e) { /* ignore */ } });
  // how many answers the page is waiting for or still reading (see quiet, below)
  await ctx.addInitScript(() => { let n = 0; const real = window.fetch, count = p => { n++; const done = () => setTimeout(() => { n--; }, 0); p.then(done, done); return p; };
    window.fetch = (...a) => count(real(...a).then(r => { const json = r.json.bind(r); r.json = () => count(json()); return r; })); window.__waiting = () => n; });
  page.setDefaultTimeout(5000); page.on("pageerror", e => errors.push(e.message)); await page.clock.setFixedTime(NOW);
  if (process.env.SLOW) await (await ctx.newCDPSession(page)).send("Emulation.setCPUThrottlingRate", { rate: +process.env.SLOW });      // SLOW=8: as if the computer were 8 times slower
  // a change of the shared rules: w.save(path, how, body) says what the server does with it ({ fail, status } refuses it)
  const policyNow = () => ({ suppressions: w.suppressions, approvals: w.approvals, alertRules: null, geoRules: [], meta: Object.assign({ version: 1, persistent: true, canEdit: true, actor: { name: "unknown" }, roleBased: false, slackRules: !!(w.slackRules && w.slackRules.configured) }, w.meta) });
  const answers = {
    "/api/slack-apps": () => Object.assign({ requests: w.requests || { connected: false, items: [] } }, w.slackRules || { configured: false }), "/api/slack-apps/requests/check": (u, how, body) => w.again(body), "/api/slack-apps/requests/decide": (u, how, body) => w.decide(body),
    "/api/slack-apps/check": (u, how, body) => w.checkApp(body),
    "/api/policy/slack-rules": (u, how, body) => { const no = w.save(how, body, u); return no || policyNow(); },
    "/api/me": () => Object.assign({ authenticated: true, name: "Open access", email: "", role: "owner", via: "open", roleBased: false, assistantRole: "user" }, w.me),
    "/api/status": () => ({ live: true, org: "example", assistant: w.assistant, serverTime: NOW, eventCount: w.events.length, appCount: 0, lastPollOk: new Date(NOW).toISOString(), lastError: null, catchingUp: false, lookbackDays: 7, catchUp: { headCaughtUp: true, historyDone: true, pct: 100 }, lookup: true, appLookup: true,
      google: { configured: w.google.length > 0, admin: "admin@example.com", events: w.google.length, lookbackDays: 30, newest: NOW, seq: w.google.length, epoch: 1 }, osctrl: { configured: w.devices.length > 0 }, slack: { configured: !!w.slack } }),
    "/api/events": () => ({ serverTime: NOW, total: w.events.length, events: w.events }),
    "/api/apps": () => ({ apps: w.apps.map(a => a.label), items: w.apps }),
    // one person, one app: w.user(what was asked, days) and w.app(ids, days) give { events } or { fail: "why" }, or a promise of it (Okta takes its time)
    "/api/user-events": u => w.user(u.searchParams.getAll("q"), +u.searchParams.get("days")), "/api/app-events": u => w.app(u.searchParams.getAll("id"), +u.searchParams.get("days")), "/api/alerts/feed": () => ({ serverTime: NOW, alerts: w.alerts }), "/api/slack": () => w.slack || { configured: false },
    "/api/policy": () => policyNow(), "/api/policy/audit": () => ({ rows: w.audit || [] }),
    "/api/google/events": () => ({ events: w.google, total: w.google.length, seq: w.google.length, epoch: 1, serverTime: NOW }),
    // the security scan: w.scan(how, body, days) gives how far it is, as the server says it; without it the scan is done at once and found w.spray and w.compromised
    "/api/security/scan": (u, how, body) => w.scan ? w.scan(how, body, +u.searchParams.get("days")) : scanned({ passwordSprayIndicators: w.spray, possibleCompromisedAccounts: w.compromised }),
    "/api/osctrl/devices": u => w.deviceList ? w.deviceList(u.searchParams.get("q") || "") : { devices: w.devices, total: w.devices.length, left: 0 },      // null: osctrl is in trouble
  };
  // the device list and one device: a name that fits several devices is refused, as the real server does
  const oneDevice = q => { const m = w.devices.filter(d => [d.uuid, d.hostname, d.serial].includes(q));
    return m.length === 1 ? { status: 200, json: { identity: m[0], os: { version: m[0].platformVersion }, battery: m[0].battery || null, notRead: [], health: { parts: {}, ...m[0].health }, ...m[0].detail } } : { status: 404, json: { error: m.length ? "Several devices match that." : "No enrolled device matching that was found." } }; };
  let held = 0; const hold = async x => { if (!x || !x.then) return x; held++; try { return await x; } finally { held--; } };      // an answer the test keeps back until it says so
  await page.route("**/*", async route => {
    const u = new URL(route.request().url()), p = u.pathname;
    if (p.startsWith("/api/")) {
      const body = route.request().postDataJSON(); calls.push({ path: p, search: u.search, body });
      const ck = /^\/api\/osctrl\/devices\/([^/]+)\/check$/.exec(p);      // "Check this Mac": w.check(which, "POST" or "GET") gives { status, json }
      if (ck) return route.fulfill(await hold(w.check(decodeURIComponent(ck[1]), route.request().method()))).catch(() => {});
      const dv = /^\/api\/osctrl\/devices\/(.+)$/.exec(p);
      if (dv) { const q = decodeURIComponent(dv[1]), a = oneDevice(q); await hold(w.deviceWait(q)); return route.fulfill(a).catch(() => {}); }
      if (p === "/api/explain-error") return route.fulfill({ json: { text: await hold(w.explain(body)), cached: false } }).catch(() => {});
      if (p === "/api/chat") return route.fulfill({ json: { text: "Iris answers." } });
      const j = answers[p] ? await hold(answers[p](u, route.request().method(), body)) : null; if (j && j.fail) return route.fulfill({ status: j.status || 502, json: { error: j.fail } }).catch(() => {}); return route.fulfill(j ? { json: j } : { status: answers[p] ? 502 : 404, json: { error: answers[p] ? "osctrl lookup failed: osctrl did not answer within 20 seconds." : "not found" } });
    }
    const f = path.join(PUB, p === "/" ? "index.html" : decodeURIComponent(p));
    if (!f.startsWith(PUB + path.sep) || !fs.existsSync(f)) return route.fulfill({ status: 404, body: "" });
    return route.fulfill({ contentType: TYPES[path.extname(f)] || "application/octet-stream", body: fs.readFileSync(f) });
  });
  await page.goto("http://sightline.test/#/" + view); await page.waitForSelector("#kpis .kpi", { state: "attached" }).catch(e => { throw new Error("the page did not start: " + (errors[0] || e.message)); });
  // Waits until the page is at rest: every answer has arrived and been read (except the ones the test keeps back) and nothing is moving any more.
  // Use this instead of a fixed time: a busy computer needs longer than any number you would pick.
  const quiet = async () => { for (let calm = 0, end = Date.now() + 20000; calm < 3;) {
    const s = await page.evaluate(() => ({ waiting: window.__waiting(), moving: document.getAnimations().some(a => a.playState === "running" && a.effect.getComputedTiming().endTime !== Infinity) }));
    calm = s.waiting === held && !s.moving ? calm + 1 : 0; if (Date.now() > end) throw new Error("the page did not come to rest: " + JSON.stringify(s)); await new Promise(r => setTimeout(r, 15)); } };
  const refresh = async () => { await page.evaluate(() => document.querySelector("#btnLive").click()); await quiet(); };      // what the page does by itself every minute
  const go = async v => { await page.click('#side [data-view="' + v + '"]'); await quiet(); };
  return { page, w, calls, errors, quiet, refresh, go, close: () => browser.close() };
}
// one alert the server raised; slack is what happened to its message
const alert = (minutesAgo, slack, more) => { const at = new Date(NOW - minutesAgo * 6e4).toISOString(), id = "sa_" + (++n); return Object.assign({ id, createdAt: at, ts: at, ruleId: "r1", ruleName: "Too many errors", type: "spike", severity: "warn", title: "Alert " + id, body: "12 errors in the last hour", link: { view: "errors" }, slack }, more); };
module.exports = { open, fail, grant, device, alert, scanned, NOW };
