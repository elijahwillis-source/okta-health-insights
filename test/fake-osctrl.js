"use strict";
/*
 * A fake osctrl 0.7.0 with a whole fleet behind it. The only stand-in for osctrl the tests use.
 *
 * It behaves as the real one does, read from its source (tag v0.7.0) and compared with the live server on 2026-12-23. A fake that is stricter or kinder than
 * osctrl hides faults, so change it only to be more like the real one:
 *   sign-in    one live token per user: a new sign-in ends the one before. A wrong password is a 403 "invalid credentials". More than ten sign-ins a minute: 429.
 *              Without a good "Bearer <token>": 401 as JSON when the caller accepts JSON, else a redirect to /forbidden, which is a 200 HTML page.
 *              A 403 on anything else means that the account may not do that. The token is still good.
 *   devices    pages of 50 unless page_size says otherwise (500 at most); limit and offset are ignored without a word. Last seen first unless sort says otherwise,
 *              and that order changes all the time, because devices keep checking in. `q` looks at the names, the uuid, the address and the user, never at the serial.
 *   readings   (the scheduled queries) one item per run, newest first, its rows in `columns` as a JSON string. Nothing reported: an empty list. Unknown device: 404.
 *   live check a query goes to the devices in uuid_list. Fields osctrl does not know are ignored, and a query that names no device goes to EVERY enrolled device.
 *              One item in the results is one DEVICE's answer, its rows inside `data`, a JSON string {name, result: [...rows], status, message}. A query that fails
 *              on the Mac comes back with status 1, no rows and osquery's own message. A device answers at its next check-in, not at once.
 *
 *   const s = await fake({ macs: 120, checkin: 300, speed: 200 });   s.url, s.queries, s.close()
 *     checkin   real milliseconds between two check-ins of one Mac
 *     speed     how much faster the Macs' own clock runs, so a minute between two check-ins takes no time in a test
 *     answer    (mac, sql, macNow) => rows, or { error: "..." }; anything not answered here gets this file's own rows
 *     readings  (mac) => { macos_battery: [rows of the newest run] or [{ created_at, action, columns }, ...], ... }, laid over a healthy Mac's; null: this Mac has reported nothing
 *     password  the only one that is accepted (without it: any)      delay  milliseconds before each answer
 *   s.asleep   hostnames that never answer          s.stray   a hostname whose answers also turn up in everybody else's results
 *   s.trouble  (method, path) => a status, "hang" (never answers), or nothing: something goes wrong at osctrl
 *   s.calls    every request with a good token      s.logins, s.refused   sign-ins that were tried, and refused as too many      s.most  the most requests at one time
 *   s.evict()  somebody else signs in with the same account
 */
const http = require("http");

// the tables osquery 5.24.1 has on a Mac, as far as the checks use them (memory_info is Linux only)
const MAC_TABLES = new Set(["mounts", "uptime", "processes", "battery", "interface_addresses", "routes", "dns_resolvers", "process_open_sockets", "crashes", "apps",
  "virtual_memory_info", "system_info", "system_controls", "time", "load_average", "system_profiler", "temperature_sensors", "file"]);

module.exports = function fake(o) {
  o = Object.assign({ macs: 120, checkin: 300, speed: 200, delay: 0 }, o);
  const start = Date.now(), macNow = () => start + (Date.now() - start) * o.speed, pad = i => String(i).padStart(3, "0"), iso = ms => new Date(ms).toISOString();
  const macs = Array.from({ length: o.macs }, (_, i) => ({ i, id: i + 1, uuid: "UUID-" + pad(i), hostname: "mac-" + pad(i), localname: "mac-" + pad(i), hardware_serial: "SER" + pad(i), username: "user" + pad(i), ip_address: "192.0.2." + (i % 250),
    platform: "darwin", platform_version: "15.5", osquery_version: "5.24.1", cpu: "Apple M4", memory: "17179869184", system_info: { system: { hardware_model: "Mac16,12" } }, environment: "corp", created_at: iso(start - 9e9), last_seen: iso(start - 60000 - (i % 300) * 1000) }));
  const s = { macs, queries: [], asleep: [], stray: null, macNow, trouble: null, calls: [], logins: 0, refused: 0, most: 0, evict: () => { token = "somebody-else"; } };
  let token = "", open = 0; const signIns = [];

  function rowsOf(mac, sql) {
    const missing = [...sql.matchAll(/\b(?:FROM|JOIN)\s+([a-z_]+)/gi)].map(m => m[1]).find(t => !MAC_TABLES.has(t));
    if (missing) return { error: "no such table: " + missing };
    const own = o.answer && o.answer(mac, sql, macNow()); if (own) return own;
    if (/FROM crashes/.test(sql)) return [];
    // 400 programs, and the busy one is far down the list: 90% of one processor core, all the time
    if (/cpu_ms|user_time/.test(sql)) return Array.from({ length: 400 }, (_, p) => { const ms = p === 299 ? 5000 + (macNow() - start) * 0.9 : 500;
      return { pid: String(p + 1), start_time: String(Math.floor(start / 1000) - 3600), name: p === 299 ? "VideoCall Helper" : "proc" + p, app: p === 299 ? "VideoCall" : "proc" + p, user_time: String(Math.round(ms)), system_time: "0", cpu_ms: String(Math.round(ms)), at_ms: String(Math.round(macNow())) }; });
    if (/FROM mounts/.test(sql)) return [{ path: "/", blocks: "1000", blocks_available: String(mac.i) }];
    return [{ from: mac.hostname }];
  }
  // what the scheduled queries last said: a healthy Mac, unless the test says otherwise
  function readingsOf(mac) {
    const own = o.readings ? o.readings(mac) : {}; if (own === null) return {};
    return Object.assign({ macos_os_version: [{ name: "macOS", version: mac.platform_version, build: "25G83" }], macos_root_disk: [{ path: "/", blocks: "1000000", blocks_size: "4096", blocks_available: "500000", blocks_free: "520000" }],
      macos_battery: [{ health: "Good", cycle_count: "120", max_capacity: "4140", designed_capacity: "4600" }], macos_uptime: [{ days: "2", total_seconds: "190000" }],
      macos_apps: [{ name: "Slack.app", bundle_short_version: "4.39.0", last_opened_time: "1700000000" }, { name: "Google Chrome.app", bundle_short_version: "131.0", last_opened_time: "1700001000" }] }, own);
  }

  const server = http.createServer((q, r) => { let body = ""; s.most = Math.max(s.most, ++open); r.on("close", () => { open--; }); q.on("data", d => body += d).on("end", () => {
    const u = new URL(q.url, "http://x"), p = u.pathname, js = (c, j, more) => setTimeout(() => { r.writeHead(c, { "content-type": "application/json", ...more }); r.end(JSON.stringify(j)); }, o.delay);
    if (p === "/forbidden") { r.writeHead(200, { "content-type": "text/html" }); return r.end("<html><body>Forbidden</body></html>"); }
    const bad = s.trouble && s.trouble(q.method, p); if (bad === "hang") return;
    if (p === "/api/v1/login") {
      const now = Date.now(); s.logins++; while (signIns.length && now - signIns[0] > 60000) signIns.shift();
      if (signIns.length >= 10) { s.refused++; return js(429, { error: "too many requests" }, { "retry-after": "60" }); }
      signIns.push(now); if (bad) return js(bad, { error: "trouble" });
      if (o.password !== undefined && JSON.parse(body).password !== o.password) return js(403, { error: "invalid credentials" });
      token = "tok" + s.logins; return js(200, { token, csrf_token: "c" });
    }
    const h = (q.headers.authorization || "").split("Bearer");
    if (!(h.length === 2 && token && h[1].trim() === token)) { if (/application\/json/i.test(q.headers.accept || "")) return js(401, { error: "unauthorized", code: "unauthorized" }); r.writeHead(302, { location: "/forbidden" }); return r.end(); }
    s.calls.push(q.method + " " + p + u.search);
    if (bad) return js(bad, { error: bad === 403 ? "no access" : "trouble" });

    const list = (l, usual) => { const size = Math.min(500, +u.searchParams.get("page_size") || usual), page = +u.searchParams.get("page") || 1; return js(200, { items: l.slice((page - 1) * size, page * size), page, page_size: size, total_items: l.length, total_pages: Math.max(1, Math.ceil(l.length / size)) }); };
    if (p === "/api/v1/nodes/corp") {
      const k = (u.searchParams.get("q") || "").toLowerCase(), by = u.searchParams.get("sort"), l = macs.filter(m => !k || [m.uuid, m.hostname, m.localname, m.ip_address, m.username].some(v => String(v || "").toLowerCase().includes(k)));
      if (by === "uuid" || by === "hostname") l.sort((a, b) => (a[by] < b[by] ? -1 : 1) * (u.searchParams.get("dir") === "desc" ? -1 : 1));
      else for (let n = (s.calls.length * 37) % (l.length || 1); n > 0; n--) l.push(l.shift());         // last seen first: another order each time
      return list(l, 50);
    }
    const log = /^\/api\/v1\/logs\/result\/corp\/(.+)$/.exec(p);
    if (log) {
      const mac = macs.find(m => m.uuid && m.uuid === decodeURIComponent(log[1]).toUpperCase()), k = u.searchParams.get("q") || ""; if (!mac) return js(404, { error: "node not found" });
      const items = Object.entries(readingsOf(mac)).filter(([name]) => name.includes(k)).flatMap(([name, rows]) => (rows.length && rows[0].columns !== undefined ? rows : [{ created_at: iso(start - 36e5), action: "snapshot", columns: rows }]).map(x => ({ id: 1, uuid: mac.uuid, environment: "corp", name, epoch: 0, counter: 1, ...x, columns: JSON.stringify(x.columns) })));
      items.sort((x, y) => Date.parse(y.created_at) - Date.parse(x.created_at));
      return js(200, { items: items.slice(0, Math.min(1000, +u.searchParams.get("limit") || 100)), type: "result", uuid: mac.uuid, env: "corp", limit: 100 });
    }
    if (p === "/api/v1/queries/corp" && q.method === "POST") {
      const b = JSON.parse(body), ids = (b.uuid_list || []).map(x => String(x).toUpperCase());
      if (ids.some(x => !macs.some(m => m.uuid === x))) return js(404, { error: "node not found" });
      const to = ids.length ? macs.filter(m => ids.includes(m.uuid)) : macs;
      const Q = { name: "query_" + s.queries.length, sql: b.query, exp_hours: b.exp_hours || 0, expected: to.length, asked: to.map(m => m.hostname), items: [] }; s.queries.push(Q);
      const answer = m => { const a = rowsOf(m, Q.sql), failed = !Array.isArray(a); Q.items.push({ id: Q.items.length + 1, created_at: iso(Date.now()), uuid: m.uuid, environment: "corp", name: Q.name, status: failed ? 1 : 0, data: JSON.stringify({ name: Q.name, result: failed ? [] : a, status: failed ? 1 : 0, message: failed ? a.error : "" }) }); };
      if (s.stray) answer(macs.find(m => m.hostname === s.stray));
      for (const m of to) if (!s.asleep.includes(m.hostname)) setTimeout(() => answer(m), o.checkin - ((Date.now() - start + m.i * 7919) % o.checkin)).unref();
      return js(200, { query_name: Q.name });
    }
    const res = /^\/api\/v1\/queries\/corp\/results\/(.+)$/.exec(p), Q = res && s.queries.find(x => x.name === res[1]);
    if (res) return Q ? list(Q.items, 100) : js(404, { error: "query not found" });
    js(404, { error: "not found" });
  }); });
  return new Promise(done => server.listen(o.port || 0, "127.0.0.1", () => { s.url = "http://127.0.0.1:" + server.address().port; s.close = () => { server.closeAllConnections(); server.close(); }; done(s); }));
};
// on its own, for the shell suites: MOCK_O_PORT=4063 node test/fake-osctrl.js
if (require.main === module) module.exports({ port: +process.env.MOCK_O_PORT || 4063 });
