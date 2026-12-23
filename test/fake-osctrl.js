"use strict";
/*
 * A fake osctrl 0.7.0 with a whole fleet behind it, for the live checks on one Mac.
 *
 * It behaves as the real one does, read from its source (tag v0.7.0) and compared with the live server on 2026-12-23:
 *   - a query goes to the devices in uuid_list. Fields osctrl does not know are ignored without a word, and a query that names no device goes to EVERY
 *     enrolled device. That is how a check of one Mac once went to all of them: a fake that is stricter or kinder than osctrl would hide it again.
 *   - one item in the results is one DEVICE's answer. Its rows are inside `data`, a JSON string: {name, result: [...rows], status, message}.
 *   - a query that fails on the Mac also comes back, with status 1, no rows and osquery's own message ("no such table: memory_info").
 *   - a device answers at its next check-in, not at once.
 *
 *   const s = await fake({ macs: 120, checkin: 300, speed: 200 });   s.url, s.queries, s.close()
 *     checkin  real milliseconds between two check-ins of one Mac
 *     speed    how much faster the Macs' own clock runs, so a minute between two check-ins takes no time in a test
 *     answer   (mac, sql, macNow) => rows, or { error: "..." }; anything not answered here gets this file's own rows
 *   s.asleep   hostnames that never answer          s.stray   a hostname whose answers also turn up in everybody else's results
 */
const http = require("http");

// the tables osquery 5.24.1 has on a Mac, as far as the checks use them (memory_info is Linux only)
const MAC_TABLES = new Set(["mounts", "uptime", "processes", "battery", "interface_addresses", "routes", "dns_resolvers", "process_open_sockets", "crashes", "apps",
  "virtual_memory_info", "system_info", "system_controls", "time", "load_average", "system_profiler", "temperature_sensors", "file"]);

module.exports = function fake(o) {
  o = Object.assign({ macs: 120, checkin: 300, speed: 200 }, o);
  const start = Date.now(), macNow = () => start + (Date.now() - start) * o.speed, pad = i => String(i).padStart(3, "0");
  const macs = Array.from({ length: o.macs }, (_, i) => ({ i, uuid: "UUID-" + pad(i), hostname: "mac-" + pad(i), hardware_serial: "SER" + pad(i), platform: "darwin", platform_version: "15.5", last_seen: new Date(start - 60000).toISOString() }));
  const s = { macs, queries: [], asleep: [], stray: null, macNow };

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

  const server = http.createServer((q, r) => { let body = ""; q.on("data", d => body += d).on("end", () => {
    const u = new URL(q.url, "http://x"), p = u.pathname, js = (c, j) => { r.writeHead(c, { "content-type": "application/json" }); r.end(JSON.stringify(j)); };
    if (p === "/api/v1/login") return js(200, { token: "tok" });
    if (q.headers.authorization !== "Bearer tok") return js(401, { error: "unauthorized" });
    const list = l => { const size = Math.min(500, +u.searchParams.get("page_size") || 50), page = +u.searchParams.get("page") || 1; return js(200, { items: l.slice((page - 1) * size, page * size), page, page_size: size, total_items: l.length, total_pages: Math.ceil(l.length / size) }); };
    if (p === "/api/v1/nodes/corp") { const k = (u.searchParams.get("q") || "").toLowerCase(); return list(macs.filter(m => !k || [m.uuid, m.hostname].some(v => v.toLowerCase().includes(k)))); }
    if (p === "/api/v1/queries/corp" && q.method === "POST") {
      const b = JSON.parse(body), ids = (b.uuid_list || []).map(x => String(x).toUpperCase());
      if (ids.some(x => !macs.some(m => m.uuid === x))) return js(404, { error: "node not found" });
      const to = ids.length ? macs.filter(m => ids.includes(m.uuid)) : macs;
      const Q = { name: "query_" + s.queries.length, sql: b.query, exp_hours: b.exp_hours || 0, expected: to.length, asked: to.map(m => m.hostname), items: [] }; s.queries.push(Q);
      const answer = m => { const a = rowsOf(m, Q.sql), bad = !Array.isArray(a); Q.items.push({ id: Q.items.length + 1, created_at: new Date().toISOString(), uuid: m.uuid, environment: "corp", name: Q.name, status: bad ? 1 : 0, data: JSON.stringify({ name: Q.name, result: bad ? [] : a, status: bad ? 1 : 0, message: bad ? a.error : "" }) }); };
      if (s.stray) answer(macs.find(m => m.hostname === s.stray));
      for (const m of to) if (!s.asleep.includes(m.hostname)) setTimeout(() => answer(m), o.checkin - ((Date.now() - start + m.i * 7919) % o.checkin)).unref();
      return js(200, { query_name: Q.name });
    }
    const res = /^\/api\/v1\/queries\/corp\/results\/(.+)$/.exec(p), Q = res && s.queries.find(x => x.name === res[1]);
    if (res) return Q ? list(Q.items) : js(404, { error: "query not found" });
    js(404, { error: "not found" });
  }); });
  return new Promise(done => server.listen(o.port || 0, "127.0.0.1", () => { s.url = "http://127.0.0.1:" + server.address().port; s.close = () => { server.closeAllConnections(); server.close(); }; done(s); }));
};
// on its own, for the shell suites: MOCK_O_PORT=4063 node test/fake-osctrl.js
if (require.main === module) module.exports({ port: +process.env.MOCK_O_PORT || 4063 });
