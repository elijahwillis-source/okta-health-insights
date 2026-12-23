"use strict";
/*
 * The live checks on one Mac: what to ask it, and how to read what comes back. Pure: no network, no settings. osctrl.js does the asking.
 *
 * Try every query here on a real Mac before it goes in: `node test/mac-checks-mac.js` runs them all with osqueryi and changes nothing. Three of them
 * were wrong for months because only a made-up osctrl had ever answered them (a table only Linux has, a date compared with a number, half the programs).
 *
 *   RECIPES[key]              { label, sql: [one statement each], read?: [how to read each answer], max?: rows shown }
 *   answerFrom(items, uuid)   this Mac's own answer in osctrl's results: { rows } or { error }, or null while it has not answered
 *   CPU_SQL, cpuBetween       processor use: the same question asked twice, and the difference: the busiest programs, the busiest apps, and the total
 * The check-up ("Check this Mac", mac-checkup.js) asks some of the same questions and says what the answers mean.
 */
const num = v => { const n = v === null || v === undefined || v === "" ? NaN : +v; return Number.isFinite(n) ? n : null; };
const round1 = n => Math.round(n * 10) / 10;

// the app a program belongs to: ".../Google Chrome.app/.../Google Chrome Helper" is Google Chrome. People quit apps, not helpers.
const APP = "coalesce(regex_match(path, '/([^/]+)\\.app/', 1), name) AS app";
// whose program it is: an app people quit themselves, a part of macOS, or something else that runs in the background (on a company Mac often a security tool)
const KIND = "CASE WHEN path LIKE '%/Applications/%.app/%' OR path LIKE '/Users/%.app/%' THEN 'app' WHEN path = '' OR path LIKE '/System/%' OR path LIKE '/Library/Apple/%' OR path LIKE '/bin/%' OR path LIKE '/sbin/%' " +
  "OR (path LIKE '/usr/%' AND path NOT LIKE '/usr/local/%') THEN 'macos' ELSE 'other' END";
const sysctl = (name, field) => `(SELECT current_value FROM system_controls WHERE name = '${name}'${field ? ` AND field_name = '${field}'` : ""})`;

// total_size is what Activity Monitor shows as Memory on a Mac (the "footprint"); resident_size counts shared pages once for every program
const TOP_MEMORY = `SELECT ${APP}, max(${KIND}) AS kind, count(*) AS programs, round(sum(total_size) / 1073741824.0, 2) AS memory_gb FROM processes WHERE total_size > 0 GROUP BY 1 ORDER BY sum(total_size) DESC LIMIT 10`;
// macOS has no memory_info table (that one is Linux only). The counts are in pages; the page size and the pressure level are macOS's own.
const MEMORY = "SELECT s.physical_memory, v.anonymous, v.purgeable, v.file_backed, v.free, v.speculative, v.wired, v.compressor, " +
  `${sysctl("hw.pagesize")} AS page_size, ${sysctl("kern.memorystatus_vm_pressure_level")} AS pressure_level, ${sysctl("vm.swapusage", "xsu_used")} AS swap_used_mb FROM virtual_memory_info v, system_info s`;
// a crash's datetime is the Mac's local time as text ("2026-12-23 12:21:29.0954 -0800"), so it is compared with local time as text
const CRASHES = "SELECT coalesce(nullif(identifier, ''), path) AS program, exception_type, count(*) AS crashes, min(datetime) AS first, max(datetime) AS last FROM crashes " +
  "WHERE datetime > strftime('%Y-%m-%d %H:%M:%S', 'now', 'localtime', '-7 days') GROUP BY 1, 2 ORDER BY crashes DESC LIMIT 20";

// `sql` is an ARRAY: osctrl runs one statement per query, so several in one string only ever answer the first
const RECIPES = {
  disk_full: { label: "Is the disk full?", sql: ["SELECT * FROM mounts WHERE path = '/'"] },
  slow: { label: "Why is it slow?", sql: ["SELECT * FROM uptime", TOP_MEMORY], cpu: true },
  battery: { label: "Battery problems?", sql: ["SELECT * FROM battery"], read: [rows => rows.map(withCapacity)] },
  // the process_open_sockets join answers "which app is actually using the network", not just interface/route/DNS config
  network: { label: "Network issues?", sql: [
    "SELECT * FROM interface_addresses", "SELECT * FROM routes", "SELECT * FROM dns_resolvers",
    "SELECT p.name, p.pid, s.local_address, s.local_port, s.remote_address, s.remote_port, s.protocol FROM process_open_sockets s JOIN processes p ON p.pid = s.pid WHERE s.remote_address != '' ORDER BY p.name LIMIT 50"
  ] },
  crashing: { label: "Is it crashing?", sql: [CRASHES] },
  // without the 300 or so that come with macOS, so the ones somebody installed all fit
  installed_apps: { label: "What's installed?", sql: ["SELECT name, bundle_short_version AS version, last_opened_time FROM apps WHERE path NOT LIKE '/System/%' ORDER BY name"], max: 500 },
  memory: { label: "Memory pressure?", sql: [MEMORY, TOP_MEMORY], read: [memoryNow] }
};

/* ------------------------------------------------------------------------------------------------ reading the answers */
// osctrl's results hold one item per DEVICE. Only the item of the Mac that was asked counts: the device's rows are inside `data`, a JSON string
// {name, result: [...rows], status, message}, and a query that failed on the Mac comes back with a status other than 0 and osquery's own message.
function answerFrom(items, uuid) {
  const id = String(uuid || "").toUpperCase(), item = id && (Array.isArray(items) ? items : []).find(i => i && String(i.uuid || "").toUpperCase() === id);
  if (!item) return null;
  let d = item.data; if (typeof d === "string") { try { d = JSON.parse(d); } catch { d = null; } }
  if (!d || typeof d !== "object") return { error: "The Mac answered, but the answer could not be read." };
  if (num(item.status) || num(d.status)) return { error: "The Mac could not run this check: " + String(d.message || "no reason given").slice(0, 200) };
  return { rows: Array.isArray(d.result) ? d.result : [] };
}

/* ----------------------------------------------------------------------------------------------------- processor use */
// macOS only keeps a running total per program (user_time and system_time, in milliseconds since it started), so "how busy is it now" takes two
// samples. A Mac answers at its next check-in, about a minute apart, so the time between them comes from the Mac's own clock, inside the samples.
const QUIET_MS = 200;   // a program that has used less than this in its whole life is left out of a sample, which halves its size
const CPU_SQL = `SELECT pid, start_time, name, ${APP}, ${KIND} AS kind, user_time + system_time AS cpu_ms, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) AS at_ms FROM processes WHERE user_time + system_time >= ${QUIET_MS}`;
function cpuBetween(before, after) {
  const from = before.length ? num(before[0].at_ms) : null, to = after.length ? num(after[0].at_ms) : null, ms = to - from;
  if (from === null || to === null || ms < 1000) return { error: "The two processor samples could not be compared." };
  const key = r => r.pid + "|" + r.start_time;   // a number is used again once its program has quit, so the number alone is not the program
  const was = new Map(before.map(r => [key(r), num(r.cpu_ms) || 0]));
  const all = after.map(r => {
    const newer = num(r.start_time) * 1000 >= from - 1000, had = was.has(key(r)) ? was.get(key(r)) : newer ? 0 : QUIET_MS;
    return { r, part: Math.max(0, (num(r.cpu_ms) || 0) - had) / ms };
  }), byApp = new Map(), busiest = list => list.filter(x => x.part >= 0.01).sort((a, b) => b.part - a.part).slice(0, 10), percent = part => Math.round(part * 100);
  for (const { r, part } of all) { const x = byApp.get(r.app) || { app: r.app, kind: r.kind, programs: 0, part: 0 }; x.programs++; x.part += part; byApp.set(r.app, x); }   // a browser is twenty programs: together they can be the busiest
  return { seconds: Math.round(ms / 1000), totalPercent: percent(all.reduce((n, x) => n + x.part, 0)),
    rows: busiest(all).map(({ r, part }) => ({ app: r.app, kind: r.kind, program: r.name, pid: r.pid, cpuPercent: percent(part) })), apps: busiest([...byApp.values()]).map(({ part, ...x }) => ({ ...x, cpuPercent: percent(part) })) };
}

/* ------------------------------------------------------------------------------------------------ memory and battery */
const PRESSURE = { 1: "normal", 2: "warning", 4: "critical" };   // kern.memorystatus_vm_pressure_level: the green, yellow and red of Activity Monitor
function memoryNow(rows) {
  return rows.map(r => {
    const page = num(r.page_size), gb = (...pages) => { const all = pages.map(num); return page && all.every(p => p !== null) ? round1(all.reduce((a, b) => a + b, 0) * page / 1073741824) : null; };
    const apps = num(r.anonymous) !== null && num(r.purgeable) !== null ? num(r.anonymous) - num(r.purgeable) : null, total = num(r.physical_memory), swap = num(r.swap_used_mb);
    return { totalGB: total === null ? null : round1(total / 1073741824), usedGB: gb(apps, r.wired, r.compressor), appsGB: gb(apps), wiredGB: gb(r.wired), compressedGB: gb(r.compressor),
      cachedFilesGB: gb(r.file_backed, r.purgeable), freeGB: gb(r.free, r.speculative), swapUsedGB: swap === null ? null : round1(swap / 1024), pressure: PRESSURE[num(r.pressure_level)] || "unknown" };
  });
}
// max_capacity and designed_capacity are both mAh. macOS works its own percentage out differently, so System Settings can say a few points more.
function withCapacity(b) {
  if (!b) return null;
  const now = num(b.max_capacity), first = num(b.designed_capacity);
  return { ...b, capacityPercent: now !== null && first ? Math.min(100, Math.round(now / first * 100)) : null };
}

module.exports = { RECIPES, answerFrom, CPU_SQL, cpuBetween, MEMORY, TOP_MEMORY, KIND, memoryNow, withCapacity, num, round1 };
