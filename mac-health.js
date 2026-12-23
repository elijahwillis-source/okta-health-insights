"use strict";
/*
 * Device health: what osctrl's answers about a device mean, and the score from 0 to 100. Pure: no network, no settings, no clock. osctrl.js does the asking.
 *
 *   SCHEDULED                 the names of osctrl's scheduled queries this reads
 *   normalizeNode(raw)        one device, as osctrl lists it
 *   reading(items)            the newest answer of a scheduled query with one row: { columns, at }, or null when the Mac has not reported it
 *   readings(items)           the same for a list (apps): every row of the newest run
 *   newestVersions(nodes)     the newest version per platform: a Mac is compared with Macs only
 *   scoreDevice(...)          { score, band, parts, why }. What could not be fetched is never counted as fine: then score is null, and `why` says why
 *
 * Bands: healthy, monitor, action, and two without a score: "unchecked" (osctrl did not hand over the readings) and "new" (the Mac has not reported anything yet).
 */

// osquery scheduled queries in osctrl (Environments > corp > Configuration > Schedule). One that is missing there makes its part of the score "partial"
const SCHEDULED = { osVersion: "macos_os_version", disk: "macos_root_disk", battery: "macos_battery", uptime: "macos_uptime", apps: "macos_apps" };

const firstOf = (o, ...keys) => { for (const k of keys) { const v = k.split(".").reduce((x, p) => (x && typeof x === "object" ? x[p] : undefined), o); if (v !== undefined && v !== null && v !== "") return v; } return null; };
const num = v => { const n = +v; return Number.isFinite(n) ? n : null; };
// osctrl/osquery timestamps show up as unix seconds, unix millis or ISO strings depending on the field
function toMs(v) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "number") return v > 1e12 ? v : v > 1e9 ? v * 1000 : null;
  const s = String(v); if (/^\d+$/.test(s)) return toMs(+s);
  const t = Date.parse(s); return Number.isFinite(t) ? t : null;
}

// Field names as osctrl 0.7.0 sends them (seen on the live server): memory and cpu are top-level, the model is under system_info.system. A second name is an older or likely one:
// a field that is renamed one day becomes "unknown" instead of breaking the page.
function normalizeNode(raw) {
  raw = raw || {};
  return {
    uuid: firstOf(raw, "uuid"), hostname: firstOf(raw, "hostname", "localname") || "", localname: firstOf(raw, "localname") || "", serial: firstOf(raw, "hardware_serial", "serial") || "",
    user: firstOf(raw, "username") || "", ip: firstOf(raw, "ip_address") || "", platform: firstOf(raw, "platform") || "", platformVersion: firstOf(raw, "platform_version", "os_version.version") || "",
    model: firstOf(raw, "system_info.system.hardware_model", "hardware_model") || "", cpuBrand: firstOf(raw, "cpu", "system_info.system.cpu_brand") || "", memoryBytes: num(firstOf(raw, "memory", "system_info.system.physical_memory")),
    osqueryVersion: firstOf(raw, "osquery_version") || "", lastSeenMs: toMs(firstOf(raw, "last_seen", "updated_at")), enrolledMs: toMs(firstOf(raw, "enrolled", "created_at"))
  };
}

// A result log item: `columns` is a JSON STRING, and what is in it is either one row or, in osquery's snapshot mode, a list of rows. Logs that only record changes also have
// "removed" rows, which hold the OLD value, sometimes with the same time as the new one: so "added" and "snapshot" go first, and only then the newest. Never trust the list's order.
const OLD = "removed";
function rowsOf(items) {
  const rows = [];
  for (const it of items || []) {
    let c = it.columns; if (typeof c === "string") { try { c = JSON.parse(c); } catch { continue; } }
    for (const columns of Array.isArray(c) ? c : [c]) if (columns && typeof columns === "object") rows.push({ columns, at: toMs(it.created_at) || 0, run: it.created_at, old: it.action === OLD });
  }
  return rows.sort((a, b) => a.old - b.old || b.at - a.at);
}
function reading(items) { const r = rowsOf(items)[0]; return r ? { columns: r.columns, at: r.at || null } : null; }
function readings(items) { const rows = rowsOf(items); return rows.filter(r => !r.old && r.run === rows[0].run).map(r => r.columns); }

// "how far behind": minor versions behind the newest one seen in this fleet. There is no list of Apple's releases here.
const versionRank = v => { const m = String(v || "").match(/(\d+)\.(\d+)/); return m ? +m[1] * 100 + +m[2] : -1; };
const minorGap = (v, newest) => Math.max(0, Math.min(6, versionRank(newest) - versionRank(v)));
function newestVersions(nodes) {
  const best = {}; for (const n of nodes) if (versionRank(n.platformVersion) > versionRank(best[n.platform])) best[n.platform] = n.platformVersion;
  return best;
}

// data: { os, disk, battery, uptime } are readings (null: not reported), failed: { disk: "why" } those that could not be fetched. newest: the newest version on this platform.
// Weights and bands come from the integration spec. A part nobody reported (no battery in a desktop, a query that is not scheduled) is "partial" and costs nothing.
// Memory and crashes have no scheduled query yet, so they are always partial ("Check this Mac" looks at both).
function scoreDevice(n, data, newest, now) {
  const parts = {}, failed = data.failed || {};
  const part = (name, weight, key, fill) => {
    const r = key ? data[key] : null; if (key && failed[key]) { parts[name] = { weight, failed: true, points: null }; return; }
    const p = r ? fill(r.columns) : null; parts[name] = { weight, ...(p || { partial: true, points: weight }) };
  };
  part("osCurrency", 20, "os", c => { const v = firstOf(c, "version") || n.platformVersion, minorsBehind = newest && v ? minorGap(v, newest) : 0; return { value: v || "unknown", minorsBehind, points: Math.max(0, 20 - minorsBehind * 7) }; });
  part("diskFree", 20, "disk", c => { const total = num(firstOf(c, "blocks")), free = num(firstOf(c, "blocks_available", "blocks_free")); if (!total || free === null) return null;
    const pct = Math.max(0, Math.min(100, free / total * 100)); return { freePct: Math.round(pct * 10) / 10, points: Math.round(Math.min(20, pct)) }; });
  part("battery", 15, "battery", c => { const health = String(firstOf(c, "health") || "").trim(); return health ? { health, points: /^good$/i.test(health) ? 15 : /^fair$/i.test(health) ? 9 : 0 } : null; });
  part("memoryHeadroom", 15);
  part("rebootFreshness", 10, "uptime", c => { const days = Math.floor((num(firstOf(c, "total_seconds")) || (num(firstOf(c, "days")) || 0) * 86400) / 86400); return { uptimeDays: days, points: Math.max(0, Math.round(10 - Math.max(0, days - 14) * 0.5)) }; });
  part("crashIndicators", 10);
  const ageMs = n.lastSeenMs ? now - n.lastSeenMs : null;
  parts.agentHealth = { weight: 10, lastSeenMinutesAgo: ageMs === null ? null : Math.round(ageMs / 60000), points: ageMs === null ? 0 : ageMs < 20 * 60000 ? 10 : ageMs < 60 * 60000 ? 6 : 0 };

  const reason = Object.values(failed)[0];
  if (reason) return { score: null, band: "unchecked", parts, why: "Its readings could not be fetched. " + reason };
  if (!["os", "disk", "battery", "uptime"].some(k => data[k])) return { score: null, band: "new", parts, why: "This device has not reported any readings yet. The first ones come within about an hour after it is enrolled." };
  const score = Object.values(parts).reduce((sum, p) => sum + p.points, 0);
  return { score, band: score >= 90 ? "healthy" : score >= 70 ? "monitor" : "action", parts };
}

module.exports = { SCHEDULED, normalizeNode, reading, readings, newestVersions, scoreDevice, firstOf, toMs };
