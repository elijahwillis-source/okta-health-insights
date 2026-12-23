"use strict";
/*
 * osctrl, the fleet of Macs (read only, zero dependencies): the list with every device's health, one device, and the live checks on one Mac.
 *
 * It never writes, carves or remediates anything; the account it uses may not even do so. The work is split up:
 *   osctrl-session.js  signing in, and every request to osctrl
 *   mac-health.js      what the answers of the scheduled queries mean, and the score (pure)
 *   mac-checks.js      the live checks: what to ask, and how to read the answer (pure)
 *   mac-checkup.js     "Check this Mac"
 * What is left here is asking: which devices there are, what they last reported, and how to do that for a thousand of them without flooding osctrl.
 *
 *   devices(q)         every device that fits q, with its health as far as it is known: { devices, total, left }. The names come at once. `left` is how many are still being
 *                      looked at, a few at a time, so ask again a moment later. Nothing is asked twice, however many people have the page open.
 *   deviceDetail(q)    one device, by osctrl's id, a serial number, or (part of) a name
 *
 * The list and the detail share one memory (`known`) of what each device last reported, so they can never show two different scores.
 *
 * Settings (environment):
 *   OSCTRL_API_URL, OSCTRL_API_USER, OSCTRL_API_PASSWORD   where, and the read-only service account
 *   OSCTRL_ENV                the osctrl environment name (default "corp")
 *   OSCTRL_TIMEOUT_MS         how long to wait for one answer from osctrl (default 20000)
 *   OSCTRL_RESULTS_CACHE_MS   how long what a device last reported is remembered (default 300000: the Macs report about once an hour)
 *   OSCTRL_QUERY_TIMEOUT_MS   how long a live check waits for the Mac to answer (default 120000)
 *   OSCTRL_QUERY_POLL_MS      how often to look while waiting (default 3000)
 *   OSCTRL_CPU_SAMPLE_MS      the least time between the "slow" check's two processor samples (default 20000)
 */
const { createSession } = require("./osctrl-session"), { SCHEDULED, normalizeNode, reading, readings, newestVersions, scoreDevice, firstOf, toMs } = require("./mac-health");
const { RECIPES, answerFrom, CPU_SQL, cpuBetween, withCapacity } = require("./mac-checks"), { createCheckups } = require("./mac-checkup");

const PAGE = 500;                     // devices per page, the most osctrl gives
const LIST_MS = 10000, FIND_MS = 60000;   // how old the list of devices may be, for the page and for finding one device
const AT_ONCE = 4;                    // devices looked at side by side, four questions each
const RETRY_MS = 15000, GIVE_UP = 3;  // a device that could not be read is tried again after a while; when this many in a row fail, it is osctrl, and the rest is not tried
const HEALTH = { os: SCHEDULED.osVersion, disk: SCHEDULED.disk, battery: SCHEDULED.battery, uptime: SCHEDULED.uptime };      // what the score is made of

function createOsctrl(env, log) {
  const cfg = {
    apiUrl: (env.OSCTRL_API_URL || "").replace(/\/+$/, ""), user: env.OSCTRL_API_USER || "", password: env.OSCTRL_API_PASSWORD || "", timeoutMs: Math.max(100, +env.OSCTRL_TIMEOUT_MS || 20000),
    envName: (env.OSCTRL_ENV || "corp").trim(), queryTimeoutMs: Math.max(5000, +env.OSCTRL_QUERY_TIMEOUT_MS || 120000),
    queryPollMs: Math.max(500, +env.OSCTRL_QUERY_POLL_MS || 3000), resultsCacheMs: Math.max(1000, +env.OSCTRL_RESULTS_CACHE_MS || 300000),
    cpuSampleMs: Math.max(1000, +env.OSCTRL_CPU_SAMPLE_MS || 20000)
  };
  const configured = !!(cfg.apiUrl && cfg.user && cfg.password), session = createSession(cfg), ENV = encodeURIComponent(cfg.envName);
  const itemsOf = j => Array.isArray(j) ? j : (j && j.items) || [];

  /* -------------------------------------------------------------- which devices there are */
  let fleet = { at: 0, nodes: [], newest: {} }, walking = null;
  const idOf = n => n.uuid || n.hostname || n.serial;
  // osctrl hands out pages, and puts the device it saw last first unless told otherwise. That order moves while we read, so a device could slip from page 2 to a page 1 we already
  // have: sort by uuid, which stands still.
  async function walk() {
    const seen = new Map();
    for (let page = 1, before = -1; seen.size > before; page++) {
      const j = await session.get("/api/v1/nodes/" + ENV + "?page=" + page + "&page_size=" + PAGE + "&sort=uuid&dir=asc"); before = seen.size;
      for (const n of itemsOf(j).map(normalizeNode)) seen.set(idOf(n), n);
      if (page >= (j.total_pages || 1)) break;
    }
    for (const id of known.keys()) if (!seen.has(id)) known.delete(id);
    const names = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
    return fleet = { at: Date.now(), nodes: [...seen.values()].sort((a, b) => names.compare(a.hostname, b.hostname)), newest: newestVersions([...seen.values()]) };
  }
  function devicesNow(maxAge) {
    if (Date.now() - fleet.at < maxAge) return Promise.resolve(fleet);
    if (!walking) { walking = walk(); const done = () => { walking = null; }; walking.then(done, done); }
    return walking;
  }
  const lower = v => String(v || "").toLowerCase();
  const fits = (n, q) => [n.uuid, n.hostname, n.localname, n.serial, n.user, n.ip].some(v => lower(v).includes(q)), is = (n, q) => [n.uuid, n.hostname, n.localname, n.serial].some(v => lower(v) === q);
  // One device: the one whose id, name or serial number is exactly this, else the one it is a part of. A device that is not in the list we have may have been enrolled since.
  async function resolveDevice(q) {
    const query = String(q || "").trim(), ql = query.toLowerCase(); if (ql.length < 2) return { error: "Provide a device name, hostname or serial number (at least 2 characters)." };
    const look = f => { const exact = f.nodes.filter(n => is(n, ql)); return exact.length ? exact : f.nodes.filter(n => fits(n, ql)); };
    let found = look(await devicesNow(FIND_MS)); if (!found.length) found = look(await devicesNow(0));
    if (!found.length) return { error: `No enrolled device matching "${query}" was found.` };
    if (found.length > 1) return { error: found.length + " devices match that. Ask which one is meant: the serial number tells them apart.", matches: found.slice(0, 10).map(n => (n.hostname || "(no name)") + ", serial " + (n.serial || "unknown")) };
    return { node: found[0] };
  }

  /* ---------------------------------------------------------- what each device last reported */
  // osctrl's scheduled queries land in the device's own result log: GET /api/v1/logs/result/<env>/<uuid>?q=<name>, newest first. (/queries/<env>/results/ is for live checks only.)
  // `q` searches in the text, so the answers of another query with a longer name can be among them.
  async function logOf(n, name, limit) {
    if (!n.uuid) throw new Error("osctrl has no id for this device.");
    const items = itemsOf(await session.get("/api/v1/logs/result/" + ENV + "/" + encodeURIComponent(n.uuid) + "?q=" + encodeURIComponent(name) + "&limit=" + limit)), ours = items.filter(x => !x.name || x.name.endsWith(name));
    return !ours.length && items.length === limit && limit < 1000 ? logOf(n, name, 1000) : ours;      // only the other one's answers so far: look further back
  }
  const known = new Map(), asking = new Map();       // device id -> { at, data }, and the ones being asked for right now
  const broken = e => Object.keys(e.data.failed).length > 0, keep = e => broken(e) ? RETRY_MS : cfg.resultsCacheMs, fresh = e => !!e && Date.now() - e.at < keep(e);
  function readDevice(n, again) {      // again: somebody is waiting for this one device, so what went wrong a moment ago is tried once more
    const id = idOf(n), e = known.get(id); if (fresh(e) && !(again && broken(e))) return Promise.resolve(e.data);
    if (!asking.has(id)) asking.set(id, (async () => {
      const data = { failed: {} };
      await Promise.all(Object.entries(HEALTH).map(async ([k, name]) => { try { data[k] = reading(await logOf(n, name, 5)); } catch (err) { data.failed[k] = err.message; } }));
      known.set(id, { at: Date.now(), data }); asking.delete(id); return data;
    })());
    return asking.get(id);
  }
  const healthOf = (n, data) => scoreDevice(n, data, fleet.newest[n.platform], Date.now());

  // The whole list, a few devices at a time, in the background. It goes in rounds, and in one round every device has one turn: the page asks again until nothing is left, and with
  // devices coming back while the round is still going (one that keeps failing, or a fleet that takes longer than its readings are remembered) that would never happen.
  const todo = new Map(); let busy = 0, run = null, ended = 0;       // run: how this round goes
  function readAll(nodes) {
    for (const n of nodes) { const id = idOf(n), e = known.get(id); if (!asking.has(id) && (!e || (!run && !fresh(e) && Date.now() - ended >= keep(e)))) todo.set(id, n); }
    if (!run && todo.size) run = { all: 0, failed: 0, row: 0, why: "" };
    while (busy < AT_ONCE && todo.size) work();
  }
  async function work() {
    busy++;
    while (todo.size) {
      const [id, n] = todo.entries().next().value; todo.delete(id); run.all++; const why = Object.values((await readDevice(n)).failed)[0];
      if (!why) { run.row = 0; continue; }
      run.failed++; run.why = why;
      if (++run.row >= GIVE_UP) { for (const k of todo.keys()) known.set(k, { at: Date.now(), data: { failed: Object.fromEntries(Object.keys(HEALTH).map(h => [h, why])) } }); run.failed += todo.size; run.all += todo.size; todo.clear(); }
    }
    if (--busy) return;
    if (run.failed) log("osctrl: the health of " + run.failed + " of " + run.all + " devices could not be read: " + run.why);
    run = null; ended = Date.now();
  }

  async function devices(q) {
    const f = await devicesNow(LIST_MS), ql = lower(q).trim(); readAll(f.nodes);
    return { total: f.nodes.length, left: todo.size + busy, devices: f.nodes.filter(n => !ql || fits(n, ql)).map(n => {
      const e = known.get(idOf(n)), h = e ? healthOf(n, e.data) : null;      // null: not looked at yet
      return { uuid: n.uuid, hostname: n.hostname, serial: n.serial, platform: n.platform, platformVersion: n.platformVersion, lastSeen: n.lastSeenMs ? new Date(n.lastSeenMs).toISOString() : null, health: h && { score: h.score, band: h.band } };
    }) };
  }

  async function deviceDetail(q) {
    const r = await resolveDevice(q); if (r.error) return r;
    const n = r.node, iso = ms => ms ? new Date(ms).toISOString() : null, col = x => x ? x.columns : null;
    // a snapshot holds every app in one item, and is large: only when the log is kept row by row are more items needed
    const appsOf = async () => { const one = await logOf(n, SCHEDULED.apps, 1); return readings(one[0] && one[0].action !== "snapshot" ? await logOf(n, SCHEDULED.apps, 1000) : one); };
    const [data, apps] = await Promise.all([readDevice(n, true), appsOf().catch(() => null)]), list = apps || [];
    return {
      identity: { hostname: n.hostname, serial: n.serial, uuid: n.uuid, platform: n.platform, model: n.model, cpuBrand: n.cpuBrand, memoryBytes: n.memoryBytes },
      os: { version: (data.os && firstOf(data.os.columns, "version")) || n.platformVersion || null, reportedAt: data.os ? iso(data.os.at) : null },
      agent: { osqueryVersion: n.osqueryVersion, lastSeen: iso(n.lastSeenMs), enrolled: iso(n.enrolledMs) },
      battery: data.battery ? withCapacity(data.battery.columns) : null, storage: col(data.disk), uptime: col(data.uptime),
      apps: { count: list.length, items: list.slice(0, 200).map(c => ({ name: firstOf(c, "name"), version: firstOf(c, "bundle_short_version", "version"), lastOpened: iso(toMs(firstOf(c, "last_opened_time", "last_opened_at"))) })) },
      notRead: [...Object.keys(data.failed), ...(apps ? [] : ["apps"])],       // asked for, and not answered: not the same as "not reported"
      health: healthOf(n, data)
    };
  }

  /* --------------------------------------------------------- live checks on one Mac */
  // What is asked, and how the answers are read, is in mac-checks.js. Here is only the asking.
  // osctrl ignores fields it does not know, and it sends a query that names no device to EVERY enrolled device. The name it knows is uuid_list
  // (osctrl v0.7.0, cmd/api/handlers/queries.go), so without a uuid nothing is sent. exp_hours: a Mac that is asleep now must not run this days later.
  async function submitQuery(n, sql) {
    if (!n.uuid) throw new Error("osctrl has no id for this device, so a check cannot be sent to it alone.");
    const j = await session.post("/api/v1/queries/" + ENV, { query: sql, uuid_list: [n.uuid], exp_hours: 1 });
    return firstOf(j, "query_name", "name");
  }
  // One query to one Mac: { rows }, { error } or { timedOut }. Only that Mac's own answer counts.
  async function ask(n, sql) {
    const name = await submitQuery(n, sql), deadline = Date.now() + cfg.queryTimeoutMs; let told = false;
    if (!name) return { error: "osctrl accepted the query but did not return a name to poll results with." };
    for (;;) {
      const items = itemsOf(await session.get("/api/v1/queries/" + ENV + "/results/" + encodeURIComponent(name))), a = answerFrom(items, n.uuid);
      const others = items.length - (a ? 1 : 0); if (others > 0 && !told) { told = true; log("osctrl: a check meant for one device was also answered by " + others + " other device(s); those answers are ignored"); }
      if (a) return a;
      if (Date.now() >= deadline) return { timedOut: true };
      await new Promise(res => setTimeout(res, cfg.queryPollMs));
    }
  }
  // what the assistant gets for one query: the query itself, so she can say where an answer came from, and the rows or the reason there are none
  function report(sql, a, max) {
    if (a.error) return { sql, error: a.error };
    if (a.timedOut) return { sql, timedOut: true, note: "The device has not reported back within the wait time for this query — it may be offline or asleep.", rowCount: 0, rows: [] };
    const n = a.rows.length, note = [a.note, !n && !a.note ? "The Mac answered: there is nothing to list." : "", n > max ? "Only the first " + max + " of " + n + " are shown." : ""].filter(Boolean).join(" ");
    return { sql, note: note || undefined, rowCount: n, rows: a.rows.slice(0, max) };
  }
  async function cpuSamples(n) {
    const first = await ask(n, CPU_SQL); if (!first.rows) return first;
    await new Promise(res => setTimeout(res, cfg.cpuSampleMs));
    const second = await ask(n, CPU_SQL); return second.rows ? cpuBetween(first.rows, second.rows) : second;
  }
  async function cpuNow(n) {
    const r = await cpuSamples(n); if (!r.rows) return r;
    return { rows: r.rows, note: "Processor use over " + r.seconds + " seconds, busiest first. 100% is one processor core kept fully busy." + (r.rows.length ? "" : " No program used as much as 1%.") };
  }
  // Run one of the checks on one device. Each of its queries is sent and answered on its own, side by side, and reported on its own.
  async function runRecipe(deviceQuery, recipeKey) {
    const recipe = RECIPES[recipeKey]; if (!recipe) return { error: "Unknown recipe: " + recipeKey };
    const r = await resolveDevice(deviceQuery); if (r.error) return r;
    const tasks = recipe.sql.map(async (sql, i) => { const a = await ask(r.node, sql), read = recipe.read && recipe.read[i]; return report(sql, a.rows && read ? { rows: read(a.rows) } : a, recipe.max || 50); });
    if (recipe.cpu) tasks.push(cpuNow(r.node).then(a => report(CPU_SQL, a, 10)));
    return { device: r.node.hostname || r.node.serial || r.node.uuid, recipe: recipe.label, results: await Promise.all(tasks) };
  }

  // "Check this Mac": every question at once, for the person who asked (mac-checkup.js). start returns at once; checkup tells how far it is, or null
  const checkups = createCheckups({ ask, cpu: cpuSamples, every: cfg.queryPollMs });
  async function startCheckup(deviceQuery, who) { const r = await resolveDevice(deviceQuery); return r.error ? r : checkups.start(r.node, who); }

  return { configured, RECIPES, status: () => ({ configured, env: cfg.envName, ...session.status() }), devices, deviceDetail, runRecipe, startCheckup, checkup: checkups.get };
}
module.exports = { createOsctrl, RECIPES };
