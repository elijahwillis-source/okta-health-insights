"use strict";
/*
 * "Check this Mac": everything worth asking a Mac that is giving someone trouble, what the answers mean, and what an IT person could try. No network and
 * no settings: osctrl.js does the asking, server.js decides who may ask and writes it in the audit log. Try every question here on a real Mac before it
 * goes in (`node test/mac-checks-mac.js`).
 *
 *   QUESTIONS[part]            the SQL, one statement each. The processor is asked twice, by osctrl.js (CPU_SQL and cpuBetween in mac-checks.js)
 *   readCheckup(answers)       { done, asked, answered, verdict, findings, sections }. answers[part] is { rows } or { error } or { timedOut }, nothing
 *                              while it is on its way, and for the processor what cpuBetween gives
 *   createCheckups(d)          keeps the check-ups that are running: start(node, who), get(uuid, who). d.ask(node, sql), d.cpu(node)
 *
 * Rules:
 *   - What is not known is never "fine". A part that did not answer is unknown, and then the verdict does not say that nothing is wrong.
 *   - A finding is { level: "bad" | "warn", what, why, tryThis }. tryThis is for a person to do: Sightline can only look, and the words never say otherwise.
 *   - Never tell anyone to quit a part of macOS or a background tool (KIND): on a company Mac that is often the security software.
 */
const { MEMORY, TOP_MEMORY, KIND, memoryNow, withCapacity, num, round1 } = require("./mac-checks");

const REPORTS = "(path LIKE '/Library/Logs/DiagnosticReports/%' OR path LIKE '/Library/Logs/DiagnosticReports/Retired/%')";
const profiler = (type, pick) => `(SELECT ${pick} FROM system_profiler WHERE data_type = '${type}')`;
const degrees = where => `(SELECT max(celsius) FROM temperature_sensors WHERE key ${where} 'TB%' AND celsius BETWEEN 1 AND 125)`;   // a sensor that is not there can report 0 or nonsense
const QUESTIONS = {
  basics: "SELECT u.total_seconds, s.cpu_logical_cores AS cores, s.hardware_model AS model, m.blocks, m.blocks_available, m.blocks_size FROM uptime u, system_info s LEFT JOIN mounts m ON m.path = '/'",
  // the LEFT JOIN keeps a desktop Mac in the answer: it has no battery row. macos_* is what System Settings shows, which is a little kinder than the table's own figures
  hardware: "SELECT b.health, b.condition, b.cycle_count, b.max_capacity, b.designed_capacity, b.percent_remaining, b.state, " +
    profiler("SPPowerDataType", "regex_match(value, 'maximum_capacity\":\"([0-9]+)', 1)") + " AS macos_percent, " +
    profiler("SPPowerDataType", "regex_match(value, '\"sppower_battery_health\":\"([^\"]+)\"', 1)") + " AS macos_health, " +
    profiler("SPNVMeDataType", "CASE WHEN value LIKE '%\"smart_status\":\"Failing%' THEN 'Failing' ELSE regex_match(value, '\"smart_status\":\"([^\"]+)\"', 1) END") + " AS smart, " +
    degrees("LIKE") + " AS battery_c, " + degrees("NOT LIKE") + " AS hottest_c FROM system_info s LEFT JOIN battery b ON 1 = 1",
  memory: MEMORY, apps: TOP_MEMORY,
  // a crash's datetime is the Mac's local time as text, so it is compared with local time as text
  crashes: `SELECT coalesce(regex_match(path, '/([^/]+)\\.app/', 1), regex_match(path, '([^/]+)$', 1), identifier) AS app, max(${KIND}) AS kind, count(*) AS crashes, max(datetime) AS last ` +
    "FROM crashes WHERE datetime > strftime('%Y-%m-%d %H:%M:%S', 'now', 'localtime', '-7 days') GROUP BY 1 ORDER BY crashes DESC LIMIT 10",
  // macOS writes a report when a frozen app is force quit (.hang, .spin: `man spindump`), when a program uses too much processor time, and when the Mac
  // itself crashes (.panic). Only the file names are read. A plain .diag is something else (a program that writes a lot), and says nothing about freezing.
  reports: "SELECT coalesce(regex_match(filename, '^(.+?)[_-][0-9]{4}-', 1), filename) AS program, regex_match(filename, '\\.(hang|spin|cpu_resource\\.diag|panic)$', 1) AS kind, count(*) AS times " +
    `FROM file WHERE ${REPORTS} AND mtime > strftime('%s', 'now', CASE WHEN filename LIKE '%.panic' THEN '-30 days' ELSE '-7 days' END) ` +
    "AND (filename LIKE '%.hang' OR filename LIKE '%.spin' OR filename LIKE '%.cpu_resource.diag' OR filename LIKE '%.panic') GROUP BY 1, 2 ORDER BY times DESC LIMIT 20"
};
const PARTS = [...Object.keys(QUESTIONS), "cpu"];

/* ---------------------------------------------------------------------------------------------------- when it is a finding */
const LIMITS = {
  diskBadGB: 10, diskWarnGB: 25, appMemoryShare: 0.5,
  busyPercent: 90, busySeconds: 15, allCoresPercent: 85,      // one core kept 90% busy, by one program, for as long as was looked
  batteryPercent: 80, batteryHotC: 45, hotC: 95, crashes: 3, panicsBad: 2, restartDays: 14   // 80% is where Apple calls a battery worn; 14 days is where the health score starts counting
};

/* ------------------------------------------------------------------------------------------------------------------ words */
const times = n => n === 1 ? "once" : n === 2 ? "twice" : n + " times", days = n => n + (n === 1 ? " day" : " days"), many = (n, w) => n + " " + w + (n === 1 ? "" : "s");
// what the busiest parts of macOS are doing, for people who do not know their names
const MACOS = [
  [/^(mds|mds_stores|mdworker|mdworker_shared|corespotlightd|mdbulkimport)$/, "Spotlight is indexing this Mac's files so they can be searched", "Usually nothing: it finishes by itself, often within a few hours of an update or of many new files. If it goes on for days, restart the Mac."],
  [/^(photoanalysisd|photolibraryd|mediaanalysisd)$/, "Photos is going through the pictures on this Mac", "Usually nothing: it stops by itself, and does most of its work while the Mac is charging."],
  [/^(bird|cloudd|fileproviderd)$/, "iCloud or another cloud drive is syncing files", "Let it finish on a good connection. If it goes on for hours, look at the cloud drive's own status for a file that is stuck."],
  [/^(softwareupdated|installd|system_installd|mobileassetd)$/, "macOS is downloading or installing an update", "Let it finish, with the charger connected, then restart."],
  [/^(XProtect\w*|syspolicyd|trustd|amfid)$/, "macOS is checking programs for safety", "Usually nothing: it stops by itself. If it goes on for hours, restart the Mac."],
  [/^WindowServer$/, "macOS is busy drawing the screen", "Close windows and browser tabs that are not needed, and try without the external displays. If that does not help, restart the Mac."],
  [/^com\.apple\.WebKit/, "A web page is keeping the processor busy (in Safari, or in an app that shows web pages)", "Close the browser tabs one by one, starting with video, maps and dashboards."],
];
const inMacOS = name => MACOS.find(([re]) => re.test(name));
const QUIT = "If it will not quit: Option + Command + Esc, choose it, Force Quit.";

/* ---------------------------------------------------------------------------------------------------- reading the answers */
function readCheckup(answers) {
  const a = answers || {}, findings = [], sections = [];
  const bad = (rank, what, why, tryThis) => findings.push({ level: "bad", rank, what, why, tryThis }), warn = (rank, what, why, tryThis) => findings.push({ level: "warn", rank, what, why, tryThis });
  const rowsOf = part => (a[part] && a[part].rows) || null, first = part => (rowsOf(part) || [])[0] || null;
  // One block of figures. `parts` are the answers it is made of. While one is on its way it is waiting. When one did not come, the rest still counts (half an answer can be the
  // serious half), but the block has a `problem`, and is unknown unless something was found. `known` says whether the answers that did come hold anything.
  function section(key, title, parts, known, fill) {
    const s = { key, title, state: "ok", lines: [], apps: [] }, line = (label, value) => { if (value !== null && value !== undefined && value !== "") s.lines.push([label, String(value)]); };
    const got = parts.map(p => a[p]), gone = got.filter(x => x && (x.error || x.timedOut)), before = findings.length;
    if (gone.length) s.problem = gone[0].error || "The Mac did not answer this one in time.";
    if (got.some(x => !x)) s.state = "waiting";
    else if (gone.length === parts.length || !known()) { s.state = "unknown"; s.problem = s.problem || "The Mac answered, but did not say."; }
    else { fill(line, s); const news = findings.slice(before); s.state = news.some(f => f.level === "bad") ? "bad" : news.length ? "warn" : gone.length ? "unknown" : "ok"; }
    sections.push(s);
  }
  const b = first("basics") || {}, h = first("hardware") || {}, cores = num(b.cores);
  const quittable = (rowsOf("apps") || []).filter(x => x.kind === "app"), top = quittable[0];

  /* memory */
  const m = memoryNow(rowsOf("memory") || [])[0] || {};
  section("memory", "Memory", ["memory", "apps"], () => m.usedGB !== null && m.usedGB !== undefined && m.pressure !== "unknown", (line, s) => {
    const inUse = `${m.usedGB} of ${m.totalGB} GB is in use` + (m.swapUsedGB >= 1 ? `, and ${m.swapUsedGB} GB has been moved to the disk, which is much slower` : "");
    const quit = (top ? `Save, then quit ${top.app} first: it is using ${round1(num(top.memory_gb))} GB.` + (quittable[1] ? ` Then ${quittable[1].app} (${round1(num(quittable[1].memory_gb))} GB).` : "") : "Quit the apps that are not needed.") + " If that does not help, restart the Mac.";
    line("In use", `${m.usedGB} of ${m.totalGB} GB`); line("Pressure, as macOS sees it", m.pressure); if (m.swapUsedGB) line("Moved to the disk", m.swapUsedGB + " GB");
    s.apps = (rowsOf("apps") || []).slice(0, 5).map(x => ({ name: x.app, value: round1(num(x.memory_gb)) + " GB", note: num(x.programs) > 1 ? many(num(x.programs), "program") : "" }));
    if (m.pressure === "critical") bad(3, "The Mac has run out of memory", `macOS calls the memory pressure critical: ${inUse}.`, quit);
    else if (m.pressure === "warning") warn(3, "Memory is running short", `macOS gives a warning: ${inUse}.`, quit);
    else if (top && num(top.memory_gb) > m.totalGB * LIMITS.appMemoryShare) warn(4, `${top.app} is using ${round1(num(top.memory_gb))} GB of memory`, `That is more than half of this Mac's ${m.totalGB} GB.`, `Save, quit ${top.app} and open it again. If it climbs back up, update it.`);
  });

  /* processor */
  const c = a.cpu || {};
  section("processor", "Processor", ["cpu"], () => Array.isArray(c.rows), (line, s) => {
    const share = cores && c.totalPercent !== undefined ? Math.min(100, Math.round(c.totalPercent / cores)) : null;
    line("In use", share === null ? null : share + "%"); line("Measured over", c.seconds + " seconds");
    s.apps = (c.apps || []).slice(0, 5).map(x => ({ name: x.app, value: x.cpuPercent + "%", note: x.programs > 1 ? many(x.programs, "program") : "" }));
    if (s.apps.length) s.note = "100% is one processor core kept fully busy" + (cores ? `; this Mac has ${cores}.` : ".");
    if (c.seconds < LIMITS.busySeconds) return;
    const seen = new Set();
    for (const r of c.rows.filter(x => x.cpuPercent >= LIMITS.busyPercent)) {
      if (seen.has(r.app) || seen.size >= 3) continue; seen.add(r.app);
      const why = (r.cpuPercent >= 150 ? `It kept ${round1(r.cpuPercent / 100)} processor cores busy` : "It kept a whole processor core busy") + ` for all of the ${c.seconds} seconds that were measured`;
      const known = inMacOS(r.app);
      if (known) warn(6, known[1], why + `. Its name in Activity Monitor is ${r.app}.`, known[2]);
      else if (r.kind === "macos") warn(6, `A part of macOS is very busy: ${r.app}`, why + ".", "Give it an hour: this often stops by itself. If not, restart the Mac.");
      else if (r.kind === "app") warn(5, `${r.app} may be stuck`, why + ". That is what a frozen program looks like, but also one that is working hard.", `Ask whether ${r.app} is doing something big, such as a call, an export or a large file. If not: save, quit it and open it again. ${QUIT}`);
      else warn(5, `${r.app} may be stuck in the background`, why + ".", "If the person started it (a script, for example), they can stop it. If it belongs to a security or management tool, leave it on and tell whoever looks after that tool.");
    }
    if (share !== null && share >= LIMITS.allCoresPercent) { const names = (c.apps || []).filter(x => x.kind === "app").slice(0, 3).map(x => x.app);
      bad(5, `The processor is ${share}% busy`, `All ${cores} cores together, for the ${c.seconds} seconds that were measured. Everything else has to wait.`, (names.length ? "Quit the busiest apps that are not needed: " + names.join(", ") + "." : "Look at the list of the busiest programs.") + " If it stays this busy, restart the Mac."); }
  });

  /* disk */
  const gb = blocks => num(blocks) === null || !num(b.blocks_size) ? null : num(blocks) * num(b.blocks_size) / 1e9, free = gb(b.blocks_available), size = gb(b.blocks);
  section("disk", "Disk space", ["basics"], () => free !== null && !!size, line => {
    line("Free", `${round1(free)} of ${round1(size)} GB (${Math.round(free / size * 100)}%)`);
    const clear = "Empty the Trash and clear out Downloads, then open System Settings > General > Storage: it shows what takes the most room.";
    if (free < LIMITS.diskBadGB) bad(4, `The disk is almost full: ${round1(free)} GB left`, "A Mac with a full disk gets slow, apps cannot save, and updates do not install.", clear);
    else if (free < LIMITS.diskWarnGB) warn(7, `The disk is getting full: ${round1(free)} GB left`, "Updates may not fit, and it slows down when it runs out.", clear);
  });

  /* battery */
  const hasBattery = !!(h.health || num(h.max_capacity)), percent = num(h.macos_percent) !== null ? num(h.macos_percent) : (withCapacity(h) || {}).capacityPercent, condition = h.macos_health || h.health || "", heat = num(h.battery_c);
  section("battery", "Battery", ["hardware"], () => !!rowsOf("hardware").length, line => {
    if (!hasBattery) return line("Battery", "This Mac has no battery");
    line("Condition", condition); line("Holds", percent === null || percent === undefined ? null : `${percent}% of what it did when new` + (num(h.macos_percent) !== null ? " (macOS's own figure)" : "")); line("Charge cycles", h.cycle_count);
    line("Charged", num(h.percent_remaining) === null ? null : h.percent_remaining + "%" + (/battery/i.test(h.state || "") ? ", not plugged in" : /ac/i.test(h.state || "") ? ", plugged in" : "")); line("Temperature", heat === null ? null : round1(heat) + " °C");
    const service = "Book a battery service with Apple or your repair partner. Until then, keep the charger close.";
    if (/poor|replace now|check/i.test(condition)) bad(8, "The battery needs to be replaced", `macOS says: "${condition}".`, service);
    else if ((percent !== null && percent !== undefined && percent < LIMITS.batteryPercent) || (condition && !/^(good|normal)$/i.test(condition))) warn(8, "The battery is worn", percent !== null && percent !== undefined && percent < LIMITS.batteryPercent ? `It holds ${percent}% of what it did when new. Under ${LIMITS.batteryPercent}% it runs out quickly and the Mac may slow down.` : `macOS says: "${condition}".`, service);
    if (heat !== null && heat >= LIMITS.batteryHotC) warn(2, `The battery is hot: ${round1(heat)} °C`, "Heat wears a battery out, and can be a sign that it is failing.", "Unplug the charger and let the Mac cool down on a hard surface, out of the sun. If the case or the trackpad bulges, stop using it, do not charge it, and have it repaired.");
  });

  /* the drive, and heat */
  const smart = String(h.smart || ""), hottest = num(h.hottest_c);
  section("hardware", "Drive and temperature", ["hardware"], () => !!rowsOf("hardware").length, line => {
    line("The drive's own health check", /^verified$/i.test(smart) ? "passed" : /^failing/i.test(smart) ? "failing" : "not known: this drive does not say"); line("Hottest sensor", hottest === null ? "not known: this Mac does not say" : round1(hottest) + " °C");
    if (/^failing/i.test(smart)) bad(1, "The drive says that it is failing", "This comes from the drive's own health check (S.M.A.R.T.). Files can be lost at any moment.", "Back up this Mac today, then book a repair. Do not wait for it to get worse.");
    if (hottest !== null && hottest >= LIMITS.hotC) warn(7, `The Mac is running very hot: ${round1(hottest)} °C`, "macOS slows a hot Mac down to protect it.", "Quit the busiest apps, and keep it on a hard surface with its vents free. If it stays this hot with little running, book a repair: a fan may be blocked or broken.");
  });

  /* crashes and freezes */
  section("crashes", "Crashes and freezes", ["crashes", "reports"], () => true, line => {
    const crashes = rowsOf("crashes") || [], reports = rowsOf("reports") || [], sum = list => list.reduce((n, r) => n + (num(r.times) || 0), 0), frozen = new Map();
    for (const r of reports.filter(x => /^(hang|spin)$/.test(x.kind))) frozen.set(r.program, (frozen.get(r.program) || 0) + (num(r.times) || 0));
    const panics = sum(reports.filter(x => x.kind === "panic")), busy = reports.filter(x => /^cpu_resource/.test(x.kind)), list = (rows, name, n) => rows.slice(0, 5).map(r => `${name(r)} (${times(n(r))})`).join(", ");
    if (rowsOf("crashes")) line("Crashed in the last 7 days", crashes.length ? list(crashes, r => r.app, r => num(r.crashes)) : "nothing");
    if (rowsOf("reports")) line("Froze and were force quit", frozen.size ? list([...frozen], r => r[0], r => r[1]) : "nothing");
    if (busy.length) line("Flagged by macOS for heavy processor use", list(busy, r => r.program, r => num(r.times)));
    if (rowsOf("reports")) line("The Mac itself crashed", panics ? times(panics) + " in the last 30 days" : "not in the last 30 days");
    if (panics) (panics >= LIMITS.panicsBad ? bad : warn)(2, `The Mac itself crashed ${times(panics)} in the last 30 days`, "The whole Mac stopped and restarted by itself. The cause is often an accessory, an old driver or failing hardware.", "Unplug docks, hubs and other accessories, and install the latest macOS update. If it happens again, run Apple Diagnostics or book a repair.");
    for (const [app, n] of [...frozen].slice(0, 3)) warn(6, `${app} stopped responding ${times(n)} in the last 7 days`, "macOS keeps a report each time a frozen app is force quit.", `Update ${app}, then restart the Mac. If it goes on, reinstall it.`);
    for (const r of crashes.filter(x => num(x.crashes) >= LIMITS.crashes).slice(0, 3)) warn(9, `${r.app} crashed ${times(num(r.crashes))} in the last 7 days`, "macOS keeps a report of every crash." + (r.last ? ` The last one was at ${String(r.last).slice(0, 16)}.` : ""),
      r.kind === "app" ? `Update ${r.app}. If it is up to date, reinstall it.` : r.kind === "macos" ? "Install the latest macOS update, then restart the Mac." : "This runs in the background and often belongs to a security or management tool. Leave it on, and show this to whoever looks after that tool.");
  });

  /* the last restart */
  const up = num(b.total_seconds) === null ? null : Math.floor(num(b.total_seconds) / 86400);
  section("restart", "Last restart", ["basics"], () => up !== null, line => {
    line("Running for", up < 1 ? "less than a day" : days(up));
    if (up >= LIMITS.restartDays) warn(9, `It has not been restarted for ${days(up)}`, "Small problems add up, and some updates only finish with a restart.", "Save everything and restart it. This is worth trying first for almost any vague complaint.");
  });

  findings.sort((x, y) => (x.level === y.level ? x.rank - y.rank : x.level === "bad" ? -1 : 1));
  const answered = PARTS.filter(p => a[p]).length, done = answered === PARTS.length, lost = PARTS.filter(p => a[p] && (a[p].error || a[p].timedOut)), unknown = sections.filter(s => s.problem).map(s => s.title.toLowerCase());
  return { done, asked: PARTS.length, answered, verdict: verdictOf(), findings: findings.map(({ rank, ...f }) => f), sections };

  function verdictOf() {
    const n = findings.length, looks = n === 1 ? "One thing to look at." : n + " things to look at.";
    if (!done) return n ? looks.replace(/\.$/, " so far.") : "";
    if (lost.length === PARTS.length) { const e = lost.map(p => a[p].error).find(Boolean); return e ? "The check could not be done: " + e : "The Mac did not answer. It may be asleep, switched off or offline, so nothing is known yet."; }
    if (!unknown.length) return n ? looks : "Nothing looks wrong.";
    return (n ? looks : "Nothing stands out, but not everything could be checked.") + " Not known: " + unknown.join(", ") + ".";
  }
}

/* --------------------------------------------------------------------------------- the check-ups that are running, and for whom */
// A Mac answers at its next check-in, so a check-up takes a minute or two: start() returns at once, get() tells how far it is. A result shows which programs
// someone has open, so it is given only to the people who asked for it (server.js writes each of them in the audit log), and forgotten after ten minutes.
const KEEP_MS = 10 * 60000, AT_ONCE = 5;
function createCheckups({ ask, cpu, now = Date.now, every = 3000 }) {      // every: how often osctrl is asked, so the page need not ask more often than that
  const jobs = new Map();
  const view = j => { const r = readCheckup(j.answers); return { state: r.done ? "done" : "running", device: j.device, startedAt: j.startedAt, again: every, ...r }; }, running = j => j.doneAt === null;
  const sweep = () => { for (const [id, j] of jobs) if (!running(j) && now() - j.doneAt > KEEP_MS) jobs.delete(id); };
  function start(node, who) {
    sweep(); const old = jobs.get(node.uuid);
    if (old && running(old)) { old.who.add(who); return view(old); }
    if ([...jobs.values()].filter(running).length >= AT_ONCE) return { busy: true, error: AT_ONCE + " Macs are being checked right now. Try again in a minute." };
    const j = { device: node.hostname || node.serial || node.uuid, startedAt: now(), doneAt: null, who: new Set([who]), answers: {} }; jobs.set(node.uuid, j);
    for (const part of PARTS) (async () => part === "cpu" ? cpu(node) : ask(node, QUESTIONS[part]))().catch(e => ({ error: String((e && e.message) || e).slice(0, 200) }))
      .then(x => { j.answers[part] = x || { error: "No answer." }; if (PARTS.every(p => j.answers[p])) j.doneAt = now(); });
    return view(j);
  }
  function get(uuid, who) { sweep(); const j = jobs.get(uuid); return j && j.who.has(who) ? view(j) : null; }
  return { start, get };
}

module.exports = { QUESTIONS, LIMITS, readCheckup, createCheckups };
