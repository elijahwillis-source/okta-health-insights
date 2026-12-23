// "Check this Mac": what the check-up makes of a Mac's answers, and who gets to see it.   node test/mac-checkup-unit.js
// The first part is pure: made-up answers in, words out. The second runs the check-up through the real client against a fake osctrl with 120 Macs.
const { QUESTIONS, readCheckup, createCheckups } = require("../mac-checkup"), fake = require("./fake-osctrl"), { createOsctrl } = require("../osctrl");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra === undefined ? "" : "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra) || "").slice(0, 400) + ")")); } };
const crashed = e => { fail++; console.log("FAIL  stopped: " + (e && e.stack || e)); };

/* ---------------------------------------------------------------------------------------------- a healthy Mac's answers */
// the figures of a real Mac on 2026-12-23, as osquery sends them: everything is text
const GOOD = () => ({
  basics: { rows: [{ total_seconds: "186116", cores: "10", model: "Mac16,12", blocks: "59840624", blocks_available: "15171763", blocks_size: "4096" }] },
  hardware: { rows: [{ health: "Good", condition: "", cycle_count: "181", designed_capacity: "4629", max_capacity: "4102", percent_remaining: "45", state: "Battery Power", macos_percent: "94", macos_health: "Good", smart: "Verified", battery_c: "24.0", hottest_c: "45.9" }] },
  memory: { rows: [{ physical_memory: "17179869184", page_size: "16384", pressure_level: "1", swap_used_mb: "549.6875", anonymous: "445274", purgeable: "1859", file_backed: "269429", free: "10470", speculative: "9170", wired: "124129", compressor: "159572" }] },
  apps: { rows: [{ app: "Google Chrome", kind: "app", programs: "21", memory_gb: "3.1" }, { app: "WindowServer", kind: "macos", programs: "1", memory_gb: "1.2" }, { app: "Slack", kind: "app", programs: "7", memory_gb: "0.9" }] },
  crashes: { rows: [] }, reports: { rows: [] },
  cpu: { seconds: 61, totalPercent: 60, rows: [{ app: "WindowServer", kind: "macos", program: "WindowServer", pid: "1", cpuPercent: 14 }], apps: [{ app: "WindowServer", kind: "macos", programs: 1, cpuPercent: 14 }] }
});
const withRow = (part, more) => { const a = GOOD(); a[part].rows[0] = { ...a[part].rows[0], ...more }; return a; };
const cpu = (rows, more) => ({ ...GOOD(), cpu: { seconds: 61, totalPercent: rows.reduce((n, r) => n + r.cpuPercent, 0), rows: rows.map((r, i) => ({ program: r.app, pid: String(i + 1), kind: "app", ...r })), apps: rows.map(r => ({ programs: 1, kind: "app", ...r })), ...more } });
const found = a => readCheckup(a).findings, only = a => { const f = found(a); return f.length === 1 ? f[0] : { level: "not one finding but " + f.length, what: f.map(x => x.what).join(" | "), why: "", tryThis: "" }; };
const section = (a, key) => readCheckup(a).sections.find(s => s.key === key), text = o => JSON.stringify(o);

function reading() {
  { const r = readCheckup(GOOD());
    ok("a healthy Mac: nothing looks wrong, and it says so", r.findings.length === 0 && r.done && /^Nothing looks wrong/.test(r.verdict), r);
    ok("a healthy Mac: every part has its figures", r.sections.length >= 6 && r.sections.every(s => s.state === "ok" && s.lines.length + s.apps.length > 0), r.sections.filter(s => s.state !== "ok"));
    const t = text(r.sections);
    ok("figures: disk as macOS shows it, in billions of bytes", /62\.1 of 245\.1 GB \(25%\)/.test(t), t);
    ok("figures: memory, and that macOS is fine with it", /11\.1 of 16 GB/.test(t) && /normal/.test(t));
    ok("figures: the battery as System Settings shows it", /94%/.test(text(section(GOOD(), "battery"))) && !/88%|89%/.test(text(section(GOOD(), "battery"))), section(GOOD(), "battery"));
    ok("figures: the apps using the most memory, biggest first", section(GOOD(), "memory").apps[0].name === "Google Chrome" && /3\.1 GB/.test(section(GOOD(), "memory").apps[0].value), section(GOOD(), "memory").apps); }

  // ---- disk
  const disk = gb => withRow("basics", { blocks_available: String(Math.round(gb * 1e9 / 4096)) });
  { const f = only(disk(6)); ok("disk: 6 GB left is serious", f.level === "bad" && /6 GB/.test(f.what) && /Trash|Storage/.test(f.tryThis), f); }
  ok("disk: 20 GB left is a warning, 30 GB is fine", only(disk(20)).level === "warn" && found(disk(30)).length === 0, found(disk(20)));

  // ---- memory
  { const f = only(withRow("memory", { pressure_level: "4" })); ok("memory: critical pressure is serious, and names the app to quit first", f.level === "bad" && /Google Chrome/.test(f.tryThis) && /3\.1 GB/.test(f.tryThis), f); }
  ok("memory: a warning from macOS is a warning", only(withRow("memory", { pressure_level: "2" })).level === "warn");
  { const a = withRow("memory", { pressure_level: "4" }); a.apps.rows = [{ app: "WindowServer", kind: "macos", programs: "1", memory_gb: "6" }, { app: "falcond", kind: "other", programs: "1", memory_gb: "3" }, { app: "Slack", kind: "app", programs: "7", memory_gb: "0.9" }];
    const f = found(a)[0]; ok("memory: never tells anyone to quit a part of macOS or a security tool", /Slack/.test(f.tryThis) && !/WindowServer|falcond/.test(f.tryThis), f); }
  { const a = GOOD(); a.apps.rows[0].memory_gb = "9.4"; const f = only(a); ok("memory: one app holding more than half of it stands out", f.level === "warn" && /Google Chrome/.test(f.what) && /9\.4/.test(f.what + f.why), f); }

  // ---- processor
  { const f = only(cpu([{ app: "Excel", cpuPercent: 99 }])); ok("processor: a program that keeps one core busy the whole time may be stuck", f.level === "warn" && /Excel/.test(f.what) && /may be stuck/.test(f.what) && /61 seconds/.test(f.why), f);
    ok("processor: and it is said as a guess, with what to ask first", /Ask/.test(f.tryThis) && /Option/.test(f.tryThis), f.tryThis); }
  ok("processor: half a core is not stuck", found(cpu([{ app: "Excel", cpuPercent: 55 }])).length === 0);
  ok("processor: too short a look proves nothing", found(cpu([{ app: "Excel", cpuPercent: 99 }], { seconds: 5 })).length === 0);
  { const f = only(cpu([{ app: "falcond", kind: "other", cpuPercent: 99 }])); ok("processor: a background tool is not something to just quit", !/^Quit|quit it/i.test(f.tryThis) && /security/.test(f.tryThis), f); }
  { const f = only(cpu([{ app: "mds_stores", kind: "macos", cpuPercent: 120 }])); ok("processor: a part of macOS is explained in words people know", /Spotlight/.test(f.what + f.why) && !/may be stuck/.test(f.what), f); }
  { const f = only(cpu([{ app: "Chrome", cpuPercent: 97 }, { app: "Chrome", cpuPercent: 95 }])); ok("processor: two busy programs of one app are one finding", /Chrome/.test(f.what), f); }
  { const many = cpu(Array.from({ length: 10 }, (_, i) => ({ app: "Render" + i, cpuPercent: 60 })), { totalPercent: 930 }), f = found(many); ok("processor: every core busy is serious", f.length === 1 && f[0].level === "bad" && /93%/.test(f[0].what + f[0].why), f); }

  // ---- battery, drive, heat
  { const f = only(withRow("hardware", { macos_percent: "74" })); ok("battery: under 80% is worn", f.level === "warn" && /74%/.test(f.what + f.why) && /service/i.test(f.tryThis), f); }
  ok("battery: without macOS's own figure, ours is used", /66%/.test(text(only(withRow("hardware", { macos_percent: "", max_capacity: "3055" })))));
  ok("battery: macOS asking for service is passed on, whatever the figure", only(withRow("hardware", { macos_health: "Service Recommended" })).level === "warn" && found(withRow("hardware", { macos_health: "Normal" })).length === 0);
  { const f = only(withRow("hardware", { battery_c: "48.2" })); ok("battery: a hot battery comes with what to do about a bulging one", /48/.test(f.what) && /bulg/i.test(f.tryThis), f); }
  { const a = withRow("hardware", { health: "", cycle_count: "", designed_capacity: "", max_capacity: "", percent_remaining: "", state: "", macos_percent: "", macos_health: "", battery_c: "" }), s = section(a, "battery");
    ok("a desktop Mac has no battery, which is not a problem", found(a).length === 0 && s.state === "ok" && /no battery/i.test(text(s)), s); }
  { const f = found(withRow("hardware", { smart: "Failing", macos_percent: "74" })); ok("drive: a failing drive is serious, comes first, and says to back up", f.length === 2 && f[0].level === "bad" && /drive/i.test(f[0].what) && /[Bb]ack up/.test(f[0].tryThis), f); }
  ok("drive: a drive that does not say is unknown, not fine", /does not say|not known/i.test(text(section(withRow("hardware", { smart: "" }), "hardware").lines)), section(withRow("hardware", { smart: "" }), "hardware"));
  ok("heat: 97 °C stands out, 70 does not", /97/.test(only(withRow("hardware", { hottest_c: "97.3" })).what) && found(withRow("hardware", { hottest_c: "70" })).length === 0);

  // ---- crashes, freezes, restarts
  const crash = (app, kind, n) => { const a = GOOD(); a.crashes.rows = [{ app, kind, crashes: String(n), last: "2026-12-23 12:21:29.0954 -0800" }]; return a; };
  { const f = only(crash("com.sentinelone.network-monitoring", "other", 90)); ok("crashes: a security tool that keeps crashing goes to whoever looks after it", /90 times/.test(f.what) && /looks after|manages/.test(f.tryThis) && !/reinstall/i.test(f.tryThis), f); }
  ok("crashes: an app that crashed five times is a finding, one that crashed once is only mentioned", /Figma/.test(only(crash("Figma", "app", 5)).what) && found(crash("Figma", "app", 1)).length === 0 && /Figma/.test(text(section(crash("Figma", "app", 1), "crashes"))));
  { const a = GOOD(); a.reports.rows = [{ program: "Microsoft Outlook", kind: "spin", times: "2" }, { program: "Microsoft Outlook", kind: "hang", times: "1" }, { program: "rsync", kind: "cpu_resource.diag", times: "2" }];
    const f = only(a); ok("freezes: macOS's own record of a frozen app that was force quit", /Microsoft Outlook/.test(f.what) && /3 times/.test(f.what) && /stopped responding/.test(f.what), f);
    ok("freezes: macOS noticing a busy program is mentioned, not a finding", /rsync/.test(text(section(a, "crashes")))); }
  { const p = n => { const a = GOOD(); a.reports.rows = [{ program: "Kernel", kind: "panic", times: String(n) }]; return only(a); };
    ok("the Mac itself crashing: once is a warning, twice is serious", p(1).level === "warn" && p(2).level === "bad" && /Mac itself/.test(p(2).what) && /30 days/.test(p(2).what + p(2).why), p(2)); }
  ok("restart: 20 days without one is a warning, 10 is not", /20 days/.test(only(withRow("basics", { total_seconds: String(20 * 86400 + 60) })).what) && found(withRow("basics", { total_seconds: String(10 * 86400) })).length === 0);

  // ---- what is not known is never "fine"
  { const a = GOOD(); a.hardware = { timedOut: true }; const r = readCheckup(a), s = r.sections.filter(x => x.state === "unknown").map(x => x.key).sort().join();
    ok("a part the Mac did not answer is unknown, and the verdict says so", s === "battery,hardware" && r.done && !/^Nothing looks wrong\.?$/.test(r.verdict) && /not|could/.test(r.verdict), { v: r.verdict, s }); }
  { const a = withRow("memory", { pressure_level: "4" }); a.apps = { timedOut: true }; const r = readCheckup(a), s = section(a, "memory");
    ok("half an answer still counts: critical memory is said, even when the list of apps never came", r.findings.length === 1 && r.findings[0].level === "bad" && !!s.problem && /Not known: memory/.test(r.verdict), { v: r.verdict, s }); }
  { const a = GOOD(); a.crashes = { error: "no such table: x" }; a.reports.rows = [{ program: "Kernel", kind: "panic", times: "2" }]; const r = readCheckup(a), t = text(section(a, "crashes"));
    ok("... and the half that is missing is never shown as 'nothing'", r.findings.length === 1 && /Mac itself/.test(r.findings[0].what) && !/last 7 days","nothing/.test(t) && /no such table/.test(t), t); }
  { const a = GOOD(); a.reports = { timedOut: true }; const t = text(section(a, "crashes")); ok("... the other way round as well", /last 7 days","nothing/.test(t) && !/force quit/.test(t) && !/itself crashed/.test(t) && section(a, "crashes").state === "unknown", t); }
  { const a = GOOD(); a.memory = { error: "The Mac could not run this check: no such table: x" }; ok("a part that failed says why", /no such table/.test(section(a, "memory").problem || ""), section(a, "memory")); }
  { const a = Object.fromEntries(Object.keys(GOOD()).map(k => [k, { timedOut: true }])), r = readCheckup(a); ok("a Mac that never answered: asleep or offline, and nothing is called fine", /asleep/.test(r.verdict) && !/[Nn]othing looks wrong/.test(r.verdict) && r.sections.every(s => s.state === "unknown"), r.verdict); }
  { const a = Object.fromEntries(Object.keys(GOOD()).map(k => [k, { error: "osctrl did not answer" }])), r = readCheckup(a); ok("osctrl in trouble is not blamed on the Mac", !/asleep/.test(r.verdict) && /osctrl did not answer/.test(r.verdict), r.verdict); }
  { const a = GOOD(); delete a.cpu; const r = readCheckup(a); ok("while a part is still on its way: not done, and no verdict yet", !r.done && !/[Nn]othing looks wrong/.test(r.verdict) && section(a, "processor").state === "waiting" && r.answered === 6 && r.asked === 7, { v: r.verdict, a: r.answered, n: r.asked }); }
  { const a = GOOD(); a.basics.rows = []; a.memory.rows = []; a.hardware.rows = []; const r = readCheckup(a); ok("an empty answer is not a crash, and not fine either", r.sections.filter(s => s.state === "unknown").length >= 3 && !/^Nothing looks wrong\.?$/.test(r.verdict), r.verdict); }
  { const a = withRow("hardware", { macos_percent: "60", hottest_c: "99" }); a.basics.rows[0].blocks_available = "1000000"; const l = found(a).map(f => f.level); ok("the serious ones come first", l[0] === "bad" && l.slice(1).every(x => x === "warn") && l.length === 3, l); }
  ok("every finding says what to try, and none claims Sightline will do it", [disk(6), withRow("memory", { pressure_level: "4" }), cpu([{ app: "X", cpuPercent: 99 }]), withRow("hardware", { smart: "Failing", battery_c: "50", hottest_c: "99", macos_percent: "50" }), crash("X", "macos", 9)]
    .flatMap(found).every(f => f.what && f.why && f.tryThis && !/Sightline|we will|I will/i.test(f.tryThis)));
  ok("questions: one statement each, and never a command line", Object.values(QUESTIONS).every(q => /^SELECT /.test(q) && !q.includes(";") && !/cmdline/.test(q)));
}

/* --------------------------------------------------------------------------------- one check-up at a time, for who asked */
const settle = () => new Promise(r => setTimeout(r, 5));
async function keeping() {
  const node = i => ({ uuid: "U" + i, hostname: "mac-" + i }), waiting = [], a = GOOD(); let t = 0, sent = 0;
  const c = createCheckups({ ask: (n, sql) => new Promise(done => { sent++; waiting.push(() => done(a[Object.keys(QUESTIONS).find(k => QUESTIONS[k] === sql)])); }), cpu: () => new Promise(done => { sent++; waiting.push(() => done(a.cpu)); }), now: () => t });
  const first = c.start(node(1), "ann"), n = sent;
  ok("a check-up starts at once and tells how far it is", first.state === "running" && first.device === "mac-1" && first.answered === 0 && n === 7, first);
  c.start(node(1), "ben"); ok("a second person joins the one that is running: the Mac is not asked twice", sent === n);
  ok("someone who did not ask is not shown it: that would leave no trace of who looked", c.get("U1", "eve") === null && c.get("U1", "ann").state === "running" && c.get("U1", "ben").state === "running");
  waiting.splice(0, 3).forEach(f => f()); await settle(); ok("answers show up as they come in", c.get("U1", "ann").answered === 3);
  waiting.splice(0).forEach(f => f()); await settle(); const r = c.get("U1", "ann");
  ok("when the last one is in, it is done", r.state === "done" && /^Nothing looks wrong/.test(r.verdict), r);
  c.start(node(1), "ann"); ok("asking again asks the Mac again", sent === n * 2 && c.get("U1", "ann").state === "running");
  waiting.splice(0).forEach(f => f()); await settle(); t += 11 * 60000; ok("a result is not kept: after ten minutes it is gone", c.get("U1", "ann") === null);
  for (let i = 2; i < 7; i++) c.start(node(i), "ann");
  { const before = sent, x = c.start(node(9), "ann"); ok("five Macs at a time: a sixth has to wait, and is told", !!x.error && x.busy === true && sent === before, x); }
  const bad = createCheckups({ ask: async () => { throw new Error("connect ECONNREFUSED"); }, cpu: async () => { throw new Error("connect ECONNREFUSED"); } }); bad.start(node(1), "ann"); await settle();
  { const x = bad.get("U1", "ann"); ok("osctrl that cannot be reached ends the check-up with a reason", x.state === "done" && /ECONNREFUSED/.test(x.verdict), x); }
}

/* ------------------------------------------------------------------------------------------- through the real client */
async function through() {
  const s = await fake({ answer: (mac, sql) => { const k = Object.keys(QUESTIONS).find(q => QUESTIONS[q] === sql); return k ? GOOD()[k].rows : null; } });
  const o = createOsctrl({ OSCTRL_API_URL: s.url, OSCTRL_API_USER: "ai-readonly", OSCTRL_API_PASSWORD: "x", OSCTRL_QUERY_POLL_MS: "500", OSCTRL_QUERY_TIMEOUT_MS: "5000", OSCTRL_CPU_SAMPLE_MS: "1000" }, () => {});
  try {
    const first = await o.startCheckup("UUID-077", "ann"); let r = first; for (let i = 0; i < 40 && r.state === "running"; i++) { await new Promise(x => setTimeout(x, 200)); r = o.checkup("UUID-077", "ann"); }
    ok("through osctrl: only the one Mac is asked, and every query is thrown away after an hour", first.state === "running" && s.queries.length === 8 && s.queries.every(q => q.asked.join() === "mac-077" && q.exp_hours === 1), s.queries.map(q => q.expected + "/" + q.exp_hours).join());
    ok("through osctrl: the busy program is found, 300th in the list", r.state === "done" && r.findings.length === 1 && /VideoCall/.test(r.findings[0].what), r.findings);
    const none = await o.startCheckup("no-such-mac", "ann"); ok("a Mac that does not exist: said so, nothing sent", !!none.error && s.queries.length === 8, none);
  } finally { s.close(); }
}

(async () => {
  console.log("--- what it makes of the answers ---"); try { reading(); } catch (e) { crashed(e); }
  console.log("\n--- one at a time, for who asked ---"); await keeping().catch(crashed);
  console.log("\n--- through osctrl ---"); await through().catch(crashed);
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
