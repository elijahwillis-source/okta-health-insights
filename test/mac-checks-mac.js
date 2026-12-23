// Every live check, asked for real on the Mac this runs on (needs osqueryi, which comes with osquery). Reads only.   node test/mac-checks-mac.js
// The other tests can only show that Sightline copes with an answer. This one shows that a Mac understands the question: a table only Linux has, a
// column that does not exist or a date that is compared wrongly all look fine against a made-up osctrl.
const { execFile, spawn, spawnSync } = require("child_process"), { RECIPES, CPU_SQL, cpuBetween } = require("../mac-checks"), { QUESTIONS, readCheckup } = require("../mac-checkup");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra === undefined ? "" : "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra) || "").slice(0, 300) + ")")); } };
const ask = sql => new Promise(done => execFile("osqueryi", ["--ephemeral", "--disable_events", "--json", sql], { maxBuffer: 1 << 26, timeout: 30000 }, (e, out, err) => {
  const m = /Error: .*/.exec(err || ""); let rows = null; try { rows = JSON.parse(out); } catch { /* said below */ } done(m || !rows ? { error: m ? m[0] : String(e || "no answer") } : { rows }); }));
const wait = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  if (process.platform !== "darwin" || spawnSync("osqueryi", ["--version"]).error) { console.log("skipped: this needs a Mac with osquery installed\n\n0 passed, 0 failed"); return; }
  const answers = {};
  for (const [key, r] of Object.entries(RECIPES)) for (const [i, sql] of r.sql.entries()) {
    const a = await ask(sql); ok(`${key}, query ${i + 1}: the Mac understands it`, !a.error, a.error); const read = r.read && r.read[i]; (answers[key] = answers[key] || []).push(a.rows ? (read ? read(a.rows) : a.rows) : []);
  }
  const [mem, apps] = answers.memory, m = mem[0] || {}, sys = (n, args) => String(spawnSync(n, args).stdout || "");
  ok("memory: every figure is known", mem.length === 1 && Object.values(m).every(v => v !== null && v !== "unknown"), m);
  ok("memory: the total is this Mac's", Math.abs(m.totalGB - +sys("sysctl", ["-n", "hw.memsize"]) / 1073741824) < 0.1 && m.usedGB > 0 && m.usedGB < m.totalGB, m);
  ok("memory: the apps using the most come first", apps.length > 3 && apps.every((a, i) => a.app && (!i || +a.memory_gb <= +apps[i - 1].memory_gb)), apps[0]);
  const day = t => Date.parse(String(t).replace(/^(\S+) (\S+) ([+-]\d\d)(\d\d)$/, "$1T$2$3:$4"));
  ok("crashes: none is older than 7 days", answers.crashing[0].every(c => Date.now() - day(c.first) < 7 * 864e5 + 6e4 && +c.crashes > 0), answers.crashing[0]);
  ok("apps: the ones somebody installed fit in one answer", answers.installed_apps[0].length > 0 && answers.installed_apps[0].length <= RECIPES.installed_apps.max, answers.installed_apps[0].length);

  // "Check this Mac": the same, for the check-up's own questions
  const up = Object.fromEntries(await Promise.all(Object.entries(QUESTIONS).map(async ([part, sql]) => { const a = await ask(sql); ok(`check-up, ${part}: the Mac understands it`, !a.error, a.error); return [part, a]; })));
  const hw = ((up.hardware.rows || [])[0]) || {}, kinds = new Set((up.apps.rows || []).map(x => x.kind));
  ok("check-up: one row about the battery, the drive and the heat, also on a Mac without a battery", (up.hardware.rows || []).length === 1 && /^(Verified|Failing|)$/.test(hw.smart || "") && (!hw.hottest_c || +hw.hottest_c > 10 && +hw.hottest_c < 125), hw);
  ok("check-up: tells apps from parts of macOS", kinds.size > 1 && [...kinds].every(k => ["app", "macos", "other"].includes(k)), [...kinds]);

  // one program kept busy on purpose, for the time this takes: it has to show up as one core fully used
  const busy = spawn(process.execPath, ["-e", "const e = Date.now() + 20000; while (Date.now() < e);"]);
  try {
    await wait(1000); const a = await ask(CPU_SQL); await wait(8000); const b = await ask(CPU_SQL), r = a.rows && b.rows ? cpuBetween(a.rows, b.rows) : a, it = (r.rows || []).find(x => +x.pid === busy.pid);
    ok("processor: the program that is kept busy is found, at about one full core", it && it.cpuPercent > 75 && it.cpuPercent < 110, { it, seconds: r.seconds, error: r.error });
    ok("processor: nothing uses more than this Mac has", (r.rows || []).every(x => x.cpuPercent <= require("os").cpus().length * 100), r.rows);
    const all = readCheckup({ ...up, cpu: { ...r, seconds: 60 } }), stuck = all.findings.find(f => f.what.startsWith(it ? it.app : "?"));      // as if it had been watched for a minute
    ok("check-up: every part of this Mac is known", all.done && all.sections.every(s => s.state !== "unknown" && s.state !== "waiting"), all.sections.filter(s => s.state === "unknown"));
    ok("check-up: the program that is kept busy is called out", !!stuck && /may be stuck/.test(stuck.what), all.findings.map(f => f.what));
    console.log("\nthe check-up of this Mac: " + all.verdict + all.findings.map(f => `\n  [${f.level}] ${f.what}\n         ${f.why}\n         Try: ${f.tryThis}`).join("") + all.sections.map(s => `\n  ${s.title}: ` + s.lines.map(l => l.join(": ")).join("; ") + (s.apps.length ? "; " + s.apps.map(x => `${x.name} ${x.value}${x.note ? " (" + x.note + ")" : ""}`).join(", ") : "")).join(""));
    console.log("\nwhat an IT person would get to see:\n  memory   " + JSON.stringify(m) + "\n  apps     " + apps.slice(0, 3).map(x => `${x.app} ${x.memory_gb} GB in ${x.programs}`).join(", ") + "\n  busiest  " + (r.rows || []).slice(0, 4).map(x => `${x.app} ${x.cpuPercent}%`).join(", ") + ` over ${r.seconds} s` +
      "\n  crashes  " + (answers.crashing[0].map(c => `${c.program} ${c.crashes}x`).join(", ") || "none") + "\n  battery  " + answers.battery[0].map(x => `${x.health}, ${x.capacityPercent}% of new, ${x.cycle_count} cycles`).join());
  } finally { busy.kill(); }
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
