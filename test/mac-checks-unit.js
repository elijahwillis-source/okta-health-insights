// The live checks on one Mac: only that Mac is asked, only its own answer counts, and the answer is read as osctrl really sends it.   node test/mac-checks-unit.js
// The first half is pure (mac-checks.js, one-line rows). The second half runs the real client against a fake osctrl with 120 Macs (fake-osctrl.js).
const fs = require("fs"), path = require("path"), fake = require("./fake-osctrl"), { createOsctrl, RECIPES } = require("../osctrl");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra === undefined ? "" : "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra) || "").slice(0, 300) + ")")); } };
const crashed = e => { fail++; console.log("FAIL  stopped: " + (e && e.stack || e)); };

/* ------------------------------------------------------------------------------------------------ reading the answers */
function reading() {
  const M = require("../mac-checks");
  const item = (rows, more) => Object.assign({ uuid: "ABC-1", status: 0, data: JSON.stringify({ name: "q", result: rows, status: 0, message: "" }) }, more);

  // one item is one device's answer; this one is what the live osctrl sent on 2026-12-07
  const real = { created_at: "2026-12-07T23:45:34Z", data: "{\"name\":\"query_2c\",\"result\":[],\"status\":1,\"message\":\"no such table: memory_info\"}", environment: "corp", id: 20, name: "query_2c", status: 1, uuid: "ABC-1" };
  ok("answer: the rows are unpacked from inside the item", M.answerFrom([item([{ path: "/" }, { path: "/x" }])], "abc-1").rows.length === 2);
  ok("answer: no rows is an answer, not silence", JSON.stringify(M.answerFrom([item([])], "ABC-1")) === '{"rows":[]}' && JSON.stringify(M.answerFrom([item(null)], "ABC-1")) === '{"rows":[]}');
  ok("answer: a check that failed on the Mac says why, and is not read as 'nothing found'", /no such table: memory_info/.test(M.answerFrom([real], "ABC-1").error || ""), M.answerFrom([real], "ABC-1"));
  ok("answer: another Mac's answer is not this Mac's", M.answerFrom([item([{ a: 1 }], { uuid: "OTHER" })], "ABC-1") === null && M.answerFrom([item([{ a: 1 }], { uuid: "OTHER" }), item([{ a: 2 }])], "ABC-1").rows[0].a === 2);
  ok("answer: an item without a device, or nothing at all, is not an answer", M.answerFrom([item([{ a: 1 }], { uuid: undefined })], "ABC-1") === null && M.answerFrom([], "ABC-1") === null && M.answerFrom(null, "ABC-1") === null);
  ok("answer: rows that cannot be read are an error, not a crash", !!M.answerFrom([item([], { data: "{oops" })], "ABC-1").error);

  // processor use: two samples, and the time between them on the Mac's own clock
  const at = 1.8e12, p = (pid, ms, t, more) => Object.assign({ pid: String(pid), start_time: "1799990000", name: "p" + pid, app: "A" + pid, cpu_ms: String(ms), at_ms: String(t) }, more);
  const T2 = at + 60000, cpu = (a, b) => M.cpuBetween(a, b), of = (r, pid) => (r.rows || []).find(x => x.pid === String(pid)) || {};
  { const r = cpu([p(1, 5000, at), p(2, 700, at)], [p(1, 59000, T2), p(2, 1300, T2)]);
    ok("processor: 54 seconds of work in a minute is 90%, whatever the settings say", of(r, 1).cpuPercent === 90 && of(r, 2).cpuPercent === 1 && r.seconds === 60, r);
    ok("processor: the busiest comes first, with its app and program name", r.rows[0].pid === "1" && r.rows[0].app === "A1" && r.rows[0].program === "p1", r.rows[0]); }
  { const r = cpu([p(1, 5000, at)], [p(1, 5000, T2), p(7, 30000, T2, { start_time: String((at + 20000) / 1000) }), p(8, 900, T2)]);
    ok("processor: a program started between the samples counts with all it used", of(r, 7).cpuPercent === 50, r);
    ok("processor: an old program that was too quiet to be in the first sample is not called busy for its whole life", (of(r, 8).cpuPercent || 0) <= 1, r); }
  { const r = cpu([p(1, 90000, at)], [p(1, 30000, T2, { start_time: String((at + 10000) / 1000) })]);
    ok("processor: a new program that got an old one's number is a new program", of(r, 1).cpuPercent === 50, r); }
  ok("processor: programs that did next to nothing are left out", cpu([p(1, 5000, at)], [p(1, 5010, T2)]).rows.length === 0);
  { const many = t => Array.from({ length: 300 }, (_, i) => p(i + 1, 1000 + (t === at ? 0 : i * 100), t)), r = cpu(many(at), many(T2));
    ok("processor: every program is compared, and the ten busiest are named", r.rows.length === 10 && r.rows[0].pid === "300", r.rows[0]); }
  ok("processor: two samples that cannot be compared are an error, not a number", !!cpu([p(1, 1, at)], [p(1, 9999, at)]).error && !!cpu([p(1, 1, T2)], [p(1, 9999, at)]).error && !!cpu([], [p(1, 1, at)]).error && !!cpu([p(1, 1, at)], []).error);

  // memory, with the figures this Mac gave on 2026-12-23 while macOS itself said "15G used (1940M wired, 2491M compressor), 295M unused"
  const mem = { physical_memory: "17179869184", page_size: "16384", pressure_level: "1", swap_used_mb: "549.687500", anonymous: "445274", purgeable: "1859", file_backed: "269429", free: "10470", speculative: "9170", wired: "124129", compressor: "159572" };
  { const [m] = M.memoryNow([mem]);
    ok("memory: the figures agree with macOS's own", m.totalGB === 16 && m.wiredGB === 1.9 && m.compressedGB === 2.4 && m.appsGB === 6.8 && m.usedGB === 11.1 && m.cachedFilesGB === 4.1 && m.swapUsedGB === 0.5, m);
    ok("memory: macOS's own pressure level, in words", m.pressure === "normal" && M.memoryNow([{ ...mem, pressure_level: "2" }])[0].pressure === "warning" && M.memoryNow([{ ...mem, pressure_level: "4" }])[0].pressure === "critical");
    const [u] = M.memoryNow([{ ...mem, pressure_level: undefined, page_size: undefined }]); ok("memory: what the Mac did not say is unknown, never a made-up number", u.pressure === "unknown" && u.usedGB === null && u.totalGB === 16, u);
    ok("memory: no row, no figures", M.memoryNow([]).length === 0); }

  // the battery table gives mAh, not a percentage: the page used to say "4086%"
  ok("battery: how much of its first capacity is left", M.withCapacity({ max_capacity: "4086", designed_capacity: "4629" }).capacityPercent === 88 && M.withCapacity({ max_capacity: "4700", designed_capacity: "4629" }).capacityPercent === 100);
  ok("battery: no figure without both numbers", [{}, { max_capacity: "4086" }, { max_capacity: "4086", designed_capacity: "0" }, { max_capacity: "", designed_capacity: "4629" }].every(b => M.withCapacity(b).capacityPercent === null) && M.withCapacity(null) === null);

  ok("checks: each is a list of single statements (osctrl runs one statement per query)", Object.values(RECIPES).every(r => Array.isArray(r.sql) && r.sql.every(q => /^SELECT /.test(q) && !q.includes(";"))));
  ok("checks: never ask for a program's command line, which can hold passwords", Object.values(RECIPES).every(r => r.sql.every(q => !/cmdline|\bp\.\*|SELECT \* FROM processes/.test(q))) && !/cmdline|SELECT \*/.test(M.CPU_SQL));
}

/* ---------------------------------------------------------------------------------- one Mac out of a fleet of 120 */
const client = (s, more) => createOsctrl(Object.assign({ OSCTRL_API_URL: s.url, OSCTRL_API_USER: "ai-readonly", OSCTRL_API_PASSWORD: "x", OSCTRL_QUERY_POLL_MS: "500", OSCTRL_QUERY_TIMEOUT_MS: "5000", OSCTRL_CPU_SAMPLE_MS: "1000" }, more), () => {});
const FLEET = {
  async "only that Mac is asked"() {
    const s = await fake(), o = client(s);
    try {
      const all = await Promise.all(Object.keys(RECIPES).map(k => o.runRecipe("mac-077", k)));
      ok("every check, every query: sent to the one Mac that was named", s.queries.length > 8 && s.queries.every(q => q.asked.join() === "mac-077"), s.queries.map(q => q.expected).join());
      ok("every query is thrown away after an hour, so a Mac that wakes up days later does not run it", s.queries.every(q => q.exp_hours === 1), s.queries.map(q => q.exp_hours).join());
      const disk = all[Object.keys(RECIPES).indexOf("disk_full")];
      ok("the answer is that Mac's own", disk.device === "mac-077" && disk.results[0].rows[0].blocks_available === "77" && disk.results[0].rowCount === 1, disk);
      ok("every check works on a Mac: none asks for a table only Linux has", all.every(r => r.results.every(x => !x.error)), all.flatMap(r => r.results).filter(x => x.error).map(x => x.error).join());
      const crash = all[Object.keys(RECIPES).indexOf("crashing")].results[0];
      ok("no crashes is said in so many words", crash.rowCount === 0 && crash.rows.length === 0 && /answered/.test(crash.note || "") && !crash.timedOut, crash);
      const cpu = all[Object.keys(RECIPES).indexOf("slow")].results.find(x => /processor/i.test(x.note || "")) || { rows: [] };
      ok("the busy program is found, 300th in the list, with its real figure", cpu.rows[0] && cpu.rows[0].app === "VideoCall" && Math.abs(cpu.rows[0].cpuPercent - 90) <= 2, cpu);
      ok("it says how long it measured", /\d+ seconds/.test(cpu.note || ""), cpu.note);
    } finally { s.close(); }
  },
  async "a Mac without an id"() {
    const s = await fake({ macs: 3 }), o = client(s);
    try {
      s.macs[1].uuid = ""; const r = await o.runRecipe("mac-001", "disk_full").catch(e => ({ error: e.message }));
      ok("a Mac osctrl has no id for: nothing is sent at all, rather than to everyone", s.queries.length === 0 && !!r.error, { r, sent: s.queries.map(q => q.expected) });
    } finally { s.close(); }
  },
  async "an answer from another Mac"() {
    const s = await fake(), said = [], o = createOsctrl({ OSCTRL_API_URL: s.url, OSCTRL_API_USER: "u", OSCTRL_API_PASSWORD: "x", OSCTRL_QUERY_POLL_MS: "500", OSCTRL_QUERY_TIMEOUT_MS: "5000" }, (...a) => said.push(a.join(" ")));
    try {
      s.stray = "mac-003"; const r = await o.runRecipe("mac-077", "disk_full");
      ok("another Mac's answer that comes first is ignored, and the right one is waited for", r.results[0].rows[0] && r.results[0].rows[0].blocks_available === "77", r);
      ok("and the log says that osctrl sent the check to more than one Mac", said.some(l => /other device/.test(l)), said.join(" | "));
      s.asleep = ["mac-077"]; const z = (await o.runRecipe("mac-077", "disk_full")).results[0];
      ok("a Mac that is asleep: said so, and never answered with another Mac's rows", z.timedOut === true && z.rows.length === 0 && /offline or asleep/.test(z.note || ""), z);
    } finally { s.close(); }
  },
  async "a check that fails, and a long answer"() {
    const s = await fake({ macs: 3, answer: (m, sql) => /FROM battery/.test(sql) ? { error: "no such column: health" } : /FROM routes/.test(sql) ? Array.from({ length: 130 }, (_, i) => ({ destination: String(i) })) : null }), o = client(s);
    try {
      const [b, n] = await Promise.all([o.runRecipe("mac-001", "battery"), o.runRecipe("mac-001", "network")]), bad = b.results[0], long = n.results[1];
      ok("a check that fails on the Mac gives the Mac's own reason", /no such column: health/.test(bad.error || "") && !bad.rows, bad);
      ok("a long answer is cut, and says so", long.rowCount === 130 && long.rows.length === 50 && /first 50 of 130/.test(long.note || ""), { n: long.rowCount, shown: long.rows && long.rows.length, note: long.note });
    } finally { s.close(); }
  }
};

(async () => {
  console.log("--- reading the answers ---"); try { reading(); } catch (e) { crashed(e); }
  console.log("\n--- one Mac out of a fleet ---"); await Promise.all(Object.values(FLEET).map(f => f().catch(crashed)));
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
