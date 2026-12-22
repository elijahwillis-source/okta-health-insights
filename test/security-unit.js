// Logic tests for the security sweep (password spray, success-after-failures), no servers needed.   node test/security-unit.js
const fs = require("fs"), path = require("path");
const { sweep, successAfterFailures, DEFAULTS } = require("../security");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra ? "  (" + extra + ")" : "")); } };
const NOW = Date.parse("2026-12-20T12:00:00Z");
let seq = 0;
// one slimmed Okta event, the shape server.js's slim() produces
const ev = (o = {}) => ({ id: "e" + (++seq), published: new Date(NOW - (o.ago || 0) * 60000).toISOString(), eventType: o.type || "user.session.start",
  ip: o.ip === undefined ? "203.0.113.10" : o.ip, city: o.city === undefined ? "Austin" : o.city, country: o.country === undefined ? "United States" : o.country,
  outcome: { result: o.result || "FAILURE", reason: o.reason || null }, actor: { type: "User", id: "u", alternateId: o.user || "jordan@example.com", displayName: "J" }, target: o.target || [] });
const newestFirst = list => list.slice().sort((a, b) => (a.published < b.published ? 1 : -1));

(async () => {
  console.log("--- success after failures (one person) ---");
  { const r = successAfterFailures(newestFirst([
      ev({ ago: 60, city: "Frankfurt", ip: "198.51.100.140", country: "Germany" }), ev({ ago: 59, city: "Frankfurt", ip: "198.51.100.140", country: "Germany" }),
      ev({ ago: 50, result: "SUCCESS", city: "Singapore", ip: "198.51.100.23", country: "Singapore" })]));
    ok("a failure run then a success from a new place is flagged once", r.length === 1, JSON.stringify(r));
    ok("the flag says how many failed, where from, and where the success came from",
      r[0] && r[0].failedAttempts === 2 && JSON.stringify(r[0].failedFrom) === '["Frankfurt"]' && r[0].succeededFrom.city === "Singapore" && r[0].succeededFrom.ip === "198.51.100.23" && r[0].succeededAt === new Date(NOW - 50 * 60000).toISOString()); }
  ok("a success from the same place as the failures is not flagged (a typo, then the right password)",
    successAfterFailures(newestFirst([ev({ ago: 5 }), ev({ ago: 4 }), ev({ ago: 3, result: "SUCCESS" })])).length === 0);
  ok("events must be newest first: the same events oldest first read as success-then-failures and flag nothing",
    successAfterFailures([ev({ ago: 9, city: "Frankfurt", ip: "1.1.1.1" }), ev({ ago: 2, result: "SUCCESS", city: "Singapore", ip: "2.2.2.2" })].sort((a, b) => (a.published < b.published ? -1 : 1))).length === 0);
  ok("a success with no place at all is not flagged", successAfterFailures(newestFirst([ev({ ago: 5 }), ev({ ago: 2, result: "SUCCESS", ip: null, city: null, country: null })])).length === 0);
  { // Okta sometimes logs a success with no address or location: it cannot say where the person was, so it must not hide what comes next
    const moscow = { city: "Moscow", ip: "198.51.100.140", country: "Russia" }, noPlace = { type: "user.authentication.sso", result: "SUCCESS", ip: null, city: null, country: null };
    const run = [ev({ ago: 60, ...moscow }), ev({ ago: 59, ...moscow }), ev({ ago: 58, ...moscow })];
    const r = successAfterFailures(newestFirst([...run, ev({ ago: 55, ...noPlace }), ev({ ago: 50, result: "SUCCESS" })]));
    ok("a success with no place does not end the run: the later success from a new place is flagged, with the whole run counted",
      r.length === 1 && r[0].failedAttempts === 3 && JSON.stringify(r[0].failedFrom) === '["Moscow"]' && r[0].succeededFrom.city === "Austin" && r[0].succeededFrom.ip === "203.0.113.10" && r[0].succeededAt === new Date(NOW - 50 * 60000).toISOString(), JSON.stringify(r));
    ok("a success from the same place as the failures does end the run: a later success elsewhere is not flagged",
      successAfterFailures(newestFirst([...run, ev({ ago: 55, result: "SUCCESS", ...moscow }), ev({ ago: 50, result: "SUCCESS" })])).length === 0);
    ok("a run, then a success with no place, then nothing more is not flagged", successAfterFailures(newestFirst([...run, ev({ ago: 55, ...noPlace })])).length === 0); }
  ok("events that are not sign-ins are skipped: a provisioning success elsewhere neither ends the streak nor counts as the success",
    successAfterFailures(newestFirst([ev({ ago: 9, city: "Frankfurt", ip: "1.1.1.1" }), ev({ ago: 4, type: "application.provision.user.push", result: "SUCCESS", city: "Singapore", ip: "9.9.9.9" }),
      ev({ ago: 2, result: "SUCCESS", city: "Frankfurt", ip: "1.1.1.1" })])).length === 0);
  ok("an app sign-in (user.authentication.sso) counts as a sign-in, as Okta logs it",
    successAfterFailures(newestFirst([ev({ ago: 9, city: "Frankfurt", ip: "1.1.1.1" }), ev({ ago: 2, type: "user.authentication.sso", result: "SUCCESS", city: "Singapore", ip: "2.2.2.2" })])).length === 1);
  ok("DENY and ERROR count as failures, like FAILURE",
    successAfterFailures(newestFirst([ev({ ago: 9, result: "DENY", ip: "1.1.1.1" }), ev({ ago: 8, result: "ERROR", ip: "1.1.1.1" }), ev({ ago: 2, result: "SUCCESS", city: "Singapore", ip: "2.2.2.2" })]))[0].failedAttempts === 2);
  ok("any other result ends a streak: a failure, an ALLOW, then a success elsewhere flags nothing",
    successAfterFailures(newestFirst([ev({ ago: 9, ip: "1.1.1.1" }), ev({ ago: 8, result: "ALLOW", ip: "1.1.1.1" }), ev({ ago: 2, result: "SUCCESS", city: "Singapore", ip: "2.2.2.2" })])).length === 0);
  ok("two separate runs give two flags", successAfterFailures(newestFirst([ev({ ago: 90, ip: "1.1.1.1", city: "A" }), ev({ ago: 80, result: "SUCCESS", ip: "2.2.2.2", city: "B" }),
    ev({ ago: 40, ip: "3.3.3.3", city: "C" }), ev({ ago: 30, result: "SUCCESS", ip: "4.4.4.4", city: "D" })])).length === 2);

  console.log("\n--- the org-wide sweep: password spray ---");
  const sprayFrom = (ip, n, tries = 1) => { const out = []; for (let i = 0; i < n; i++) for (let k = 0; k < tries; k++) out.push(ev({ ago: 600 - i, ip, city: "Amsterdam", country: "Netherlands", user: "user" + i + "@example.com" })); return out; };
  const none = async () => ({ events: [] });
  { const r = await sweep(sprayFrom("203.0.113.77", 4, 3), { lookupUser: none, days: 30 });
    const s = r.passwordSprayIndicators[0];
    ok("one address against 4 different accounts is a spray", r.passwordSprayIndicators.length === 1 && s.ip === "203.0.113.77");
    ok("the spray reports accounts, failures, place and a sample", s.distinctAccountsTargeted === 4 && s.totalFailures === 12 && s.city === "Amsterdam" && s.country === "Netherlands" && s.sampleAccounts.length === 4); }
  ok("one address against only 3 accounts is not a spray", (await sweep(sprayFrom("203.0.113.77", 3, 5), { lookupUser: none, days: 30 })).passwordSprayIndicators.length === 0);
  ok("the same account in different letter case counts once", (await sweep([...sprayFrom("203.0.113.77", 3), ev({ ip: "203.0.113.77", user: "USER0@EXAMPLE.COM" })], { lookupUser: none, days: 30 })).passwordSprayIndicators.length === 0);
  ok("failures with no address are not grouped", (await sweep(sprayFrom(null, 6), { lookupUser: none, days: 30 })).passwordSprayIndicators.length === 0);
  { const evs = []; for (let k = 0; k < 12; k++) evs.push(...sprayFrom("192.0.2." + k, 4 + k));
    const r = await sweep(evs, { lookupUser: none, days: 30 });
    ok("at most " + DEFAULTS.maxSprays + " sprays, the widest first", r.passwordSprayIndicators.length === DEFAULTS.maxSprays && r.passwordSprayIndicators[0].distinctAccountsTargeted === 15 &&
      r.passwordSprayIndicators.every((s, i, a) => !i || a[i - 1].distinctAccountsTargeted >= s.distinctAccountsTargeted));
    ok("the sample of accounts is capped at 8", r.passwordSprayIndicators[0].sampleAccounts.length === 8); }
  ok("the threshold can be changed by option", (await sweep(sprayFrom("203.0.113.77", 3), { lookupUser: none, days: 30, minDistinctAccounts: 3 })).passwordSprayIndicators.length === 1);

  console.log("\n--- the org-wide sweep: possible compromised accounts ---");
  { const asked = [];
    const failures = [ev({ user: "Jordan@Example.com", ip: "198.51.100.140" }), ev({ user: "jordan@example.com", ip: "198.51.100.140" }), ev({ user: "sam@example.com" })];
    const lookupUser = async (user, days) => { asked.push(user + "/" + days);
      if (user !== "jordan@example.com") return { events: [] };
      return { events: newestFirst([ev({ ago: 20, city: "Frankfurt", ip: "198.51.100.140" }), ev({ ago: 10, result: "SUCCESS", city: "Singapore", ip: "198.51.100.23" })]) }; };
    const r = await sweep(failures, { lookupUser, days: 30 });
    ok("the most-failed accounts are looked up, lower-cased, with the window in days", asked.length === 2 && asked.includes("jordan@example.com/30") && asked.includes("sam@example.com/30"), asked.join(","));
    ok("only accounts with a pattern are reported", r.possibleCompromisedAccounts.length === 1 && r.possibleCompromisedAccounts[0].user === "jordan@example.com" && r.possibleCompromisedAccounts[0].patterns[0].succeededFrom.city === "Singapore"); }
  { const failures = []; for (let i = 0; i < 20; i++) for (let k = 0; k <= i; k++) failures.push(ev({ user: "u" + i + "@example.com" }));
    const asked = [];
    await sweep(failures, { lookupUser: async u => { asked.push(u); return { events: [] }; }, days: 7 });
    ok("only the " + DEFAULTS.maxUsersToCheck + " most-failed accounts are looked up (the Okta budget)", asked.length === DEFAULTS.maxUsersToCheck && asked.includes("u19@example.com") && !asked.includes("u0@example.com")); }
  { const lookupUser = async u => { if (u === "bad@example.com") throw new Error("429"); return { events: newestFirst([ev({ ago: 20, ip: "1.1.1.1" }), ev({ ago: 10, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" })]) }; };
    const r = await sweep([ev({ user: "bad@example.com" }), ev({ user: "ok@example.com" })], { lookupUser, days: 30 });
    ok("a lookup that fails is skipped; the sweep still answers for the others", r.possibleCompromisedAccounts.length === 1 && r.possibleCompromisedAccounts[0].user === "ok@example.com"); }
  { const run = []; for (let k = 0; k < 5; k++) run.push(ev({ ago: 100 - k * 10, ip: "1.1.1.1", city: "A" }), ev({ ago: 95 - k * 10, result: "SUCCESS", ip: "2.2.2." + k, city: "B" + k }));
    const r = await sweep([ev({ user: "x@example.com" })], { lookupUser: async () => ({ events: newestFirst(run) }), days: 30 });
    ok("at most " + DEFAULTS.maxPatternsPerUser + " patterns per account", r.possibleCompromisedAccounts[0].patterns.length === DEFAULTS.maxPatternsPerUser); }
  ok("events that are not sign-ins never count toward either pattern", JSON.stringify(await sweep(sprayFrom("203.0.113.77", 6).map(e => Object.assign(e, { eventType: "application.provision.user.push" })), { lookupUser: async () => { throw new Error("should not be asked"); }, days: 30 })) ===
    JSON.stringify({ passwordSprayIndicators: [], possibleCompromisedAccounts: [] }));
  ok("the sweep needs a lookupUser function", await sweep([], {}).then(() => false, () => true));

  console.log("\n--- one copy of the event helpers ---");
  for (const f of ["server.js", "iris.js"]) {
    const dup = fs.readFileSync(path.join(__dirname, "..", f), "utf8").match(/^\s*(?:const|let|var|function)\s+(appOf|userOf|userRefs|FAILS?|APP_ACTORS)\b/m);
    ok(f + " does not define its own appOf / userOf / userRefs / FAILS / APP_ACTORS (they live in public/alerts-core.js)", !dup, dup && dup[0]);
  }
  const sec = fs.readFileSync(path.join(__dirname, "..", "security.js"), "utf8");
  ok("security.js makes no network calls and reads no settings", !/\bfetch\s*\(|require\(["'](?:https?|net)["']\)|process\.env/.test(sec));

  console.log("\n--- the Docker image has every file the server loads ---");
  { // the Dockerfile copies server files by name; a new module that is required but not copied crashes the container on deploy (this happened with security.js)
    const root = path.join(__dirname, ".."), docker = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
    const copied = new Set(docker.split("\n").filter(l => /^COPY /.test(l)).flatMap(l => l.trim().split(/\s+/).slice(1, -1)));
    const seen = new Set(), queue = ["server.js"], missing = [];
    while (queue.length) { const f = queue.shift(); if (seen.has(f)) continue; seen.add(f);
      if (!copied.has(f) && !copied.has(f.split("/")[0])) missing.push(f);
      for (const m of fs.readFileSync(path.join(root, f), "utf8").matchAll(/require\(["']\.\/([^"']+)["']\)/g)) queue.push(path.posix.join(path.posix.dirname(f), m[1].endsWith(".js") ? m[1] : m[1] + ".js")); }   // relative to the file that asks for it
    ok("every local file server.js loads (directly or through another module) is copied into the image", missing.length === 0, "missing from the Dockerfile COPY: " + missing.join(", "));
  }

  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
