// Logic tests for the security sweep (password spray, success-after-failures), no servers needed.   node test/security-unit.js
const fs = require("fs"), path = require("path");
const { sweep, successAfterFailures, worstFirst, DEFAULTS } = require("../security");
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
    const lookupUser = async user => { asked.push(user);
      if (user !== "jordan@example.com") return { events: [] };
      return { events: [ev({ ago: 20, city: "Frankfurt", ip: "198.51.100.140" }), ev({ ago: 10, result: "SUCCESS", city: "Singapore", ip: "198.51.100.23" })] }; };
    const r = await sweep(failures, { lookupUser, days: 30 });
    ok("the most-failed accounts are looked up, lower-cased", asked.length === 2 && asked.includes("jordan@example.com") && asked.includes("sam@example.com"), asked.join(","));
    ok("only accounts with a pattern are reported", r.possibleCompromisedAccounts.length === 1 && r.possibleCompromisedAccounts[0].user === "jordan@example.com" && r.possibleCompromisedAccounts[0].patterns[0].succeededFrom.city === "Singapore"); }
  { const failures = []; for (let i = 0; i < 20; i++) for (let k = 0; k <= i; k++) failures.push(ev({ user: "u" + i + "@example.com" }));
    const asked = [];
    await sweep(failures, { lookupUser: async u => { asked.push(u); return { events: [] }; }, days: 7 });
    ok("only the " + DEFAULTS.maxUsersToCheck + " most-failed accounts are looked up (the Okta budget)", asked.length === DEFAULTS.maxUsersToCheck && asked.includes("u19@example.com") && !asked.includes("u0@example.com")); }
  { const lookupUser = async u => { if (u === "bad@example.com") throw new Error("429"); return { events: [ev({ ago: 20, ip: "1.1.1.1" }), ev({ ago: 10, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" })] }; };
    const r = await sweep([ev({ user: "bad@example.com" }), ev({ user: "ok@example.com" })], { lookupUser, days: 30 });
    ok("a lookup that fails is skipped; the sweep still answers for the others", r.possibleCompromisedAccounts.length === 1 && r.possibleCompromisedAccounts[0].user === "ok@example.com");
    ok("... and it is counted: an account nobody could check is not the same as an account that is fine", r.accountsToCheck === 2 && r.accountsNotChecked === 1);
    // one with more sign-ins than may be read: a new failure every minute, so nothing can be skipped, and always more to come
    let n = 0; const endless = async (user, since) => { n++; const from = Date.parse(since); return { more: true, events: Array.from({ length: 5 }, (_, i) => ({ ...ev({ user, ip: user === "found@example.com" && n > 2 && i === 4 ? "2.2.2.2" : "1.1.1.1", result: n > 2 && i === 4 && user === "found@example.com" ? "SUCCESS" : "FAILURE" }), published: new Date(from + (i + 1) * 1000).toISOString() })) }; };
    const b = await sweep([ev({ user: "busy@example.com", ago: 500 })], { days: 30, lookupUser: endless }); ok("... nor is one with more sign-ins than may be read: it stops after " + DEFAULTS.maxQuestionsPerUser + " questions and says so", n === DEFAULTS.maxQuestionsPerUser && b.accountsNotChecked === 1 && b.accountsChecked === 1, n);
    n = 0; const c = await sweep([ev({ user: "found@example.com", ago: 500 })], { days: 30, lookupUser: endless }); ok("... unless something was found in them", c.accountsNotChecked === 0 && c.possibleCompromisedAccounts.length === 1); }
  { // only what can change the answer is asked for: from someone's first failure, and past a run that has ended, from the next failure
    const at = (ago, more = 0) => new Date(NOW - ago * 60000 + more).toISOString(), asked = [], fails = [900, 890, 300].map(ago => ev({ user: "a@example.com", ago }));
    const quietDays = Array.from({ length: 50 }, (_, i) => ev({ user: "a@example.com", ago: 880 - i * 10, result: "SUCCESS" })), all = [...fails, ...quietDays, ev({ user: "a@example.com", ago: 2000, result: "SUCCESS" })].sort((a, b) => a.published < b.published ? -1 : 1);
    const pages = size => async (user, since) => { asked.push(since); const list = all.filter(e => e.published >= since); return { events: list.slice(0, size), more: list.length > size }; };
    await sweep(fails, { days: 30, lookupUser: pages(10) });
    ok("an account is read from just before its first failure; once a run has ended, what follows is skipped up to the next failure", asked.join() === [at(900, -1000), at(300, -1000)].join(), asked);
    asked.length = 0; await sweep([ev({ user: "a@example.com", ago: 5 }), ev({ user: "b@example.com", ago: 700, target: [{ type: "User", alternateId: "A@example.com" }] })], { days: 30, lookupUser: async (u, since) => { if (u[0] === "a") asked.push(since); return { events: [], more: false }; } });
    ok("... also when that failure names someone else first", asked.join() === at(700, -1000), asked);
  }
  { // the same answer as reading everything about a person: 300 made-up companies, read whole and read in small bites with everything skipped that can be
    let seed = 7; const rnd = n => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) % n; }, places = [["203.0.113.1", "Austin"], ["198.51.100.2", "Lagos"], ["192.0.2.3", "Oslo"], [null, null]], differ = []; let found = 0, questions = 0, whole = 0;
    for (let run = 0; run < 300; run++) {
      const rare = 1 + rnd(12), all = Array.from({ length: 60 + rnd(200) }, () => { const [ip, city] = places[rnd(4)], type = ["user.session.start", "user.authentication.sso", "user.authentication.auth_via_mfa", "application.provision.user.push", "user.account.update_profile", "user.authentication.auth_via_AD_agent"][rnd(6)];
        return ev({ ago: rnd(run % 3 ? 40000 : 90), user: "p" + rnd(4) + "@example.com", type, ip, city, country: ip && "X", result: rnd(rare) ? ["SUCCESS", "SUCCESS", "SUCCESS", "ALLOW", "CHALLENGE"][rnd(5)] : ["FAILURE", "DENY"][rnd(2)] }); }).sort((a, b) => a.published < b.published ? -1 : 1);      // every third company does it all within 90 minutes, so many events share a moment
      const about = u => all.filter(e => e.actor.alternateId === u), signIn = e => /^user\.(session|authentication)\./.test(e.eventType), bad = newestFirst(all.filter(e => signIn(e) && /FAILURE|DENY/.test(e.outcome.result))), size = 12 + rnd(12);
      const opts = { days: 30, maxQuestionsPerUser: 999 }, b4 = {}; for (const u of [0, 1, 2, 3].map(i => "p" + i + "@example.com")) { const p = worstFirst(successAfterFailures(about(u).slice().reverse()), 3); if (p.length) b4[u] = p; }
      const placeBefore = async (u, at, since, until) => { const e = about(u).find(e => signIn(e) && e.outcome.result === "SUCCESS" && e.published < until && e.ip === at.ip); return e ? { since: e.published, same: "address" } : null; };
      const now = await sweep(bad, { ...opts, placeBefore, lookupUser: async (u, since) => { const list = about(u).filter(e => signIn(e) && e.published >= since); questions++; return { events: list.slice(0, size), more: list.length > size }; } });
      whole += [0, 1, 2, 3].reduce((n, i) => n + Math.ceil(about("p" + i + "@example.com").filter(signIn).length / size), 0); const got = Object.fromEntries(now.possibleCompromisedAccounts.map(c => [c.user, c.patterns])), sorted = o => JSON.stringify(Object.entries(o).sort(), (k, v) => (k === "since" ? "some time" : v));      // since when someone had been there: the short way may only know a later day
      found += Object.keys(b4).length; if (sorted(b4) !== sorted(got)) differ.push(run);
    }
    ok("skipping finds exactly what reading everything finds (300 made-up companies)", found > 300 && !differ.length, found + " found, different in " + differ.length + ": " + differ.slice(0, 5)); ok("... with fewer questions", questions < whole * .9, questions + " instead of " + whole); }
  { // a longer look back must not hide what happened yesterday: accounts that failed a lot weeks ago do not take every place
    const day = 1440, old = Array.from({ length: 20 }, (_, i) => Array.from({ length: 100 + i }, () => ev({ user: "old" + i + "@example.com", ago: 20 * day }))).flat(), lately = Array.from({ length: 6 }, (_, i) => Array.from({ length: 5 + i }, () => ev({ user: "new" + i + "@example.com", ago: day }))).flat(), asked = [];
    await sweep([...lately, ...old], { days: 30, lookupUser: async u => { asked.push(u.split("@")[0]); return { events: [], more: false }; } });
    ok("who failed most in the last three days is looked at too, next to who failed most in all", asked.length === DEFAULTS.maxUsersToCheck && lately.every(e => asked.includes(e.actor.alternateId.split("@")[0])) && ["old19", "old18", "old17"].every(u => asked.includes(u)) && asked[0] === "old19", asked.join()); }
  { // accounts are finished one after the other, a few at a time: when the questions for this minute are used up, most of them are done instead of half of each
    const failures = []; for (let i = 0; i < 15; i++) for (let k = 0; k < 30 - i; k++) failures.push(ev({ user: "u" + i + "@example.com", ago: 1000 + k })); const order = []; let busy = 0, most = 0;
    await sweep(failures, { days: 30, lookupUser: async u => { busy++; most = Math.max(most, busy); await new Promise(r => setImmediate(r)); busy--; order.push(u); const n = order.filter(x => x === u).length; return { more: n === 1, events: [ev({ user: u, ago: 900 - n })] }; } });
    ok("a few accounts at a time, the most-failed first", most === DEFAULTS.atOnce && new Set(order.slice(0, 2 * DEFAULTS.atOnce)).size === DEFAULTS.atOnce && order[0] === "u0@example.com" && order.length === 30, most + " " + order.slice(0, 14).join()); }
  { // what is found is passed on at once, in the same order as at the end
    const seen = [], gates = {}, lookupUser = u => new Promise(r => { gates[u] = r; }), hit = [ev({ ago: 20, ip: "1.1.1.1" }), ev({ ago: 10, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" })], tick = () => new Promise(r => setImmediate(r));
    const p = sweep([ev({ user: "a@example.com" }), ev({ user: "a@example.com" }), ev({ user: "b@example.com" }), ev({ user: "c@example.com", ip: null })], { lookupUser, days: 7, onProgress: x => seen.push(x.accountsChecked + "/" + x.accountsToCheck + ":" + x.possibleCompromisedAccounts.map(c => c.user[0]).join("")) });
    await tick(); gates["b@example.com"]({ events: hit }); await tick(); gates["a@example.com"]({ events: hit }); await tick(); gates["c@example.com"]({ events: [] }); const r = await p;
    ok("the sweep tells how far it is after every account, with what it found so far", seen.join(" ") === "0/3: 1/3:b 2/3:ab 3/3:ab", seen.join(" "));
    ok("... and ends with the same list", r.accountsChecked === 3 && r.accountsNotChecked === 0 && r.possibleCompromisedAccounts.map(c => c.user).join() === "a@example.com,b@example.com"); }
  { const run = []; for (let k = 0; k < 5; k++) run.push(ev({ ago: 100 - k * 10, ip: "1.1.1.1", city: "A" }), ev({ ago: 95 - k * 10, result: "SUCCESS", ip: "2.2.2." + k, city: "B" + k }));
    const r = await sweep([ev({ user: "x@example.com" })], { lookupUser: async () => ({ events: run }), days: 30 });
    ok("at most " + DEFAULTS.maxPatternsPerUser + " patterns per account", r.possibleCompromisedAccounts[0].patterns.length === DEFAULTS.maxPatternsPerUser); }

  console.log("\n--- one wrong password is one attempt, also when Okta writes it down twice ---");
  // Active Directory checks the password: Okta logs what AD said (by the system, about the person) and, a moment later, the failed sign-in
  const viaAD = e => ({ ...ev(), id: "ad" + e.id, published: new Date(Date.parse(e.published) - 40).toISOString(), eventType: "user.authentication.auth_via_AD_agent", ip: e.ip, city: e.city, country: e.country, outcome: e.outcome,
    actor: { type: "SystemPrincipal", id: "0006", alternateId: "system@okta.com" }, target: [{ type: "AppUser", alternateId: e.actor.alternateId.replace("example.com", "example.int") }] });
  { const three = sprayFrom("203.0.113.77", 3), r = await sweep([...three, ...three.map(viaAD)], { lookupUser: none });
    ok("three people who mistype at the office are three accounts, not six: no attack", r.passwordSprayIndicators.length === 0, JSON.stringify(r.passwordSprayIndicators));
    const five = sprayFrom("203.0.113.77", 5, 2), s = (await sweep([...five, ...five.map(viaAD)], { lookupUser: none })).passwordSprayIndicators[0];
    ok("... and a real one is counted right", s.distinctAccountsTargeted === 5 && s.totalFailures === 10, JSON.stringify(s));
    const f = [ev({ ago: 9, ip: "1.1.1.1" }), ev({ ago: 8, ip: "1.1.1.1" })], p = successAfterFailures(newestFirst([...f, ...f.map(viaAD), ev({ ago: 2, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" })]));
    ok("... the same for one person's failed attempts", p.length === 1 && p[0].failedAttempts === 2, JSON.stringify(p));
    ok("a failure that only AD wrote down still counts", (await sweep(sprayFrom("203.0.113.77", 4).map(viaAD), { lookupUser: none })).passwordSprayIndicators.length === 1); }

  console.log("\n--- whose address is it? ---");
  const good = (ip, users, ago) => users.map((u, i) => ev({ ip, user: u, ago: ago + i, result: "SUCCESS" })), staff = n => Array.from({ length: n }, (_, i) => "staff" + i + "@example.com"), oldest = l => l.slice().sort((a, b) => (a.published < b.published ? -1 : 1));
  const at = map => async ip => ({ events: oldest(map[ip] || []), more: false });
  { // an office: 23 people mistype in a week, 150 sign in there all the time. Blocking it would lock everybody out
    const bad = staff(23).map((u, i) => ev({ ip: "192.0.2.50", user: u, ago: 3000 - i })), asked = [], r = await sweep(bad, { lookupUser: none, lookupAddress: async (ip, since) => { asked.push([ip, since]); return { events: oldest([...good("192.0.2.50", staff(150), 4000), ...good("192.0.2.50", staff(150), 100)]), more: true }; } }), s = r.passwordSprayIndicators[0];
    ok("an address where many of our own people sign in is still shown, as probably ours", r.passwordSprayIndicators.length === 1 && s.probablyOurs === true && s.signedIn.people === 150 && s.signedIn.atLeast === true, JSON.stringify(s));
    ok("... it asks once per address, from two weeks before the first failure there", asked.length === 1 && asked[0][1] === new Date(NOW - 3000 * 60000 - DEFAULTS.daysBefore * 864e5).toISOString(), JSON.stringify(asked));
    ok("... and nobody 'got in' there", !s.gotIn.length && r.addressesToCheck === 1 && r.addressesChecked === 1 && r.addressesNotChecked === 0); }
  { const bad = sprayFrom("203.0.113.77", 30), r = await sweep(bad, { lookupUser: none, lookupAddress: at({}) }), s = r.passwordSprayIndicators[0];
    ok("an address nobody of ours uses is an attack", s.probablyOurs === false && s.signedIn.people === 0 && !s.gotIn.length, JSON.stringify(s));
    const in2 = (await sweep(bad, { lookupUser: none, lookupAddress: at({ "203.0.113.77": good("203.0.113.77", ["user3@example.com", "user9@example.com"], 100) }) })).passwordSprayIndicators[0];
    ok("an attack that got into two accounts names them, and is never called ours", in2.probablyOurs === false && in2.gotIn.join() === "user9@example.com,user3@example.com", JSON.stringify(in2));
    const most = (await sweep(sprayFrom("203.0.113.77", 6), { lookupUser: none, lookupAddress: at({ "203.0.113.77": good("203.0.113.77", staff(5).map((_, i) => "user" + i + "@example.com"), 100) }) })).passwordSprayIndicators[0];
    ok("... not even when it got into most of them: nobody had signed in there before it began", most.probablyOurs === false && most.gotIn.length === 5, JSON.stringify(most));
    const busy = (await sweep(sprayFrom("203.0.113.77", 6), { lookupUser: none, lookupAddress: async () => ({ events: good("203.0.113.77", staff(5).map((_, i) => "user" + i + "@example.com"), 100), more: true }) })).passwordSprayIndicators[0];
    ok("... nor because they are very busy in there", busy.probablyOurs === false, JSON.stringify(busy));
    const vpn = (await sweep(sprayFrom("203.0.113.77", 90), { lookupUser: none, lookupAddress: at({ "203.0.113.77": good("203.0.113.77", staff(3), 5000) }) })).passwordSprayIndicators[0];
    ok("three of ours behind a public VPN do not excuse an attack on ninety accounts from there", vpn.probablyOurs === false && vpn.signedIn.people === 3, JSON.stringify(vpn)); }
  { const bad = [...sprayFrom("203.0.113.77", 9), ...staff(20).map((u, i) => ev({ ip: "192.0.2.50", user: u, ago: 3000 - i })), ...sprayFrom("198.51.100.9", 5)];
    const r = await sweep(bad, { lookupUser: none, lookupAddress: async ip => { if (ip === "198.51.100.9") throw new Error("429"); return at({ "192.0.2.50": good("192.0.2.50", staff(40), 4000) })(ip); } });
    ok("attacks come first, our own addresses last, however wide", r.passwordSprayIndicators.map(s => s.ip).join() === "203.0.113.77,198.51.100.9,192.0.2.50", r.passwordSprayIndicators.map(s => s.ip).join());
    ok("an address that could not be checked is not called ours, and is counted", r.passwordSprayIndicators[1].notChecked === true && !r.passwordSprayIndicators[1].probablyOurs && r.addressesNotChecked === 1);
    const many = []; for (let k = 0; k < 12; k++) many.push(...staff(30).map((u, i) => ev({ ip: "192.0.2." + k, user: u, ago: 3000 - i }))); many.push(...sprayFrom("203.0.113.77", 4));
    const m = await sweep(many, { lookupUser: none, lookupAddress: async ip => (ip[0] === "1" ? { events: oldest(good(ip, staff(40), 4000)), more: false } : { events: [], more: false }) });
    ok("a company with many offices: they never push an attack off the list, and what is not listed is counted", m.passwordSprayIndicators[0].ip === "203.0.113.77" && m.passwordSprayIndicators.length === 1 + DEFAULTS.maxOurs && m.addressesNotListed === 12 - DEFAULTS.maxOurs, m.passwordSprayIndicators.map(s => s.ip).join() + " " + m.addressesNotListed); }
  { const cut = (await sweep(sprayFrom("203.0.113.77", 30), { lookupUser: none, lookupAddress: async () => ({ events: good("203.0.113.77", ["robot@example.com"], 5000), more: true }) })), s = cut.passwordSprayIndicators[0];
    ok("an address with more sign-ins than could be read: 'nobody got in' is not known, so it does not say so", s.notChecked === true && !s.probablyOurs && cut.addressesNotChecked === 1, JSON.stringify(s));
    const many = []; for (let k = 0; k < DEFAULTS.maxAddressesToCheck + 3; k++) many.push(...sprayFrom("192.0.2." + k, 30 - k)); let n = 0;
    const r = await sweep(many, { lookupUser: none, maxSprays: 99, lookupAddress: async () => { n++; return { events: [], more: false }; } }), left = r.passwordSprayIndicators.slice(-3);
    ok("more addresses than may be asked about: the rest are marked as not checked, and counted", n === DEFAULTS.maxAddressesToCheck && left.every(s => s.notChecked === true && s.signedIn === null) && r.addressesNotChecked === 3 && r.addressesToCheck === n + 3 && r.addressesChecked === n + 3, JSON.stringify([n, r.addressesNotChecked, r.addressesToCheck])); }

  console.log("\n--- names Okta does not know ---");
  { const ghost = e => ({ ...e, actor: { ...e.actor, id: "unknown", displayName: "unknown" } }), asked = [], r = await sweep([...sprayFrom("203.0.113.77", 40).map(ghost), ev({ user: "sam@example.com" }), ghost(ev({ user: "jo@example.com" })), ev({ user: "jo@example.com" })], { lookupUser: async u => { asked.push(u); return { events: [] }; } });
    ok("an attack says how many of its names do not exist here", r.passwordSprayIndicators[0].distinctAccountsTargeted === 40 && r.passwordSprayIndicators[0].unknownNames === 40, JSON.stringify(r.passwordSprayIndicators[0]));
    ok("nobody can break into an account that does not exist: the places go to real ones", asked.sort().join() === "jo@example.com,sam@example.com" && r.accountsToCheck === 2, asked.join()); }

  console.log("\n--- had this person been there before? ---");
  { // mistyped on the phone, locked out, then in from home as every day
    const fails = [ev({ ago: 1300, ip: "198.51.100.30", city: "Irving" }), ev({ ago: 1299, ip: "198.51.100.30", city: "Irving" })], home = { ip: "203.0.113.10", city: "Austin" }, after = ev({ ago: 60, result: "SUCCESS", ...home });
    const whole = successAfterFailures(newestFirst([ev({ ago: 9000, result: "SUCCESS", ...home }), ...fails, after]))[0];
    ok("a success from where they always sign in is marked: used before, and since when", whole.usedBefore && whole.usedBefore.same === "address" && whole.usedBefore.since === new Date(NOW - 9000 * 60000).toISOString() && whole.failedSince === fails[0].published, JSON.stringify(whole));
    ok("... from another address in the same city: marked as the city", successAfterFailures(newestFirst([ev({ ago: 9000, result: "SUCCESS", ip: "203.0.113.99", city: "Austin" }), ...fails, after]))[0].usedBefore.same === "city");
    ok("... never been there: not marked", successAfterFailures(newestFirst([ev({ ago: 9000, result: "SUCCESS", ip: "192.0.2.1", city: "Oslo" }), ...fails, after]))[0].usedBefore === null);
    const asked = [], lookupUser = async () => ({ events: [...fails, after], more: false }), r = await sweep(fails, { lookupUser, placeBefore: async (...a) => { asked.push(a); return { since: "2026-12-01T00:00:00.000Z", same: "address" }; } }), a = r.possibleCompromisedAccounts[0];
    ok("the scan starts at the first failure, so it asks about the time before", asked.length === 1 && asked[0][0] === "jordan@example.com" && asked[0][1].ip === home.ip && asked[0][1].city === "Austin" && asked[0][3] === fails[0].published && asked[0][2] < asked[0][3], JSON.stringify(asked));
    ok("... and then the account is still shown, as probably harmless", a.probablyHarmless === true && a.patterns[0].usedBefore.since === "2026-12-01T00:00:00.000Z", JSON.stringify(a));
    const b = (await sweep(fails, { lookupUser, placeBefore: async () => null })).possibleCompromisedAccounts[0]; ok("never been there before: not harmless", b.probablyHarmless === false && b.patterns[0].usedBefore === null);
    const c = (await sweep(fails, { lookupUser, placeBefore: async () => { throw new Error("429"); } })).possibleCompromisedAccounts[0]; ok("nobody could tell: not harmless either, and it says that it is not known", c.probablyHarmless === false && c.patterns[0].notChecked === true, JSON.stringify(c)); }
  { // whoever got in once does not make the place a usual one
    const x = { ip: "198.51.100.23", city: "Lagos" }, run = [ev({ ago: 90 }), ev({ ago: 80, result: "SUCCESS", ...x }), ev({ ago: 70, result: "SUCCESS", ...x }), ev({ ago: 60 }), ev({ ago: 50, result: "SUCCESS", ip: "198.51.100.24", city: "Lagos" })], p = successAfterFailures(newestFirst(run));
    ok("a thief who comes back is flagged again, also from the next address in the same city", p.length === 2 && p.every(f => f.usedBefore === null), JSON.stringify(p));
    let n = 0; const s = (await sweep([run[0], run[3]], { lookupUser: async () => ({ events: run, more: false }), placeBefore: async () => { n++; return null; } })).possibleCompromisedAccounts[0]; ok("... in the scan too, with one question", !s.probablyHarmless && s.patterns.length === 2 && n === 1, n); }
  { // harmless ones must not use up the places of a real one that comes later
    const run = []; for (let k = 0; k < 6; k++) run.push(ev({ ago: 1000 - k * 10, ip: "1.1.1.1", city: "A" }), ev({ ago: 995 - k * 10, result: "SUCCESS", ip: "203.0.113.10" })); run.push(ev({ ago: 20, ip: "1.1.1.1", city: "A" }), ev({ ago: 10, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" }));
    const a = (await sweep([run[0]], { lookupUser: async () => ({ events: run, more: false }), placeBefore: async (u, p) => (p.city === "Austin" ? { since: "2026-12-01T00:00:00.000Z", same: "address" } : null) })).possibleCompromisedAccounts[0];
    ok("six times home and once Lagos: Lagos comes first and the account is not harmless", a.probablyHarmless === false && a.patterns.length === 3 && a.patterns[0].succeededFrom.city === "Lagos", JSON.stringify(a.patterns.map(p => p.succeededFrom.city)));
    const two = await sweep([ev({ user: "a@example.com", ago: 9 }), ev({ user: "a@example.com", ago: 8 }), ev({ user: "b@example.com", ago: 9 })], { lookupUser: async u => ({ events: [ev({ user: u, ago: 9, ip: "1.1.1.1" }), ev({ user: u, ago: 5, result: "SUCCESS", ip: "2.2.2.2", city: "Lagos" })], more: false }), placeBefore: async u => (u[0] === "a" ? { since: "2026-12-01T00:00:00.000Z", same: "city" } : null) });
    ok("accounts that need a look come before the harmless ones", two.possibleCompromisedAccounts.map(c => c.user[0] + c.probablyHarmless).join() === "bfalse,atrue"); }

  ok("events that are not sign-ins never count toward either pattern", JSON.stringify(await sweep(sprayFrom("203.0.113.77", 6).map(e => Object.assign(e, { eventType: "application.provision.user.push" })), { lookupUser: async () => { throw new Error("should not be asked"); }, days: 30 })) ===
    JSON.stringify({ passwordSprayIndicators: [], addressesToCheck: 0, addressesChecked: 0, addressesNotChecked: 0, addressesNotListed: 0, possibleCompromisedAccounts: [], accountsToCheck: 0, accountsChecked: 0, accountsNotChecked: 0 }));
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
