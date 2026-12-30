// Logic tests for the security scan as it runs (security-scan.js): one at a time, results while it works, what it says when it could not read everything.
// No servers, no clock: Okta is two functions in memory.   node test/scan-unit.js
const fs = require("fs"), path = require("path");
const { createScans } = require("../security-scan");
let pass = 0, fail = 0, finished = false;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra === undefined ? "" : "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra)) + ")")); } };
process.on("exit", () => { if (!finished) { console.log("FAIL  the test stopped halfway"); process.exitCode = 1; } });
const NOW = Date.parse("2026-12-20T12:00:00.000Z"), at = ago => new Date(NOW - ago * 60000).toISOString(), tick = () => new Promise(r => setImmediate(r));
let seq = 0;
const ev = o => ({ id: "e" + (++seq), published: at(o.ago || 0), eventType: "user.session.start", ip: o.ip || "198.51.100.9", city: o.city || "Lagos", country: "X", outcome: { result: o.result || "FAILURE" }, actor: { type: "User", id: "u", alternateId: o.user, displayName: "x" }, target: [] });
const spray = n => Array.from({ length: n }, (_, i) => ev({ user: "s" + i + "@example.com", ago: 30 + i })), stolen = u => [ev({ user: u, ago: 30 }), ev({ user: u, ago: 5, result: "SUCCESS", ip: "203.0.113.1", city: "Oslo" })];

// an Okta that answers when the test says so
function world(o = {}) {
  const w = { now: NOW, asked: [], from: {}, people: {}, page: null, end: null, fail: null };
  w.scans = createScans({ now: () => w.now, lookupUser: (user, since, until) => { w.asked.push(user); w.from[user] = since + " to " + until; return o.hold ? new Promise((res, rej) => { w.people[user] = { res, rej }; }) : Promise.resolve({ events: (o.person || (() => []))(user), more: false }); },
    lookupAddress: async (ip, since, until) => { (w.places = w.places || []).push([ip, since, until]); if (o.noAddress) throw new Error("429"); return { events: (o.address || (() => []))(ip), more: false }; }, placeBefore: async (...a) => { w.before = a; return o.before || null; },
    failures: (days, onPage) => { w.asked.push("failures " + days); if (!o.hold) return Promise.resolve({ since: at(days * 1440), truncated: !!o.cut, events: o.events || [] });
      return new Promise((res, rej) => { w.page = events => onPage({ events }); w.end = (events, truncated) => res({ since: at(days * 1440), events, truncated: !!truncated }); w.fail = m => rej(new Error(m)); }); } });
  return w;
}
const read = w => w.asked.filter(x => /^failures/.test(x)).length;

(async () => {
  console.log("--- results while it works ---");
  { const w = world({ hold: true }), s = w.scans; ok("nothing was ever scanned: it says so, and Okta is not asked", s.look(30).state === "none" && !w.asked.length);
    const a = s.start(30); ok("starting answers at once: running, nothing read yet", a.state === "running" && a.step === "failures" && a.searchedDays === 30 && a.failuresAndDeniesScanned === 0 && a.startedAt === at(0) && a.finishedAt === null, a);
    const list = spray(5); w.page(list); const b = s.look(30); ok("an address that tried many accounts shows while the rest is still being read", b.state === "running" && b.passwordSprayIndicators.length === 1 && b.passwordSprayIndicators[0].distinctAccountsTargeted === 5 && b.failuresAndDeniesScanned === 5, b);
    ok("... with how far back it got", b.reachesBackTo === at(34), b.reachesBackTo);
    w.end(list); await tick(); const c = s.look(30); ok("then the accounts, with how many", c.step === "accounts" && c.accountsToCheck === 5 && c.accountsChecked === 0 && c.reachesBackTo === at(30 * 1440), c);
    w.people["s1@example.com"].res({ events: stolen("s1@example.com") }); await tick(); const d = s.look(30); ok("a stolen password shows as soon as that account was looked at", d.state === "running" && d.accountsChecked === 1 && d.possibleCompromisedAccounts.length === 1 && d.possibleCompromisedAccounts[0].user === "s1@example.com", d);
    ok("while it runs it never says that nothing was found", !d.note && !c.note && !a.note);
    for (const u of ["s0", "s2", "s3", "s4"]) w.people[u + "@example.com"].res({ events: [] }); await tick(); await tick(); const e = s.look(30); ok("done: everything is there, with the time", e.state === "done" && e.accountsChecked === 5 && e.accountsNotChecked === 0 && e.finishedAt === at(0) && e.passwordSprayIndicators.length === 1 && e.possibleCompromisedAccounts.length === 1, e); }

  console.log("\n--- nobody pays twice ---");
  { const w = world({ hold: true }), s = w.scans; s.start(30); s.start(30); s.start(30, { fresh: true }); ok("whoever asks while a scan runs gets that one, also with Scan again", read(w) === 1, w.asked);
    const all = [s.run(30), s.run(30)]; s.start(7); ok("another number of days is another scan", read(w) === 2); await tick(); w.end([]); await tick(); ok("looking never starts one", s.look(90).state === "none" && read(w) === 2); void all; }
  { const w = world({ events: spray(4) }), s = w.scans; await s.run(30); w.now += 4 * 60000; await s.run(30); const v = s.start(30); ok("an answer is good for five minutes, and shows when it was made", read(w) === 1 && v.state === "done" && v.finishedAt === at(0), v);
    s.start(30, { fresh: true }); ok("Scan again really scans again", read(w) === 2); await s.run(30); w.now += 6 * 60000; await s.run(30); ok("... and so does everyone after five minutes", read(w) === 3); w.now += 6 * 60000; ok("an old answer is not kept", s.look(30).state === "none"); }

  console.log("\n--- what it says when it is not sure ---");
  { const r = await world().scans.run(30); ok("nothing found and everything read: says that, and that it only knows two patterns", r.state === "done" && /^Nothing matching either pattern in this window/.test(r.note) && /only catches these two/.test(r.note), r.note);
    const list = spray(3); list[2].published = "2026-12-12T09:00:00.000Z"; const c = await world({ cut: true, events: list }).scans.run(30);
    ok("too many failures to read them all: says how far back it got, not 'nothing in this window'", c.truncatedByLimit === true && c.reachesBackTo === "2026-12-12T09:00:00.000Z" && /back to 12 December 2026/.test(c.note) && /fewer days/.test(c.note) && !/in this window/.test(c.note), c.note);
    { const x = world({ cut: true, events: spray(1) }); await x.scans.run(90); ok("... and the accounts are read for the same time, up to the moment the scan began", x.from["s0@example.com"] === new Date(NOW - 30 * 60000 - 1000).toISOString() + " to " + at(0), x.from); }
    const w = world({ hold: true }), p = w.scans.run(30); await tick(); w.end(spray(3)); await tick(); w.people["s0@example.com"].rej(new Error("429")); for (const u of ["s1", "s2"]) w.people[u + "@example.com"].res({ events: [] }); const n = await p;
    ok("an account that could not be checked: says how many, and does not call the rest nothing found in this window", n.accountsNotChecked === 1 && /1 of the 3 accounts/.test(n.note) && !/in this window/.test(n.note), n.note);
    const f = await world({ cut: true, events: spray(5) }).scans.run(30); ok("... also when something was found: it may not be all", f.passwordSprayIndicators.length === 1 && /back to/.test(f.note) && !/^Nothing/.test(f.note), f.note);
    const g = await world({ events: spray(5) }).scans.run(30); ok("something found and everything read: nothing to add", g.passwordSprayIndicators.length === 1 && g.note === undefined, g.note); }
  { // what is normal: an office, and someone who is at home
    const office = () => spray(5).map((e, i) => ({ ...e, id: "o" + i, published: at(5000 + i), outcome: { result: "SUCCESS" } })), only = await world({ events: spray(5), address: office }).scans.run(30);
    ok("only an office: shown as ours, and the note says that nothing else was found", only.passwordSprayIndicators[0].probablyOurs === true && /^Nothing matching either pattern in this window, apart from what is marked as probably harmless/.test(only.note), only);
    const w = world({ events: spray(1), person: stolen, before: { since: at(20000), same: "city" } }), h = await w.scans.run(30); ok("only someone back at home: the same", h.possibleCompromisedAccounts[0].probablyHarmless === true && /apart from/.test(h.note), h);
    ok("... asked about the month before the first failure", w.before[0] === "s0@example.com" && w.before[3] === at(30) && w.before[2] === at(30 + 30 * 1440), w.before);
    const x = world({ events: spray(5) }); await x.scans.run(90); ok("an address is asked about from two weeks before, up to the moment the scan began", x.places.length === 1 && x.places[0][1] === at(34 + 14 * 1440) && x.places[0][2] === at(0), x.places);
    const old = spray(5).map(e => ({ ...e, published: at(89 * 1440) })), y = world({ events: old }); await y.scans.run(90); ok("... never from before Okta's 90 days", y.places[0][1] === at(90 * 1440), y.places);
    const u = await world({ events: spray(5), noAddress: true }).scans.run(30); ok("an address nobody could check: says so, and it is not called ours", u.addressesNotChecked === 1 && !u.passwordSprayIndicators[0].probablyOurs && /1 of the 1 addresses it is not known/.test(u.note), u.note); }
  { const w = world({ hold: true }), s = w.scans, err = s.run(30).then(() => null, e => e); w.page(spray(5)); w.fail("Okta 500: boom"); const e = await err, v = s.look(30);
    ok("Okta does not answer: whoever waited hears why (502)", e && e.status === 502 && /^Okta lookup failed: Okta 500: boom/.test(e.message), e && e.message);
    ok("... the page too, and it keeps what was already found", v.state === "failed" && /boom/.test(v.error) && v.passwordSprayIndicators.length === 1 && !v.note, v);
    ok("... looking does not try again, starting does", read(w) === 1 && s.start(30).state === "running" && read(w) === 2); }

  console.log("\n--- one way to scan ---");
  { const root = path.join(__dirname, ".."), server = fs.readFileSync(path.join(root, "server.js"), "utf8"), src = fs.readFileSync(path.join(root, "security-scan.js"), "utf8");
    ok("server.js runs no scan of its own: the page and Iris use the same one", !/security\.sweep|orgSearchCache/.test(server) && /createScans\(/.test(server) && /sweep: days => scans\.run\(days\)/.test(server));
    ok("the scan itself asks nobody and reads no settings: it is given both", !/\bfetch\s*\(|process\.env/.test(src)); }

  finished = true; console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
