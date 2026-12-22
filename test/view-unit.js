// Logic tests for "which errors are in view" (public/view-core.js), shared by every page, plus guards on the page. No servers.   node test/view-unit.js
const fs = require("fs"), path = require("path");
const core = require("../public/alerts-core.js"), V = require("../public/view-core.js");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra ? "  (" + extra + ")" : "")); } };
const NOW = Date.parse("2026-10-20T12:00:00Z"), HR = 3600000, DAY = 24 * HR;
let seq = 0;
// one Okta event: `ago` in hours; `user` is the person it is about (a target User), `actor` who did it (default: the same person)
const ev = (o = {}) => ({ id: "e" + (++seq), published: new Date(NOW - (o.ago == null ? 1 : o.ago) * HR).toISOString(), eventType: o.type || "application.provision.user.push",
  outcome: { result: o.result || "FAILURE", reason: o.reason == null ? "Push failed" : o.reason },
  actor: o.actor === null ? { type: "SystemPrincipal", alternateId: "system@okta.com" } : { type: "User", alternateId: o.actor || o.user || "a@x.test", displayName: "A" },
  target: [{ type: "AppInstance", displayName: o.app || "ServiceNow", id: "0oa1" }].concat(o.user ? [{ type: "User", alternateId: o.user, displayName: "U" }] : []) });
const known = e => /licen[cs]e/i.test(core.reasonOf(e)) ? { id: "s1" } : null;     // a known-error rule: licence errors are expected
const filt = o => Object.assign(core.emptyFilter(), o);

console.log("--- the time window ---");
{
  const E = [ev({ ago: 1 }), ev({ ago: 23.9 }), ev({ ago: 24 }), ev({ ago: 24.1 }), ev({ ago: 200 })];
  ok("an event exactly at the window's edge is in it, one just older is not", V.inWindow(E, { ref: NOW, win: DAY }).length === 3);
  ok("no window means everything loaded (the same array, not a copy)", V.inWindow(E, { ref: NOW, win: 0 }) === E && V.inWindow(E, { ref: NOW }) === E);
  ok("since() gives the oldest time in view, and -Infinity for everything", V.since(NOW, DAY) === NOW - DAY && V.since(NOW, 0) === -Infinity);
}

console.log("--- known errors: hidden and counted, never dropped ---");
{
  const lic = ev({ reason: "Insufficient licenses available" }), push = ev({ reason: "Push failed" }), ok1 = ev({ result: "SUCCESS", reason: "" });
  const s = V.slice([lic, push, ok1], { ref: NOW, win: DAY, supOf: known, showKnown: false });
  ok("a known error is left out of what is shown", s.failsAll.length === 1 && s.failsAll[0] === push && s.fails.length === 1);
  ok("...but counted in `hidden`, so the page can say how many", s.hidden.length === 1 && s.hidden[0] === lic);
  ok("...and every event still counts in the window (the failure rate's denominator)", s.events.length === 3);
  const s2 = V.slice([lic, push, ok1], { ref: NOW, win: DAY, supOf: known, showKnown: true });
  ok("'show known errors' brings them back, and still says which they are", s2.failsAll.length === 2 && s2.hidden.length === 1);
  const s3 = V.slice([lic, push], { ref: NOW, win: DAY });
  ok("with no known-error rules nothing is hidden", s3.failsAll.length === 2 && s3.hidden.length === 0);
  const s4 = V.slice([ev({ ago: 30, reason: "license" }), push], { ref: NOW, win: DAY, supOf: known });
  ok("a known error outside the window is not counted as hidden", s4.hidden.length === 0);
  ok("successes are never errors, known or not", V.slice([ok1], { ref: NOW, win: DAY, supOf: () => ({}) }).hidden.length === 0);
}

console.log("--- the filters come after the known-errors rule ---");
{
  const E = [ev({ app: "Slack", reason: "Insufficient licenses" }), ev({ app: "Slack" }), ev({ app: "Zoom" })];
  const s = V.slice(E, { ref: NOW, win: DAY, supOf: known, filter: filt({ apps: ["Slack"] }) });
  ok("the filter narrows `fails`, not `failsAll` (the Errors page and the tiles show every error)", s.fails.length === 1 && s.failsAll.length === 2);
  ok("a hidden known error stays hidden even when the filter would match it", !s.fails.some(e => /licen/.test(e.outcome.reason)));
  ok("an empty filter is no filter", V.slice(E, { ref: NOW, win: DAY, filter: core.emptyFilter() }).fails.length === 3);
}

console.log("--- one person, however their login is written ---");
{
  ok("the part before the @, in lower case", V.localPart(" Jordan.Reyes@Example.com ") === "jordan.reyes" && V.localPart("jordan.reyes") === "jordan.reyes");
  const E = [ev({ user: "Jordan@x.com" }), ev({ user: "jordan@x.com" }), ev({ user: "jordan" }), ev({ user: "sam@x.com" })];
  ok("Jordan@x.com, jordan@x.com and a bare jordan are one person", V.countPeople(E) === 2);
  ok("the person is who the event is about (the target), not the admin who did it", V.personOf(ev({ user: "pat@x.com", actor: "admin@x.com" })) === "pat");
  ok("with no target person, the actor is the person", V.personOf(ev({ actor: "kim@x.com" })) === "kim");
  ok("an event about no person (a system actor, no user target) counts nobody", V.personOf(ev({ actor: null })) === null && V.countPeople([ev({ actor: null })]) === 0);
}

console.log("--- the same time just before (\"vs last week\") ---");
{
  const W = DAY, base = { ref: NOW, win: W, supOf: known, showKnown: false, catchingUp: false, filterOn: false };
  const E = [ev({ ago: 50 }), ev({ ago: 30 }), ev({ ago: 30, reason: "license" }), ev({ ago: 30, result: "SUCCESS" }), ev({ ago: 2 })];
  const p = V.prevWindow(E, base);
  ok("counts the events and the errors of the window before, without known errors", p && p.n === 3 && p.f === 1, JSON.stringify(p));
  ok("with 'show known errors' on, the known one counts", V.prevWindow(E, Object.assign({}, base, { showKnown: true })).f === 2);
  ok("nothing while history is still loading", V.prevWindow(E, Object.assign({}, base, { catchingUp: true })) === null);
  ok("nothing while a filter is on (it would compare different things)", V.prevWindow(E, Object.assign({}, base, { filterOn: true })) === null);
  ok("nothing when the history held does not reach back that far", V.prevWindow([ev({ ago: 30 }), ev({ ago: 2 })], base) === null);
  ok("nothing for 'everything loaded'", V.prevWindow(E, Object.assign({}, base, { win: 0 })) === null);
}

console.log("--- the page uses these rules, and keeps no copies ---");
{
  const html = fs.readFileSync(path.join(__dirname, "../public/index.html"), "utf8"), page = html.match(/<script>([\s\S]*)<\/script>/)[1];
  ok("the page loads view-core.js after alerts-core.js", /<script src="alerts-core.js"><\/script>\s*<script src="view-core.js"><\/script>/.test(html));
  ok("the page never works out a window bound itself (ref-S.win)", !/ref\s*-\s*S\.win/.test(page), (page.match(/.{40}ref\s*-\s*S\.win.{20}/) || [""])[0]);
  ok("the page never splits errors by the known-errors rule itself", !/supOf\(e\)\s*\?\s*\w+\s*:\s*\w+\)\.push/.test(page) && !/\(S\.showSup\|\|!supOf\(e\)\)/.test(page));
  ok("the page has no own copy of localPart", !/const localPart\s*=\s*x\s*=>/.test(page));
  const body = n => (page.match(new RegExp("\\nfunction " + n + "\\([\\s\\S]*?\\n\\}")) || [""])[0];
  for (const n of ["personSlice", "appSlice"]) ok(n + " (one " + (n[0] === "p" ? "person" : "app") + "'s page) applies the known-errors rule like the dashboard does", /V\.slice\(/.test(body(n)) && /supOf,\s*showKnown:\s*S\.showSup/.test(body(n)));
  for (const n of ["renderErrorsView", "renderPerson", "renderApp"]) ok(n + " says how many known errors are hidden, with the switch to show them", /knownToggle\(/.test(body(n)));
  ok("the page counts people one way only: V.personOf / V.countPeople, never by exact login or by the first name on the event",
    !/\.map\(userOf\)|users\.add\(u\)|localPart\(u\)|localPart\(r\[0\]\)|userOf\(x\)===userOf\(e\)|userOf\(e\)===x\.u/.test(page), (page.match(/.{30}(?:\.map\(userOf\)|users\.add\(u\)|localPart\(u\)|localPart\(r\[0\]\)|userOf\(x\)===userOf\(e\)|userOf\(e\)===x\.u).{10}/) || [""])[0]);
  ok("view-core.js has no page state, network or storage", !/\bS\.|\bdocument\.|\bwindow\.|fetch\(|localStorage/.test(fs.readFileSync(path.join(__dirname, "../public/view-core.js"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "")));
}

console.log("\n" + pass + " passed, " + fail + " failed");
process.exit(fail ? 1 : 0);
