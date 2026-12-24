// Looking somebody or something up in Okta: the page's side (public/lookup-core.js: one thing open at a time, late answers, which days the numbers cover)
// and the server's side (lookups.js: never ask Okta the same thing twice). Logic only: no servers, no browser.   node test/lookup-unit.js
const fs = require("fs"), path = require("path"), { create, cover } = require("../public/lookup-core.js"), { createLookups } = require("../lookups");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + JSON.stringify(extra).slice(0, 400) + ")" : "")); } };
const DAY = 864e5, NOW = Date.parse("2026-12-23T12:00:00Z"), tick = () => new Promise(r => setImmediate(r)), ev = daysAgo => ({ id: "e" + daysAgo, published: new Date(NOW - daysAgo * DAY).toISOString() });
// a made-up Okta: every question is kept until the test answers it
function desk() {
  const asked = [], L = create({ ask: (query, days, fresh) => new Promise((yes, no) => asked.push({ query, days, fresh: !!fresh, yes: async (events = [], more) => { yes({ events, truncated: false, ...more }); await tick(); }, no: async m => { no(new Error(m)); await tick(); } })), changed: () => { d.changed++; }, now: () => NOW });
  const d = { L, asked, changed: 0 }; return d;
}
const TESTS = {
  async "one thing open at a time"() {
    const { L, asked } = desk(); ok("nothing open: nothing is asked", (L.want(7), asked.length === 0 && L.state() === null)); L.open("ann"); ok("opening something asks nothing by itself: the page may not even be on screen", asked.length === 0 && L.state().query === "ann" && !L.state().asking);
    L.want(7); ok("the page wants 7 days: one question", asked.length === 1 && asked[0].query === "ann" && asked[0].days === 7 && L.state().asking === 7); L.want(7); L.want(7); ok("... and drawing the page again does not ask again", asked.length === 1);
    await asked[0].yes([ev(1)]); L.want(7); ok("the answer is kept, with when it came", asked.length === 1 && L.state().got.events.length === 1 && L.state().got.at === NOW && L.state().asking === 0);
    L.close(); L.want(7); ok("closed: forgotten", L.state() === null && asked.length === 1);
  },
  async "late answers"() {
    const { L, asked } = desk(), d = desk(); L.open("ann"); L.want(7); L.open("bob"); L.want(7); await asked[1].yes([ev(1)]); await asked[0].yes([ev(1), ev(2), ev(3)]); ok("Ann's answer comes after Bob was opened: it is thrown away", L.state().query === "bob" && L.state().got.events.length === 1, L.state());
    d.L.open("ann"); d.L.want(7); await d.asked[0].yes(); d.L.want(30); d.L.open("bob"); d.L.want(30); await d.asked[2].yes([ev(1)]); const n = d.changed; await d.asked[1].no("Okta 500"); ok("... and so is Ann's error: it never shows on Bob's page", d.L.state().error === "" && d.L.state().got.days === 30 && d.changed === n, d.L.state());
    const e = desk(); e.L.open("ann"); e.L.want(7); e.L.close(); await e.asked[0].yes([ev(1)]); ok("an answer after closing opens nothing", e.L.state() === null);
    const f = desk(); f.L.open("ann"); f.L.want(7); f.L.want(30); await f.asked[1].yes([ev(20)]); await f.asked[0].yes([ev(1)]); ok("a wider question replaces the one still out, whatever order they come back in", f.L.state().got.days === 30 && f.L.state().got.events[0].id === "e20");
  },
  async "asking only for what is not known"() {
    const { L, asked } = desk(); L.open("ann"); L.want(30); L.want(7); ok("7 days while 30 are being asked: wait for those", asked.length === 1); await asked[0].yes([ev(20), ev(2)]); L.want(7); L.want(1); L.want(30); ok("30 days are here: 7 days, 1 day and 30 again ask nothing", asked.length === 1);
    L.want(90); ok("90 days do", asked.length === 2 && asked[1].days === 90); await asked[1].yes([ev(1), ev(10)], { truncated: true }); L.want(7); ok("a cut-off answer that goes back 10 days covers 7", asked.length === 2); L.want(30); ok("... but not 30", asked.length === 3 && asked[2].days === 30);
  },
  async "when Okta does not answer"() {
    const { L, asked } = desk(); L.open("ann"); L.want(7); await asked[0].no("Okta 500"); ok("the reason is kept", L.state().error === "Okta 500" && !L.state().got && !L.state().asking); L.want(7); L.want(7); ok("drawing the page again does not ask again by itself", asked.length === 1);
    L.again(7); ok("'Try again' does", asked.length === 2 && asked[1].fresh === true && L.state().asking === 7); await asked[1].yes([ev(1)]); ok("... and clears the error", L.state().error === "" && L.state().got.days === 7);
    L.want(30); await asked[2].no("Okta 500"); ok("30 days fail: the 7 we have stay", L.state().got.days === 7 && L.state().error === "Okta 500"); L.want(30); ok("... without asking over and over", asked.length === 3); L.want(90); ok("... another window is another question", asked.length === 4);
    await asked[3].no("x"); L.want(7); ok("back at 7 days: that is covered, so the error is over", L.state().error === "" && asked.length === 4);
  },
  async "refresh"() { const { L, asked } = desk(); L.open("ann"); L.want(7); await asked[0].yes([ev(1)]); L.again(7); ok("refresh asks again, and says that an old answer will not do", asked.length === 2 && asked[1].fresh === true && asked[0].fresh === false); ok("... the old answer stays on screen meanwhile", L.state().got.events.length === 1 && L.state().asking === 7); L.again(7); ok("a second click changes nothing", asked.length === 2); await asked[1].yes([ev(1), ev(0)]); ok("... then the new one", L.state().got.events.length === 2);
    L.again(7); await asked[2].no("Okta 500"); L.want(7); L.want(7); ok("a refresh that fails says so, also after drawing the page again, and keeps the old answer", L.state().error === "Okta 500" && L.state().got.events.length === 2 && asked.length === 3, L.state()); },
  async "which days the numbers cover"() {
    const o = { ref: NOW, win: 30 * DAY, oldest: NOW - 2 * DAY }, got = (days, more) => ({ query: "x", asking: 0, error: "", got: { days, at: NOW, truncated: false, events: [], ...more } });
    { const c = cover(got(30), o); ok("Okta answered for the window: the window", c.from === "okta" && c.win === 30 * DAY && !c.since && !c.short, c); } { const c = cover(got(90), o); ok("... or for more than that", c.win === 30 * DAY && !c.short, c); }
    { const c = cover(got(7), o); ok("only 7 of the 30 days are known: the numbers are for 7 days, and it says so", c.from === "okta" && c.win === 7 * DAY && c.short === true, c); } { const c = cover(got(7), { ...o, win: 0 }); ok("the same when everything is wanted", c.win === 7 * DAY && c.short === true, c); } { const c = cover(got(90), { ...o, win: 0 }); ok("everything: 90 days is as far as Okta goes", c.win === 0 && !c.short, c); }
    { const c = cover({ query: "x", asking: 30, error: "", got: null }, o); ok("no answer yet: what is loaded here, and since when", c.from === "loaded" && c.win === 30 * DAY && c.since === o.oldest, c); } { const c = cover(null, { ...o, win: DAY }); ok("what is loaded covers the whole window: no 'since'", c.from === "loaded" && c.since === null, c); }
  },
  async "the server never asks Okta the same thing twice"() {
    let t = 0; const asked = [], okta = { searchUser: (q, d) => new Promise((yes, no) => asked.push({ q: q.join(), d, yes, no })), searchAppFailures: (i, d) => new Promise((yes, no) => asked.push({ q: i.join(), d, yes, no })) }, l = createLookups(okta, { now: () => t });
    const three = [l.user(["Ann@x.com", "ann"], 7), l.user(["ann@x.com", "ann"], 7), l.user(["ann@x.com", "ann"], 7, { fresh: true })]; ok("three people open the same person at once: one question", asked.length === 1); asked[0].yes({ count: 5 }); ok("... and all three get the answer", (await Promise.all(three)).every(r => r.count === 5));
    t = 50000; ok("within a minute the answer is reused", (await l.user(["ann@x.com", "ann"], 7)).count === 5 && asked.length === 1); l.user(["ann@x.com", "ann"], 30).catch(() => {}); l.app(["0oa1"], 7).catch(() => {}); ok("another window, or an app, is another question", asked.length === 3);
    const f = l.user(["ann@x.com", "ann"], 7, { fresh: true }); ok("'Refresh' does not get the old answer", asked.length === 4); asked[3].yes({ count: 6 }); ok("... but a new one, which others get too", (await f).count === 6 && (await l.user(["ann@x.com", "ann"], 7)).count === 6 && asked.length === 4);
    t = 111000; const g = l.user(["ann@x.com", "ann"], 7).catch(e => e); ok("after a minute it asks again", asked.length === 5); asked[4].no(new Error("Okta 500 for /api/v1/logs: boom")); const e = await g; ok("a failure is said, as a 502", /^Okta lookup failed: Okta 500/.test(e.message) && e.status === 502, e.message); l.user(["ann@x.com", "ann"], 7).catch(() => {}); ok("... and is not remembered", asked.length === 6);
    for (let i = 0; i < 60; i++) { const p = l.app(["0oaN" + i], 7); asked.at(-1).yes({ count: i }); await p; } const n = asked.length; await l.app(["0oaN59"], 7); ok("it remembers the last fifty, not everything", asked.length === n && (l.app(["0oaN0"], 7).catch(() => {}), asked.length === n + 1));
  },
  async "one place"() {
    const read = f => fs.readFileSync(path.join(__dirname, "..", f), "utf8"), html = read("public/index.html"), page = html.match(/<script>([\s\S]*)<\/script>/)[1], server = read("server.js"), core = read("public/lookup-core.js").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    ok("the page loads it", /<script src="lookup-core.js"><\/script>/.test(html)); ok("lookup-core.js knows nothing about the page", !/document|window\.|\bfetch\b|\bS\./.test(core));
    ok("the page keeps no second set of 'which question is this the answer to'", !/\b(lseq|aseq|lbusy|abusy|ldays|adays|lpool|aevents|lnote|anote|ltrunc|atrunc|lsource|asource|lpeople|lqs|afiltered)\b/.test(page), (page.match(/.{0,40}\b(lseq|aseq|lbusy|abusy|ldays|adays|lpool|aevents|lnote|anote|ltrunc|atrunc|lsource|asource|lpeople|lqs|afiltered)\b.{0,40}/) || [])[0]);
    { const files = [...html.matchAll(/<script src="([^"]+)"><\/script>/g)].map(m => m[1]), missing = files.filter(f => !server.includes('"/' + f + '"')); ok("the server hands out every script the page loads (one missing file and the page is blank)", files.length >= 5 && !missing.length, missing); }
    ok("each question to Okta is asked in one place", ["api/user-events", "api/app-events"].every(p => page.split(p).length === 2)); ok("server.js keeps no answers of its own", !/lookupCache|okta\.searchUser|okta\.searchAppFailures/.test(server));
  }
};
let finished = false; process.on("exit", () => { if (!finished) { console.log("FAIL  the test stopped halfway: it waits for an answer nobody gives"); process.exitCode = 1; } });
(async () => {
  for (const [name, f] of Object.entries(TESTS)) { console.log("\n--- " + name + " ---"); await f().catch(e => ok("no crash", false, e.stack)); }
  console.log("\n" + pass + " passed, " + fail + " failed"); finished = true; process.exit(fail ? 1 : 0);
})();
