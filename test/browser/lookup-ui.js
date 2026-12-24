// One person's page and one app's page in a real browser, with a made-up Okta that answers when the test says so: late answers, failures, the Window,
// what is shown meanwhile. The page alone (page-alone.js): no servers, no ports.   node test/browser/lookup-ui.js [folder for screenshots]
const { open, fail, NOW } = require("./page-alone.js"), fs = require("fs"), path = require("path"), SHOTS = process.argv[2];
let pass = 0, bad = 0; const DAY = 1440;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { bad++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + String(typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 330) + ")" : "")); } };
const ANN = "ann@example.com", BOB = "bob@example.com", APPS = [{ id: "0oaSlack", label: "Slack" }, { id: "0oaZoom", label: "Zoom" }];
const errs = (who, app, ...days) => days.map(d => fail(d * DAY, who, app, "Could not push " + app));
// two kinds of page, the same rules: how to open one thing, where it shows, what is asked
const KINDS = {
  person: { view: "people", box: "#uresult", field: "#usearch", go: "#ugo", path: "/api/user-events", a: ANN, b: BOB, answer: "user", of: (x, ...d) => errs(x, "Slack", ...d) },
  app: { view: "apps", box: "#aresult", field: "#asearch", go: "#ago", path: "/api/app-events", a: "Slack", b: "Zoom", answer: "app", of: (x, ...d) => errs(ANN, x, ...d) }
};
const later = () => { let go; const p = new Promise(r => { go = r; }); p.go = go; return p; };
async function start(K, world, view) {
  const t = await open({ view: view || K.view, world: { apps: APPS, ...world } }); t.asked = () => t.calls.filter(c => c.path === K.path);
  t.look = async x => { await t.page.fill(K.field, x); await t.page.click(K.go); await t.quiet(); }; t.text = async () => (await t.page.locator(K.box).textContent()).replace(/\s+/g, " ");
  t.errors_ = async () => { const m = /Errors(\d+)/.exec(await t.text()); return m ? +m[1] : null; };
  t.window = async d => { await t.page.click('#winSeg [data-win="' + d * 864e5 + '"]'); await t.quiet(); };
  t.shot = async n => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await t.page.screenshot({ path: path.join(SHOTS, n + ".png") }); } }; return t;
}
const both = f => async () => { for (const k of Object.keys(KINDS)) await f(k, KINDS[k]); };
const TESTS = {
  late: both(async (k, K) => {
    const slow = later(), t = await start(K, { [K.answer]: (q, d) => q.join().toLowerCase().includes(K.a.toLowerCase()) ? slow : { events: K.of(K.b, 1, 2) } });
    await t.look(K.a); await t.look(K.b); const before = await t.text(); slow.go({ fail: "Okta lookup failed: Okta 500" }); await t.quiet(); await t.refresh(); const after = await t.text();
    ok(k + ": the first one's error comes late: nothing of it on the second one's page", before === after && !/500/.test(after) && await t.errors_() === 2, after); await t.close();
    let n = 0; const wide = later(), u = await start(K, { [K.answer]: (q, d) => q.join().toLowerCase().includes(K.a.toLowerCase()) ? (d === 30 ? wide : { events: K.of(K.a, 1) }) : { events: K.of(K.b, 1, 2, 3) } });
    await u.look(K.a); await u.window(30); await u.look(K.b); wide.go({ fail: "Okta lookup failed: Okta 500" }); await u.quiet(); await u.refresh(); ok(k + ": the same when it was on its way for another Window", !/500/.test(await u.text()) && await u.errors_() === 3, await u.text()); await u.close();
  }),
  meanwhile: both(async (k, K) => {
    const slow = later(), t = await start(K, { events: K.of(K.a, .1, .2), [K.answer]: () => slow }); await t.look(K.a);
    ok(k + ": while Okta is asked, what is loaded here shows at once, and it says so", await t.errors_() === 2 && /Asking Okta for the last 7 days/.test(await t.text()) && /loaded/.test(await t.text()), await t.text()); await t.shot(k + "-asking");
    await t.page.clock.setFixedTime(NOW + 9000); await t.refresh(); ok(k + ": when it takes long, it says why", /longer than usual/.test(await t.text()), await t.text());
    slow.go({ events: K.of(K.a, 1, 2, 3) }); await t.quiet(); ok(k + ": then Okta's answer is added, with when it was asked", await t.errors_() === 5 && !/Asking Okta/.test(await t.text()) && /asked at \d/.test(await t.text()), await t.text()); await t.shot(k + "-answered");
    const asked = t.asked().length; t.w.events = t.w.events.concat(K.of(K.a, .001)); await t.refresh(); ok(k + ": a new error shows by itself, without asking Okta again", await t.errors_() === 6 && t.asked().length === asked, [await t.errors_(), t.asked().length - asked]); await t.close();
  }),
  window: both(async (k, K) => {
    let wide = later(); const t = await start(K, { [K.answer]: (q, d) => d === 30 ? wide : { events: K.of(K.a, 1, 2) } }); await t.look(K.a); await t.window(30);
    ok(k + ": 30 days asked, 7 known: it does not say that the numbers are for 30", /Asking Okta for the last 30 days/.test(await t.text()) && /numbers are for the last 7 days/.test(await t.text()) && !/, the last 30 days/.test(await t.text()), await t.text()); await t.shot(k + "-wider");
    wide.go({ fail: "Okta lookup failed: Okta 500" }); await t.quiet(); ok(k + ": Okta fails: it says so, and which days these are", /Couldn.t get the last 30 days/.test(await t.text()) && /numbers are for the last 7 days/.test(await t.text()) && await t.errors_() === 2, await t.text()); await t.shot(k + "-failed");
    const n = t.asked().length; await t.refresh(); ok(k + ": it does not ask over and over by itself", t.asked().length === n); wide = { events: K.of(K.a, 1, 2, 20) }; await t.page.locator(K.box + " [data-again]", { hasText: "Try again" }).click(); await t.quiet();
    ok(k + ": 'Try again' asks, and the 30 days are there", t.asked().length === n + 1 && await t.errors_() === 3 && !/Couldn/.test(await t.text()) && /the last 30 days/.test(await t.text()), await t.text());
    const m = t.asked().length; await t.window(7); const seven = await t.errors_(); await t.window(30); await t.window(7); ok(k + ": back to 7 days, to 30 and to 7: nothing is asked again", t.asked().length === m && seven === 2, [t.asked().length - m, seven]); await t.close();
  }),
  refresh: both(async (k, K) => {
    const t = await start(K, { [K.answer]: () => ({ events: K.of(K.a, 1) }) }); await t.look(K.a); t.w[K.answer] = () => ({ events: K.of(K.a, 1, 2) }); await t.page.locator(K.box + " [data-again]").click(); await t.quiet();
    ok(k + ": 'Refresh from Okta' says that an old answer will not do", /fresh=1/.test(t.asked().at(-1).search) && !/fresh/.test(t.asked()[0].search) && await t.errors_() === 2, t.asked().map(c => c.search)); await t.close();
    const u = await start(K, { events: K.of(K.a, .1), [K.answer]: () => ({ fail: "Okta lookup failed: Okta 500" }) }); await u.look(K.a); ok(k + ": the first question fails: what is loaded shows, with a way to try again", await u.errors_() === 1 && /Couldn.t ask Okta/.test(await u.text()) && await u.page.locator(K.box + " [data-again]").count() === 1, await u.text()); await u.close();
  }),
  hidden: async () => {
    const t = await start(KINDS.app, { events: errs("sam.slack@example.com", "Zoom", .1), user: () => ({ events: errs("sam.slack@example.com", "Zoom", 1) }), app: () => ({ events: errs(ANN, "Slack", 1) }) }, "overview");
    await t.page.fill("#hsearch", "slack"); await t.page.press("#hsearch", "Enter"); await t.quiet(); ok("the top search fits a person and an app: only the person, who is on screen, is asked for", t.asked().length === 0 && t.calls.some(c => c.path === "/api/user-events"), t.calls.map(c => c.path).slice(-3));
    await t.go("apps"); ok("... and the app when its page is opened", t.asked().length === 1 && await t.errors_() === 1, [t.asked().length, await t.text()]); await t.go("errors"); await t.window(30); const n = t.asked().length; await t.go("apps"); ok("another Window while the page is not on screen: asked when it is", n === 1 && t.asked().length === 2, [n, t.asked().length]); await t.close();
  },
  names: async () => {
    const K = KINDS.person, slow = later(), t = await start(K, { events: errs(ANN, "Slack", .1), user: q => q.includes("ann") && !q.some(x => x.includes("@")) ? slow : { events: errs(q[0], "Slack", 1, 2) } });
    t.w.user = () => slow; await t.look("exam"); ok("part of a name: nobody is opened while Okta may still know others", await t.page.locator("#uresult .ukpis").count() === 0 && await t.page.locator("#uresult [data-pick]").count() === 1, await t.text());
    slow.go({ events: errs(ANN, "Slack", 1).concat(errs(BOB, "Slack", 1, 2)) }); await t.quiet(); ok("... then all of them are listed", await t.page.locator("#uresult [data-pick]").count() === 2, await t.text()); await t.shot("person-list");
    const one = later(); t.w.user = () => one; await t.page.click('#uresult [data-pick="bob"]'); await t.quiet(); ok("picking one shows what is already known of them at once", await t.errors_() === 2 && /Asking Okta/.test(await t.text()), await t.text()); one.go({ events: errs(BOB, "Slack", 1, 2, 3) }); await t.quiet();
    ok("... and asks for exactly that person", /q=bob%40example.com&q=bob&/.test(t.asked().at(-1).search) && await t.page.locator("#uresult .ukpis").count() === 1, t.asked().at(-1).search);
    t.w.user = () => ({ events: [] }); await t.look("nobody@example.com"); ok("nobody: it says where it looked", /No one matching “nobody@example.com” was found in Okta.s log for the last 7 days/.test(await t.text()), await t.text());
    await t.page.click("#uclear"); await t.quiet(); await t.refresh(); ok("cleared: the page is empty and stays so", (await t.text()).trim() === ""); ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  }
};
(async () => {
  for (const [name, f] of Object.entries(TESTS)) { console.log("\n--- " + name + " ---"); await f().catch(e => ok(name + ": no crash", false, e.stack)); }
  console.log("\n" + pass + " passed, " + bad + " failed"); process.exit(bad ? 1 : 0);
})();
