// Browser test for the Slack app requests page: adding Security's rules, checking an app, and what the answer says.
//   node test/browser/slack-apps-ui.js [folder for screenshots]      (one time: cd test/browser && npm install && npx playwright install chromium)
const { open, NOW } = require("./page-alone.js"), fs = require("fs"), path = require("path"), std = require("../slack-standard");
const { createAppCheck, readStandard } = require("../../slack-apps");
const SHOTS = process.argv[2]; if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const shot = (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png"), fullPage: true });
let pass = 0, failed = 0; const ok = (n, c, x) => { console.log((c ? "PASS  " : "FAIL  ") + n + (!c && x !== undefined ? "  (" + JSON.stringify(x) + ")" : "")); c ? pass++ : failed++; };
const text = (page, sel) => page.evaluate(s => { const e = document.querySelector(s); return e ? e.textContent.replace(/\s+/g, " ").trim() : null; }, sel);

// the real check behind the page, with a scripted Iris: the page is tested with answers of the real shape
const saved = { text: std.text, from: "Made-up rules, version 1", savedBy: "Dana Admin", savedAt: new Date(NOW - 864e5).toISOString() }, read = readStandard(std.text);
const RULES = { configured: true, from: saved.from, savedBy: saved.savedBy, savedAt: saved.savedAt, tiers: read.tiers.map(t => ({ name: t.name, refused: t.refused, permissions: t.scopes.length })), never: read.never.map(x => x.name), problems: [] };
const iris = more => async () => Object.assign({ whatItIs: "It posts a line when a build fails.", knownFrom: "request", summary: "It only posts.", breaks: [], toFix: [], otherWay: [] }, more);
const checks = judge => body => createAppCheck({ standard: () => saved, judge }).check(body).catch(e => ({ fail: e.message, status: e.status }));
const PAGE = "integrations/slack-apps";
const more = async (t, sel) => { await t.page.click(sel + " [data-sadet]"); await t.quiet(); };
async function fill(t, name, perms, why) { await t.page.fill("#saName", name); await t.page.fill("#saPerms", perms); await t.page.fill("#saWhy", why); await t.page.click("#saGo"); }

const TESTS = {
  async "adding the rules"() {
    const sent = [], t = await open({ world: { slackRules: null, save: (how, body) => { sent.push([how, body]); if (!/Tier 1/.test(body.text)) return { fail: "I could not find the groups of permissions.", status: 400 }; t.w.slackRules = RULES; return null; } }, view: "integrations" }), { page } = t; await t.quiet();
    const card = page.locator('a.icard[href="#/integrations/slack-apps"]');
    ok("the Integrations page has a card for it, and it says that it is not set up", /Not set up yet/.test(await card.textContent()));
    await card.click(); await t.quiet(); await shot(page, "1-no-rules");
    ok("without rules it asks for them first, and there is no form yet", await page.locator("#saText").isVisible() && await page.locator("#saForm").isHidden());
    ok("... and says who gets to read the document", /Anthropic/.test(await text(page, "#saRules")), await text(page, "#saRules"));
    await page.fill("#saText", "Be nice."); await page.fill("#saFrom", "a note"); await page.click("#saSave"); await t.quiet();
    ok("a text that is not a rulebook: the reason is shown, and what was typed stays", /could not find the groups/.test(await text(page, "#saErr")) && await page.inputValue("#saText") === "Be nice." && await page.inputValue("#saFrom") === "a note", await text(page, "#saErr"));
    await page.fill("#saText", std.text); await page.fill("#saFrom", "Made-up rules, version 1"); await page.click("#saSave"); await t.quiet(); await shot(page, "2-rules-saved");
    const r = await text(page, "#saRules");
    ok("once saved it shows what was found: the groups, how many permissions, what is never allowed", /Tier 1 – Everyday \(quick look\)/.test(r) && /6 permissions/.test(r) && /Watching People/.test(r) && /Dana Admin/.test(r), r);
    ok("... and the form is there", await page.locator("#saForm").isVisible() && !await page.locator("#saText").count());
    ok("the document went to the server once, whole, with its version", sent.length === 2 && sent[1][0] === "PUT" && sent[1][1].text === std.text && sent[1][1].from === "Made-up rules, version 1");
    await page.click("#saNew"); await t.quiet(); ok("a newer version can be pasted later, or not after all", await page.locator("#saText").isVisible()); await page.click("#saKeep"); await t.quiet(); ok("... then nothing changes", !await page.locator("#saText").count() && sent.length === 2);
    t.w.save = (how, b, u) => { sent.push([how, u.search]); t.w.slackRules = null; return null; };
    await page.click("#saGone"); await page.click("#cYes"); await t.quiet(); ok("removing them asks first, then the page asks for rules again", sent[2][0] === "DELETE" && /why=.{10,}/.test(sent[2][1]) && await page.locator("#saText").isVisible() && await page.locator("#saForm").isHidden());
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "checking an app"() {
    let go, judge = iris(); const t = await open({ world: { slackRules: RULES, checkApp: b => checks((...a) => judge(...a))(b) }, view: PAGE }), { page } = t, says = async () => text(page, "#saOut"); await t.quiet();
    judge = () => new Promise(r => { go = () => r(iris()()); });
    await fill(t, "Helper", "chat:write", "Posts a line when a build fails."); await page.waitForFunction(() => document.querySelector("#saGo").disabled);
    ok("while Iris looks, the button waits and says so", /Checking/.test(await text(page, "#saGo"))); while (!go) await new Promise(r => setTimeout(r, 10)); go(); await t.quiet(); await shot(page, "3-good");
    let s = await says(); ok("good to approve: the verdict, for which app, and Iris's words", /Good to approve/.test(s) && /Helper/.test(s) && /It only posts\./.test(s), s);
    ok("... and in one line what it asks for", /1 permission, in the lightest group/.test(s), s); ok("the rest waits behind a button: no table, no paperwork yet", await page.locator("#saOut table").count() === 0 && !/A person in Security says yes/.test(s) && await page.getAttribute("#saOut [data-sadet]", "aria-expanded") === "false", s);
    await more(t, "#saOut"); s = await says(); await shot(page, "3b-details"); ok("... one click shows it, and the focus stays on the button", /A person in Security says yes/.test(s) && /chat:write/.test(await text(page, "#saOut table")) && await page.evaluate(() => document.activeElement.matches("#saOut [data-sadet][aria-expanded=true]")), s);
    ok("... and that it is advice, held against which version", /Nothing is approved or refused in Slack/.test(s) && /Made-up rules, version 1/.test(s), s);
    await more(t, "#saOut"); ok("... and one more click hides it", await page.locator("#saOut table").count() === 0);
    ok("the verdict is in view, not under the bar at the top", await page.evaluate(() => { const top = document.querySelector(".saverd").getBoundingClientRect().top; return top >= document.querySelector("header.top").getBoundingClientRect().bottom && top < innerHeight; }));
    ok("the answer gets the focus, so a screen reader starts there", await page.evaluate(() => document.activeElement.closest("#saOut") !== null)); ok("what was typed stays in the form", await page.inputValue("#saPerms") === "chat:write");
    judge = iris({ toFix: ["Name the channels it reads.", "Say how long it keeps messages."] }); await fill(t, "Reader", "channels:history", "Sums up one thread when asked."); await t.quiet(); await shot(page, "4-changes"); s = await says();
    ok("a new answer starts short again", await page.locator("#saOut table").count() === 0);
    ok("needs changes: with the list", /Needs changes first/.test(s) && /Name the channels it reads\./.test(s) && !/Good to approve/.test(s), s);
    judge = iris({ otherWay: ["Invite the app to the one channel it needs."] }); await fill(t, "Loud", "chat:write, chat:write.public", "Posts a line when a build fails."); await t.quiet(); await shot(page, "5-another-way"); s = await says();
    ok("another way: with how, and which permission is the trouble", /find another way/.test(s) && /Invite the app to the one channel/.test(s) && /Normally refused: chat:write\.public/.test(s) && !/Normally refused:[^.]*chat:write,/.test(s), s);
    judge = iris({ toFix: ["One.", "Two.", "Three.", "Four.", "Five."] }); await fill(t, "Long", "channels:history channels:read chat:write chat:write.public new:a new:b", "Sums up one thread when asked."); await t.quiet(); await shot(page, "5b-long"); s = await says();
    ok("a long list: the first three, and how many more there are", /Three\./.test(s) && !/Four\./.test(s) && /2 more in the details/.test(s), s); ok("... and the permissions are counted by group", /6 permissions: 1 normally refused, 2 not in the rules/.test(s), s);
    await more(t, "#saOut"); s = await says(); ok("... all of them in the details", /Four\./.test(s) && /Five\./.test(s) && await page.locator("#saOut tbody tr").count() === 6, s);
    judge = iris({ breaks: [{ rule: "Watching People", why: "It reads all channels all day." }], knownFrom: "general" }); await fill(t, "Spy", "chat:write search:read", "Follows what everybody writes, all day."); await t.quiet(); await shot(page, "6-wont-pass"); s = await says();
    ok("won't pass: which rule and why", /Won’t pass/.test(s) && /Watching People/.test(s) && /It reads all channels all day\./.test(s), s);
    await more(t, "#saOut"); s = await says(); ok("... and no paperwork for something that cannot pass, not even in the details", !/What Security wants/.test(s), s);
    ok("... a permission that the rules do not mention is marked as that", /Not in the rules/.test(s)); ok("what Iris knows from elsewhere is marked as that", /general knowledge/.test(s), s);
    judge = iris(); await fill(t, "Me", '{"oauth_config":{"scopes":{"user":["chat:write"]}}}', "Posts as me when I ask."); await t.quiet(); s = await says(); ok("a permission that acts as the person is said in the short answer", /1 of them acts as the person who adds it/.test(s), s);
    judge = async () => { throw new Error("Claude is busy right now, try again in a minute"); }; await fill(t, "Helper", "chat:write", "Posts a line when a build fails."); await t.quiet(); await shot(page, "7-no-iris"); s = await says();
    ok("Iris is not there: ask Security, never good to approve, and why", /Ask Security/.test(s) && /Claude is busy/.test(s) && !/Good to approve/.test(s), s);
    await fill(t, "Helper", "it posts things", "Posts a line when a build fails."); await t.quiet();
    ok("a form that cannot be checked: the reason is under it, and no old answer stays", /found no Slack permissions/.test(await text(page, "#saFormErr")) && !await says(), await says());
    judge = iris({ summary: "<img src=x onerror=alert(1)>", whatItIs: "<b>bold</b>", toFix: ["<script>1</script>"], otherWay: ["<i>x</i>"] }); await fill(t, "<img src=x>", "chat:write", "Posts <b>a line</b> when a build fails."); await t.quiet();
    ok("whatever the app or Iris says is shown as text, never as HTML", await page.locator("#saOut img, #saOut b b, #saOut i, #saOut script").count() === 0 && /<img src=x>/.test(await says()));
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "who may, and small screens"() {
    const t = await open({ world: { slackRules: RULES, meta: { roleBased: true, canEdit: false }, me: { role: "user", roleBased: true } }, view: PAGE }); await t.quiet();
    ok("someone who is not an admin is told so, and nothing is asked", /Only admins/.test(await text(t.page, "#integBody")) && !t.calls.some(c => c.path === "/api/slack-apps")); await t.close();
    const m = await open({ world: { slackRules: RULES, checkApp: checks(iris({ toFix: ["Name the channels it reads."] })) }, view: PAGE, width: 390, height: 800 }); await m.quiet(); await fill(m, "Reader", "channels:history\nchat:write.customize", "Sums up one thread when asked."); await m.quiet(); await shot(m.page, "8-phone");
    const out = await m.page.evaluate(() => [document.documentElement.scrollWidth, ...[...document.querySelectorAll("#saPage *")].filter(e => e.getBoundingClientRect().right > innerWidth + 1).map(e => e.tagName + "." + e.className + " " + Math.round(e.getBoundingClientRect().right))]); ok("on a phone nothing sticks out sideways", out[0] <= 390 && out.length === 1, out.slice(0, 8)); await m.close();
  },
  async "what waits in Slack"() {
    const judge = more => checks(iris(more)), one = async (n, state, more = {}, form = {}) => { const answer = state === "done" || more.old ? await judge(form.iris)({ name: "App " + n, permissions: form.perms || "chat:write", purpose: "Posts a line when a build fails." }) : null;
      return Object.assign({ id: "Ar" + n, name: "App " + n, description: "Posts a line when a build fails.", homepage: "https://app" + n + ".example.com/", directory: "https://slack.com/apps/A" + n, madeBy: "others", by: { name: "Sam " + n, email: "sam" + n + "@example.com" }, team: "Example", message: "For the builds, please.", askedAt: new Date(NOW - n * 36e5).toISOString(), before: null, permissions: 1, state, answer, old: false, problem: null, checkedAt: answer ? new Date(NOW - 6e4).toISOString() : null }, more); };
    const inbox = (items, more) => Object.assign({ connected: true, problem: null, lastRead: new Date(NOW - 6e4).toISOString(), more: false, items }, more);
    const t = await open({ world: { slackRules: RULES, requests: { connected: false, items: [] } }, view: PAGE }), { page, w } = t, box = () => text(page, "#saWaiting"), again = async () => { await page.evaluate(() => { location.hash = "#/integrations/slack-apps?" + Math.random(); }); await t.quiet(); }; await t.quiet();
    ok("not connected: it says which setting is missing, not that nothing waits", /SLACK_REQUESTS_TOKEN/.test(await box()) && !/Nothing is waiting/.test(await box()), await box());
    w.requests = inbox([], { lastRead: null }); await again(); ok("connected, but not read yet: it says that it is reading", /Reading/.test(await box()) && !/Nothing is waiting/.test(await box()), await box());
    w.requests = inbox([]); await again(); ok("nothing waits: it says so", /Nothing is waiting in Slack/.test(await box()), await box());
    w.requests = inbox([], { problem: "Slack could not be reached.", lastRead: null }); await again(); ok("Slack in trouble: the reason, and not that nothing waits", /Slack could not be reached/.test(await box()) && !/Nothing is waiting/.test(await box()), await box());
    const list = [await one(1, "done"), await one(2, "done", { before: "restricted" }, { perms: "chat:write.public", iris: { otherWay: ["Invite the app to the one channel it needs."] } }), await one(3, "waiting"), await one(4, "problem", { problem: "Slack lists no permissions for this app." }), await one(5, "done", { old: true })];
    w.requests = inbox(list); await again(); await shot(page, "9-waiting"); const row = n => text(page, `#saWaiting tr[data-key="Ar${n}"]`);
    ok("it says what goes to Anthropic for that", /goes to Anthropic/.test(await box()) && /not who asked/.test(await box()), await box());
    ok("each one with who asked, when, and what Iris says", /App 1/.test(await row(1)) && /Sam 1/.test(await row(1)) && /1h ago/.test(await row(1)) && /Good to approve/.test(await row(1)) && /find another way/.test(await row(2)), [await row(1), await row(2)]);
    ok("one that was not looked at yet says so, and one that could not be checked too", /Waiting for Iris/.test(await row(3)) && /Could not be checked/.test(await row(4)), [await row(3), await row(4)]); ok("an answer from older rules is marked", /older rules/.test(await row(5)), await row(5));
    await page.click('#saWaiting tr[data-key="Ar2"]'); await t.quiet(); await shot(page, "10-one-request"); let d = await text(page, "#itemDrawer");
    ok("a click shows the short answer in the panel: who, why, the advice", /sam2@example\.com/.test(d) && /For the builds, please\./.test(d) && /find another way/.test(d) && /Invite the app to the one channel/.test(d) && /Normally refused: chat:write\.public/.test(d), d); ok("... all of it fits without scrolling", await page.evaluate(() => { const b = document.querySelector("#idBody"); return b.scrollHeight <= b.clientHeight + 1; }), await page.evaluate(() => { const b = document.querySelector("#idBody"); return [b.scrollHeight, b.clientHeight]; }));
    ok("... it says that there is more to know: what Security wants", /What Security wants .*in the details/.test(d), d);
    ok("... and not the rest", !/app2\.example\.com/.test(d) && !/A plan to undo it/.test(d), d);
    ok("... that it was refused before", /refused before/i.test(d), d); ok("... and that the answer itself is given in Slack", /Approve or deny it in Slack/.test(d), d);
    await more(t, "#itemDrawer"); d = await text(page, "#itemDrawer"); await shot(page, "10b-one-request-details"); ok("the details: the app's own words, what Security wants, every permission", /The app says ?Posts a line when a build fails/.test(d) && /A plan to undo it/.test(d) && await page.locator("#idBody tbody tr").count() === 1, d);
    ok("only Slack's own page is a link; the app's own address is just text", await page.locator("#itemDrawer a").evaluateAll(a => a.map(x => x.href).join()) === "https://slack.com/apps/A2" && /app2\.example\.com/.test(d));
    ok("nothing in the panel is wider than the panel", await page.evaluate(() => { const b = document.querySelector("#idBody"); return b.scrollWidth <= b.clientWidth + 1; }));
    let asked = null, go; w.again = b => { asked = b; w.requests = inbox([list[0], Object.assign({}, list[1], { state: "checking" }), ...list.slice(2)]); return w.requests; }; await page.click("#itemDrawer [data-sareq]"); await t.quiet();
    ok("check again asks for this one, and says that it is on it", asked && asked.id === "Ar2" && /looking/.test(await row(2)) && await page.locator("#itemDrawer [data-sareq]").isDisabled(), [asked, await row(2)]);
    w.requests = inbox([list[0], await one(2, "done"), ...list.slice(2)]); await page.waitForFunction(() => /Good to approve/.test(document.querySelector("#itemDrawer").textContent), null, { timeout: 8000 }); ok("... and the new answer comes by itself, in the list and in the panel", /Good to approve/.test(await row(2)));
    w.slackRules = { fail: "x", status: 502 }; await page.evaluate(() => { location.hash = "#/integrations"; }); await t.quiet(); await page.click('a.icard[href="#/integrations/slack-apps"]'); await t.quiet(); await page.evaluate(() => { location.hash = "#/integrations/slack-apps?x"; }); await t.quiet();
    ok("Sightline itself cannot be reached for a moment: the list and the open answer stay", /App 1/.test(await box()) && /App 2/.test(await box()) && !/not waiting any more/.test(await text(page, "#idBody")), [await box(), await text(page, "#idBody")]); w.slackRules = RULES;
    w.requests = inbox([list[0]]); await again(); await page.waitForFunction(() => !/App 2/.test(document.querySelector("#saWaiting").textContent), null, { timeout: 25000 }); ok("answered in Slack meanwhile: the panel says so", /not waiting any more/.test(await text(page, "#idBody")), await text(page, "#idBody"));
    w.again = () => ({ fail: "Too many checks in a minute. Wait a moment.", status: 429 }); await page.click('#saWaiting tr[data-key="Ar1"]'); await t.quiet(); await page.click("#itemDrawer [data-sareq]"); await t.quiet(); ok("a refusal is said where the button is", /Too many checks/.test(await text(page, "#itemDrawer")));
    w.requests = inbox([await one(1, "done", { name: "<img src=x onerror=alert(1)>", description: "<b>x</b>", message: "<script>1</script>", by: { name: "<i>y</i>", email: "" }, homepage: "https://x.example.com/<b>" })]); await again(); if (await page.locator("#idBody [data-sadet][aria-expanded=false]").count()) await more(t, "#itemDrawer");
    ok("whatever an app calls itself is shown as text", await page.locator("#saWaiting img, #saWaiting i, #itemDrawer img, #itemDrawer i, #idBody script").count() === 0 && /<img src=x/.test(await row(1)));
    await page.click("#idClose"); w.requests = inbox(await Promise.all(Array.from({ length: 40 }, (_, i) => one(i + 1, "waiting")))); await again(); ok("a long list starts short, and can be shown whole", await page.locator("#saWaiting tr.urow").count() === 25); await page.click("#saMore"); await t.quiet(); ok("... on a click", await page.locator("#saWaiting tr.urow").count() === 40);
    w.requests = inbox(list); w.slackRules = null; await again(); ok("without rules the list still shows, and says what is missing", /Add Security’s rules/.test(await box()) && /App 1/.test(await box()), await box());
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
    const m = await open({ world: { slackRules: RULES, requests: inbox(list) }, view: PAGE, width: 390, height: 800 }); await m.quiet(); await shot(m.page, "11-waiting-phone");
    const wide = await m.page.evaluate(() => [...document.querySelectorAll("#saPage *")].filter(e => e.getBoundingClientRect().right > innerWidth + 1).map(e => e.tagName + "." + e.className)); ok("on a phone the list fits", wide.length === 0, wide.slice(0, 6)); await m.close();
  },
  async "news while the page is busy"() {
    const inbox = n => ({ connected: true, problem: null, lastRead: new Date(NOW).toISOString(), more: false, items: Array.from({ length: n }, (_, i) => ({ id: "Ar" + i, name: "App " + i, description: "", homepage: null, directory: null, madeBy: "us", by: { name: "Sam", email: "" }, team: "", message: "", askedAt: null, before: null, permissions: 1, state: "checking", answer: null, old: false, problem: null, checkedAt: null })) });
    const t = await open({ world: { slackRules: RULES, requests: inbox(1) }, view: PAGE }), { page, w } = t; await t.quiet(); w.requests = inbox(2);
    for (let i = 0; i < 9; i++) { await page.getByRole("button", { name: i % 2 ? "3 days" : "24 hours", exact: true }).click(); await new Promise(r => setTimeout(r, 500)); }
    ok("the page is drawn again and again (history is loading): a new request still shows up", /App 1/.test(await text(page, "#saWaiting")), await text(page, "#saWaiting")); await t.close();
  },
  async "news while someone is typing"() {
    const t = await open({ world: { slackRules: null, requests: { connected: true, problem: null, lastRead: new Date(NOW).toISOString(), more: false, items: [{ id: "Ar1", name: "App 1", description: "", homepage: null, directory: null, madeBy: "us", by: { name: "Sam", email: "" }, team: "", message: "", askedAt: null, before: null, permissions: 1, state: "checking", answer: null, old: false, problem: null, checkedAt: null }] } }, view: PAGE }), { page, w } = t; await t.quiet();
    await page.fill("#saText", "half a docu"); await page.focus("#saText"); w.requests = Object.assign({}, w.requests, { items: [] }); await page.waitForFunction(() => /Nothing is waiting/.test(document.querySelector("#saWaiting").textContent), null, { timeout: 8000 });
    ok("the list renews itself, and takes neither the text nor the focus", await page.inputValue("#saText") === "half a docu" && await page.evaluate(() => document.activeElement.id === "saText")); const n = t.calls.length; await page.evaluate(() => { location.hash = "#/errors"; }); await t.quiet(); await new Promise(r => setTimeout(r, 4000)); ok("away from the page, nothing is asked", t.calls.slice(n).filter(c => c.path === "/api/slack-apps").length === 0); await t.close();
  },
  async "typing while the page refreshes"() {
    const t = await open({ world: { slackRules: RULES, checkApp: checks(iris()) }, view: PAGE }), { page } = t; await t.quiet(); await page.fill("#saName", "Half a na"); await page.focus("#saName"); await t.refresh(); await page.focus("#saName"); await page.evaluate(() => { location.hash = "#/integrations/slack-apps?again"; }); await t.quiet();
    ok("a redraw takes neither the text nor the focus", await page.inputValue("#saName") === "Half a na" && await page.evaluate(() => document.activeElement.id === "saName"));
    await page.evaluate(() => { location.hash = "#/integrations"; }); await t.quiet(); await page.evaluate(() => { location.hash = "#/integrations/slack-apps"; }); await t.quiet(); ok("leaving and coming back keeps what was typed", await page.inputValue("#saName") === "Half a na"); await t.close();
  }
};
(async () => {
  for (const [name, f] of Object.entries(TESTS)) { console.log("--- " + name + " ---"); try { await f(); } catch (e) { ok(name + ": ran to the end", false, String(e.message || e).slice(0, 400)); } }
  console.log("\n" + pass + " passed, " + failed + " failed"); process.exit(failed ? 1 : 0);
})();
