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
    await page.click("#saGone"); await page.click("#cYes"); await t.quiet(); ok("removing them asks first, then the page asks for rules again", sent[2][0] === "DELETE" && await page.locator("#saText").isVisible() && await page.locator("#saForm").isHidden());
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "checking an app"() {
    let go, judge = iris(); const t = await open({ world: { slackRules: RULES, checkApp: b => checks((...a) => judge(...a))(b) }, view: PAGE }), { page } = t, says = async () => text(page, "#saOut"); await t.quiet();
    judge = () => new Promise(r => { go = () => r(iris()()); });
    await fill(t, "Helper", "chat:write", "Posts a line when a build fails."); await page.waitForFunction(() => document.querySelector("#saGo").disabled);
    ok("while Iris looks, the button waits and says so", /Checking/.test(await text(page, "#saGo"))); while (!go) await new Promise(r => setTimeout(r, 10)); go(); await t.quiet(); await shot(page, "3-good");
    let s = await says(); ok("good to approve: the verdict, for which app, and Iris's words", /Good to approve/.test(s) && /Helper/.test(s) && /It only posts\./.test(s), s);
    ok("... what Security wants to see for that group", /A person in Security says yes/.test(s)); ok("... and that it is advice, held against which version", /Nothing is approved or refused in Slack/.test(s) && /Made-up rules, version 1/.test(s), s);
    ok("the verdict is in view, not under the bar at the top", await page.evaluate(() => { const top = document.querySelector(".saverd").getBoundingClientRect().top; return top >= document.querySelector("header.top").getBoundingClientRect().bottom && top < innerHeight; }));
    ok("the answer gets the focus, so a screen reader starts there", await page.evaluate(() => document.activeElement.closest("#saOut") !== null)); ok("what was typed stays in the form", await page.inputValue("#saPerms") === "chat:write");
    judge = iris({ toFix: ["Name the channels it reads.", "Say how long it keeps messages."] }); await fill(t, "Reader", "channels:history", "Sums up one thread when asked."); await t.quiet(); await shot(page, "4-changes"); s = await says();
    ok("needs changes: with the list", /Needs changes first/.test(s) && /Name the channels it reads\./.test(s) && !/Good to approve/.test(s), s);
    judge = iris({ otherWay: ["Invite the app to the one channel it needs."] }); await fill(t, "Loud", "chat:write, chat:write.public", "Posts a line when a build fails."); await t.quiet(); await shot(page, "5-another-way"); s = await says();
    ok("another way: with how, and which permission is the trouble", /find another way/.test(s) && /Invite the app to the one channel/.test(s) && /Normally refused/.test(await text(page, "#saOut tbody tr")), s);
    judge = iris({ breaks: [{ rule: "Watching People", why: "It reads all channels all day." }], knownFrom: "general" }); await fill(t, "Spy", "chat:write search:read", "Follows what everybody writes, all day."); await t.quiet(); await shot(page, "6-wont-pass"); s = await says();
    ok("won't pass: which rule and why", /Won’t pass/.test(s) && /Watching People/.test(s) && /It reads all channels all day\./.test(s), s);
    ok("... and no paperwork for something that cannot pass", !/What Security wants/.test(s), s);
    ok("... a permission that the rules do not mention is marked as that", /Not in the rules/.test(s)); ok("what Iris knows from elsewhere is marked as that", /general knowledge/.test(s), s);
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
