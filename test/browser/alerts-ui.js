// Browser test for the alerts the server raised: what the page says about their Slack messages, and that no kind of alert pushes out another.
//   node test/browser/alerts-ui.js [folder for screenshots]      (one time: cd test/browser && npm install && npx playwright install chromium)
const { open, alert } = require("./page-alone.js"), fs = require("fs"), path = require("path");
const SHOTS = process.argv[2]; if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const shot = (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png") });
let pass = 0, failed = 0; const ok = (n, c, x) => { console.log((c ? "PASS  " : "FAIL  ") + n + (!c && x !== undefined ? "  (" + JSON.stringify(x) + ")" : "")); c ? pass++ : failed++; };
const said = (page, title) => page.evaluate(t => { const el = [...document.querySelectorAll("#notifFeed .nitem")].find(x => x.querySelector("b").textContent === t); return el ? (el.querySelector(".nslack") || { textContent: "" }).textContent : null; }, title);

const TESTS = {
  async "what happened to the Slack message"() {
    const alerts = [alert(1, { state: "sent", channel: "#security" }, { title: "Sent" }), alert(2, { state: "sent", channel: "" }, { title: "Sent to the default" }), alert(3, { state: "summarized", channel: "" }, { title: "Summed up" }), alert(4, { state: "queued", channel: "" }, { title: "Waiting" }),
      alert(5, { state: "queued", channel: "", error: "network_error", hint: "Slack could not be reached." }, { title: "Slack is away" }), alert(6, { state: "failed", channel: "#gone", error: "channel_not_found", hint: "That channel was not found. Check the name or channel ID." }, { title: "Refused", severity: "bad" }),
      alert(7, { state: "not_configured", channel: "" }, { title: "No Slack" }), alert(8, { state: "off" }, { title: "Not for Slack" }), alert(9, { state: "failed", channel: "#x", error: "odd", hint: "Slack answered: <img src=x onerror=alert(1)>" }, { title: "Odd answer" }), alert(10, { state: "something new" }, { title: "Unknown" })];
    const t = await open({ world: { alerts }, view: "alerts" }), { page } = t; await page.waitForSelector("#notifFeed .nitem"); await t.quiet(); await shot(page, "delivery");
    ok("a posted alert says so, and where", await said(page, "Sent") === "Posted to Slack, #security", await said(page, "Sent"));
    ok("... without a channel when it is the default one", await said(page, "Sent to the default") === "Posted to Slack");
    ok("one that was named in a message about several says that", await said(page, "Summed up") === "Posted to Slack together with others");
    ok("one that waits says so", await said(page, "Waiting") === "Waiting for Slack");
    ok("... and why, once a try went wrong", await said(page, "Slack is away") === "Waiting for Slack. Slack could not be reached. Sightline keeps trying.", await said(page, "Slack is away"));
    ok("one that was not posted says so, where, and why", await said(page, "Refused") === "Not posted to Slack, #gone. That channel was not found. Check the name or channel ID.", await said(page, "Refused"));
    ok("... or that Slack is not set up", await said(page, "No Slack") === "Not posted to Slack. Slack is not set up yet.");
    ok("an alert that does not go to Slack says nothing about it", await said(page, "Not for Slack") === "" && await said(page, "Unknown") === "");
    ok("what Slack answers is shown as text, never as HTML", /<img src=x/.test(await said(page, "Odd answer")) && await page.locator("#notifFeed img").count() === 0);
    t.w.alerts.find(a => a.title === "Waiting").slack = { state: "sent", channel: "" }; await t.refresh();
    ok("when a waiting message is posted, the page follows", await said(page, "Waiting") === "Posted to Slack");
    await page.click("#bell"); ok("the bell's short list stays short", await page.locator("#notifPanel .nitem").count() > 0 && await page.locator("#notifPanel .nslack").count() === 0);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "room for every kind"() {
    const flood = Array.from({ length: 200 }, (_, i) => alert(1 + i, { state: "off" }, { type: "location", title: "Place " + i })), high = alert(600, { state: "sent", channel: "" }, { title: "Ten hours old, and serious", severity: "bad" });
    const t = await open({ world: { alerts: [...flood, high] }, view: "alerts" }), { page } = t; await page.waitForSelector("#notifFeed .nitem"); await t.quiet();
    ok("two hundred newer location alerts do not hide a serious alert of another kind", await said(page, high.title) !== null);
    ok("... and the list of location alerts is still cut at sixty", await page.locator("#notifFeed .nitem", { hasText: "Place " }).count() === 60);
    t.w.alerts = Array.from({ length: 200 }, (_, i) => alert(0, { state: "off" }, { type: "location", title: "Newer " + i })).concat(high); await t.refresh();
    ok("... also after the next two hundred, which the browser remembers together with the first", await said(page, high.title) !== null);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "the Slack page"() {
    const slack = { configured: true, channel: "#it-alerts", tokenSet: true, channelSet: true, maxPerMinute: 20, sent: 12, failed: 1, summarized: 0, waiting: 3, lastOkAt: null, lastError: "network_error", lastErrorAt: null, lastErrorHint: "Slack could not be reached." };
    const t = await open({ world: { slack } }), { page } = t; await page.evaluate(() => { location.hash = "#/integrations/slack"; }); await page.waitForSelector(".idhead"); await t.quiet(); await shot(page, "slack-page");
    const facts = await page.evaluate(() => document.querySelector(".idcard").textContent); ok("the Slack page says how many messages are waiting", /Waiting to be posted\s*3/.test(facts), facts.slice(0, 300));
    t.w.slack.waiting = 0; await page.evaluate(() => { location.hash = "#/integrations"; }); await t.quiet(); await page.evaluate(() => { location.hash = "#/integrations/slack"; }); await page.waitForSelector(".idhead"); await t.quiet();
    ok("... and nothing about waiting when none are", !/Waiting to be posted/.test(await page.evaluate(() => document.querySelector(".idcard").textContent)));
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
};
(async () => {
  for (const [name, run] of Object.entries(TESTS)) { console.log("--- " + name); try { await run(); } catch (e) { ok(name + ": ran to the end", false, e.message.slice(0, 300)); } }
  console.log("\n" + pass + " passed, " + failed + " failed"); process.exit(failed ? 1 : 0);
})();
