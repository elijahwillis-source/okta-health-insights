// Browser test for the Device health page: a fleet of any size, scores that come in later, and what it says when osctrl is in trouble.
// The page alone with made-up answers (page-alone.js): no servers, no ports.   node test/browser/devices-ui.js [folder for screenshots]
const { open, device } = require("./page-alone.js"), fs = require("fs"), path = require("path"), SHOTS = process.argv[2];
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + JSON.stringify(extra).slice(0, 500) + ")" : "")); } };
const shot = async (page, name) => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: path.join(SHOTS, name + ".png") }); } };
const pad = i => String(i).padStart(4, "0"), many = (n, more) => Array.from({ length: n }, (_, i) => device("mac-" + pad(i), "SER" + pad(i), more && more(i)));
const rows = page => page.evaluate(() => [...document.querySelectorAll("#devicesView tr.urow")].map(r => [...r.cells].map(c => c.textContent.trim())));
const health = async (page, name) => ((await rows(page)).find(r => r[0] === name) || [])[4], status = page => page.evaluate(() => document.querySelector("#dStatus").textContent);
const until = (page, re) => page.waitForFunction(r => new RegExp(r).test(document.querySelector("#devicesView").textContent + document.querySelector("#dStatus").textContent), re.source);
const till = async (what, cond) => { for (let i = 0; !cond(); i++) { if (i > 250) throw new Error("waited 5 seconds for " + what); await new Promise(r => setTimeout(r, 20)); } };
const start = async (more, all) => { const t = await open({ world: { devices: all, ...more }, view: "devices" }); await t.page.waitForSelector("#devicesView .card"); return t; };
const lists = t => t.calls.filter(c => c.path === "/api/osctrl/devices");

const TESTS = {
  async "names first, scores later"() {
    const all = many(3), blank = all.map(d => ({ ...d, health: null })); let now = { devices: blank, total: 3, left: 3 }; const t = await start({ deviceList: () => now }, all), { page } = t; await until(page, /mac-0002/);
    ok("the names are there before the scores", (await rows(page)).length === 3 && /^Checking/.test(await health(page, "mac-0001")) && !/Healthy/.test(JSON.stringify(await rows(page))), await rows(page));
    ok("... and it says how many are still being looked at", /3 more/.test(await status(page)), await status(page));
    await page.focus("#dsearch"); await page.keyboard.type("ma"); now = { devices: [all[0], blank[1], blank[2]], total: 3, left: 2 }; await until(page, /92, Healthy/); ok("scores fill in by themselves", await health(page, "mac-0000") === "92, Healthy" && /^Checking/.test(await health(page, "mac-0002")));
    ok("... while someone types in the search box: the cursor stays, and so does what was typed", await page.evaluate(() => document.activeElement.id === "dsearch" && document.activeElement.value === "ma" && document.activeElement.selectionStart === 2)); await page.keyboard.type("c"); ok("... and typing goes on", await page.inputValue("#dsearch") === "mac");
    await till("the search", () => lists(t).at(-1).search === "?q=mac"); await t.quiet(); now = null; const n = lists(t).length; await till("two more questions", () => lists(t).length >= n + 2); ok("one lost answer is not a problem worth a message", !/problem/.test(await page.textContent("#devicesView")));
    now = { devices: all, total: 3, left: 0 }; await until(page, /mac-0002SER000215\.1.{1,20}92, Healthy/); await t.quiet(); const m = lists(t).length; await page.waitForTimeout(2500); ok("when all are in, it stops asking", lists(t).length === m, lists(t).length - m);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "what is not known is not called healthy"() {
    const why = "Its readings could not be fetched. osctrl did not answer within 20 seconds.", part = (weight, more) => ({ weight, points: weight, ...more });
    const all = [device("fine", "SER1"), device("down", "SER2", { health: { score: null, band: "unchecked", why, parts: { diskFree: { weight: 20, points: null, failed: true }, battery: part(15, { health: "Good" }) } }, detail: { battery: { health: "Good" }, notRead: ["disk", "uptime", "apps"] } }), device("fresh", "SER3", { health: { score: null, band: "new", why: "This device has not reported any readings yet.", parts: { diskFree: part(20, { partial: true }) } } })];
    const t = await start({}, all), { page } = t; await until(page, /fine/); ok("osctrl did not hand over the readings: 'Couldn't check', and no number", await health(page, "down") === "Couldn't check", await health(page, "down"));
    ok("a Mac that was just enrolled: 'No data yet'", await health(page, "fresh") === "No data yet", await health(page, "fresh")); await shot(page, "devices-states");
    await page.click('#devicesView tr.urow:has-text("down")'); await t.quiet(); const body = await page.innerText("#idBody"); ok("the panel says why", /Couldn't check/.test(body) && body.includes(why) && !/null|undefined|Healthy/.test(body), body);
    ok("... and marks each part that is not known, instead of 'not reported'", (body.match(/Couldn't check right now/g) || []).length === 3 && !/Not reported yet|Apps \(0\)/.test(body), body); ok("... with what is known about the rest", /Good/.test(body) && /15\/15/.test(body)); await page.evaluate(() => { document.querySelector("#idBody").scrollTop = 9999; }); await shot(page, "devices-couldnt-check");
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "osctrl does not answer at all"() {
    let down = true; const all = many(2), t = await start({ deviceList: () => down ? null : { devices: all, total: 2, left: 0 } }, all), { page } = t; await until(page, /did not answer/);
    ok("the reason is shown, and no empty fleet", !/No enrolled devices/.test(await page.textContent("#devicesView")), await page.textContent("#devicesView")); await shot(page, "devices-down");
    down = false; await page.click("#dRefresh"); await until(page, /mac-0001/); ok("Refresh works once osctrl is back, and the message is gone", !/did not answer/.test(await page.textContent("#devicesView"))); down = true; await page.click("#dRefresh"); await until(page, /did not answer/);
    ok("trouble later on: the message comes, and the list we had stays", (await rows(page)).length === 2); ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "1,200 Macs"() {
    const all = many(1200, i => i === 1100 ? { hostname: '<img src=x onerror="window.__evil=1">' } : {}), t = await start({ deviceList: q => { const l = all.filter(d => !q || (d.hostname + " " + d.serial).toLowerCase().includes(q.toLowerCase())); return { devices: l, total: 1200, left: 0 }; } }, all), { page } = t; await until(page, /mac-0001/);
    ok("the count is the whole fleet", /1,200 enrolled devices/.test(await status(page)), await status(page)); ok("the first 100 are drawn, and it says so", (await rows(page)).length === 100 && /100 of 1,200/.test(await page.textContent("#devicesView"))); await page.evaluate(() => { const b = document.querySelector("[data-dmore]"); if (b) b.scrollIntoView(); }); await shot(page, "devices-many");
    await page.click("[data-dmore]"); ok("100 more on a click", (await rows(page)).length === 200); await page.click("[data-dall]"); ok("or all of them", (await rows(page)).length === 1200 && !await page.locator("[data-dall]").count()); ok("a computer's name is text, never a part of the page", await page.evaluate(() => !window.__evil && !document.querySelector("#devicesView img")));
    await page.fill("#dsearch", "ser0777"); await page.waitForFunction(() => document.querySelectorAll("#devicesView tr.urow").length === 1); await t.quiet(); ok("a serial number finds one Mac among all 1,200", (await rows(page)).map(r => r[1]).join() === "SER0777" && lists(t).at(-1).search === "?q=ser0777", await rows(page)); ok("... and the count says 1 of 1,200", /1 of 1,200 enrolled devices/.test(await status(page)), await status(page));
    await page.fill("#dsearch", "zzz"); await until(page, /No enrolled devices match/); ok("nothing found is said, with what was typed", /zzz/.test(await page.textContent("#devicesView"))); await page.fill("#dsearch", ""); await until(page, /100 of 1,200/); ok("clearing the box shows the fleet again", (await rows(page)).length === 100);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "a slow search"() {      // the answer to "a" comes after the answer to "ab"
    const all = [device("abel", "S1"), device("adam", "S2")], held = {}; const t = await open({ world: { devices: all, deviceList: q => q ? new Promise(r => { held[q] = () => r({ devices: all.filter(d => d.hostname.startsWith(q)), total: 2, left: 0 }); }) : { devices: all, total: 2, left: 0 } }, view: "devices" }), { page } = t; await until(page, /adam/);
    await page.fill("#dsearch", "a"); await till("the first question", () => held.a); await page.fill("#dsearch", "ab"); await till("the second question", () => held.ab); held.ab(); await page.waitForFunction(() => document.querySelectorAll("#devicesView tr.urow").length === 1); held.a(); await t.quiet();
    ok("an answer that comes too late does not replace the newer one", (await rows(page)).map(r => r[0]).join() === "abel", await rows(page)); await t.close();
  },
  async "the list and the panel agree"() {
    const all = [device("mac-a", "S1", { health: { score: null, band: "unchecked", parts: {} } })], t = await start({ deviceList: () => ({ devices: [{ ...all[0], health: { score: null, band: "unchecked" } }], total: 1, left: 0 }) }, all), { page } = t; await until(page, /mac-a/);
    all[0].health = { score: 71, band: "monitor", parts: {} }; await page.click("#devicesView tr.urow"); await t.quiet(); ok("the panel tried again and has a score: the list shows the same one", /71, Monitor/.test(await page.innerText("#idBody")) && await health(page, "mac-a") === "71, Monitor", await health(page, "mac-a")); await t.close();
  }
};

(async () => {
  await Promise.all(Object.entries(TESTS).map(([name, f]) => f().catch(e => ok(name + ": no crash", false, e.message.split("\n").slice(0, 3)))));
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
