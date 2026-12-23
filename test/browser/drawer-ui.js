// Browser test for the slide-out panel (one person, Google app, device or security finding at a time).   node test/browser/drawer-ui.js [folder for screenshots]
//   one time:  cd test/browser && npm install && npx playwright install chromium
// It needs no servers: page-alone.js gives the page made-up answers.
const { open, fail, grant, device } = require("./page-alone.js"), fs = require("fs"), path = require("path"), { readCheckup } = require("../../mac-checkup");
const SHOTS = process.argv[2]; if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const shot = (page, name) => SHOTS && page.screenshot({ path: path.join(SHOTS, name + ".png") });
let pass = 0, failed = 0; const ok = (n, c, x) => { console.log((c ? "PASS  " : "FAIL  ") + n + (!c && x !== undefined ? "  (" + JSON.stringify(x) + ")" : "")); c ? pass++ : failed++; };
const LONG = "The connector could not update this account because " + "the directory refused the change and gave no details ".repeat(5).trim();
const DRIVE = "https://www.googleapis.com/auth/drive";
const world = () => ({
  events: [fail(5, "sam@example.com", "Box", "Insufficient licenses available"), fail(6, "sam@example.com", "Box", "Insufficient licenses available"), fail(9, "sam@example.com", "Zoom", LONG), fail(20, "jo@example.com", "Box", "Account is locked"), fail(40, "ali@example.com", "Figma", "Token expired")],
  google: [grant(50, "sam@example.com", "Calendly", ["openid"]), grant(60, "jo@example.com", "PDF Tool", [DRIVE]), grant(70, "ali@example.com", "PDF Tool", [DRIVE])],
  devices: [device("sam-mbp", "SER-1"), device("jo-mbp", "SER-2")],
  spray: [{ ip: "203.0.113.5", city: "Oslo", country: "Norway", distinctAccountsTargeted: 12, totalFailures: 40, sampleAccounts: ["sam@example.com"] }, { ip: "198.51.100.7", city: "Lima", country: "Peru", distinctAccountsTargeted: 9, totalFailures: 21, sampleAccounts: ["jo@example.com"] }],
  compromised: [{ user: "jo@example.com", patterns: [{ failedAttempts: 6, failedFrom: ["Lima"], succeededAt: "2026-12-22T09:00:00.000Z", succeededFrom: { city: "Oslo", country: "Norway", ip: "203.0.113.5" } }] }],
});
// what a person sees: the panel (null when closed), and which rows of the list are marked as open
const panel = page => page.evaluate(() => { const d = document.querySelector("#itemDrawer"), t = s => document.querySelector(s).textContent.trim(); return d.classList.contains("open") ? { title: t("#idTitle"), sub: t("#idSub"), body: t("#idBody") } : null; });
const marked = page => page.evaluate(() => [...document.querySelectorAll(".view:not([hidden]) tr.urow.open")].map(r => r.cells[0].textContent.trim()));
const row = (page, text) => page.locator(".view:not([hidden]) tr.urow", { hasText: text }).first();

const TESTS = {
  async "one person"() {
    const t = await open({ world: world(), view: "people" }), { page } = t; await page.waitForSelector("#userTbl tr.urow");
    await row(page, "sam@").click(); await t.quiet(); let p = await panel(page);
    ok("a click on a person opens the panel, with their name and how many kinds of error", p && p.title === "sam@example.com" && p.sub === "2 kinds of error", p);
    ok("... and marks that row", JSON.stringify(await marked(page)) === '["sam@example.com"]' && await row(page, "sam@").getAttribute("aria-expanded") === "true");
    ok("... and explains the most common error straight away, once", /What it means\./.test(p.body) && t.calls.filter(c => c.path === "/api/explain-error").length === 1);
    await row(page, "jo@").click(); await t.quiet(); p = await panel(page);
    ok("a click on another person swaps the panel, without closing it", p && p.title === "jo@example.com" && /Account is locked/.test(p.body) && JSON.stringify(await marked(page)) === '["jo@example.com"]', p);
    await t.refresh(); ok("a refresh keeps it open on the same person", (await panel(page) || {}).title === "jo@example.com" && (await marked(page)).length === 1);
    t.w.events.push(fail(1, "JO@example.com", "Box", "Account is locked")); await t.refresh(); await row(page, "jo@example.com").or(row(page, "JO@")).first().click(); ok("... also when their login is now written another way", await panel(page) === null); await row(page, "JO@").or(row(page, "jo@")).first().click(); await t.quiet();
    await row(page, "jo@").click(); await t.quiet(); ok("a click on the same person closes it, and the mark goes", await panel(page) === null && (await marked(page)).length === 0);
    await row(page, "sam@").click(); await page.click("#idClose"); ok("the X closes it", await panel(page) === null && (await marked(page)).length === 0);
    await row(page, "sam@").click(); await page.keyboard.press("Escape"); ok("Escape closes it", await panel(page) === null && (await marked(page)).length === 0);
    await row(page, "sam@").click(); await t.go("errors"); ok("going to another page closes it", await panel(page) === null);
    await t.go("people"); ok("... and nothing is marked when you come back", (await marked(page)).length === 0);
    await row(page, "sam@").click(); await t.quiet(); await page.locator("#idBody [data-explain]").first().click(); ok("'Hide explanation' hides it", await page.locator("#idBody .xexp:visible").count() === 0);
    await page.click("#idBody [data-lookup]"); await t.quiet(); ok("'Open in User lookup' looks the person up, and closes the panel", await panel(page) === null && await page.inputValue("#usearch") === "sam@example.com");
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "one Google app"() {
    const t = await open({ world: world(), view: "google" }), { page } = t; await page.waitForSelector("#gTbl tr.urow");
    await row(page, "PDF Tool").click(); await t.quiet(); let p = await panel(page);
    ok("a click on a Google app opens the panel: what it can do, who has it, the review", p && p.title === "PDF Tool" && /People with access \(2\)/.test(p.body) && /Not reviewed yet/.test(p.body), p);
    ok("... and marks that row", (await marked(page)).length === 1 && /PDF Tool/.test((await marked(page))[0]));
    t.w.google.push(grant(1, "kim@example.com", "PDF Tool", [DRIVE])); await t.refresh(); ok("news about the app reaches the open panel", /People with access \(3\)/.test((await panel(page)).body));
    await row(page, "Calendly").click(); await t.quiet(); ok("another app swaps it", (await panel(page)).title === "Calendly" && /Calendly/.test((await marked(page)).join()));
    await page.click("#idBody [data-gapprove]"); ok("'Approve this app' opens the review window", await page.locator(".modal").count() === 1); await page.click(".modal #aCancel");
    await row(page, "Calendly").click(); await t.quiet(); ok("the same app closes it", await panel(page) === null && (await marked(page)).length === 0);
    await page.evaluate(k => { location.hash = "#/google/" + encodeURIComponent(k); }, await row(page, "PDF Tool").getAttribute("data-key")); await t.refresh();
    ok("a link to one app (from an alert or Slack) opens it", (await panel(page) || {}).title === "PDF Tool" && (await marked(page)).length === 1, await panel(page));
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "one device"() {
    let answer; const t = await open({ world: Object.assign(world(), { deviceWait: q => /1$|sam/.test(q) ? new Promise(r => { answer = r; }) : null }), view: "devices" }), { page } = t; await page.waitForSelector("#devicesView tr.urow");
    await row(page, "sam-mbp").click(); await t.quiet(); let p = await panel(page); ok("a click on a device opens the panel and says it is loading", p && p.title === "sam-mbp" && p.sub === "Device health" && /Loading/.test(p.body), p);
    await row(page, "jo-mbp").click(); await t.quiet(); answer(); await t.quiet(); p = await panel(page);
    ok("a slow answer about one device never lands in another one's panel", p.title === "jo-mbp" && /SER-2/.test(p.body) && !/SER-1/.test(p.body), p);
    ok("... and only that row is marked", JSON.stringify(await marked(page)) === '["jo-mbp"]');
    const asked = t.calls.length; await row(page, "sam-mbp").click(); await t.quiet(); ok("a device already loaded shows at once, without asking again", /SER-1/.test((await panel(page)).body) && t.calls.length === asked);
    await row(page, "sam-mbp").click(); ok("the same device closes it", await panel(page) === null && (await marked(page)).length === 0);
    await row(page, "jo-mbp").focus(); await page.keyboard.press("Enter"); await t.quiet(); ok("Enter on a row opens it", (await panel(page) || {}).title === "jo-mbp");
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "a battery that has worn"() {
    const w = world(), b = { health: "Good", cycle_count: "180", max_capacity: "4086", designed_capacity: "4629" }; w.devices = [device("worn", "SER-1", { battery: { ...b, capacityPercent: 88 } }), device("odd", "SER-2", { battery: { health: "Good", max_capacity: "4086", capacityPercent: null } })];
    const t = await open({ world: w, view: "devices" }), { page } = t; await page.waitForSelector("#devicesView tr.urow"); await row(page, "worn").click(); await t.quiet(); let p = await panel(page);
    ok("a battery says how much it still holds, in percent of new and in mAh", /88% of what it held when new \(4086 of 4629 mAh\)/.test(p.body) && !/4086%/.test(p.body), p);
    await shot(page, "device-battery");
    await row(page, "odd").click(); await t.quiet(); p = await panel(page); ok("... and says nothing about it when the Mac did not report both numbers", !/when new|4086|null|undefined/.test(p.body), p);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "check this Mac"() {
    // the answers of a Mac with a stuck app, short of memory; the words come from the real mac-checkup.js
    const EVIL = '<img src=x onerror="window.__evil=1">', answers = { basics: { rows: [{ total_seconds: "186116", cores: "10", blocks: "59840624", blocks_available: "15171763", blocks_size: "4096" }] },
      hardware: { rows: [{ health: "Good", cycle_count: "181", max_capacity: "4102", designed_capacity: "4629", percent_remaining: "45", state: "AC Power", macos_percent: "94", macos_health: "Good", smart: "Verified", battery_c: "24.0", hottest_c: "45.9" }] },
      memory: { rows: [{ physical_memory: "17179869184", page_size: "16384", pressure_level: "4", swap_used_mb: "6200", anonymous: "545274", purgeable: "1859", file_backed: "69429", free: "3470", speculative: "1170", wired: "224129", compressor: "229572" }] },
      apps: { rows: [{ app: "Google Chrome", kind: "app", programs: "21", memory_gb: "6.1" }, { app: EVIL, kind: "app", programs: "1", memory_gb: "0.9" }] }, crashes: { rows: [] }, reports: { rows: [] },
      cpu: { seconds: 61, totalPercent: 130, rows: [{ app: "Excel", kind: "app", program: "Excel", pid: "9", cpuPercent: 99 }], apps: [{ app: "Excel", kind: "app", programs: 1, cpuPercent: 99 }] } };
    const say = (state, part) => ({ status: 200, json: { state, device: "sam-mbp", startedAt: 1, again: 40, ...readCheckup(part) } }), some = { memory: answers.memory, apps: answers.apps }, w = world();
    let now = () => say("running", {}); const posts = () => t.calls.filter(c => /check$/.test(c.path)).length; w.check = (q, how) => now(q, how);
    const t = await open({ world: w, view: "devices" }), { page } = t, btn = page.locator("#idBody [data-maccheck]"); await page.waitForSelector("#devicesView tr.urow");
    const until = re => page.waitForFunction(r => new RegExp(r).test(document.querySelector("#idBody").textContent), re.source);
    await row(page, "sam-mbp").click(); await t.quiet(); let p = await panel(page);
    ok("a Mac's panel has the button, says how long it takes and that it is recorded", await btn.textContent() === "Check this Mac" && /minute or two/.test(p.body) && /audit log/.test(p.body), p); ok("... and nothing is asked until someone clicks", posts() === 0); await shot(page, "check-before");
    await btn.focus(); await page.keyboard.press("Enter"); await until(/0 of 7/); p = await panel(page); ok("a click asks the Mac, and says that it is waiting for it", /Checking/.test(await btn.textContent()) && /checks in about once a minute/.test(p.body), p.body.slice(0, 300));
    { let twice = 0, later = 0; now = (q, how) => { if (how === "POST") twice++; else later++; return say("running", {}); }; await page.keyboard.press("Enter"); while (later < 3) await page.waitForTimeout(20); ok("a second click while it runs does nothing, and the button keeps the focus", twice === 0 && await page.evaluate(() => document.activeElement.hasAttribute("data-maccheck"))); }
    now = () => say("running", some); await until(/run out of memory/); p = await panel(page); ok("answers show as they come in, and it does not say that the rest is fine", /2 of 7/.test(p.body) && !/Nothing looks wrong/.test(p.body)); await shot(page, "check-halfway");
    await row(page, "jo-mbp").click(); await t.quiet(); ok("another Mac's panel shows nothing of it", !/run out of memory/.test((await panel(page)).body) && await btn.textContent() === "Check this Mac");
    let last = 0; now = () => { last++; return say("done", answers); }; while (!last) await page.waitForTimeout(20); await t.quiet(); await row(page, "sam-mbp").click(); await t.quiet(); p = await panel(page);
    ok("it finishes in the background: what is wrong, why, and what to try", /2 things to look at/.test(p.body) && /Excel may be stuck/.test(p.body) && /Option \+ Command \+ Esc/.test(p.body) && /quit Google Chrome first/.test(p.body), p.body.slice(0, 600));
    ok("... the figures, with the apps that use the most", /Google Chrome\s*21 programs\s*6\.1 GB/.test(p.body) && /94% of what it did when new/.test(p.body)); ok("... and that it can only look, and cannot see damage", /cannot change anything/.test(p.body) && /crack/.test(p.body));
    ok("a program's name is text, never a part of the page", await page.evaluate(() => !window.__evil && !document.querySelector("#idBody img")) && p.body.includes(EVIL)); await shot(page, "check-done"); await page.evaluate(() => { document.querySelector("#idBody").scrollTop = 620; }); await shot(page, "check-done-2");
    const n = posts(); await t.refresh(); await page.waitForTimeout(150); ok("a finished check is not asked about again", posts() === n && /Excel may be stuck/.test((await panel(page)).body));
    now = () => ({ status: 429, json: { error: "Five Macs are being checked right now." } }); await btn.click(); await until(/Five Macs/); ok("a refusal is said, and the button is back", await btn.textContent() === "Try again");
    let gone = 0; now = (q, how) => how === "POST" ? say("running", {}) : (gone++, { status: 200, json: { state: "none" } }); await btn.click(); await until(/restarted/); ok("a check that was lost (a restart) ends, and says so", gone === 1, gone);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
    const u = await open({ world: Object.assign(world(), { me: { role: "user", assistantRole: "admin" } }), view: "devices" }); await u.page.waitForSelector("#devicesView tr.urow"); await row(u.page, "jo-mbp").click(); await u.quiet();
    p = await panel(u.page); ok("someone whose role may not use it does not get the button", /SER-2/.test(p.body) && !/Check this Mac/.test(p.body), p.body.slice(0, 200)); await u.close();
  },
  async "two devices with the same name"() {
    const w = world(); w.devices = [device("macbook-pro", "SER-A"), device("macbook-pro", "SER-B"), device("", "SER-C")];
    const t = await open({ world: w, view: "devices" }), { page } = t; await page.waitForSelector("#devicesView tr.urow");
    const serials = () => page.evaluate(() => [...document.querySelectorAll("#devicesView tr.urow.open")].map(r => r.cells[1].textContent.trim()).join());
    await row(page, "SER-B").click(); await t.quiet(); let p = await panel(page); ok("a click opens the one that was clicked, and only its row is marked", p.title === "macbook-pro" && /SER-B/.test(p.body) && await serials() === "SER-B", [p, await serials()]);
    await row(page, "SER-A").click(); await t.quiet(); p = await panel(page); ok("a click on its namesake swaps to that one, instead of closing", p && /SER-A/.test(p.body) && await serials() === "SER-A", [p, await serials()]);
    await row(page, "SER-C").click(); await t.quiet(); p = await panel(page); ok("a device without a name is called by its serial number", p.title === "SER-C" && await serials() === "SER-C", p);
    await row(page, "SER-B").click(); t.w.devices = [w.devices[1]]; await page.fill("#dsearch", "SER-B"); await page.waitForFunction(() => document.querySelectorAll("#devicesView tr.urow").length === 1); await t.quiet(); p = await panel(page); ok("searching the list keeps the open device, its name and its details", p.title === "macbook-pro" && /SER-B/.test(p.body), p);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "one security finding"() {
    const t = await open({ world: world(), width: 2200 }), { page } = t; await page.click("#secRescan"); await page.waitForSelector("#secCard tr.urow");
    await row(page, "203.0.113.5").click(); let p = await panel(page); ok("a click on an address opens the panel: where from, how many accounts", p && p.title === "203.0.113.5" && p.sub === "Possible password spray" && /Oslo, Norway/.test(p.body) && JSON.stringify(await marked(page)) === '["203.0.113.5"]', p);
    await row(page, "jo@example.com").click(); p = await panel(page); ok("a flagged account swaps it, and only that row is marked", p.title === "jo@example.com" && p.sub === "Possible account compromise" && JSON.stringify(await marked(page)) === '["jo@example.com"]', p);
    await row(page, "jo@example.com").click(); ok("the same row closes it", await panel(page) === null && (await marked(page)).length === 0);
    await row(page, "jo@example.com").click(); await page.click("#idBody [data-secopenuser]"); await t.quiet(); ok("'Open in People' goes there, and closes the panel", await panel(page) === null && await page.inputValue("#usearch") === "jo@example.com");
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "in step with the list"() {
    const t = await open({ world: world(), view: "people" }), { page, w } = t; await page.waitForSelector("#userTbl tr.urow");
    await row(page, "jo@").click(); await t.quiet(); const all = w.events;
    w.events = all.filter(e => e.target[0].alternateId !== "jo@example.com"); await t.refresh(); let p = await panel(page);
    ok("a person whose errors are gone: the panel stays and says so, and no old count is left", p && p.title === "jo@example.com" && p.sub === "" && /No errors for this person in view now/.test(p.body), p);
    w.events = []; await t.refresh(); p = await panel(page); ok("... also when nobody has errors any more", p && /No errors for this person in view now/.test(p.body), p);
    w.events = all; await t.refresh(); p = await panel(page); ok("... and the errors come back when they do", p && p.sub === "1 kind of error" && /Account is locked/.test(p.body), p);
    await row(page, "sam@").click(); await t.quiet(); w.events = []; await t.refresh(); p = await panel(page); ok("a list that goes from people to nobody does not leave the old errors in the panel", p && !/licenses/.test(p.body), p);
    ok("no errors in the page (people)", t.errors.length === 0, t.errors); await t.close();

    const s = await open({ world: world(), width: 2200 }), sp = s.page; await sp.click("#secRescan"); await sp.waitForSelector("#secCard tr.urow");
    const again = async () => { await sp.locator("#secRescan").dispatchEvent("click");       /* the panel can cover the button: this is a scan that was already on its way */ await s.quiet(); };
    await row(sp, "203.0.113.5").click(); s.w.spray = s.w.spray.slice().reverse(); await again(); p = await panel(sp);
    ok("a new security scan in another order: the panel and the marked row are still about the same address", p.title === "203.0.113.5" && JSON.stringify(await marked(sp)) === '["203.0.113.5"]', [p.title, await marked(sp)]);
    s.w.spray = s.w.spray.map(x => Object.assign({}, x, { totalFailures: 999 })); await again(); ok("... with the new numbers", /999/.test((await panel(sp)).body));
    s.w.spray = [s.w.spray.find(x => x.ip !== "203.0.113.5")]; await again(); p = await panel(sp); ok("an address the new scan did not find: the panel says so, and no other row is marked", p && p.title === "203.0.113.5" && /not in the latest scan/i.test(p.body) && (await marked(sp)).length === 0, [p, await marked(sp)]);
    await row(sp, "jo@example.com").click(); s.w.compromised = []; s.w.spray = []; await again(); p = await panel(sp); ok("... also when the new scan found nothing at all", p && p.title === "jo@example.com" && /not in the latest scan/i.test(p.body), p);
    ok("no errors in the page (security)", s.errors.length === 0, s.errors); await s.close();
  },
  async "it keeps your place"() {
    const waiting = {}, w = Object.assign(world(), { explain: b => new Promise(r => { waiting[b.reason] = () => r("About: " + b.reason); }) });
    const t = await open({ world: w, view: "people", height: 420 }), { page } = t; await page.waitForSelector("#userTbl tr.urow");
    const block = text => page.locator("#idBody .xerr", { hasText: text }).first(), said = async text => (await block(text).locator(".xexp").evaluate(e => e.hidden ? "" : e.textContent.trim()));
    const focus = () => page.evaluate(() => { const a = document.activeElement; return a.closest("#idBody") ? a.textContent.trim() + " / " + a.closest(".xerr").querySelector(".rs span").textContent.slice(0, 12) : a.tagName; });
    await row(page, "sam@").click(); await t.quiet(); ok("(the most common error comes first, and its explanation is on its way)", /Asking/.test(await said("Insufficient")));
    // meanwhile the other error becomes the most common one, so the two swap places
    for (let i = 0; i < 4; i++) w.events.push(fail(1 + i / 10, "sam@example.com", "Zoom", LONG)); await t.refresh(); waiting["Insufficient licenses available"](); await t.quiet();
    ok("an explanation lands under its own error, also when the errors changed places meanwhile", /About: Insufficient/.test(await said("Insufficient")) && await said("could not update") === "", [await said("Insufficient"), await said("could not update")]);
    await block("could not update").locator("[data-full]").click(); const full = () => block("could not update").locator(".rs span").first().evaluate(e => e.textContent.length); const n0 = await full(); await t.refresh();
    ok("'Show full error' stays open after a refresh", n0 === LONG.length && await full() === n0, [n0, await full()]);
    await block("Insufficient").locator("[data-askerr]").focus(); const f0 = await focus(); await t.refresh(); ok("the button you were on keeps the focus when nothing changed", f0 === "Ask Iris / Insufficient" && await focus() === f0, [f0, await focus()]);
    for (let i = 0; i < 9; i++) w.events.push(fail(1 + i / 10, "sam@example.com", "Box", "Insufficient licenses available")); await t.refresh(); ok("... and also when the errors changed places", await focus() === f0, await focus());
    const top0 = await page.locator("#idBody").evaluate(e => { e.scrollTop = 40; return e.scrollTop; }); w.events.push(fail(0.5, "sam@example.com", "Box", "Insufficient licenses available")); await t.refresh(); const top1 = await page.locator("#idBody").evaluate(e => e.scrollTop); ok("the panel stays scrolled where you were", top0 === 40 && top1 === top0, [top0, top1]);
    await page.evaluate(() => { const r = document.createRange(); r.selectNodeContents(document.querySelector("#idBody .rs span")); getSelection().removeAllRanges(); getSelection().addRange(r); }); await t.refresh(); ok("text you selected (to copy it) stays selected when nothing changed", /Insufficient/.test(await page.evaluate(() => String(getSelection()))));
    // two people with the same error: the second is opened while the explanation is still on its way for the first
    w.events.push(fail(2, "kim@example.com", "Figma", "Token expired")); await t.refresh(); await row(page, "ali@").click(); await t.quiet(); await row(page, "kim@").click(); await t.quiet(); waiting["Token expired"](); await t.quiet();
    ok("someone else with the same error gets the explanation too, as soon as it is there", /About: Token/.test(await said("Token expired")), await said("Token expired"));
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "by keyboard"() {
    // where the focus is: in the panel, or on which row
    const at = page => page.evaluate(() => { const a = document.activeElement; return a.closest("#itemDrawer") ? "panel" : a.matches("tr.urow") ? a.cells[0].textContent.trim() : a.id || a.tagName; });
    const lists = [["people", "#userTbl tr.urow", "sam@example.com", "jo@example.com"], ["google", "#gTbl tr.urow", "PDF Tool", "Calendly"], ["devices", "#devicesView tr.urow", "sam-mbp", "jo-mbp"], ["overview", "#secCard tr.urow", "203.0.113.5", "jo@example.com"]];
    await Promise.all(lists.map(async ([view, sel, one, two]) => {
      const t = await open({ world: world(), view }), { page } = t; if (view === "overview") await page.click("#secRescan"); await page.waitForSelector(sel); const name = view === "overview" ? "security" : view;
      await row(page, one).focus(); await page.keyboard.press("Enter"); await t.quiet(); await shot(page, name); const p = await panel(page); ok(name + ": Enter on a row opens the panel, and you are in it", p && p.title === one && await at(page) === "panel", [p && p.title, await at(page)]);
      await page.keyboard.press("Tab"); ok(name + ": ... Tab goes to its first button", await page.evaluate(() => document.activeElement.closest("#itemDrawer") && document.activeElement.tagName === "BUTTON"), await at(page));
      await page.keyboard.press("Escape"); await t.quiet(); ok(name + ": Escape closes it and puts you back on that row", await panel(page) === null && (await at(page)).startsWith(one), await at(page));
      await row(page, two).focus(); await page.keyboard.press("Space"); await t.quiet(); ok(name + ": the space bar opens a row too", (await panel(page) || {}).title === two, await panel(page));
      await page.click("#idClose"); ok(name + ": the X puts you back on the row as well", (await at(page)).startsWith(two), await at(page));
      const again = async () => { if (view === "overview") { await page.locator("#secRescan").dispatchEvent("click"); await t.quiet(); } else if (view === "devices") { await page.locator("#dRefresh").dispatchEvent("click"); await t.quiet(); } else { t.w.events.push(fail(1, "sam@example.com", "Box", "Insufficient licenses available")); t.w.google.push(grant(1, "kim@example.com", "PDF Tool", [DRIVE])); await t.refresh(); } };
      await again(); ok(name + ": you stay on that row when the list is brought up to date", (await at(page)).startsWith(two), await at(page));
      await page.mouse.move(5, 5); await row(page, one).click({ position: { x: 20, y: 10 } }); await t.quiet(); ok(name + ": a mouse click draws no keyboard outline", await page.evaluate(() => !document.querySelector("tr.urow:focus-visible, #itemDrawer:focus-visible")), await at(page));
      ok("no errors in the page (" + name + ")", t.errors.length === 0, t.errors); await t.close(); }));
    const t = await open({ world: world(), view: "people" }), { page } = t; await page.waitForSelector("#userTbl tr.urow");
    await row(page, "sam@").click({ position: { x: 20, y: 10 } }); await page.locator("#idBody [data-askerr]").first().click(); await t.quiet(); await page.locator("#idBody [data-knownerr]").first().click(); await page.waitForSelector(".modal"); await shot(page, "window-panel-iris");
    const state = () => page.evaluate(() => [document.querySelector(".modal") && "window", document.querySelector("#itemDrawer").classList.contains("open") && "panel", document.querySelector("#assistant").classList.contains("open") && "iris"].filter(Boolean).join(" "));
    const steps = [await state()]; for (let i = 0; i < 3; i++) { await page.keyboard.press("Escape"); await t.quiet(); steps.push(await state()); }
    ok("Escape closes one thing at a time: the window, then the panel, then Iris", JSON.stringify(steps) === '["window panel iris","panel iris","iris",""]', steps);
    await row(page, "sam@").click({ position: { x: 20, y: 10 } }); await t.quiet(); await page.focus("#bell"); await page.keyboard.press("Enter"); const listed = await page.locator("#notifPanel").isVisible(); await page.keyboard.press("Escape");      /* by keyboard: the panel covers the bell */ ok("... and the bell's list before the panel", listed && await page.locator("#notifPanel").isHidden() && await panel(page) !== null);
    await page.fill("#usearch", ""); await page.focus("#hsearch"); await page.keyboard.press("Escape"); ok("closing the panel does not take you out of a box you are typing in", await panel(page) === null && await at(page) === "hsearch", await at(page));
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
  async "Iris next to it"() {
    const t = await open({ world: world(), view: "people" }), { page } = t; await page.waitForSelector("#userTbl tr.urow");
    // how much of Iris the panel covers, and what is really on top in the middle of each
    const look = () => page.evaluate(() => { const b = s => document.querySelector(s).getBoundingClientRect(), i = b("#assistant"), p = b("#itemDrawer"), top = r => { const e = document.elementFromPoint(r.left + r.width / 2, r.top + 200); return e && (e.closest("#assistant") ? "iris" : e.closest("#itemDrawer") ? "panel" : "list"); };
      return { panel: document.querySelector("#itemDrawer").classList.contains("open"), covered: Math.round(Math.max(0, i.right - Math.max(i.left, p.left)) - Math.max(0, i.right - Math.max(i.left, p.right))), overIris: top(i), overPanel: top(p), width: Math.round(p.width), left: Math.round(p.left) }; });
    for (const width of [900, 1100, 1440, 1920]) { await page.setViewportSize({ width, height: 900 }); await row(page, "sam@").click({ position: { x: 20, y: 10 } }); await page.locator("#idBody [data-askerr]").first().click(); await t.quiet(); const l = await look();
      ok("at " + width + " wide, 'Ask Iris' shows her next to the panel, neither one covered", l.panel && l.covered === 0 && l.overIris === "iris" && l.overPanel === "panel" && l.width >= 400 && l.left >= 60, l);
      await page.click("#dclose"); await t.quiet(); ok("... and when she closes, the panel goes back to the edge", await page.evaluate(() => Math.round(innerWidth - document.querySelector("#itemDrawer").getBoundingClientRect().right)) === 0); await page.keyboard.press("Escape"); }
    await page.setViewportSize({ width: 760, height: 900 }); await row(page, "sam@").click({ position: { x: 20, y: 10 } }); await page.locator("#idBody [data-askerr]").first().click(); await t.quiet(); let l = await look();
    ok("on a small screen there is room for one: the panel closes and Iris shows", !l.panel && l.overIris === "iris", l);
    ok("no errors in the page", t.errors.length === 0, t.errors); await t.close();
  },
};
(async () => {
  // each part has its own browser, so they run side by side; what they print stays together
  const log = console.log, out = {}; const { AsyncLocalStorage } = require("async_hooks"), als = new AsyncLocalStorage(); console.log = (...a) => { const b = als.getStore(); b ? b.push(a.join(" ")) : log(...a); };
  await Promise.all(Object.entries(TESTS).map(([name, f]) => als.run(out[name] = [], () => f().catch(e => { console.log("FAIL  " + name + " stopped: " + String(e.message).split("\n").slice(0, 14).join(" | ").slice(0, 700)); failed++; }))));
  console.log = log; for (const [name, lines] of Object.entries(out)) log("--- " + name + " ---\n" + lines.join("\n"));
  log("\n" + pass + " passed, " + failed + " failed"); process.exit(failed ? 1 : 0);
})();
