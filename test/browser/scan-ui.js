// The security scan's card on the Overview, in a real browser, with a scan the test moves by hand: how far it is, results while it works, what it says when it
// could not read everything. The page alone (page-alone.js): no servers, no ports.   node test/browser/scan-ui.js [folder for screenshots]
const { open, scanned, NOW } = require("./page-alone.js"), fs = require("fs"), path = require("path"), SHOTS = process.argv[2];
let pass = 0, bad = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { bad++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + String(typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 330) + ")" : "")); } };
const SPRAY = { ip: "203.0.113.5", city: "Oslo", country: "Norway", distinctAccountsTargeted: 12, totalFailures: 40, sampleAccounts: ["sam@example.com"] };
const STOLEN = u => ({ user: u, patterns: [{ failedAttempts: 6, failedFrom: ["Lagos"], succeededAt: new Date(NOW - 36e5).toISOString(), succeededFrom: { ip: "198.51.100.2", city: "Lima", country: "Peru" } }] });
const running = more => scanned({ state: "running", step: "failures", finishedAt: null, failuresAndDeniesScanned: 0, reachesBackTo: null, accountsToCheck: 0, accountsChecked: 0, ...more });

async function start(first) {
  const s = { now: first || running(), asked: [] }, t = await open({ world: { scan: (how, body, days) => { s.asked.push(how + " " + JSON.stringify(how === "POST" ? body : days)); return s.now; } } });
  t.s = s; t.text = async () => (await t.page.locator("#secSignals").textContent()).replace(/\s+/g, " "); t.press = async () => { await t.page.click("#secRescan"); await t.quiet(); };
  // the page asks again by itself; wait until it did and drew the answer
  t.next = async x => { const n = s.asked.length; s.now = x; for (let i = 0; s.asked.length === n; i++) { if (i > 400) throw new Error("the page does not ask how far the scan is"); await new Promise(r => setTimeout(r, 25)); } await t.quiet(); };
  t.shot = async n => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await t.page.locator("#secCard").screenshot({ path: path.join(SHOTS, n + ".png") }); } }; return t;
}
const TESTS = {
  async progress() {
    const t = await start(); ok("nothing is scanned by itself when the page opens", !t.s.asked.length && /Run a live security sweep/.test(await t.text()));
    await t.press(); ok("the button starts one, for the days that are chosen", t.s.asked[0] === 'POST {"days":30,"fresh":false}', t.s.asked); ok("... and says that it is reading", /Reading failed sign-ins/.test(await t.text()), await t.text()); await t.shot("scan-1-reading");
    await t.next(running({ failuresAndDeniesScanned: 3000, reachesBackTo: "2026-12-12T09:00:00.000Z", passwordSprayIndicators: [SPRAY] })); let x = await t.text();
    ok("it says how much was read and how far back", /3,000/.test(x) && /Dec 12|12 Dec/.test(x), x); ok("an address that tried many accounts shows while it is still reading", await t.page.locator('#secCard tr.urow[data-key="203.0.113.5"]').count() === 1);
    await t.next(running({ step: "accounts", failuresAndDeniesScanned: 3400, passwordSprayIndicators: [SPRAY], possibleCompromisedAccounts: [STOLEN("jo@example.com")], accountsToCheck: 15, accountsChecked: 6 })); x = await t.text();
    ok("then how many accounts it looked at", /6 of 15/.test(x), x); ok("... with what it found so far", /jo@example.com/.test(x)); await t.shot("scan-2-accounts");
    await t.page.locator('#secCard tr.urow[data-key="jo@example.com"]').click(); await t.quiet(); await t.next(running({ step: "accounts", failuresAndDeniesScanned: 3400, passwordSprayIndicators: [SPRAY], possibleCompromisedAccounts: [STOLEN("jo@example.com"), STOLEN("al@example.com")], accountsToCheck: 15, accountsChecked: 9 }));
    ok("a finding can be opened while the scan runs, and stays open", await t.page.locator("#itemDrawer").evaluate(e => /jo@example.com/.test(e.textContent)) && await t.page.locator("#itemDrawer").isVisible());
    await t.next(scanned({ failuresAndDeniesScanned: 3400, passwordSprayIndicators: [SPRAY], possibleCompromisedAccounts: [STOLEN("jo@example.com"), STOLEN("al@example.com")] })); x = await t.text(); const n = t.s.asked.length;
    ok("at the end: what was read, over how many days, how many accounts, and when", /3,400/.test(x) && /30 days/.test(x) && /15 accounts/.test(x) && /Scanned at/.test(x) && !/Reading|Checking/.test(x), x); await t.shot("scan-3-done");
    await new Promise(r => setTimeout(r, 2500)); ok("... and then it stops asking", t.s.asked.length === n && t.s.asked.filter(a => /^POST/.test(a)).length === 1, t.s.asked);
    await t.page.keyboard.press("Escape"); t.s.now = running(); await t.press(); ok("Scan again really scans again", t.s.asked[n] === 'POST {"days":30,"fresh":true}', t.s.asked.slice(n)); const rows = () => t.page.locator("#secCard tr.urow").evaluateAll(l => l.map(r => r.dataset.key).join());
    ok("... and what the last scan found stays until this one is done, and it says so", await rows() === "203.0.113.5,jo@example.com,al@example.com" && /last scan/.test(await t.text()), await rows() + " " + await t.text()); await t.shot("scan-7-again");
    await t.next(running({ step: "accounts", accountsToCheck: 15, accountsChecked: 2, possibleCompromisedAccounts: [STOLEN("new@example.com")] })); ok("... new finds join it", await rows() === "203.0.113.5,jo@example.com,al@example.com,new@example.com", await rows());
    await t.next(scanned({ possibleCompromisedAccounts: [STOLEN("new@example.com")] })); ok("... and at the end only the new scan counts", await rows() === "new@example.com" && !/last scan/.test(await t.text()), await rows()); await t.close();
  },
  async empty() {
    const t = await start(); await t.press(); ok("while it runs it does not say that there is nothing", /so far/.test(await t.text()) && !/Nothing matching/.test(await t.text()), await t.text());
    const note = "Nothing matching either pattern in this window. This only catches these two specific shapes, not every kind of attack."; await t.next(scanned({ note })); ok("nothing found, everything read: says that", (await t.text()).includes(note), await t.text()); await t.shot("scan-4-nothing"); await t.close();
  },
  async unsure() {
    const note = "There were too many failed sign-ins to read them all: this goes back to 12 December 2026, not the whole 30 days. Choose fewer days to see all of them. 2 of the 15 accounts could not be checked completely.", t = await start(scanned({ truncatedByLimit: true, accountsNotChecked: 2, note, passwordSprayIndicators: [SPRAY] })); await t.press(); const x = await t.text();
    ok("not everything could be read: it says so, next to what was found", x.includes(note) && /203\.0\.113\.5/.test(x), x); ok("... and does not claim the whole 30 days", !/over 30 days|in the last 30 days/.test(x), x); await t.shot("scan-5-not-everything"); await t.close();
  },
  async trouble() {
    const t = await start(); await t.press(); await t.next(running({ failuresAndDeniesScanned: 1000, reachesBackTo: "2026-12-20T09:00:00.000Z", passwordSprayIndicators: [SPRAY] }));
    await t.next(scanned({ state: "failed", step: "failures", error: "Okta lookup failed: Okta 500 <b>boom</b>", passwordSprayIndicators: [SPRAY] })); let x = await t.text();
    ok("Okta stops answering: it says why, keeps what it found, and offers another try", /Okta 500 <b>boom<\/b>/.test(x) && /203\.0\.113\.5/.test(x) && /Scan again|Try again/.test(x) && !/Nothing/.test(x), x); await t.shot("scan-6-failed"); const n = t.s.asked.length;
    await new Promise(r => setTimeout(r, 2500)); ok("... and does not try by itself", t.s.asked.length === n); await t.close();
    const u = await start(); await u.press(); u.s.now = { fail: "bad gateway" }; await u.next({ fail: "bad gateway" }); await u.next(running({ step: "accounts", accountsToCheck: 15, accountsChecked: 3 })); ok("one lost answer is no reason to give up on a scan that is running", /3 of 15/.test(await u.text()), await u.text());
    await u.next({ state: "none" }); x = await u.text(); ok("a scan that is gone (Sightline restarted) is not waited for", /lost/.test(x) && /Scan again|Try again/.test(x), x); await u.close();
  },
  async normal() {      // offices and people at home are shown apart, with the reason; a real attack stays on top
    const OFFICE = { ip: "192.0.2.50", city: "Leeds", country: "England <b>", distinctAccountsTargeted: 23, unknownNames: 1, totalFailures: 60, sampleAccounts: ["sam@example.com"], signedIn: { people: 155, atLeast: true }, probablyOurs: true, gotIn: [] };
    const IN = { ...SPRAY, unknownNames: 9, signedIn: { people: 2, atLeast: false }, probablyOurs: false, gotIn: ["ann@example.com", "bo@example.com"] }, LOST = { ...SPRAY, ip: "203.0.113.9", signedIn: null, notChecked: true, probablyOurs: false, gotIn: [] }, OUT = { ...IN, ip: "203.0.113.8", signedIn: { people: 0, atLeast: false }, gotIn: [] };
    const HOME = { ...STOLEN("home@example.com"), probablyHarmless: true }; HOME.patterns = [{ ...HOME.patterns[0], failedSince: "2026-12-20T09:00:00.000Z", usedBefore: { since: "2026-12-08T15:00:00.000Z", same: "address" } }];
    const t = await start(), rows = h => t.page.locator("#secBody .gsec").filter({ has: t.page.locator("b", { hasText: h }) }).locator("tr.urow").evaluateAll(l => l.map(r => r.dataset.key).join()), drawer = async k => { await t.page.locator('#secCard tr.urow[data-key="' + k + '"]').click(); await t.quiet(); return (await t.page.locator("#itemDrawer").textContent()).replace(/\s+/g, " "); };
    await t.press(); await t.next(running({ failuresAndDeniesScanned: 3000, reachesBackTo: "2026-12-12T09:00:00.000Z", passwordSprayIndicators: [{ ...OFFICE, signedIn: null, probablyOurs: false }] }));
    ok("while it is still reading, an address is not judged: it says that nobody looked yet", /not checked yet/i.test(await t.text()) && !/harmless/i.test(await t.text()), await t.text());
    await t.next(running({ step: "accounts", passwordSprayIndicators: [IN], addressesToCheck: 4, addressesChecked: 3, accountsToCheck: 15, accountsChecked: 6 })); ok("the addresses count in how far it is", /9 of 19/.test(await t.text()), await t.text());
    const done = { passwordSprayIndicators: [IN, OUT, LOST, OFFICE], possibleCompromisedAccounts: [{ ...STOLEN("jo@example.com"), probablyHarmless: false }, HOME], addressesToCheck: 4, addressesChecked: 4, addressesNotChecked: 1 }; await t.next(scanned(done)); let x = await t.text(); await t.shot("scan-8-harmless");
    ok("the office and the person at home are in a group of their own", await rows("Possible password spray") === "203.0.113.5,203.0.113.8,203.0.113.9" && await rows("Possible account compromise") === "jo@example.com" && await rows("Probably harmless") === "192.0.2.50,home@example.com", x);
    ok("... which is not in the numbers of the others", /Possible password spray \(3\)/.test(x) && /Possible account compromise \(1\)/.test(x) && /Probably harmless \(2\)/.test(x), x);
    ok("... with the reason", /at least 155 of your people sign in from here/i.test(x) && /signed in from there since (Dec 8|8 Dec)/i.test(x), x);
    ok("an attack says whether anyone got in, or that nobody could tell", /2 accounts signed in/.test(x) && /Nobody got in/.test(x) && /Could not be checked/.test(x), x); ok("at the end: how many addresses were checked", /3 of 4 addresses/.test(x), x);
    let d = await drawer("203.0.113.5"); await t.page.locator("#itemDrawer").screenshot(SHOTS ? { path: path.join(SHOTS, "scan-9-got-in.png") } : {}); ok("the panel of an attack names who signed in after it began, and how many names do not exist", /ann@example.com/.test(d) && /bo@example.com/.test(d) && /9 of 12/.test(d), d);
    d = await drawer("192.0.2.50"); if (SHOTS) await t.page.locator("#itemDrawer").screenshot({ path: path.join(SHOTS, "scan-10-office.png") }); ok("the panel of an office says whose it probably is, and that blocking it locks people out", /probably your own/i.test(d) && /155/.test(d) && /lock/.test(d) && /England <b>/.test(d) && !/not proof of an attack/.test(d), d);
    d = await drawer("home@example.com"); if (SHOTS) await t.page.locator("#itemDrawer").screenshot({ path: path.join(SHOTS, "scan-11-home.png") }); ok("the panel of someone at home says since when they had been there", /probably harmless/i.test(d) && /same address/i.test(d) && /(Dec 8|8 Dec)/.test(d) && !/somewhere new/.test(d), d);
    await t.page.keyboard.press("Escape"); t.s.now = running({ failuresAndDeniesScanned: 9, reachesBackTo: "2026-12-12T09:00:00.000Z", passwordSprayIndicators: [{ ...OFFICE, signedIn: null, probablyOurs: false }] }); await t.press(); await t.next(t.s.now);
    ok("Scan again: an office stays an office until the new scan has looked at it", await rows("Probably harmless") === "192.0.2.50,home@example.com", await t.text()); await t.close();
    const only = await start(scanned({ passwordSprayIndicators: [OFFICE], note: "Nothing matching either pattern in this window, apart from what is marked as probably harmless. This only catches these two." })); await only.press(); x = await only.text();
    ok("only an office: no alarming heading, and it says that nothing else was found", !/Possible/.test(x) && /Probably harmless \(1\)/.test(x) && /apart from what is marked/.test(x), x); await only.shot("scan-12-only-office"); await only.close();
  },
  async days() {
    const t = await start(); await t.press(); await t.page.selectOption("#secDays", "7"); await t.quiet(); t.s.now = scanned({ searchedDays: 7, failuresAndDeniesScanned: 77 }); await t.next(t.s.now); const x = await t.text();
    ok("... and what was found for other days is not mixed in", !/last scan/.test(x)); ok("other days while one is running: only the new one is followed", t.s.asked.includes('POST {"days":7,"fresh":false}') && /77/.test(x) && /7 days/.test(x) && t.s.asked.slice(t.s.asked.indexOf('POST {"days":7,"fresh":false}')).every(a => /7/.test(a)), t.s.asked); await t.close();
  }
};
(async () => {
  await Promise.all(Object.entries(TESTS).map(async ([k, f]) => { try { await f(); } catch (err) { ok(k + " ran to its end", false, String(err.message).split("\n")[0]); } }));
  console.log("\n" + pass + " passed, " + bad + " failed"); process.exit(bad ? 1 : 0);
})();
