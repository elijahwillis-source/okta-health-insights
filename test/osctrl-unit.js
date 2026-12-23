// Device health: what a Mac's readings mean and the score (mac-health.js, pure), and the whole fleet through the real client (osctrl.js) against a fake osctrl with
// up to 1,200 devices (fake-osctrl.js). Signing in is in test/osctrl-session-unit.js, the live checks on one Mac in test/mac-checks-unit.js.   node test/osctrl-unit.js
const fs = require("fs"), path = require("path"), fake = require("./fake-osctrl"), { createOsctrl } = require("../osctrl"), { SCHEDULED, normalizeNode, reading, readings, scoreDevice, newestVersions } = require("../mac-health");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra)).slice(0, 500) + ")" : "")); } };
const crashed = e => ok("no crash", false, e.stack);

/* ------------------------------------------------------------------------------------------------------- what the readings mean */
const item = (created_at, action, columns) => ({ created_at, action, name: "x", columns: typeof columns === "string" ? columns : JSON.stringify(columns) }), T1 = "2025-01-01T00:00:00Z", T2 = "2025-01-02T00:00:00Z";
function reads() {
  // one item is what the live osctrl sent on 2026-12-23: a snapshot, its rows an array inside a JSON string
  { const r = reading([item("2026-12-23T21:06:46.419951Z", "snapshot", '[{"days":"2","hours":"3","minutes":"43","seconds":"37","total_seconds":"186217"}]')]);
    ok("a reading is unpacked, with the time it was taken", r.columns.days === "2" && r.at === Date.parse("2026-12-23T21:06:46.419Z"), r); }
  ok("the newest run counts, whatever order the list has", reading([item(T1, "snapshot", [{ days: "40" }]), item(T2, "snapshot", [{ days: "2" }])]).columns.days === "2");
  ok("a 'removed' row is the old value: never used while there is another", reading([item(T2, "removed", { health: "Fair" }), item(T1, "added", { health: "Good" })]).columns.health === "Good");
  ok("nothing reported is null", reading([]) === null && reading(null) === null); ok("a row that is not JSON is skipped, not a crash", reading([item(T1, "added", "{oops")]) === null && reading([{ created_at: T1 }]) === null);
  ok("a list (apps): every row of the newest run, and none of an older one", readings([item(T1, "snapshot", [{ name: "OldApp" }]), item(T2, "snapshot", [{ name: "Slack" }, { name: "Chrome" }])]).map(r => r.name).join() === "Slack,Chrome");
  ok("a list sent row by row: the rows of one run, without the removed ones", readings([item(T2, "added", { name: "Slack" }), item(T2, "added", { name: "Chrome" }), item(T2, "removed", { name: "Gone" }), item(T1, "added", { name: "OldApp" })]).map(r => r.name).sort().join() === "Chrome,Slack");
  const n = normalizeNode({ uuid: "x", hostname: "mac1", localname: "Jo's Mac", username: "jo", hardware_serial: "ABC", platform: "darwin", platform_version: "14.5", memory: "17179869184", cpu: "Apple M4", system_info: { system: { hardware_model: "Mac16,12" } }, osquery_version: "5.1", last_seen: "2026-12-23T21:35:36.730938Z" });
  ok("a device is read as osctrl 0.7.0 sends it", n.hostname === "mac1" && n.serial === "ABC" && n.model === "Mac16,12" && n.cpuBrand === "Apple M4" && n.memoryBytes === 17179869184 && n.lastSeenMs === Date.parse("2026-12-23T21:35:36.730Z") && n.user === "jo", n);
}
const NOW = Date.parse("2026-12-23T12:00:00Z"), at = columns => ({ columns, at: NOW - 36e5 });
const GOOD = () => ({ os: at({ version: "15.5" }), disk: at({ blocks: "100", blocks_available: "50" }), battery: at({ health: "Good" }), uptime: at({ total_seconds: "86400" }) });
const score = (data, more = {}, newest = "15.5") => scoreDevice({ platformVersion: "15.5", lastSeenMs: NOW - 60000, ...more }, { failed: {}, ...data }, newest, NOW);
function scores() {
  { const s = score(GOOD()); ok("a healthy, up-to-date Mac scores 100", s.score === 100 && s.band === "healthy", s); }
  { const s = score({ ...GOOD(), os: at({ version: "15.2" }) }); ok("an older macOS costs points, and nothing else does", s.score < 100 && s.parts.osCurrency.points < 20 && s.score === 80 + s.parts.osCurrency.points, s); }
  { const s = score({ os: at({ version: "12.0" }), disk: at({ blocks: "100", blocks_available: "5" }), battery: at({ health: "Poor" }), uptime: at({ total_seconds: String(40 * 86400) }) }); ok("a full disk, a poor battery and no restart for weeks: action", s.parts.diskFree.points === 5 && s.parts.battery.points === 0 && s.parts.rebootFreshness.points === 0 && s.band === "action", s); }
  { const s = score(GOOD(), { lastSeenMs: NOW - 5 * 36e5 }); ok("a Mac that has not checked in for hours loses points", s.parts.agentHealth.points === 0 && s.score === 90, s); }
  { const s = score({ ...GOOD(), battery: null }); ok("one reading that was never reported costs nothing, and is marked (a desktop has no battery)", s.score === 100 && s.parts.battery.partial === true, s.parts); }
  { const s = score({ ...GOOD(), disk: undefined, failed: { disk: "osctrl 500" } });
    ok("one reading that could not be fetched: no score at all, instead of full marks", s.score === null && s.band === "unchecked" && /osctrl 500/.test(s.why) && s.parts.diskFree.failed === true && s.parts.diskFree.points === null, s);
    ok("... what is known about the rest is still there", s.parts.battery.health === "Good" && s.parts.battery.points === 15); }
  { const s = score({ os: null, disk: null, battery: null, uptime: null }); ok("a Mac that has reported nothing yet: no score, and not called healthy", s.score === null && s.band === "new" && /not reported/.test(s.why), s); }
  const v = newestVersions([{ platform: "darwin", platformVersion: "15.5" }, { platform: "darwin", platformVersion: "15.10" }, { platform: "ubuntu", platformVersion: "24.04" }, { platform: "darwin", platformVersion: "" }]);
  ok("the newest macOS comes from Macs only, and 15.10 is newer than 15.5", v.darwin === "15.10" && v.ubuntu === "24.04", v);
}

/* ------------------------------------------------------------------------------------------------------------- the whole fleet */
const client = (s, more, log) => createOsctrl({ OSCTRL_API_URL: s.url, OSCTRL_API_USER: "ai-readonly", OSCTRL_API_PASSWORD: "x", ...more }, log || (() => {}));
const wait = ms => new Promise(r => setTimeout(r, ms));
async function settled(o, q) { for (let i = 0; i < 400; i++) { const l = await o.devices(q); if (!l.left) return l; await wait(25); } throw new Error("the scores never came"); }
const FLEET = {
  async "a big fleet"() {
    const s = await fake({ macs: 1200, delay: 2 }), o = client(s), first = await o.devices(""), one = first.devices.find(d => d.hostname === "mac-1100");
    ok("1,200 Macs: every one is in the list, once", first.devices.length === 1200 && new Set(first.devices.map(d => d.uuid)).size === 1200 && first.total === 1200, first.devices.length);
    ok("the names come at once, the scores later", !!one && one.serial === "SER1100" && one.health === null && first.left > 1000, [one, first.left]);
    const last = await settled(o, ""); ok("then every Mac has its score", last.devices.every(d => d.health && d.health.score === 100), last.devices.find(d => !d.health || d.health.score !== 100));
    ok("... asked for a few at a time, so osctrl is not flooded", s.most <= 20, s.most); const n = s.calls.length; await o.devices(""); await o.devices(""); ok("opening the page again right away asks osctrl nothing", s.calls.length === n, s.calls.length - n);
    const [a, b, c] = [await o.devices("ser1100"), await o.devices("MAC-110"), await o.devices("user007")];
    ok("the search finds a serial number, part of a name, or the user, among all of them", a.devices.length === 1 && a.devices[0].hostname === "mac-1100" && b.devices.length === 11 && c.devices[0].hostname === "mac-007" && a.total === 1200, [a.devices.length, b.devices.length, c.devices.length]);
    const d = await o.deviceDetail("SER1100"); ok("a serial number finds the right Mac out of 1,200", !d.error && d.identity.hostname === "mac-1100", d.error); s.close();
  },
  async "one Mac"() {
    const s = await fake({ macs: 12, readings: m => m.i === 7 ? { macos_battery: [{ health: "Fair", cycle_count: "400", max_capacity: "71" }], macos_root_disk: [{ blocks: "100", blocks_available: "6" }], macos_apps: [{ name: "Slack.app", bundle_short_version: "4.39.0", last_opened_time: "1700000000" }] } : {} }), o = client(s);
    const list = await settled(o, ""), row = list.devices.find(d => d.hostname === "mac-007"), d = await o.deviceDetail("UUID-007");
    ok("the list and the panel show the same score", row.health.score === d.health.score && row.health.band === d.health.band && d.health.score < 90, [row.health, d.health.score]);
    ok("the panel: identity, macOS, disk, battery, apps", d.identity.memoryBytes === 17179869184 && d.identity.cpuBrand === "Apple M4" && d.identity.model === "Mac16,12" && d.os.version === "15.5" && !!d.os.reportedAt && d.battery.health === "Fair" && d.apps.count === 1 && d.apps.items[0].version === "4.39.0" && !!d.apps.items[0].lastOpened, d);
    ok("a battery's capacity is a share of new, and unknown without both numbers", (await o.deviceDetail("mac-001")).battery.capacityPercent === 90 && d.battery.capacityPercent === null, d.battery);
    const many = await o.deviceDetail("mac-0"); ok("several Macs fit: said how many, with their serial numbers", /12/.test(many.error) && many.matches.length === 10 && /SER00\d/.test(many.matches[0]) && /mac-00\d/.test(many.matches[0]), many);
    s.macs[3].hostname = s.macs[4].hostname = "macbook-pro"; const o2 = client(s), same = await o2.deviceDetail("macbook-pro"); ok("two Macs with one name are told apart by serial number", /SER003/.test(JSON.stringify(same.matches)) && /SER004/.test(JSON.stringify(same.matches)), same);
    ok("... and osctrl's own id finds exactly one of them", (await o2.deviceDetail("UUID-004")).identity.serial === "SER004"); ok("a name that does not exist is an answer, not a crash", /No enrolled device/.test((await o2.deviceDetail("nope")).error || "")); ok("one letter is not enough to look for", !!(await o2.deviceDetail("m")).error);
    s.macs.push({ ...s.macs[0], uuid: "UUID-NEW", hostname: "brand-new", localname: "brand-new", hardware_serial: "SERNEW" }); ok("a Mac enrolled a moment ago is found, although the list we have is older", !(await o2.deviceDetail("SERNEW")).error); s.close();
  },
  async "osctrl in trouble"() {
    const s = await fake({ macs: 60 }), said = [], o = client(s, {}, (...a) => said.push(a.join(" "))); s.trouble = (m, p) => /\/logs\//.test(p) ? 500 : 0;
    const l = await settled(o, ""); ok("the readings cannot be fetched: every Mac says so, and none is called healthy", l.devices.length === 60 && l.devices.every(d => d.health.score === null && d.health.band === "unchecked"), l.devices[0]);
    const n = s.calls.filter(c => /logs/.test(c)).length; ok("... and after a few Macs it stops asking, instead of asking for all sixty", n < 60, n); ok("... and the log has one line about it, not sixty", said.length === 1 && /60|5\d/.test(said[0]), said);
    const d = await o.deviceDetail("mac-007"); ok("the panel says which parts are not known", d.health.score === null && ["battery", "disk", "uptime", "apps"].every(k => d.notRead.includes(k)) && d.battery === null, d);
    s.trouble = null; const d2 = await o.deviceDetail("mac-007"); ok("opening one Mac tries again at once", d2.health.score === 100 && d2.notRead.length === 0, d2.health);
    ok("... and the list has that score too", (await o.devices("mac-007")).devices[0].health.score === 100);
    s.trouble = (m, p) => /nodes/.test(p) ? 503 : 0; const o2 = client(s), e = await o2.devices("").catch(x => x); ok("no list at all is an error, never an empty fleet", e instanceof Error && /503/.test(e.message), e); s.close();
  },
  async "one Mac's readings fail"() {
    const s = await fake({ macs: 30 }), o = client(s); s.trouble = (m, p) => /logs.*UUID-007/.test(p) ? 500 : 0; const l = await settled(o, "");
    ok("only that Mac is 'couldn't check'", l.devices.filter(d => d.health.band === "unchecked").map(d => d.hostname).join() === "mac-007" && l.devices.filter(d => d.health.score === 100).length === 29, l.devices.map(d => d.health.band).join()); s.close();
  },
  async "Macs that keep failing, and a slow osctrl"() {      // the page asks again until nothing is left, so that moment has to come: 20 seconds, then two minutes, pass between two questions
    for (const [what, step] of [["a few Macs that never work", 20000], ["a fleet that takes longer to read than its readings are remembered", 120000]]) {
      const s = await fake({ macs: 40, delay: 3 }), o = client(s), real = Date.now; let skip = 0, l, n = 0, seen = []; s.trouble = (m, p) => /logs.*UUID-0\d5/.test(p) ? 500 : 0; Date.now = () => real() + skip;
      try { do { l = await o.devices(""); seen.push(l.left); skip += step; await wait(15); } while (l.left && ++n < 60); } finally { Date.now = real; }
      ok(what + ": the page is told when all have had their turn", l.left === 0, seen.join()); ok("... those are 'couldn't check', the others have a score", l.devices.filter(d => d.health && d.health.band === "unchecked").length === 4 && l.devices.filter(d => d.health && d.health.score > 0).length === 36);
      skip = 3600000 * 2; Date.now = () => real() + skip; s.trouble = null; try { l = await o.devices(""); ok("... and later on they are read again", l.left > 0 && l.devices.every(d => d.health), l.left); l = await settled(o, ""); } finally { Date.now = real; } ok("... which clears it up", l.devices.every(d => d.health.score > 0)); s.close();
    }
  },
  async "a new Mac, and another kind of computer"() {
    const s = await fake({ macs: 4, readings: m => m.i === 2 ? null : {} }); s.macs.push({ ...s.macs[0], i: 9, uuid: "UUID-LNX", hostname: "build-box", hardware_serial: "LNX", platform: "ubuntu", platform_version: "24.04" }); const o = client(s), l = await settled(o, ""), of = n => l.devices.find(d => d.hostname === n).health;
    ok("a Mac that was just enrolled and has reported nothing yet is not called healthy", of("mac-002").score === null && of("mac-002").band === "new", of("mac-002"));
    ok("a Linux computer in the fleet does not make the Macs look outdated", of("mac-001").score === 100 && of("build-box").score === 100, [of("mac-001"), of("build-box")]); s.close();
  },
  async "queries with nearly the same name"() {
    const other = Array.from({ length: 30 }, (_, i) => ({ created_at: new Date(Date.now() - i * 1000).toISOString(), action: "snapshot", columns: [{ health: "Poor", blocks: "100", blocks_available: "1", name: "Wrong" }] }));
    const s = await fake({ macs: 1, readings: () => ({ macos_battery_history: other, macos_apps_unsigned: other, macos_battery: [{ created_at: "2025-01-01T00:00:00Z", action: "snapshot", columns: [{ health: "Good" }] }], macos_apps: [{ created_at: "2025-01-01T00:00:00Z", action: "snapshot", columns: [{ name: "Slack" }] }] }) }), d = await client(s).deviceDetail("mac-000");
    ok("osctrl's search also finds queries with a longer name: their answers are not taken for ours", d.battery && d.battery.health === "Good" && d.apps.items.map(a => a.name).join() === "Slack", [d.battery, d.apps.items.slice(0, 3)]); s.close();
  },
  async "a page that changes while it is read"() {      // devices keep checking in, so "last seen first" is another order for every page
    const s = await fake({ macs: 1100 }), o = client(s), l = await o.devices(""); ok("the pages are asked for in an order that does not move", l.devices.length === 1100 && s.calls.filter(c => /nodes/.test(c)).every(c => /sort=uuid/.test(c)), s.calls.filter(c => /nodes/.test(c))); s.close();
  },
  async "ten people at the same moment"() {
    const s = await fake({ macs: 200, delay: 5 }), o = client(s), all = await Promise.all(Array.from({ length: 10 }, () => o.devices(""))); await settled(o, "");
    ok("ten people open the page: osctrl is asked once for each thing", all.every(l => l.devices.length === 200) && new Set(s.calls).size === s.calls.length && s.logins === 1, [s.calls.length, new Set(s.calls).size]); s.close();
  },
  async "names and places"() {
    const src = fs.readFileSync(path.join(__dirname, "../mac-health.js"), "utf8"); ok("mac-health.js is pure: no network, no settings, no clock of its own", !/\bfetch\b|process\.env|Date\.now|require\(/.test(src));
    ok("nothing in osctrl.js is there only for the tests", !/^\s*_\w+:|, _\w+:/m.test(fs.readFileSync(path.join(__dirname, "../osctrl.js"), "utf8"))); ok("the scheduled queries have the names they have in osctrl", Object.values(SCHEDULED).every(n => /^macos_/.test(n)));
  }
};

(async () => {
  console.log("--- what the readings mean ---"); try { reads(); } catch (e) { crashed(e); }
  console.log("\n--- the score ---"); try { scores(); } catch (e) { crashed(e); }
  for (const [name, f] of Object.entries(FLEET)) { console.log("\n--- " + name + " ---"); await f().catch(crashed); }
  console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
})();
