// Logic tests for checking a Slack app against Security's rules (slack-apps.js): reading the rulebook, reading what an app asks for, the verdict.
// No servers, no Claude: Iris is a scripted function. The rulebook is made up (slack-standard.js).   node test/slack-apps-unit.js
const { readStandard, scopesIn, checkScopes, decide, createAppCheck } = require("../slack-apps");
const std = require("./slack-standard");
let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) { pass++; console.log("PASS  " + name); } else { fail++; console.log("FAIL  " + name + (extra !== undefined ? "  (" + (typeof extra === "string" ? extra : JSON.stringify(extra)) + ")" : "")); } };
const thrown = async f => { try { await f(); return null; } catch (e) { return e; } };
const names = r => r.scopes.map(s => s.scope).join(" ");

(async () => {
  console.log("--- reading Security's rules ---");
  const want = JSON.stringify(std.TIERS.map(t => t.rows));
  for (const shape of Object.keys(std.shapes)) {
    const r = readStandard(std.shapes[shape]);
    ok(shape + ": three groups, each with its permissions and why", JSON.stringify(r.tiers.map(t => t.scopes.map(s => [s.scope, s.why]))) === want, r.tiers);
    ok(shape + ": the groups keep the names Security gave them", r.tiers.map(t => t.name).join(" / ") === "Tier 1 – Everyday (quick look) / Tier 2 – Careful (needs a review) / Tier 3 – Closed (the security chief decides)", r.tiers.map(t => t.name));
    ok(shape + ": what Security wants to see for each group", JSON.stringify(r.tiers.map(t => t.needs)) === JSON.stringify(std.TIERS.map(t => t.needs)), r.tiers.map(t => t.needs));
    ok(shape + ": only the last group is normally refused", r.tiers.map(t => t.refused).join() === "false,false,true");
    ok(shape + ": what is never allowed, with the reason, and nothing else", JSON.stringify(r.never.map(x => [x.name, x.why])) === JSON.stringify(std.NEVER), r.never);
    ok(shape + ": nothing to complain about", r.problems.length === 0, r.problems);
  }
  { const r = readStandard("Contents\n2.1 Tier 1 – Everyday (quick look)\t3\n4.2 Prohibited Use Cases\t9\n\n" + std.text);
    ok("a table of contents does not confuse it", JSON.stringify(r.tiers.map(t => t.scopes.map(s => [s.scope, s.why]))) === want && r.never.length === 3, r); }
  { const r = readStandard("Dear all,\nplease be careful with apps.\nchat:write is fine.");
    ok("a text without groups is not a rulebook, and it says what is missing", r.tiers.length === 0 && /Tier 1/.test(r.problems.join(" ")), r.problems); }
  { const r = readStandard(std.text.replace(/4\.2 Prohibited[\s\S]*?4\.3/, "4.3"));
    ok("no list of what is never allowed: it says so", r.never.length === 0 && r.problems.length === 1 && /never allowed/.test(r.problems[0]), r.problems); }
  { const r = readStandard(std.text.replace("Whatever is in here is presumptively denied. ", ""));
    ok("no group that is normally refused: it says so", r.tiers.every(t => !t.refused) && /normally refused/.test(r.problems.join(" ")), r.problems); }
  { const r = readStandard(std.text.replace("files:read\tOpens files.", "files:read\tOpens files.\nchat:write\tAlso here."));
    ok("a permission in two groups counts for the stricter one, and it says so", checkScopes([{ scope: "chat:write" }], r)[0].tier === 2 && /chat:write/.test(r.problems.join(" ")), r.problems); }
  ok("nothing at all is not a crash", readStandard("").tiers.length === 0 && readStandard(null).tiers.length === 0);

  console.log("\n--- reading what an app asks for ---");
  ok("a list, one on each line, with bullets", names(scopesIn("- channels:read\n• chat:write\n* commands")) === "channels:read chat:write commands");
  ok("commas, spaces and capitals", names(scopesIn("Channels:Read, chat:write commands bot")) === "channels:read chat:write commands bot", scopesIn("Channels:Read, chat:write commands bot"));
  ok("the same one twice counts once", names(scopesIn("chat:write\nchat:write")) === "chat:write");
  ok("names with a dot, and admin ones", names(scopesIn("chat:write.public admin.apps:read users:read.email.")) === "chat:write.public admin.apps:read users:read.email", scopesIn("chat:write.public admin.apps:read users:read.email."));
  ok("words with an explanation after them", names(scopesIn("commands - adds /ticket\nchat:write – posts messages")) === "commands chat:write");
  ok("ordinary words in a sentence are not permissions", names(scopesIn("The bot tells the client which commands work. It needs chat:write.")) === "chat:write", scopesIn("The bot tells the client which commands work. It needs chat:write."));
  { const m = { display_information: { name: "Helper" }, oauth_config: { scopes: { bot: ["chat:write", "commands"], user: ["search:read"], bot_optional: ["files:read"] } }, settings: { event_subscriptions: { bot_events: ["message.channels"] } } }, r = scopesIn(JSON.stringify(m, null, 2));
    ok("a manifest: exactly its permissions, and which ones act as the person", names(r) === "chat:write commands files:read search:read" && r.scopes.find(s => s.scope === "search:read").as === "user" && r.scopes[0].as === "bot", r.scopes); }
  { const r = scopesIn("display_information:\n  name: Helper\noauth_config:\n  scopes:\n    bot:\n      - chat:write\n      - incoming-webhook\n    user:\n      - search:read\nsettings:\n  socket_mode_enabled: true");
    ok("a manifest in YAML: the headings bot and user are not permissions", names(r) === "chat:write incoming-webhook search:read" && r.scopes[2].as === "user" && r.scopes[0].as === "bot", r.scopes); }
  { const r = scopesIn("Install: https://slack.com/oauth/v2/authorize?client_id=1.2&scope=channels%3Aread,chat%3Awrite+bot&user_scope=search%3Aread&redirect_uri=https%3A%2F%2Fexample.com%2Fback");
    ok("an install link", names(r) === "channels:read chat:write bot search:read" && r.scopes[3].as === "user", r.scopes); }
  ok("a web address or a time is not a permission", names(scopesIn("See https://example.com/help at 10:30, mailto:pat@example.com")) === "", scopesIn("See https://example.com/help at 10:30, mailto:pat@example.com"));
  ok("nothing", names(scopesIn("")) === "" && names(scopesIn(null)) === "");

  console.log("\n--- each permission against the rules ---");
  const rules = readStandard(std.text), one = s => checkScopes([{ scope: s }], rules)[0];
  ok("the lowest group is green, the refused one red, the rest yellow", ["chat:write", "files:read", "chat:write.public"].map(s => one(s).light).join() === "green,yellow,red");
  ok("it carries the group's name and Security's reason", one("files:read").group === "Tier 2 – Careful (needs a review)" && one("files:read").why === "Opens files.");
  ok("admin.* covers every admin permission, and only those", one("admin.apps:write").light === "red" && one("admin").light === "red" && one("administer:x").light === "unknown");
  ok("an old three-part name counts as the permission it is about", one("chat:write:bot").tier === 1 && one("files:read:user").tier === 2);
  ok("one that Security does not mention is unknown, never green", one("canvases:write").light === "unknown" && one("canvases:write").tier === null);
  ok("a longer name is not the shorter one", one("channels:read.everything").light === "unknown");
  ok("the strictest comes first", checkScopes([{ scope: "chat:write" }, { scope: "new:thing" }, { scope: "admin" }, { scope: "files:read" }], rules).map(s => s.light).join() === "red,unknown,yellow,green");

  console.log("\n--- the verdict ---");
  const good = { whatItIs: "Posts alerts.", knownFrom: "request", summary: "It only posts.", breaks: [], toFix: [], otherWay: [] };
  const v = (list, review, more) => decide({ scopes: checkScopes(list.map(scope => ({ scope })), rules), never: rules.never, review: review === null ? null : Object.assign({}, good, review) }, more);
  ok("only green, a use that is fine: good to approve", v(["chat:write"]).verdict === "ok");
  ok("green, but something to fix: needs changes", v(["chat:write"], { toFix: ["Drop users:read."] }).verdict === "change");
  ok("yellow with something missing: needs changes", v(["channels:history"], { toFix: ["Name the channels."] }).verdict === "change");
  ok("yellow with everything there: ready for Security, never good to approve", v(["channels:history"]).verdict === "review");
  ok("red: find another way", v(["chat:write", "chat:write.public"]).verdict === "other");
  { const r = v(["chat:write"], { breaks: [{ rule: "watching people", why: "It reads all day." }] });
    ok("a use that is never allowed: won't pass, however small the permissions, in Security's own words", r.verdict === "no" && r.breaks[0].rule === "Watching People" && r.breaks[0].why === "It reads all day.", r); }
  ok("... and it beats red", v(["admin"], { breaks: [{ rule: "Watching People", why: "x" }] }).verdict === "no");
  { const r = v(["chat:write"], { breaks: [{ rule: "Too Many Emoji", why: "x" }] });
    ok("a rule that is not in the document is not a no, but not a yes either: ask Security", r.verdict === "ask" && r.breaks.length === 0 && r.unsure.length === 1 && /Too Many Emoji/.test(r.unsure[0]), r); }
  { const r = v(["chat:write", "canvases:write"]);
    ok("a permission Security does not mention: ask Security, and say which", r.verdict === "ask" && /canvases:write/.test(r.unsure.join(" ")), r); }
  ok("... but red stays red", v(["admin", "canvases:write"]).verdict === "other");
  { const r = v(["chat:write"], null);
    ok("Iris could not look at what it is for: never good to approve", r.verdict === "ask" && r.unsure.length === 1, r); }
  ok("... while red stays red without her", v(["admin"], null).verdict === "other");
  ok("every verdict has words for people", ["ok", "review", "change", "other", "no", "ask"].every(k => { const t = require("../slack-apps").VERDICTS[k]; return t && t.title && t.say && t.light; }));

  console.log("\n--- one check, from the form to the answer ---");
  const asked = [], wrote = [], actor = { name: "sam@example.com" };
  const make = (more) => createAppCheck(Object.assign({ standard: () => ({ text: std.text, from: "Made up, v1", savedBy: "sam@example.com", savedAt: "2026-12-01T00:00:00.000Z" }), judge: async q => { asked.push(q); return good; }, record: x => wrote.push(x) }, more));
  const form = { name: "Helper", permissions: "chat:write", purpose: "Posts a line when a build fails." };
  { const r = await make().check(form, actor);
    ok("the answer has the verdict, each permission and Iris's words", r.verdict === "ok" && r.title && r.scopes.length === 1 && r.summary === "It only posts." && r.whatItIs === "Posts alerts." && r.app === "Helper", r);
    ok("... what Security wants for the strictest group it touches", r.group === "Tier 1 – Everyday (quick look)" && r.needs.length === 2, r);
    ok("... and which version of the rules it was held against", r.rules.from === "Made up, v1" && r.rules.savedAt === "2026-12-01T00:00:00.000Z");
    ok("Iris got the rules, the app and what each permission already counts as", asked[0].standard === std.text && asked[0].purpose === form.purpose && asked[0].scopes[0].group === "Tier 1 – Everyday (quick look)" && asked[0].never.length === 3);
    ok("it is written down who checked what, and the outcome, without the rules or the purpose", wrote.length === 1 && wrote[0].app === "Helper" && wrote[0].verdict === "ok" && wrote[0].actor === actor && !/build fails|Watching/.test(JSON.stringify(wrote)), wrote); }
  { const r = await make({ judge: async () => { throw new Error("Claude is busy right now"); } }).check(form, actor);
    ok("Iris is not there: the permissions are still checked, and it says what was not", r.verdict === "ask" && r.scopes[0].light === "green" && /Claude is busy/.test(r.irisProblem), r); }
  for (const [what, bad, says] of [["no name", { name: " " }, /name/], ["no permissions in the text", { permissions: "it posts things" }, /permission/], ["no purpose", { purpose: "alerts" }, /for/]]) {
    const n = asked.length, e = await thrown(() => make().check(Object.assign({}, form, bad), actor));
    ok(what + ": refused with a reason, and Iris is not asked", e && e.status === 400 && says.test(e.message) && asked.length === n, e && e.message); }
  { const e = await thrown(() => make({ standard: () => null }).check(form, actor)); ok("no rules yet: it says to add them first", e && e.status === 409 && /rules/.test(e.message)); }
  { await make().check(Object.assign({}, form, { permissions: "chat:write\ntoken xoxb-12-ab-CD xapp-1-A0-9f xoxe.xoxp-1-Zz" }), actor); const q = asked[asked.length - 1];
    ok("a Slack token someone pasted by accident never goes to Iris", !/xoxb-12|xapp-1|xoxp-1/.test(JSON.stringify(q)) && /removed/.test(q.pasted), q.pasted); }
  { await make().check(Object.assign({}, form, { purpose: "x".repeat(9000), permissions: "chat:write\n" + "y ".repeat(9000) }), actor); const q = asked[asked.length - 1];
    ok("very long texts are cut", q.purpose.length <= 3000 && q.pasted.length <= 6000); }

  console.log("--- a request that came from Slack itself ---");
  { const seen = [], c = createAppCheck({ standard: () => ({ text: std.text, from: "v1", savedBy: "Dana", savedAt: "2026-12-01" }), judge: async q => { seen.push(q); return { whatItIs: "x", knownFrom: "request", summary: "", breaks: [], toFix: [], otherWay: [] }; } });
    const f = { name: "Bell", purpose: "Posts a line when a build fails." }, r = await c.check(f, {}, { scopes: [{ scope: "chat:write", as: "bot" }, { scope: "identity.basic", as: "user" }] });
    ok("its list of permissions is taken as it is, nothing is lost on the way", names(r) === "identity.basic chat:write" && r.scopes[0].light === "unknown" && r.scopes[0].as === "user" && r.verdict === "ask", r.scopes);
    ok("... and Iris sees the same list", /chat:write/.test(seen[0].pasted) && /identity\.basic/.test(seen[0].pasted), seen[0].pasted);
    const u = await c.check(f, {}, { scopes: [{ scope: "chat:write", as: "bot" }], unstated: true }); ok("nobody said what it is for: never good to approve", u.verdict === "ask" && /does not say what the app is for/.test(u.unsure.join(" ")), u);
    const e = await thrown(() => c.check(f, {}, { scopes: [] })); ok("no permissions at all: not a yes", e && e.status === 400, e && e.message);
    const w = await c.check({ ...f, permissions: "chat:write", scopes: [{ scope: "commands" }], unstated: true }, {}); ok("someone who pastes an app cannot slip these in", names(w) === "chat:write" && w.verdict === "ok", w.verdict); }

  console.log("\n" + pass + " passed, " + fail + " failed");
  process.exit(fail ? 1 : 0);
})();
