"use strict";
/*
 * "May this Slack app come in?" One app held against Security's own rules, in one place. Pure: no network, no settings, no Claude of its own.
 *
 *   readStandard(text)      Security's document, as copied from Google Docs, Word or Markdown -> { tiers: [{ n, name, refused, needs, scopes: [{ scope, why }] }], never: [{ name, why }], problems }
 *   scopesIn(text)          the permissions in whatever someone pasted (a list, a manifest, an install link, a message) -> { scopes: [{ scope, as }], maybe, odd }.
 *                           maybe: words that may be permissions too. odd: how many entries of a list could not be read. Neither is ever dropped without a word
 *   checkScopes(list, std)  each permission with its group and a light: green (lowest group), yellow, red (normally refused), unknown (not in the document). Strictest first
 *   decide(...)             the verdict, from those lights and what Iris said about the use
 *   createAppCheck({ standard, judge, record })   { check(form, actor) }: the whole thing. The page, Iris's chat and the requests that come from Slack (slack-requests.js) use it, so they cannot disagree
 *
 * WHO DECIDES WHAT: the light of a permission comes from Security's document and nothing else, so the same app always gets the same light. Iris only judges
 * what the app is FOR (is that something Security never allows?) and says what to change. A rule she names must exist in the document. What nobody could
 * check is "ask Security", never "good to approve". And all of it is advice: nothing here approves or refuses anything in Slack.
 *
 * The document itself is confidential. It is kept with the other shared decisions (policy.js), never in this repository, and never in the audit log.
 */
const problem = (status, message) => Object.assign(new Error(message), { status });
const oneLine = (v, n) => String(v == null ? "" : v).replace(/\s+/g, " ").trim().slice(0, n);

/* ------------------------------------------------------- Security's document */
// permissions without a colon. They are ordinary words too, so they only count where a permission is expected
const BARE = ["incoming-webhook", "tokens.basic", "commands", "identify", "admin.*", "client", "admin", "post", "read", "bot"];
const isScope = s => BARE.includes(s) || /^[a-z][a-z_]*(?:\.[a-z_]+)*:[a-z_]+(?:[.:][a-z_]+)*$/.test(s) || /^[a-z][a-z_]*(?:\.[a-z_]+)*\.\*$/.test(s);
const REFUSED = /presumptively denied|denied by default|default(?: posture)?\s*:\s*deny|normally refused/i;
const FORBIDDEN = /\b(?:prohibited|forbidden|never allowed|not allowed|not permitted)\b/i;

// one line of the document: its table cells, and whether it is a heading. Handles tabs, Markdown tables and Markdown's backslashes
function lineOf(raw) {
  const plain = s => s.replace(/\\([\\`*_{}[\]()#+\-.!|~<>])/g, "$1").replace(/\*\*|__/g, "").replace(/\u00a0/g, " ").trim();
  let cells = /^\s*\|/.test(raw) ? raw.trim().replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map(plain) : raw.split("\t").map(plain);
  while (cells.length > 1 && !cells[cells.length - 1]) cells.pop();
  if (cells.every(c => !c || /^:?-+:?$/.test(c))) return null;
  if (cells.length > 1 && cells.slice(1).every(c => /^\d+$/.test(c))) cells = [cells[0]];                 // a line of the table of contents, with its page number
  const marked = /^#+\s/.test(cells[0]), text = cells[0].replace(/^#+\s+/, "").replace(/^[•●○▪·*-]\s+/, "");
  const single = cells.length === 1, short = single && text.length <= 90 && !/[.;,]$/.test(text);
  return { cells: [text, ...cells.slice(1)], text, single, short, heading: marked || (short && /^\d+(?:\.\d+)*\.?\s+\p{Lu}/u.test(text)) };
}

function readStandard(input) {
  const tiers = new Map(), lists = [], problems = [];
  let tier = null, part = "", rows = false, banned = null, wait = null;      // wait: a name whose explanation is on the next line
  for (const raw of String(input == null ? "" : input).split(/\r?\n/)) {
    const l = lineOf(raw); if (!l) continue;
    const t = (l.heading || l.short) && /^(?:\d+(?:\.\d+)*\.?\s+)?(Tier\s+(\d+)\s*[–—:-]\s*\S.*)$/i.exec(l.text);
    if (t) { const n = +t[2]; if (!tiers.has(n)) tiers.set(n, { n, name: t[1], refused: false, needs: [], scopes: [] }); tier = tiers.get(n); part = "intro"; banned = null; wait = null; continue; }
    if ((l.heading || l.short) && FORBIDDEN.test(l.text)) { lists.push(banned = { sure: false, items: [] }); tier = null; rows = false; wait = null; continue; }
    if (l.heading) { tier = null; banned = null; wait = null; continue; }

    if (tier) {
      const first = l.text.toLowerCase();
      if (isScope(first)) { const s = { scope: first, why: l.cells.slice(1).join(" ").trim() }; if (!tier.scopes.some(x => x.scope === first)) tier.scopes.push(s); part = "scopes"; wait = s.why ? null : s; continue; }
      if (wait && l.single) { wait.why = l.text; wait = null; continue; }
      if (REFUSED.test(l.text)) tier.refused = true;
      if (l.short && /\brequirements:?$/i.test(l.text)) { part = "needs"; continue; }
      if (l.short && /\bscopes?:?$/i.test(l.text)) { part = "scopes"; continue; }
      if (part === "needs" && l.single && !tier.needs.includes(l.text)) tier.needs.push(l.text);
    } else if (banned) {
      const items = banned.items;
      if (/^(?:pattern|use case|name|example)s?$/i.test(l.text)) { banned.sure = true; rows = !l.single; continue; }
      if (!l.single) { banned.sure = rows = true; items.push({ name: l.text, why: l.cells.slice(1).join(" ").trim() }); continue; }
      if (rows) { banned = null; continue; }                                                                 // the table is over
      if (!items.length && /^(?:rationale|reason|why|description)\b/i.test(l.text)) continue;
      if (wait) { wait.why = l.text; wait = null; } else if (l.short) items.push(wait = { name: l.text, why: "" }); else if (items.length) items[items.length - 1].why += " " + l.text;
    }
  }
  // the same heading also stands in a table of contents, with other lines under it: a real table is believed first
  const never = (lists.some(x => x.sure) ? lists.filter(x => x.sure) : lists).flatMap(x => x.items);
  const list = [...tiers.values()].sort((a, b) => a.n - b.n);
  if (!list.some(x => x.scopes.length)) return { tiers: [], never, problems: ["I could not find the groups of permissions. I look for headings like \u201cTier 1 \u2013 Standard\u201d, each with a list of permissions such as chat:write under it. Copy the whole document, headings and tables included."] };
  for (const x of list) if (!x.scopes.length) problems.push("\u201c" + x.name + "\u201d has no permissions under it.");
  const seen = new Map(); for (const x of list) for (const s of x.scopes) { if (seen.has(s.scope)) problems.push(s.scope + " is in two groups. The stricter one counts."); seen.set(s.scope, x.n); }
  const top = list[list.length - 1].n, gone = Array.from({ length: top }, (_, i) => i + 1).filter(n => !list.some(x => x.n === n));
  if (gone.length) problems.push("Tier " + gone.join(" and Tier ") + (gone.length > 1 ? " are" : " is") + " missing" + (gone[0] === 1 ? ", so nothing will be marked green" : "") + ". Copy the whole document.");
  if (!list.some(x => x.refused)) problems.push("No group says that it is normally refused, so no permission will be marked red.");
  if (!never.length) problems.push("I found no list of uses that are never allowed. Iris still reads the whole document, but she cannot say \u201cwon\u2019t pass\u201d with certainty.");
  return { tiers: list, never, problems };
}

/* ------------------------------------------------------ what an app asks for */
const ANYWHERE = /(?<![\w.:/@-])[a-z][a-z_]*(?:\.[a-z_]+)*:[a-z_]+(?:[.:][a-z_]+)*(?![\w@/-])/g;
const ENTRY = /^[a-z0-9_.:*-]{1,100}$/;                                                      // what an entry of a real list may look like, also a permission nobody here has heard of
const MAYBE = /(?<![\w.:/@-])(?:incoming-webhook|tokens\.basic|identify|admin\.\*|admin|client)(?![\w.:@/-])/g;      // permissions that are ordinary words too, inside a sentence
const EXPLAINED = new RegExp("^(" + BARE.map(b => b.replace(/[.*]/g, "\\$&")).join("|") + ")\\s*(?:[-\u2013\u2014(]|:\\s)");

function scopesIn(input) {
  const found = new Map(), add = (scope, as) => { const s = found.get(scope); if (!s) found.set(scope, { scope, as: as || null }); else if (as === "user") s.as = "user"; };
  const maybe = new Set(); let odd = 0;
  const entry = (x, as) => { const s = typeof x === "string" ? x.trim().toLowerCase() : ""; if (ENTRY.test(s) && noSecrets(s) === s) add(s, as); else odd++; };
  const done = () => ({ scopes: [...found.values()], maybe: [...maybe].filter(x => !found.has(x)), odd });
  let text = String(input == null ? "" : input);

  if (/^\s*\{/.test(text)) {      // a manifest says exactly what it asks for
    let m = null; try { m = JSON.parse(text); } catch { /* cut off, or not JSON: read it as text */ }
    const o = m && (m.oauth_config || (m.manifest && m.manifest.oauth_config)), s = o && o.scopes;
    if (s) { for (const [key, as] of [["bot", "bot"], ["bot_optional", "bot"], ["user", "user"], ["user_optional", "user"]]) for (const x of Array.isArray(s[key]) ? s[key] : []) entry(x, as); return done(); }
  }
  for (const [, key, list] of text.matchAll(/[?&](user_scope|scope)=([^&\s"'<>]+)/g)) {      // an install link
    let v = list; try { v = decodeURIComponent(list.replace(/\+/g, " ")); } catch { /* odd characters: take it as it is */ }
    for (const x of v.split(/[\s,]+/)) if (x) entry(x, key === "user_scope" ? "user" : "bot");
  }
  text = text.replace(/https?:\/\/\S+/g, " ").toLowerCase().replace(/"[a-z_]+"\s*:/g, "\n");      // links are done; the keys of a manifest are not permissions
  let as = null;
  for (let line of text.split(/\r?\n/)) {
    const key = /^\s*(\w+)\s*:\s*$/.exec(line);
    if (key) { as = /^bot(_optional)?$/.test(key[1]) ? "bot" : /^user(_optional)?$/.test(key[1]) ? "user" : null; continue; }
    // "commands", "bot" and "client" are ordinary words. They count when the whole line is a list of permissions, not inside a sentence
    const label = /^\s*([^:,;]{1,60}):\s+/.exec(line); if (label && !isScope(label[1])) line = line.slice(label[0].length);      // "Bot scopes: chat:write, admin"
    const items = line.split(/[,;"'`|\t[\]{}]+|\s+and\s+/).map(x => x.trim().replace(/^[-*\u2022\u00b7\u2013]+\s+/, "").replace(/[.]+$/, "")).filter(Boolean);
    const got = items.map(x => { const w = x.split(/\s+/); if (w.every(isScope)) return w; const e = EXPLAINED.exec(x); if (e) return [e[1]].concat(x.match(ANYWHERE) || []); const f = x.match(ANYWHERE); return f && x.startsWith(f[0]) ? f : null; });
    const list = got.every(Boolean), here = list ? got.flat() : line.match(ANYWHERE) || []; for (const s of here) add(s, as);
    if (!list && here.length) for (const w of line.match(MAYBE) || []) maybe.add(w);
  }
  return done();
}

/* --------------------------------------------------------- held against each other */
function tierOf(scope, std) {
  const fits = p => p === scope || (p.endsWith(".*") && (scope === p.slice(0, -2) || scope.startsWith(p.slice(0, -1)) || scope.startsWith(p.slice(0, -2) + ":")));
  for (const s of [scope, scope.replace(/:(?:bot|user)$/, "")]) {      // old apps say chat:write:bot
    if (s !== scope && !s.includes(":")) break;
    let best = null; for (const t of std.tiers) for (const x of t.scopes) if (x.scope === s || (s === scope && fits(x.scope))) best = { tier: t, why: x.why };
    if (best) return best;
  }
  return null;
}
const ORDER = { red: 0, unknown: 1, yellow: 2, green: 3 };
function checkScopes(list, std) {
  const lowest = Math.min(...std.tiers.map(t => t.n));
  return list.map(({ scope, as }) => {
    const m = tierOf(scope, std); if (!m) return { scope, as: as || null, tier: null, group: null, light: "unknown", why: "" };
    return { scope, as: as || null, tier: m.tier.n, group: m.tier.name, light: m.tier.refused ? "red" : m.tier.n === lowest && lowest <= 1 ? "green" : "yellow", why: m.why };
  }).sort((a, b) => ORDER[a.light] - ORDER[b.light] || (b.tier || 0) - (a.tier || 0));
}

const VERDICTS = {
  ok:     { light: "green",  title: "Good to approve", say: "Everything it asks for is in the lightest group, and nothing about its use is against the rules." },
  review: { light: "yellow", title: "Ready for Security to review", say: "It asks for more than the lightest group, so Security has to say yes. What they need to know seems to be there." },
  change: { light: "yellow", title: "Needs changes first", say: "It can probably pass once the points below are fixed." },
  ask:    { light: "yellow", title: "Ask Security", say: "Not everything could be checked against the rules, so this one needs a person." },
  other:  { light: "red",    title: "Not like this: find another way", say: "It asks for something Security normally refuses." },
  no:     { light: "red",    title: "Won\u2019t pass", say: "Its use is on Security\u2019s list of things that are never allowed." }
};
const plain = s => String(s).toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
// maybe, odd: what scopesIn was not sure of. unstated: the request says nothing about its use. cut: it was too long to read whole
function decide({ scopes, never, review, unstated, cut, maybe = [], odd = 0 }) {
  const breaks = [], unsure = [];
  for (const b of review ? review.breaks : []) {
    const said = plain(b.rule), rule = said.length > 5 && never.find(x => plain(x.name) === said || plain(x.name).includes(said) || said.includes(plain(x.name)));
    if (rule) { if (!breaks.some(x => x.rule === rule.name)) breaks.push({ rule: rule.name, why: b.why }); }
    else unsure.push("Iris thinks its use may be against a rule (\u201c" + oneLine(b.rule, 120) + "\u201d), but that is not on the list of what is never allowed. " + b.why);
  }
  const lost = scopes.filter(s => s.light === "unknown").map(s => s.scope);
  if (lost.length) unsure.push("Security\u2019s document does not mention " + lost.join(", ") + ".");
  if (maybe.length) unsure.push("It may also ask for " + maybe.join(", ") + ": I could not tell whether that is a permission or just a word.");
  if (odd) unsure.push((odd === 1 ? "One entry" : odd + " entries") + " in its list of permissions could not be read.");
  if (cut) unsure.push("The request is longer than Iris gets to read, so its end was not checked.");
  if (unstated) unsure.push("The request does not say what the app is for."); else if (review && review.knownFrom === "unknown" && !review.toFix.length) unsure.push("Iris does not know this app, and the request does not say enough about what it does.");
  if (!review) unsure.push("What the app is for could not be checked, only its permissions.");
  const has = light => scopes.some(s => s.light === light), fix = review && review.toFix.length;
  const verdict = breaks.length ? "no" : has("red") ? "other" : unsure.length ? "ask" : fix ? "change" : has("yellow") ? "review" : "ok";
  return { verdict, ...VERDICTS[verdict], breaks, unsure };
}

/* ---------------------------------------------------------------- one check */
// a token or a secret somebody pasted by accident stays here
const noSecrets = s => s.replace(/\bxox[a-z](?:\.xox[a-z])?-[\w-]+|\bxapp-[\w-]+|\b[0-9a-f]{32,}\b/gi, "[removed]");
const FORM_CHARS = 3000, REQUEST_CHARS = 9000;      // how much Iris reads about the use: from a form, and from a request in Slack (slack-requests.js keeps less than that)
// company(): what our own Slack is called, or "". Without it Iris takes our own product for a stranger's
function createAppCheck({ standard, judge, record = () => {}, company = () => "" }) {
  // fromSlack: { scopes: [{ scope, as }], unstated, cut } when the request came from Slack itself (slack-requests.js), so its list is exact. Never taken from a form.
  async function check(form, actor, fromSlack) {
    form = form || {};
    const saved = standard(); if (!saved) throw problem(409, "Add Security\u2019s rules first: Integrations, then Slack app requests.");
    const app = noSecrets(oneLine(form.name, 120)), all = noSecrets(String(form.purpose == null ? "" : form.purpose).trim()), purpose = all.slice(0, fromSlack ? REQUEST_CHARS : FORM_CHARS), pasted = fromSlack ? fromSlack.scopes.map(s => s.scope + (s.as ? " (" + s.as + ")" : "")).join(", ") : String(form.permissions == null ? "" : form.permissions);
    if (!app) throw problem(400, "Which app is it? Fill in its name.");
    if (purpose.length < 10) throw problem(400, "Say what the app is for, in a sentence. Without that nobody can tell whether it is allowed.");
    const read = fromSlack ? { scopes: fromSlack.scopes } : scopesIn(pasted), wants = read.scopes; if (!wants.length) throw problem(400, "I found no Slack permissions in that text. They look like chat:write or channels:history. Paste the list, the app\u2019s manifest, or its install link.");
    const std = readStandard(saved.text), scopes = checkScopes(wants, std);
    let review = null, irisProblem = null;
    try { review = await judge({ app, purpose, pasted: noSecrets(pasted).slice(0, 6000), scopes, never: std.never, standard: saved.text, company: company() }); }
    catch (err) { irisProblem = String(err.message || err).slice(0, 200); }
    const d = decide({ scopes, never: std.never, review, unstated: !!(fromSlack && fromSlack.unstated), cut: all.length > purpose.length || !!(fromSlack && fromSlack.cut), maybe: read.maybe, odd: read.odd }), top = scopes.filter(s => s.tier !== null).reduce((a, s) => (a === null || s.tier > a ? s.tier : a), null), group = std.tiers.find(t => t.n === top);
    record({ app, verdict: d.verdict, title: d.title, scopes: scopes.map(s => s.scope), actor });
    return { app, ...d, scopes, group: group ? group.name : null, needs: group ? group.needs : [], whatItIs: review ? review.whatItIs : "", knownFrom: review ? review.knownFrom : null, summary: review ? review.summary : "",
      toFix: review ? review.toFix : [], otherWay: review ? review.otherWay : [], irisProblem, rules: { from: saved.from, savedBy: saved.savedBy, savedAt: saved.savedAt } };
  }
  return { check };
}
module.exports = { readStandard, scopesIn, checkScopes, decide, createAppCheck, VERDICTS };
