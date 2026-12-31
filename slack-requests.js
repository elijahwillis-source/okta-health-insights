"use strict";
/*
 * The Slack app requests that wait for an answer, in one place: reads them from Slack every two minutes, has each new one checked once (slack-apps.js does
 * the checking) and keeps the answers in DATA_DIR/slack-requests.json, so a restart pays for nothing twice.
 *
 * A row is an APP, not a request: everybody who asks for the same app in the same workspace is one row with one check, for what the newest request asks for.
 *
 *   createRequests({ env, dir, log, standard, check, by, signIn, record, workspace })   start(), look() (what the page gets), again(id, actor) (check this app now), wake() (the rules
 *                                                                changed: do not wait for the next round), close(),
 *                                                                decide({ id, seen, answer: "approve" | "deny", why }, actor), company() (what our own Slack is called)
 *   inAuditLog(what record() was given)   the line for the audit log
 *
 * The key (SLACK_REQUESTS_TOKEN: a user token of a Slack app of its own, installed on the whole organization) may read with admin.apps:read. With admin.apps:write
 * as well, a person can approve or deny from here (decide). NOTHING IS EVER ANSWERED BY ITSELF. It is not the key that posts alerts (slack.js), and it never
 * appears in an answer or a log.
 *
 * Trouble is never "nothing is waiting": what was read before stays, with what went wrong and when it last worked. A request leaves the list only after
 * Slack was read completely and did not name it any more.
 *
 * What a check costs is bounded: one at a time, PER_HOUR in an hour, the newest first. Clicking "check again" is not counted.
 */
const crypto = require("crypto"), { createStore } = require("./store");
const MIN = 60000, HR = 60 * MIN;
const EVERY = 2 * MIN, REFUSED = 10 * MIN;               // how often Slack is read, and how often while it refuses us
const PAGE = 200, PAGES = 10;                            // the most that is read in one go
const PER_HOUR = 20, RETRY = [10 * MIN, HR, 6 * HR, 24 * HR];      // checks by itself in an hour, and when a failed one is tried again: the last one over and over
const LONG = { description: 2000, info: 2000, message: 4000 };      // what is kept of each text. Together less than the check reads (REQUEST_CHARS in slack-apps.js)
const AUTO_MS = 90 * 24 * HR;                            // an app nobody asked for in this long is only checked when somebody clicks
const READ_OF = 20, READ_CHARS = 4500, NAMED = 10;       // of the people who ask for one app: how many messages the check reads at most, how much text that may be, and how many people the page names
const ANSWER_MS = 20000;
const problem = (status, message) => Object.assign(new Error(message), { status });
const clip = (v, n) => (v == null || typeof v === "object" ? "" : String(v)).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
function web(v, ours) {                                  // a real web address, or null. ours: only Slack's own
  try { const u = new URL(String(v)); return u.protocol === "https:" && (!ours || /(^|\.)slack\.com$/.test(u.hostname)) ? u.href.slice(0, 500) : null; } catch { return null; }
}

const NO_KEY = "Slack does not accept the key. Install the Slack app again and save its new key as SLACK_REQUESTS_TOKEN.", NO_ADMIN = "The person who installed the Slack app has to be a Slack org owner or admin, and it looks as if they are not.",
  NOT_ORG = "The Slack app has to be installed on the whole organization, not on one workspace.", WHICH = "Slack wants to know which workspace to look at. Add its ID (it starts with T) as SLACK_REQUESTS_TEAMS.";
const WHY = { missing_scope: "The key is missing the permission admin.apps:read.", not_an_admin: NO_ADMIN, user_is_restricted: NO_ADMIN, not_allowed: NO_ADMIN, no_permission: NO_ADMIN, access_denied: NO_ADMIN,
  app_management_app_not_installed_on_org: NOT_ORG, team_access_not_granted: "The Slack app may not look at this workspace yet. A Slack org admin can add it there: Organization settings, Integrations, Installed apps, the three dots, Add to more workspaces.", invalid_auth: NO_KEY, not_authed: NO_KEY, token_revoked: NO_KEY, account_inactive: NO_KEY, token_expired: "The key has expired. Install the Slack app again and save its new key as SLACK_REQUESTS_TOKEN.",
  not_allowed_token_type: "That is the wrong kind of key. It has to be the User OAuth Token, which starts with xoxp-.", feature_not_enabled: "Slack says that this is not part of your plan.", no_team_or_enterprise_provided: WHICH, missing_argument: WHICH, team_not_found: "Slack does not know this workspace, or the key may not see it. Check SLACK_REQUESTS_TEAMS.", enterprise_not_found: "Slack does not know this organization. Check SLACK_REQUESTS_TEAMS.",
  ratelimited: "Slack asked Sightline to slow down.", no_list: "Slack answered without a list.", timeout: "Slack did not answer in time.", network_error: "Slack could not be reached." };
const BROKEN = /^(network_error|timeout|http_5\d\d|internal_error|fatal_error|service_unavailable|request_timeout)$/, PASSES = e => BROKEN.test(e) || e === "ratelimited", NEEDS_PLACE = /^(no_team_or_enterprise_provided|missing_argument|team_not_found)$/;      // the last one is what Slack really says to a key of a whole organization (seen in December 2026)
const inWords = error => WHY[error] || (BROKEN.test(error) ? "Slack is having problems right now." : "Slack answered: " + error + ".");

// one request as Slack tells it -> what is kept. null when it has no id
function slim(r) {
  if (!r || typeof r !== "object" || !clip(r.id, 60)) return null;
  const a = r.app || {}, u = r.user || {}, all = { description: clip(a.description, 1e5), info: clip(a.additional_info, 1e5), message: clip(r.message, 1e5) }, ms = +r.date_created > 1e12 ? +r.date_created : +r.date_created * 1000, before = r.previous_resolution && clip(r.previous_resolution.status, 30);
  return { id: clip(r.id, 60), app: clip(a.id, 40), name: clip(a.name, 120) || "An app without a name", description: all.description.slice(0, LONG.description), info: all.info.slice(0, LONG.info), cut: Object.keys(LONG).some(k => all[k].length > LONG[k]), homepage: web(a.app_homepage_url), directory: web(a.app_directory_url, true),
    madeBy: a.is_internal === true || a.developer_type === "internal" ? "us" : a.developer_type === "slack" ? "slack" : "others", by: { name: clip(u.name, 120), email: clip(u.email, 200) }, team: clip((r.team || {}).name, 120), place: clip((r.team || {}).id, 40), message: all.message.slice(0, LONG.message),
    askedAt: ms > 0 && ms < 8e15 ? new Date(ms).toISOString() : null, before: before || null, scopes: (Array.isArray(r.scopes) ? r.scopes : []).map(s => ({ scope: clip(s && s.name, 100).toLowerCase(), as: /^(bot|user)$/.test(s && s.token_type) ? s.token_type : null })).filter(s => s.scope).slice(0, 200) };
}
// The requests as rows, one per app and place: fifty people who ask for one app are one question, and it gets one answer. The newest request speaks for the
// app (what it asks for now); the same app in another workspace needs an answer of its own. -> [{ key, top (the newest), all }], the newest first
const byNewest = (a, b) => String(b.askedAt).localeCompare(String(a.askedAt));
function rowsOf(items) {
  const rows = new Map();
  for (const i of items.slice().sort(byNewest)) { const key = (i.app || i.name) + "@" + (i.place || ""), r = rows.get(key); if (r) r.all.push(i); else rows.set(key, { key, top: i, all: [i] }); }
  return [...rows.values()];
}
// what somebody saw when they answered: the app, where and every permission, and which request. That one still has to be waiting: when it is gone, somebody
// answered it meanwhile, here or in Slack, and an old window must not turn that around. One more person who asks for the same changes nothing
const markOf = r => crypto.createHash("sha256").update(r.key + " " + asksFor(r.top)).digest("hex").slice(0, 16), seenOf = r => markOf(r) + "." + r.top.id;
const stillSo = (seen, r) => { const [mark, id] = String(seen).split("."); return mark === markOf(r) && r.all.some(i => i.id === id); };
const asksFor = i => i.scopes.map(s => s.scope + ":" + (s.as || "")).sort().join(" ");
// everybody who asks, once each, with what they wrote last
function peopleOf(row) { const m = new Map(); for (const i of row.all) { const who = (i.by.email || i.by.name || i.id).toLowerCase(); if (!m.has(who)) m.set(who, { name: i.by.name, email: i.by.email, message: i.message, askedAt: i.askedAt }); } return [...m.values()]; }
// everybody's messages, each text once, the newest first: what the check reads (whole ones, as many as fit), and how many it does not
function messagesOf(row) {
  const all = [...new Map(row.all.filter(x => x.message).map(x => [x.message, x])).values()], read = []; let n = 0;
  for (const x of all) { n += x.message.length; if (read.length && (n > READ_CHARS || read.length >= READ_OF)) break; read.push(x); }
  return { read, unread: all.length - read.length };
}
// what the check gets to read. Who asked stays here: it changes nothing about the answer, and it would go to Anthropic
function formOf(row) {
  const i = row.top, { read, unread } = messagesOf(row), many = read.length + unread > 1;
  const said = [i.description && "What the app says about itself: " + i.description, i.info && "More from its maker: " + i.info, ...read.map(x => (many ? "What one of the people who ask for it wrote: " : "What the person who asks for it wrote: ") + x.message), unread && unread + " more of the messages people wrote are not shown here."].filter(Boolean);
  return { form: { name: i.name, purpose: (said.length ? said : ["The request does not say what the app is for."]).concat(i.madeBy === "us" ? "It was made inside our own company." : i.madeBy === "slack" ? "It was made by Slack itself." : "Slack lists it as made outside our Slack.").join("\n") }, fromSlack: { scopes: i.scopes, unstated: !said.length, cut: !!i.cut || read.some(x => x.cut) } };
}

/* ------------------------------------------------------------- answering */
// The only two things here that change anything in Slack. Denying is Slack's "restrict": nobody can add the app any more, those who have it keep it
const ANSWERS = { approve: "admin.apps.approve", deny: "admin.apps.restrict" }, MAY = "admin.apps:write";
const GONE = "This was already answered in Slack.", ONLY_READ = "Sightline\u2019s Slack key may only read these requests. To answer them here, it needs the permission " + MAY + ".";
const NOT_DONE = { request_already_resolved: [409, GONE], invalid_request_id: [409, GONE], missing_scope: [409, ONLY_READ], app_restricted_org_wide: [409, "This app is refused for the whole organization, so it cannot be approved for one workspace."],
  org_resolution_required: [409, "This app has to be approved for the whole organization. Do that in Slack."], seamless_app_scopes_not_approved: [409, "The app asks for more by now than this request says. Wait for a newer request, or answer it in Slack."], ratelimited: [429, "Slack asked Sightline to slow down, so nothing was done. Try again in a minute."] };
const MAYBE_DONE = "Slack did not answer clearly, so this may have worked. Look in Slack whether it did before you try again.", STOPPED = "Sightline was restarted while Slack was being asked, so this may have worked.";
// one answer, as the audit log keeps it. Everything that matters comes before the permissions, and what does not fit is counted
const DETAIL_CHARS = 1900;                               // audit.js keeps 2000 of it
function inAuditLog({ answer, ok, app, where, scopes, why, actor, iris, note }) {
  let detail = (note ? note + " " : "") + "For " + where + ". " + (iris ? "Iris said: " + iris : "Iris had not checked it") + ". Asks for " + scopes.length + (scopes.length === 1 ? " permission" : " permissions"), n = 0;
  for (; n < scopes.length && detail.length + scopes[n].length < DETAIL_CHARS; n++) detail += (n ? ", " : ": ") + scopes[n];
  return { action: answer === "approve" ? "slackapp.approve" : "slackapp.deny", ok, target: app, why, actor, detail: detail + (n < scopes.length ? " and " + (scopes.length - n) + " more" : "") };
}

const realClock = { now: () => Date.now(), after(ms, fn) { const t = setTimeout(fn, ms); if (t.unref) t.unref(); return () => clearTimeout(t); } };
// standard(): Security's rules as saved ({ savedAt }), or null. check(form, actor, fromSlack): createAppCheck's. by: who the audit log names when nobody clicked.
// record(what): one answer somebody gave, for the audit log (see inAuditLog). signIn(): is sign-in on? Without it nobody can prove who they are, so nobody can answer
// workspace(): the ID of the workspace Sightline's own alerts go to, or null (slack.js)
function createRequests({ env, dir, log, standard, check, by, record = () => {}, signIn = () => true, workspace = async () => null, clock = realClock, fetchFn }) {
  const token = String(env.SLACK_REQUESTS_TOKEN || "").trim(), base = String(env.SLACK_API_BASE || "https://slack.com/api").replace(/\/+$/, "");
  const named = String(env.SLACK_REQUESTS_TEAMS || "").split(/[\s,]+/).filter(p => /^[TE][A-Z0-9]+$/i.test(p));
  let places = named.length ? named : [""], many = !!named.length, foundAt = 0;      // "": Slack finds it itself, when there is only one workspace. many: it wants to hear which. foundAt: when they were last looked for, 0: again next time
  let items = [], trouble = null, lastRead = null, more = false, told, wait = null, closed = false, now = null;      // now: the row that is being checked
  let decided = new Map(), may = null, calm = 0;             // row -> how it was answered from here (unsure: Slack did not say whether it worked). calm: Slack wants to be left alone until then. may: what the key may do, as Slack says it with every answer (null: it does not say)
  const answering = new Set();
  let checks = new Map();                                    // row -> its last check
  const wanted = new Map(); let spent = [];                  // clicked: row -> who. spent: when Sightline checked one by itself, in the last hour
  const store = createStore({ dir, file: "slack-requests.json", what: "Slack app requests", log, snapshot: () => ({ lastRead, spent, items, checks: [...checks], decided: [...decided] }) });
  if (token) { const s = store.load(); items = (Array.isArray(s.items) ? s.items : []).filter(i => i && typeof i.id === "string" && i.name && Array.isArray(i.scopes) && i.by); checks = new Map((Array.isArray(s.checks) ? s.checks : []).filter(c => Array.isArray(c) && typeof c[0] === "string" && c[1] && c[1].about)); decided = new Map((Array.isArray(s.decided) ? s.decided : []).filter(d => Array.isArray(d) && typeof d[0] === "string" && d[1] && ANSWERS[d[1].answer])); lastRead = typeof s.lastRead === "string" ? s.lastRead : null; spent = (Array.isArray(s.spent) ? s.spent : []).filter(t => t > 0 && t <= clock.now()); }

  /* ---------------------------------------------------------------- reading */
  const mayAnswer = () => signIn() && !!may && may.includes(MAY);
  async function ask(method, q = {}, post) {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), ANSWER_MS);
    try {
      const r = await (fetchFn || fetch)(base + "/" + method + (post ? "" : "?" + new URLSearchParams(q)), { method: post ? "POST" : "GET", ...(post ? { body: new URLSearchParams(q) } : {}), headers: { authorization: "Bearer " + token }, signal: ctl.signal });
      if (r.status === 429) { const retryAfter = Math.min(3600, Math.max(1, +r.headers.get("retry-after") || 60)); calm = clock.now() + retryAfter * 1000; return { ok: false, error: "ratelimited", retryAfter }; }
      const has = r.headers.get("x-oauth-scopes"); if (typeof has === "string" && has) may = has.split(/[,\s]+/);
      const j = await r.json().catch(() => null); if (j && j.ok) return j;
      return { ok: false, error: j && /^[a-z0-9_]{1,80}$/.test(j.error) ? j.error : r.status >= 400 ? "http_" + r.status : "unknown" };
    } catch (e) { return { ok: false, error: e && e.name === "AbortError" ? "timeout" : "network_error" }; }
    finally { clearTimeout(t); }
  }
  const placeOf = p => (!p ? {} : /^E/i.test(p) ? { enterprise_id: p } : { team_id: p });
  async function readPlace(p) {
    const list = []; let cursor = "";
    for (let n = 0; n < PAGES; n++) {
      const r = await ask("admin.apps.requests.list", { limit: PAGE, ...placeOf(p), ...(cursor ? { cursor } : {}) }); if (!r.ok) return { ...r, list, place: p }; if (!Array.isArray(r.app_requests)) return { ok: false, error: "no_list", list, place: p };
      list.push(...r.app_requests); cursor = String((r.response_metadata || {}).next_cursor || ""); if (!cursor) return { ok: true, list, place: p };
    }
    return { ok: true, list, place: p, more: true };
  }
  // a key of a whole organization: Slack wants to hear which workspace. Neither question needs a permission of its own, but Slack names only workspaces the
  // app was added to, so the one our alerts go to is asked too
  // Looked for again every hour, because the app can be added to more. The organization itself is always asked too: some requests are for all of it.
  // -> null, or what went wrong when only a part of them could be found
  async function findPlaces() {
    const t = named.length ? { ok: true } : await ask("auth.teams.list", { limit: 100 }), me = await ask("auth.test"), home = named.length ? null : await workspace().catch(() => null);
    const lost = [t, me].find(r => !r.ok && PASSES(r.error)), ids = [...named, home, ...(Array.isArray(t.teams) ? t.teams.map(x => x && x.id) : []), me.ok && me.enterprise_id, me.ok && !named.length && me.team_id, ...(lost ? places : [])];
    const found = [...new Set(ids)].filter(id => /^[TE][A-Z0-9]+$/i.test(id || "")); if (found.length) places = found;
    foundAt = lost || !places.some(p => /^T/i.test(p)) ? 0 : clock.now(); return lost || null;
  }
  async function read() {
    const readAll = async () => { const all = []; for (const p of places) all.push(await readPlace(p)); return all; };
    let lost = many && clock.now() - foundAt >= HR ? await findPlaces() : null, got = await readAll();
    if (!places[0] && NEEDS_PLACE.test(got[0].error)) { if (!many) { many = true; lost = await findPlaces(); if (places[0]) got = await readAll(); } if (!places[0]) got[0].error = lost ? lost.error : "missing_argument"; }
    if (lost) got.push({ ...lost, list: [], place: "" });
    else if (many && places[0] && !places.some(p => /^T/i.test(p))) got.push({ ok: false, error: "missing_argument", list: [], place: "" });      // only the organization was found: requests for one workspace would be missed, so say it
    const bad = got.filter(g => !g.ok), was = new Map(items.map(i => [i.id, i])), fresh = new Map();
    for (const g of got) for (const r of g.list) { const s = slim(r); if (s) fresh.set(s.id, { ...s, place: s.place || g.place || "" }); }
    more = got.some(g => g.more);
    if (bad.length || more) for (const [id, i] of was) if (!fresh.has(id)) fresh.set(id, i);      // not read completely: nobody knows whether these are gone
    items = [...fresh.values()]; if (!bad.length && !more) { const there = new Set(rowsOf(items).map(r => r.key)); for (const m of [checks, decided]) for (const key of m.keys()) if (!there.has(key)) m.delete(key); }
    if (!bad.length) lastRead = new Date(clock.now()).toISOString();
    trouble = bad.length ? [...new Set(bad.map(b => inWords(b.error) + (b.place ? " (" + b.place + ")" : "")))].join(" ") : null;
    if (trouble !== told) { log("Slack app requests: " + (trouble || "reading works" + (places[0] ? " (" + places.join(", ") + ")" : "") + (may && may.includes(MAY) ? "; this key may approve and deny" : may ? "; this key may only read" : "; Slack does not say what this key may do") + ".")); told = trouble; }
    store.save();
    return bad.reduce((ms, b) => Math.max(ms, b.retryAfter ? b.retryAfter * 1000 : BROKEN.test(b.error) ? 0 : REFUSED), EVERY);
  }
  let reading = false, hurry = false;
  async function round() {
    if (reading) { hurry = true; return; }      // it is on its way, but began before what somebody just did: once more after it
    reading = true; let next = EVERY; try { next = await read(); } catch (e) { log("Slack app requests: " + clip(e.message, 200)); } reading = false; if (closed) return;
    if (hurry) { hurry = false; return round(); }
    wait = clock.after(next, round); pump();
  }
  const soon = () => { if (clock.now() < calm) return; if (wait) wait(); wait = null; return round(); };

  /* --------------------------------------------------------------- checking */
  // the rows, with what was answered from here. Slack may keep older requests for an app that was answered: those wait for nobody. Only what is newer counts again
  function rows() {
    return rowsOf(items).map(r => {
      const d = decided.get(r.key); if (!d) return r; if (d.unsure) return { ...r, decision: d }; const newer = r.all.filter(i => (i.askedAt || "") > (d.upTo || ""));
      return newer.length ? { ...r, all: newer, decision: d } : { ...r, decision: d, answered: true };
    });
  }
  // what an answer is about: the app and what it asks for, held against the rules as they were. Anything else than that is an old answer. One more person who
  // asks for the same changes nothing: what people write is read when the app is checked, and again when somebody clicks
  const about = (r, s) => crypto.createHash("sha256").update(JSON.stringify([s && s.savedAt, r.top.name, asksFor(r.top), r.top.description, r.top.info, r.top.madeBy])).digest("hex").slice(0, 16);
  const aged = r => !!r.top.askedAt && clock.now() - Date.parse(r.top.askedAt) > AUTO_MS;
  const due = (r, s) => { const c = checks.get(r.key); return !r.answered && !aged(r) && (!c || c.about !== about(r, s) || (!!c.problem && clock.now() >= c.nextAt)); };
  function nextOne(s) {
    const list = rows();
    for (const [key, who] of wanted) { wanted.delete(key); const r = list.find(x => x.key === key); if (r) return { r, who }; }
    while (spent.length && spent[0] <= clock.now() - HR) spent.shift(); if (spent.length >= PER_HOUR) return null;
    const r = list.find(x => due(x, s)); return r ? { r, who: null } : null;
  }
  async function pump() {
    while (!now && !closed) {
      const s = standard(), n = s && nextOne(s); if (!n) return;
      const key = now = n.r.key, before = checks.get(key), on = about(n.r, s); let answer = null, wrong = null;
      if (!n.r.top.scopes.length) wrong = "Slack lists no permissions for this app, so there is nothing to hold against the rules.";
      else {
        if (!n.who) { spent.push(clock.now()); store.save(); }
        const { form, fromSlack } = formOf(n.r); try { answer = await check(form, n.who || by, fromSlack); wrong = answer.irisProblem || null; } catch (e) { wrong = clip(e.message, 200) || "The check did not work."; }
      }
      const tries = (before && before.about === on && !n.who ? before.tries : 0) + 1;
      if (rowsOf(items).some(r => r.key === key)) { checks.set(key, { about: on, answer, problem: wrong, tries, at: new Date(clock.now()).toISOString(), nextAt: clock.now() + RETRY[Math.min(tries, RETRY.length) - 1] }); store.save(); }      // the list may have been read again meanwhile
      now = null;
    }
  }

  /* --------------------------------------------------------------- outside */
  function look() {
    const s = standard(), list = rows(), open = list.filter(r => !r.answered);
    return { connected: !!token, mayAnswer: mayAnswer(), problem: trouble, lastRead, more, total: items.length, waiting: open.length, items: open.concat(list.filter(r => r.answered)).map(r => {
      const i = r.top, c = checks.get(r.key), people = peopleOf(r), wrote = people.filter(p => p.message), same = !!c && c.about === about(r, s), state = r.answered ? "answered" : now === r.key || wanted.has(r.key) ? "checking" : c && c.answer ? "done" : c && c.problem && same ? "problem" : aged(r) ? "aged" : "waiting";
      return { id: r.key, request: i.id, seen: seenOf(r), decision: r.decision ? { answer: r.decision.answer, by: r.decision.by, at: r.decision.at, why: r.decision.why, unsure: !!r.decision.unsure } : null, name: i.name, description: i.description, homepage: i.homepage, directory: i.directory, madeBy: i.madeBy, team: i.team, everywhere: /^E/i.test(i.place || ""), people: people.slice(0, NAMED).map(({ message, ...p }) => p), count: people.length, wrote: wrote.slice(0, NAMED).map(p => ({ name: p.name || p.email, message: p.message })), wroteCount: wrote.length, unread: messagesOf(r).unread, askedAt: i.askedAt, before: i.before,
        permissions: i.scopes.length, asks: c && c.answer && same ? null : i.scopes, mixed: r.all.some(x => asksFor(x) !== asksFor(i)), state, answer: c ? c.answer : null, old: !!(c && c.answer && !same), auto: !aged(r), problem: state === "problem" ? c.problem : null, checkedAt: c && c.answer ? c.at : null };
    }) };
  }
  const rowOf = id => { const r = rows().find(x => x.key === id); if (!r) throw problem(404, "This request is not waiting any more. It may have been answered in Slack."); return r; };
  function again(id, actor) {
    rowOf(id); if (!standard()) throw problem(409, "Add Security\u2019s rules first.");
    if (now !== id) { wanted.set(id, actor); pump(); } return look();
  }
  // A person answers an app: the newest request, exactly as they saw it (seen). It is sent once and never again by itself: no clear answer is said as that.
  // Nothing in this file calls it, and nothing may: approving is always somebody's own click, with a name and a reason
  async function decide({ id, seen, answer, why } = {}, actor) {
    if (typeof answer !== "string" || !Object.hasOwn(ANSWERS, answer)) throw problem(400, "Say whether to approve or deny it.");
    if (!actor || !actor.verified || !signIn()) throw problem(403, "Only someone who is signed in can answer a request.");
    const reason = clip(why, 1000); if (reason.length < 10) throw problem(400, "Say why (at least a short sentence). The reason is kept in the audit log.");
    if (!mayAnswer()) throw problem(409, ONLY_READ);
    const r = rowOf(String(id || "")), i = r.top; if (r.answered) throw problem(409, "This was already answered from Sightline, by " + r.decision.by + ". To change it, use Slack.");
    if (!stillSo(seen, r)) throw problem(409, "Something changed since you opened this: the app asks for something else, or somebody answered it. Close this and look at it again first.");
    if (answer === "approve" && !i.scopes.length) throw problem(409, "Slack does not say what this app asks for, so it cannot be approved from here. Look at it in Slack.");
    if (!i.place) throw problem(409, "Slack does not say which workspace this request is for. Answer it in Slack.");
    if (answering.has(r.key)) throw problem(409, "This one is already being answered."); answering.add(r.key);
    try {
      // written down on the disk before Slack hears of it: a restart in the middle must not hide that somebody tried
      const c = checks.get(r.key), before = decided.get(r.key), note = { answer, by: actor.name, at: new Date(clock.now()).toISOString(), why: reason, upTo: i.askedAt };
      const facts = { answer, app: i.name, where: /^E/i.test(i.place) ? "the whole organization" : i.team || i.place, scopes: i.scopes.map(s => s.scope), why: reason, actor, iris: c && c.answer && !c.answer.irisProblem ? c.answer.title + (c.about === about(r, standard()) ? "" : " (before the app or the rules changed)") : null };
      decided.set(r.key, { ...note, unsure: true, sending: facts }); store.saveNow();
      const a = await ask(ANSWERS[answer], { request_id: i.id, ...placeOf(i.place) }, true), unsure = !a.ok && (BROKEN.test(a.error) || a.error === "unknown");
      const [status, words] = a.ok ? [200, ""] : unsure ? [502, MAYBE_DONE] : NOT_DONE[a.error] || [502, "Slack did not accept it. " + inWords(a.error)];
      if (a.ok) decided.set(r.key, note); else if (unsure) decided.set(r.key, { ...note, unsure: true }); else if (before) decided.set(r.key, before); else decided.delete(r.key);
      record({ ...facts, ok: !!a.ok, note: words }); store.saveNow();
      if (a.ok || unsure || a.error in NOT_DONE) await soon();
      if (!a.ok) throw problem(status, words);
      return look();
    } finally { answering.delete(r.key); }
  }
  function start() {
    if (!token) return;
    for (const d of decided.values()) if (d.sending) { record({ ...d.sending, ok: false, note: STOPPED }); delete d.sending; store.saveNow(); }
    if (!/^xox[ep]/.test(token)) log("NOTE: SLACK_REQUESTS_TOKEN should be the User OAuth Token, which starts with xoxp-. A key starting differently will not work.");
    log("Slack app requests are read from Slack every " + EVERY / MIN + " minutes"); round();
  }
  return { start, look, again, decide, company: () => (items.find(i => i.team) || {}).team || "", wake() { pump(); }, close() { closed = true; if (wait) wait(); store.flush(); } };
}
module.exports = { createRequests, inAuditLog };
