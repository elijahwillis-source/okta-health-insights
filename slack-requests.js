"use strict";
/*
 * The Slack app requests that wait for an answer, in one place: reads them from Slack every two minutes, has each new one checked once (slack-apps.js does
 * the checking) and keeps the answers in DATA_DIR/slack-requests.json, so a restart pays for nothing twice.
 *
 *   createRequests({ env, dir, log, standard, check, by, workspace })   start(), look() (what the page gets), again(id, actor) (check this one now), wake() (the rules
 *                                                                changed: do not wait for the next round), close()
 *
 * IT ONLY READS. The key (SLACK_REQUESTS_TOKEN: a user token of a Slack app of its own, permission admin.apps:read, installed on the whole organization)
 * cannot approve or refuse anything, and nothing here tries to. It is not the key that posts alerts (slack.js), and it never appears in an answer or a log.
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
  return { id: clip(r.id, 60), name: clip(a.name, 120) || "An app without a name", description: all.description.slice(0, LONG.description), info: all.info.slice(0, LONG.info), cut: Object.keys(LONG).some(k => all[k].length > LONG[k]), homepage: web(a.app_homepage_url), directory: web(a.app_directory_url, true),
    madeBy: a.is_internal === true || a.developer_type === "internal" ? "us" : a.developer_type === "slack" ? "slack" : "others", by: { name: clip(u.name, 120), email: clip(u.email, 200) }, team: clip((r.team || {}).name, 120), message: all.message.slice(0, LONG.message),
    askedAt: ms > 0 && ms < 8e15 ? new Date(ms).toISOString() : null, before: before || null, scopes: (Array.isArray(r.scopes) ? r.scopes : []).map(s => ({ scope: clip(s && s.name, 100).toLowerCase(), as: /^(bot|user)$/.test(s && s.token_type) ? s.token_type : null })).filter(s => s.scope).slice(0, 200) };
}
// what the check gets to read. Who asked stays here: it changes nothing about the answer, and it would go to Anthropic
function formOf(i) {
  const said = [i.description && "What the app says about itself: " + i.description, i.info && "More from its maker: " + i.info, i.message && "What the person who asks for it wrote: " + i.message].filter(Boolean);
  return { form: { name: i.name, purpose: (said.length ? said : ["The request does not say what the app is for."]).concat(i.madeBy === "us" ? "It was made inside our own company." : i.madeBy === "slack" ? "It was made by Slack itself." : "It was made by another company.").join("\n") }, fromSlack: { scopes: i.scopes, unstated: !said.length, cut: !!i.cut } };
}

const realClock = { now: () => Date.now(), after(ms, fn) { const t = setTimeout(fn, ms); if (t.unref) t.unref(); return () => clearTimeout(t); } };
// standard(): Security's rules as saved ({ savedAt }), or null. check(form, actor, fromSlack): createAppCheck's. by: who the audit log names when nobody clicked.
// workspace(): the ID of the workspace Sightline's own alerts go to, or null (slack.js)
function createRequests({ env, dir, log, standard, check, by, workspace = async () => null, clock = realClock, fetchFn }) {
  const token = String(env.SLACK_REQUESTS_TOKEN || "").trim(), base = String(env.SLACK_API_BASE || "https://slack.com/api").replace(/\/+$/, "");
  const named = String(env.SLACK_REQUESTS_TEAMS || "").split(/[\s,]+/).filter(p => /^[TE][A-Z0-9]+$/i.test(p));
  let places = named.length ? named : [""], many = !!named.length, foundAt = 0;      // "": Slack finds it itself, when there is only one workspace. many: it wants to hear which. foundAt: when they were last looked for, 0: again next time
  let items = [], trouble = null, lastRead = null, more = false, told, wait = null, closed = false, now = null;      // now: the id that is being checked
  const wanted = new Map(); let spent = [];                  // clicked: id -> who. spent: when Sightline checked one by itself, in the last hour
  const store = createStore({ dir, file: "slack-requests.json", what: "Slack app requests", log, snapshot: () => ({ lastRead, spent, items }) });
  if (token) { const s = store.load(); items = (Array.isArray(s.items) ? s.items : []).filter(i => i && typeof i.id === "string" && i.name && Array.isArray(i.scopes) && i.by); lastRead = typeof s.lastRead === "string" ? s.lastRead : null; spent = (Array.isArray(s.spent) ? s.spent : []).filter(t => t > 0 && t <= clock.now()); }

  /* ---------------------------------------------------------------- reading */
  async function ask(method, q = {}) {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), ANSWER_MS);
    try {
      const r = await (fetchFn || fetch)(base + "/" + method + "?" + new URLSearchParams(q), { headers: { authorization: "Bearer " + token }, signal: ctl.signal });
      if (r.status === 429) return { ok: false, error: "ratelimited", retryAfter: Math.min(3600, Math.max(1, +r.headers.get("retry-after") || 60)) };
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
      list.push(...r.app_requests); cursor = String((r.response_metadata || {}).next_cursor || ""); if (!cursor) return { ok: true, list };
    }
    return { ok: true, list, more: true };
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
    for (const g of got) for (const r of g.list) { const s = slim(r); if (s) fresh.set(s.id, { ...s, check: (was.get(s.id) || {}).check || null }); }
    more = got.some(g => g.more);
    if (bad.length || more) for (const [id, i] of was) if (!fresh.has(id)) fresh.set(id, i);      // not read completely: nobody knows whether these are gone
    items = [...fresh.values()]; if (!bad.length) lastRead = new Date(clock.now()).toISOString();
    trouble = bad.length ? [...new Set(bad.map(b => inWords(b.error) + (b.place ? " (" + b.place + ")" : "")))].join(" ") : null;
    if (trouble !== told) { log("Slack app requests: " + (trouble || "reading works" + (places[0] ? " (" + places.join(", ") + ")" : "") + ".")); told = trouble; }
    store.save();
    return bad.reduce((ms, b) => Math.max(ms, b.retryAfter ? b.retryAfter * 1000 : BROKEN.test(b.error) ? 0 : REFUSED), EVERY);
  }
  async function round() { let next = EVERY; try { next = await read(); } catch (e) { log("Slack app requests: " + clip(e.message, 200)); } if (closed) return; wait = clock.after(next, round); pump(); }

  /* --------------------------------------------------------------- checking */
  // what an answer is about: the request as it was, held against the rules as they were. Anything else than that is an old answer
  const about = (i, s) => crypto.createHash("sha256").update(JSON.stringify([s && s.savedAt, i.name, i.scopes, i.description, i.info, i.message, i.madeBy, i.cut])).digest("hex").slice(0, 16);
  const byNewest = (a, b) => String(b.askedAt).localeCompare(String(a.askedAt));
  const due = (i, s) => { const c = i.check; return !c || c.about !== about(i, s) || (!!c.problem && clock.now() >= c.nextAt); };
  function nextOne(s) {
    for (const [id, who] of wanted) { wanted.delete(id); const i = items.find(x => x.id === id); if (i) return { i, who }; }
    while (spent.length && spent[0] <= clock.now() - HR) spent.shift(); if (spent.length >= PER_HOUR) return null;
    const i = items.filter(x => due(x, s)).sort(byNewest)[0]; return i ? { i, who: null } : null;
  }
  async function pump() {
    while (!now && !closed) {
      const s = standard(), n = s && nextOne(s); if (!n) return;
      now = n.i.id; const before = n.i.check, on = about(n.i, s); let answer = null, wrong = null;
      if (!n.i.scopes.length) wrong = "Slack lists no permissions for this app, so there is nothing to hold against the rules.";
      else {
        if (!n.who) { spent.push(clock.now()); store.save(); }
        const { form, fromSlack } = formOf(n.i); try { answer = await check(form, n.who || by, fromSlack); wrong = answer.irisProblem || null; } catch (e) { wrong = clip(e.message, 200) || "The check did not work."; }
      }
      const tries = (before && before.about === on && !n.who ? before.tries : 0) + 1, i = items.find(x => x.id === n.i.id);      // the list may have been read again meanwhile
      if (i) { i.check = { about: on, answer, problem: wrong, tries, at: new Date(clock.now()).toISOString(), nextAt: clock.now() + RETRY[Math.min(tries, RETRY.length) - 1] }; store.save(); }
      now = null;
    }
  }

  /* --------------------------------------------------------------- outside */
  function look() {
    const s = standard();
    return { connected: !!token, problem: trouble, lastRead, more, items: items.slice().sort(byNewest).map(i => {
      const c = i.check, state = now === i.id || wanted.has(i.id) ? "checking" : c && c.answer ? "done" : c && c.problem && c.about === about(i, s) ? "problem" : "waiting";
      return { id: i.id, name: i.name, description: i.description, homepage: i.homepage, directory: i.directory, madeBy: i.madeBy, by: i.by, team: i.team, message: i.message, askedAt: i.askedAt, before: i.before, permissions: i.scopes.length,
        state, answer: c ? c.answer : null, old: !!(c && c.answer && c.about !== about(i, s)), problem: state === "problem" ? c.problem : null, checkedAt: c && c.answer ? c.at : null };
    }) };
  }
  function again(id, actor) {
    if (!items.some(i => i.id === id)) throw problem(404, "This request is not waiting any more. It may have been answered in Slack.");
    if (!standard()) throw problem(409, "Add Security\u2019s rules first.");
    if (now !== id) { wanted.set(id, actor); pump(); } return look();
  }
  function start() {
    if (!token) return; if (!/^xox[ep]/.test(token)) log("NOTE: SLACK_REQUESTS_TOKEN should be the User OAuth Token, which starts with xoxp-. A key starting differently will not work.");
    log("Slack app requests are read from Slack every " + EVERY / MIN + " minutes"); round();
  }
  return { start, look, again, wake() { pump(); }, close() { closed = true; if (wait) wait(); store.flush(); } };
}
module.exports = { createRequests };
