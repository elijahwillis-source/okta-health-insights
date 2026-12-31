"use strict";
/*
 * Slack: post Sightline's alerts to a channel.
 *
 * Setup is one pasted JSON file (see MANIFEST below, also served by the app and kept in integrations/slack/app-manifest.json):
 * create a Slack app "from a manifest", install it, then set two settings: SLACK_BOT_TOKEN (the Bot User OAuth Token) and
 * SLACK_CHANNEL (where alerts go by default). The manifest already asks for exactly the permissions needed, and nothing else:
 *   chat:write         post messages as Sightline
 *   chat:write.public  post to public channels without having to be invited first (private channels still need an invite)
 * Sightline only ever POSTS: it cannot read channels, messages or people. Nothing comes back from Slack to Sightline.
 *
 * Safety: everything that came from outside (people's names, app names, cities, reasons) is escaped, so a name like "<!channel>"
 * cannot ping a channel or build a link.
 *
 * This file knows Slack: how to ask it (post, once), what its answers mean, and what the messages look like. It never waits or tries again:
 * when to send, in what order, how often to try and when to sum up is the outbox's job (outbox.js).
 */
const MANIFEST = {
  _metadata: { major_version: 1, minor_version: 1 },
  display_information: { name: "Sightline", description: "Location and security alerts from Sightline, posted to the channel you choose.", background_color: "#0f172a" },
  features: { bot_user: { display_name: "Sightline", always_online: true } },
  oauth_config: { scopes: { bot: ["chat:write", "chat:write.public"] } },
  settings: { org_deploy_enabled: false, socket_mode_enabled: false, token_rotation_enabled: false }
};

const clip = (v, n) => String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const mx = (v, n = 200) => clip(v, n).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");      // Slack's own escaping: it also defuses <!channel> and links
const HINTS = {
  not_in_channel: "Invite the Sightline app to that private channel (type /invite @Sightline there).", channel_not_found: "That channel was not found. Check the name or channel ID.",
  invalid_auth: "The token is not valid. Reinstall the app and copy a fresh Bot User OAuth Token.", token_revoked: "The token was revoked. Reinstall the app and copy a fresh Bot User OAuth Token.",
  account_inactive: "The Slack app or workspace is inactive.", missing_scope: "The app is missing a permission. Recreate it from the Sightline manifest.",
  is_archived: "That channel is archived.", rate_limited: "Slack asked Sightline to slow down.", timeout: "Slack did not answer in time.", network_error: "Slack could not be reached."
};
/* What an answer means for the message, so that nobody else needs to know Slack's codes:
 *   busy    slow down for retryAfter seconds          down     Slack is unreachable or broken for a moment
 *   unsure  no answer in time: it may have arrived    refused  Slack will not take it, however often it is asked
 *   channel the same, because nobody can post in that channel (it was renamed, archived, or Sightline is not in it) */
const BROKEN = /^(network_error|http_5\d\d|internal_error|fatal_error|service_unavailable|request_timeout)$/;
const NO_CHANNEL = /^(channel_not_found|not_in_channel|is_archived|restricted_action\w*)$/;
const meaning = error => /^rate_?limited$/.test(error) ? "busy" : error === "timeout" ? "unsure" : BROKEN.test(error) ? "down" : NO_CHANNEL.test(error) ? "channel" : "refused";
const inPlainWords = error => HINTS[error] || (!error ? "" : BROKEN.test(error) ? "Slack is having problems right now." : "Slack answered: " + error + ".");
const ANSWER_MS = 30000;      // Slack nearly always answers within a second. Giving up early would post a message twice, so this is generous.

function createSlack({ env, log, fetchFn }) {
  const token = String(env.SLACK_BOT_TOKEN || "").trim(), channel = String(env.SLACK_CHANNEL || "").trim();
  const base = String(env.SLACK_API_BASE || "https://slack.com/api").replace(/\/+$/, "");
  const cap = Math.max(1, +env.SLACK_MAX_PER_MINUTE || 20), summaryMs = Math.max(1, +env.SLACK_SUMMARY_SECONDS || 60) * 1000;
  const publicUrl = String(env.SLACK_LINK_URL || env.PUBLIC_URL || "").replace(/\/+$/, ""),      // SLACK_LINK_URL so a site without sign-in can have links without PUBLIC_URL (which switches sign-in on)
     showIp = !/^(0|false|no|off)$/i.test(env.SLACK_SHOW_IP || "");
  const configured = !!(token && channel);
  const stats = { sent: 0, lastOkAt: null, lastError: null, lastErrorAt: null };
  if (token && !channel) log("NOTE: SLACK_BOT_TOKEN is set but SLACK_CHANNEL is not: Slack alerts are off until a default channel is set.");
  if (!token && channel) log("NOTE: SLACK_CHANNEL is set but SLACK_BOT_TOKEN is not: Slack alerts are off until the token is set.");
  if (token && !/^xoxb-/.test(token)) log("NOTE: SLACK_BOT_TOKEN should start with xoxb- (the Bot User OAuth Token). A token starting differently will not work.");
  if (configured) log("Slack alerts are on (default channel " + channel + ")");

  async function call(method, body) {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), ANSWER_MS);
    try {
      const r = await (fetchFn || fetch)(base + "/" + method, { method: "POST", headers: { "content-type": "application/json; charset=utf-8", authorization: "Bearer " + token }, body: JSON.stringify(body), signal: ctl.signal });
      if (r.status === 429) return { ok: false, error: "rate_limited", retryAfter: Math.min(60, Math.max(1, +r.headers.get("retry-after") || 5)) };
      const j = await r.json().catch(() => ({}));
      return j.ok ? { ok: true, ts: j.ts, channel: j.channel, team: j.team_id } : { ok: false, error: clip(j.error || ("http_" + r.status), 60) };
    } catch (e) { return { ok: false, error: e && e.name === "AbortError" ? "timeout" : "network_error" }; }
    finally { clearTimeout(t); }
  }
  // one message, one try. ok, or why not: see meaning() above
  async function post({ channel: to, text, blocks }) {
    if (!configured) return { ok: false, error: "not_configured", why: "refused" };
    const r = await call("chat.postMessage", { channel: to || channel, text, blocks, unfurl_links: false, unfurl_media: false });
    if (r.ok) { stats.sent++; stats.lastOkAt = new Date().toISOString(); return r; }
    stats.lastError = r.error; stats.lastErrorAt = new Date().toISOString(); return Object.assign(r, { why: meaning(r.error), retryAfter: r.retryAfter || 5 });
  }

  const when = iso => "<!date^" + Math.floor(Date.parse(iso) / 1000) + "^{date_short_pretty} at {time}|" + mx(iso, 40) + ">";      // each reader sees their own time zone
  function alertMessage(a) {
    const sev = { bad: "High", warn: "Medium", info: "Low" }[a.severity] || "Medium";
    const place = [a.where.city, a.where.region, a.where.country].filter(Boolean).join(", ") || "unknown location";
    const t = Math.floor(Date.parse(a.ts) / 1000);
    const what = a.kindLabel + (a.threshold > 1 ? " (" + a.matched + " in " + (a.windowMinutes >= 60 && a.windowMinutes % 60 === 0 ? a.windowMinutes / 60 + " h" : a.windowMinutes + " min") + ")" : "");
    const fields = [{ type: "mrkdwn", text: "*Person*\n" + mx(a.person || "unknown") }, { type: "mrkdwn", text: "*Where*\n" + mx(place) }, { type: "mrkdwn", text: "*What*\n" + mx(what) },
      { type: "mrkdwn", text: "*When*\n" + (isFinite(t) ? "<!date^" + t + "^{date_short_pretty} at {time_secs}|" + mx(a.ts, 40) + ">" : mx(a.ts, 40)) }];
    if (showIp && a.ip) fields.push({ type: "mrkdwn", text: "*IP address*\n" + mx(a.ip, 64) });
    if (a.app) fields.push({ type: "mrkdwn", text: "*App*\n" + mx(a.app, 80) });
    const blocks = [{ type: "header", text: { type: "plain_text", text: clip(a.ruleName, 140).replace(/[<>]/g, "") || "Location alert" } }, { type: "section", fields },
      { type: "context", elements: [{ type: "mrkdwn", text: "Severity: *" + sev + "*" + (a.reason ? "  ·  " + mx(a.reason, 120) : "") + (publicUrl ? "  ·  <" + publicUrl + "/#/alerts|Open in Sightline>" : "") }] }];
    return { text: "Sightline: " + mx(a.ruleName, 100) + " (" + mx(a.person || "unknown", 80) + " from " + mx(place, 80) + ")", blocks };      // the notification text is parsed too, so it is escaped like the rest
  }
  function genericMessage(a) {
    const sev = { bad: "High", warn: "Medium", info: "Low" }[a.severity] || "Medium",
      link = publicUrl ? publicUrl + "/#/" + clip((a.link && a.link.view) || "alerts", 20) + (a.link && a.link.app ? "/" + encodeURIComponent(clip(a.link.app, 80)) : "") : "";
    return { text: "Sightline: " + mx(a.title || a.ruleName, 100) + " (" + mx(a.body, 160) + ")", blocks: [
      { type: "header", text: { type: "plain_text", text: clip(a.title || a.ruleName, 140).replace(/[<>]/g, "") || "Alert" } },
      { type: "section", text: { type: "mrkdwn", text: mx(a.body, 600) || "(no details)" } },
      { type: "context", elements: [{ type: "mrkdwn", text: "Severity: *" + sev + "*" + (link ? "  \u00b7  <" + link + "|Open in Sightline>" : "") }] }] };
  }
  // the message for one alert. late: it was raised a while ago (Slack was away, or Sightline restarted), which the reader must know
  function message(a, late) {
    const m = a.where ? alertMessage(a) : genericMessage(a); if (!late) return m;
    return { text: "Late: " + m.text, blocks: m.blocks.concat({ type: "context", elements: [{ type: "mrkdwn", text: "*Sent late.* This alert was raised " + when(a.createdAt) + "." }] }) };
  }
  // one message about several alerts, so a flood does not make the channel unreadable. It names them, the serious ones first.
  function bundle(list, late) {
    const kinds = new Map(), rank = { bad: 0, warn: 1, info: 2 }, SHOWN = 10;
    for (const a of list) { const name = a.ruleName || a.title, k = a.severity + "|" + name; if (!kinds.has(k)) kinds.set(k, { name, severity: a.severity, n: 0 }); kinds.get(k).n++; }
    const all = [...kinds.values()].sort((x, y) => (rank[x.severity] ?? 1) - (rank[y.severity] ?? 1) || y.n - x.n), more = all.length - SHOWN, what = list.length + " more alerts";
    const lines = all.slice(0, SHOWN).map(k => "\u2022 " + mx(k.name, 100) + (k.n > 1 ? " (" + k.n + ")" : "") + (k.severity === "bad" ? " \u00b7 *High*" : "")); if (more > 0) lines.push("and " + more + " other" + (more === 1 ? "" : "s"));
    const foot = [], oldest = list.reduce((x, y) => Date.parse(y.createdAt) < Date.parse(x.createdAt) ? y : x);
    if (late) foot.push("*Sent late.* The first of these was raised " + when(oldest.createdAt) + "."); if (publicUrl) foot.push("<" + publicUrl + "/#/alerts|Open Sightline> to see them all");
    return { text: "Sightline: " + what + " (" + mx(all[0].name, 100) + (all.length > 1 ? " and others" : "") + ")", blocks: [{ type: "section", text: { type: "mrkdwn", text: "*" + what + "*, not posted one by one to keep this channel readable:\n" + lines.join("\n") } }].concat(foot.length ? [{ type: "context", elements: [{ type: "mrkdwn", text: foot.join("  \u00b7  ") }] }] : []) };
  }
  // tells the default channel that alerts for another channel did not arrive. More people may read this one, so it says where and why, never who or what.
  function notice(to, n, again, error) {
    const name = /^(#|[CGD][A-Z0-9]{8,}$)/.test(to) ? to : "#" + to, what = (n > 1 ? n + (again ? " more" : "") + " alerts" : again ? "Another alert" : "An alert") + " could not be posted in " + mx(name, 80);
    return { text: what, blocks: [{ type: "section", text: { type: "mrkdwn", text: "*" + what + ".* " + mx(inPlainWords(error), 200) + (publicUrl ? "\n<" + publicUrl + "/#/alerts|Open Sightline> to see " + (n > 1 ? "them." : "it.") : "\nOpen Sightline to see " + (n > 1 ? "them." : "it.")) } }] };
  }
  const info = () => ({ configured, channel: configured ? channel : "", tokenSet: !!token, channelSet: !!channel, maxPerMinute: cap, showIp,
    sent: stats.sent, lastOkAt: stats.lastOkAt, lastError: stats.lastError, lastErrorAt: stats.lastErrorAt,
    lastErrorHint: stats.lastError ? inPlainWords(stats.lastError) : null });
  return {
    configured, channel, limits: { perMinute: cap, summaryMs }, info, manifest: () => JSON.parse(JSON.stringify(MANIFEST)), hint: inPlainWords,
    alertMessage, message, bundle, notice, post,
    // the ID of the workspace the alerts go to (T...), or null. For slack-requests.js: the key of a whole organization has to say which workspace it means
    async workspace() { const r = token ? await call("auth.test", {}) : {}; return r.ok && /^T[A-Z0-9]+$/.test(r.team) ? r.team : null; },
    // a message so an admin can check the setup end to end. Someone is waiting for the answer, so it is not put in the outbox; only a "slow down" and a missing network are tried again, briefly.
    async sendTest(who) {
      const m = { text: "Sightline test message from " + mx(who, 80) + ". If you can read this, Slack alerts are working.", blocks: [{ type: "section", text: { type: "mrkdwn", text: "*Sightline test message*\nSent by " + mx(who, 80) + ". If you can read this, Slack alerts are working." } }] };
      let r = null;
      for (let tries = 0; tries < 3; tries++) { r = await post(m); if (r.ok || !(r.why === "busy" || r.why === "down")) break; if (tries < 2) await new Promise(ok => setTimeout(ok, r.why === "busy" ? r.retryAfter * 1000 : 1500)); }
      return r;
    }
  };
}
module.exports = { createSlack, MANIFEST };
