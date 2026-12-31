// A fake Slack Web API, enough for Sightline's alerts. node test/mock-slack.js   (port MOCK_SLACK_PORT, default 4071; the app uses SLACK_API_BASE=http://localhost:4071/api)
//   POST /api/chat.postMessage   records the message (needs the header "Authorization: Bearer xoxb-test-token")
//   GET  /_posts                 { posts: [what was accepted], attempts: n }
//   GET  /_mode?m=ok|error|down|ratelimit   down: every post answers 503; error: every post answers channel_not_found; ratelimit: the next post answers 429 (Retry-After: 1) once
//   GET  /api/admin.apps.requests.list   what waits for an answer (needs "Bearer xoxp-test-token"); POST /_requests [..] sets it
//                                like the real one does with the key of a whole organization: without a team_id or enterprise_id it answers "team_not_found"
//   /api/auth.test               the organization (E1) for the xoxp key, the workspace (T1) for the xoxb key; /api/auth.teams.list names none
//   POST /api/admin.apps.approve, admin.apps.restrict   only for "Bearer xoxp-write-token" (every answer names the key's permissions in "x-oauth-scopes", like the real one). As documented:
//                                exactly one of team_id and enterprise_id, exactly one of request_id and app_id. The request leaves the list; GET /_answers names them
//   GET  /_asked                 every method that was asked for, other than posting
//   GET  /_reset                 forget everything
const http = require("http"), PORT = +process.env.MOCK_SLACK_PORT || 4071;
let requests = [], answers = [], asked = [], mode = "ok", posts = [], attempts = 0, limited = false;
http.createServer((req, res) => {
  const u = new URL(req.url, `http://localhost:${PORT}`), json = (o, s = 200, h = {}) => { res.writeHead(s, { "content-type": "application/json", ...h }); res.end(JSON.stringify(o)); };
  if (u.pathname === "/_posts") return json({ posts, attempts });
  if (u.pathname === "/_mode") { mode = u.searchParams.get("m") || "ok"; limited = false; return json({ mode }); }
  if (u.pathname === "/_asked") return json({ asked });
  if (u.pathname === "/_answers") return json({ answers });
  if (u.pathname === "/_requests" && req.method === "POST") { let b = ""; req.on("data", c => b += c); req.on("end", () => { requests = JSON.parse(b); json({ ok: true }); }); return; }
  if (u.pathname.startsWith("/api/") && u.pathname !== "/api/chat.postMessage") {
    const m = u.pathname.slice(5), key = req.headers.authorization, q = u.searchParams; asked.push(m);
    if (m === "auth.test" && key === "Bearer xoxb-test-token") return json({ ok: true, team_id: "T1" });
    const may = { "Bearer xoxp-test-token": "identify,admin.apps:read", "Bearer xoxp-write-token": "identify,admin.apps:read,admin.apps:write" }[key]; if (!may) return json({ ok: false, error: "invalid_auth" });
    res.setHeader("x-oauth-scopes", may);
    if (/^admin\.apps\.(approve|restrict)$/.test(m)) {
      let b = ""; req.on("data", c => b += c); req.on("end", () => {
        const f = Object.fromEntries(new URLSearchParams(b)), no = error => json({ ok: false, error });
        if (req.method !== "POST") return no("invalid_arguments"); if (!/admin\.apps:write/.test(may)) return no("missing_scope");
        if (!f.team_id === !f.enterprise_id) return no("missing_argument"); if (!f.request_id && !f.app_id) return no("request_id_or_app_id_is_required"); if (f.request_id && f.app_id) return no("too_many_ids_provided");
        const r = requests.find(x => (f.request_id ? x.id === f.request_id : x.app.id === f.app_id)); if (!r) return no("request_already_resolved");
        requests = requests.filter(x => x !== r); answers.push({ method: m, ...f }); json({ ok: true });
      }); return;
    }
    if (m === "auth.test") return json({ ok: true, enterprise_id: "E1", team_id: "E1", is_enterprise_install: true });
    if (m === "auth.teams.list") return json({ ok: true, teams: [] });
    if (m !== "admin.apps.requests.list") return json({ ok: false, error: "unknown_method" });
    return json(q.get("team_id") === "T1" ? { ok: true, app_requests: requests, response_metadata: { next_cursor: "" } } : q.get("enterprise_id") === "E1" ? { ok: true, app_requests: [] } : { ok: false, error: "team_not_found" });
  }
  if (u.pathname === "/_reset") { posts = []; attempts = 0; limited = false; mode = "ok"; return json({}); }
  if (u.pathname === "/api/chat.postMessage" && req.method === "POST") {
    let b = ""; req.on("data", c => b += c); req.on("end", () => {
      attempts++; let j = {}; try { j = JSON.parse(b); } catch { return json({ ok: false, error: "invalid_json" }); }
      if (req.headers.authorization !== "Bearer xoxb-test-token") return json({ ok: false, error: "invalid_auth" });
      if (mode === "down") return json({}, 503);
      if (mode === "error") return json({ ok: false, error: "channel_not_found" });
      if (mode === "ratelimit" && !limited) { limited = true; return json({ ok: false, error: "ratelimited" }, 429, { "retry-after": "1" }); }
      posts.push({ channel: j.channel, text: j.text, blocks: j.blocks, at: Date.now(), raw: b }); json({ ok: true, ts: String(Date.now() / 1000), channel: j.channel });
    }); return;
  }
  res.writeHead(404); res.end("{}");
}).listen(PORT, () => console.log(`Mock Slack on http://localhost:${PORT}`));
