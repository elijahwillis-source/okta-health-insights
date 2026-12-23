"use strict";
/*
 * Talking to osctrl: signing in, and every request to it (zero dependencies). What the answers mean is not its business (mac-health.js, mac-checks.js).
 *
 *   const session = createSession({ apiUrl, user, password, timeoutMs });
 *   await session.get(path)   await session.post(path, body)   -> the JSON, or an Error with a sentence a person can read and osctrl's `status`
 *   session.status()          -> { lastOk, lastError, loginFailures }
 *
 * What osctrl 0.7.0 does, read from its source and seen on the live server:
 *   - POST /api/v1/login gives a token, which goes on every later request as "Authorization: Bearer <token>".
 *   - ONE live token per user. Anyone who signs in as the same service account ends ours at once. So calls that find out at the same moment share one new sign-in:
 *     if each made its own, they would throw each other out in turn.
 *   - without a good token the answer is a 401 if the caller says that it reads JSON, and a redirect to a web page (200!) if it does not.
 *   - a 403 is something else: the account may not do that. The token is still good, so nothing about the sign-in changes.
 *   - a wrong password is a 403 on the sign-in itself, and ten sign-ins a minute is the most it takes. So after a refusal we wait a minute.
 */
const HOLD_MS = 60000, TOKEN_MS = 23 * 3600 * 1000;     // osctrl is asked for a token of 24 hours

function createSession(cfg, { now = Date.now } = {}) {
  let token = "", until = 0, signingIn = null, hold = null;       // hold: { until, why }, no sign-in is tried before then
  const st = { lastOk: null, lastError: "", loginFailures: 0 };
  const trouble = (message, status) => { st.lastError = message; return Object.assign(new Error(message), { status }); };

  // one request, read to the end, or an error when there is no answer
  async function send(path, opts, headers) {
    let r, text, json = null;
    try {
      r = await fetch(cfg.apiUrl + path, { ...opts, headers: { accept: "application/json", "content-type": "application/json", ...headers }, signal: AbortSignal.timeout(cfg.timeoutMs) });
      text = await r.text();
    } catch (e) {
      if (e.name === "TimeoutError") throw trouble("osctrl did not answer within " + Math.round(cfg.timeoutMs / 1000) + " seconds.");
      throw trouble("osctrl cannot be reached (" + ((e.cause && (e.cause.code || e.cause.message)) || e.message) + ").");
    }
    try { json = text ? JSON.parse(text) : {}; } catch { /* not JSON: a web page */ }
    return { ok: r.ok, status: r.status, json, said: String((json && (json.error || json.message)) || text).slice(0, 200), wait: +r.headers.get("retry-after") || 0, forbidden: /\/forbidden$/.test(r.url.split(/[?#]/)[0]) };
  }

  function signIn() {
    if (signingIn) return signingIn;
    if (hold && now() < hold.until) return Promise.reject(trouble(hold.why, 401));
    hold = null; signingIn = (async () => {
      const r = await send("/api/v1/login", { method: "POST", body: JSON.stringify({ username: cfg.user, password: cfg.password, exp_hours: 24 }) });
      if (r.ok && r.json && r.json.token) { token = r.json.token; until = now() + TOKEN_MS; st.loginFailures = 0; return token; }
      st.loginFailures++;
      if (r.status === 429) hold = { until: now() + (r.wait * 1000 || HOLD_MS), why: "osctrl refuses new sign-ins for a moment: there were too many in a short time." };
      else if (r.status === 401 || r.status === 403) hold = { until: now() + HOLD_MS, why: "osctrl refused the sign-in: wrong user name or password. Check OSCTRL_API_USER and OSCTRL_API_PASSWORD." };
      throw trouble(hold ? hold.why : "osctrl sign-in failed (" + r.status + "): " + r.said, r.status);
    })();
    const done = () => { signingIn = null; }; signingIn.then(done, done);
    return signingIn;
  }

  async function request(path, opts, again) {
    const mine = token && now() < until ? token : await signIn(), r = await send(path, opts, { authorization: "Bearer " + mine });
    if (r.status === 401 || (r.ok && (!r.json || r.forbidden))) {       // thrown out
      if (token === mine) token = "";                                   // unless somebody already got a new one: signing in again would end that one
      if (!again) return request(path, opts, true);
      throw trouble("osctrl ended Sightline's sign-in twice in a row. Probably something else signs in with the same account: osctrl allows one at a time.", 401);
    }
    if (r.status === 403) throw trouble("osctrl says that Sightline's account is not allowed to do this (" + (opts.method || "GET") + " " + path.split("?")[0] + ").", 403);
    if (!r.ok) throw trouble("osctrl " + r.status + " for " + path.split("?")[0] + ": " + r.said, r.status);
    st.lastOk = now(); st.lastError = ""; return r.json;
  }

  return { get: path => request(path, {}), post: (path, body) => request(path, { method: "POST", body: JSON.stringify(body) }), status: () => ({ ...st }) };
}
module.exports = { createSession };
