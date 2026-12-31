# Sightline

IT health at a glance. A live dashboard that reads your identity and app activity (Okta, and optionally Google Workspace) and shows what is failing, who is affected and what to do about it, with an expert AI assistant built in. (Previously named Okta Health Insights.)

Brand files (logo, favicon, PNGs for slides) are in `public/brand/`.

- **Silent app tiles**: apps with no events for longer than a threshold you choose
- **Error hot spots**: apps and error reasons with the most failures
- **Assignment / provisioning errors**: grouped by user
- **User lookup**: search by email, username or name and the server asks Okta's System Log for that person directly (live, up to 90 days), so it works right after a deploy and does not depend on what has been loaded. Shows every error tied to them (failed sign-ins, assignment and provisioning errors, AD failures), their top reasons and a CSV export. Logins with the same name before the @ (an Okta email and an AD login) are treated as one person. The assistant can do the same lookup
- **App activity**: instead of a wall of tiles, apps are grouped into expandable sections by state (Silent, Quiet, Active, and Waiting while history loads). Each header says in plain words what the state means and how many apps are in it; the page opens with only the apps that need attention showing, ten at a time, and any section slides open to list the rest. There is a search box, Expand all and Collapse all, and sortable columns. Motion is skipped for people who prefer reduced motion
- **App shell**: a left menu (Overview, Errors, Apps, People, Alerts, Data & settings, plus the assistant), a slim top bar with search, the time window and a notification bell, and a page for each area. Every page has its own address (`#/errors`, `#/apps`, ...), so the browser's Back button and bookmarks work. The menu collapses to an icon rail (and does so automatically on small screens); the assistant opens as a slide-out panel from anywhere; theme can follow your device or be set to light or dark. Keyboard: `/` jumps to search, `Esc` closes panels
- **Error filters (two separate sets)**: the **dashboard filters** (the filter bar on Overview and People) choose which errors the Overview numbers, charts and People table show; the **Errors page** has its **own** filters that only change that page, so exploring errors never changes the dashboard and the other way round. Each set can filter by type (sign-in and password, provisioning and assignment, token and OAuth, access denied, other), failed or denied, one or more apps, "reason contains" and "hide errors containing"; the Errors page can also filter by person (on the dashboard that job belongs to the People page's "Find a person"). They are remembered separately in your browser. Neither changes which apps are silent, and neither changes "Copy data for slides". The Errors page lists every matching error with Explain and Hide buttons per row, a chart, a breakdown by type, and CSV export
- **Filters are always visible when on**: a button in the top bar shows when the page you are on has an active filter ("Dashboard filters on · Clear" on Overview and People, "Errors page filters on · Clear" on Errors; hover it to see what is filtered), numbers that depend on the dashboard filters are shown in a neutral colour with "filtered" beside them, and an empty card says whether the filters are the reason. A filter you set yourself is remembered; a drill-down (clicking a top reason opens the Errors page filtered to it, as does opening an alert) is not remembered across reloads and never changes the dashboard filters
- **Alerts and notifications**: rules that watch for errors and tell you in the app (see "How alerts work" below)
- **Explained errors**: in "Users with assignment / provisioning errors", clicking a row slides open that person's errors. The most common one is explained straight away (what it means, likely causes, how to fix, how to confirm); the others have a "What does this mean?" button, and "Ask the assistant" sends the specific error to the chat. Explanations are cached for 24 hours, so the same error is only explained once
- **App lookup**: search an app (or click an app tile or bar) to see every failure and deny it has produced, live from Okta for up to 90 days: how many, which reasons, how many people each affects, errors per day and the latest events. The assistant can do the same lookup
- **Drill-down + CSV export** on anything you click
- **Assistant**: ask it to troubleshoot; it can search the live events itself

One small Node service (no npm dependencies) polls Okta, holds a rolling window of events in memory, serves the dashboard, and proxies the assistant to the Anthropic API so no key ever reaches the browser.

```
Okta System Log + Apps API  ──poll──▶  server.js  ◀──fetch──  Browser (public/index.html)
                                          │
                                          └── /api/chat ──▶ Anthropic API (key stays server-side)
```

## Quick start (local, no Okta needed)

```bash
node test/mock-okta.js &                       # fake Okta org on :4010
OKTA_ORG_URL=http://localhost:4010 OKTA_API_TOKEN=test node server.js
# open http://localhost:8080
```

Run the automated smoke test with `npm test`.

## Configuration

Everything is configured with **environment variables**. Nothing secret lives in the repo; see `.env.example` for the full list.

| Variable | Required | Purpose |
|---|---|---|
| `OKTA_ORG_URL` | yes | e.g. `https://yourco.okta.com` |
| `OKTA_API_TOKEN` | one of | SSWS API token (simplest) |
| `OKTA_CLIENT_ID`, `OKTA_PRIVATE_KEY`, `OKTA_KEY_ID` | one of | OAuth 2.0 service app (private_key_jwt) instead of a token |
| `ANTHROPIC_API_KEY` | for assistant | Without it the dashboard works but the assistant is disabled |
| `ANTHROPIC_MODEL` | no | Defaults to `claude-sonnet-5-5` |
| `DASHBOARD_PASSWORD` (+ `DASHBOARD_USER`) | no | Adds HTTP Basic auth. Skip if SSO already fronts the app |
| `POLL_INTERVAL_SECONDS` | no | Default 60 (minimum 15) |
| `LOOKBACK_DAYS` | no | Default 7 |
| `MAX_EVENTS` | no | In-memory cap, default 100000 |
| `OKTA_LOG_FILTER` | no | Narrow the feed on very large orgs |
| `OKTA_MAX_RPM` | no | The most requests a minute Sightline may send to Okta (default 30, minimum 6). See "Okta rate limits" below |
| `OKTA_PAGE_SIZE` | no | Events per request when loading the System Log (default and maximum 1000) |
| `DATA_DIR` | no | Where shared policy (known-error rules, Google app decisions, the audit log) is kept. Default `/app/data` in the container. **Mount a persistent volume here** |
| `USER_HEADER` | no | The header your sign-in proxy sets to the signed-in person's email, for example `X-Forwarded-Email`. Only set it behind a proxy that sets and protects that header. It makes "who changed this" verified and makes `POLICY_ADMINS` enforceable |
| `POLICY_ADMINS` | no | Comma-separated emails allowed to change policy. Everyone else can look. Only enforced together with `USER_HEADER` |
| `POLICY_REQUIRE_EXPIRY` | no | `true` makes every exception need an expiry date |
| `GOOGLE_SA_KEY` | for Google OAuth | The Google service account key: the JSON file's contents, or the same text base64-encoded. See "Google Workspace OAuth" below |
| `GOOGLE_ADMIN_EMAIL` | for Google OAuth | The dedicated admin the service account acts as (needs only the Reports privilege) |
| `GOOGLE_LOOKBACK_DAYS` | no | History to load first (default 30, at most 180; Google keeps 6 months) |
| `GOOGLE_POLL_SECONDS` | no | How often to check (default 300) |
| `LOOKUP_MAX_PAGES` | no | Per-user search: pages of 1000 Okta events fetched per search term (default 10) |
| `LOOKUP_MAX_EVENTS` | no | Per-user search: most events returned to the page (default 5000) |
| `HEAD_HOURS` | no | Newest window loaded first (default 6). The dashboard is current as soon as this is done |
| `BACKFILL_CHUNK_HOURS` | no | Older history is then loaded newest chunk first, in chunks of this size (default 12) |
| `OSCTRL_API_URL`, `OSCTRL_API_USER`, `OSCTRL_API_PASSWORD` | for Device health | A dedicated read-only osctrl service account. See "Device health (osctrl)" below |
| `OSCTRL_ENV` | no | The osctrl environment name (default `corp`) |
| `PORT` | no | Default 8080 |

### Okta permissions: use least privilege

The service only reads. Do **not** use a Super Admin token.

- **API token**: create a service account user, assign a custom admin role with read-only access to **System Log** (`okta.logs.read`) and **Applications** (`okta.apps.read`), then create the token as that user.
- **OAuth service app** (preferred for production): grant the `okta.logs.read` and `okta.apps.read` scopes and assign the same read-only custom role to the app. If your org enforces DPoP for service apps, this simple client-credentials flow won't work as written; use an API token or extend `authHeader()` in `server.js`.

## Deploying

The repo is a plain Node 20+ service with a `Dockerfile`. In your deploy tool:

1. Point it at this repo; build with the Dockerfile (or run `node server.js` on Node 20+).
2. Set the environment variables above in the tool's secrets/env store.
3. Expose port `8080` (or set `PORT`). Health check: `GET /healthz` (always open, returns `{"ok":true}`).
4. **Run exactly one replica.** Event history lives in memory per instance and each instance polls Okta separately; more replicas means duplicate Okta API calls and inconsistent views.
5. Restrict access: put it behind your SSO/VPN, or set `DASHBOARD_PASSWORD`. The dashboard shows user emails and failure reasons from your System Log.

## How the data behaves

- On start it loads the newest `HEAD_HOURS` of the System Log first, so the dashboard is current within minutes. It then loads the rest of `LOOKBACK_DAYS` in the background, newest chunk first, and keeps polling for new events.
- While older history is still loading, `/api/status` reports `catchingUp: true` and a `catchUp` block (`pct`, `loadedBack`). The dashboard shows apps it has not seen yet as grey "waiting for history" tiles instead of red "silent" ones, and reloads itself once history completes.
- History is **in memory**: a restart re-fetches from Okta. Okta keeps ~90 days of logs, so nothing is lost.
- Very large orgs (many sign-ins per day) can exceed `MAX_EVENTS`. Use `OKTA_LOG_FILTER` to focus on what matters (apps, provisioning, failures) or raise the cap if you have the memory.
- "Silent" apps are judged from events seen in the loaded window. An app that was already quiet before the window starts looks "never seen". The app list from the Okta Apps API makes such apps show up as "No events".

## Troubleshooting: an app shows "No events" but Okta shows activity

Open `/api/diagnostics` on the deployed service and check:

- `poll.catchingUp: true` means older history is still loading. `poll.catchUp.pct` and `loadedBack` show progress. Recent activity is already included; apps not seen yet show as "waiting".
- `poll.lastError` shows why polling is failing (bad token, missing scope, rate limit).
- `events.held` at `events.cap` means older events are being dropped. The per-app last-seen data is unaffected, but raise `MAX_EVENTS` if you want full drill-downs.
- `inventory.withoutEventsSample` lists apps with no events, and `sameNameSeenUnderOtherId` flags a name that appears in events under a different app id (a duplicate or recreated app).
- `eventAppsNotInInventory` lists apps seen in events that the Apps API did not return as ACTIVE.

## Finding a person, and looking up an app

- **People page: two modes, one box.** With the "Find a person" box empty you are *browsing*: the list of people with assignment or provisioning errors (rows expand to explain each error) and its filter bar. The list is **newest first by default**; click any column heading (User, Errors, Apps, Most common reason, Last) to sort by it, click again to reverse, and the arrow shows the active sort. Your choice is remembered in the browser. It shows 15 people at a time with a "Show more" button, and the sort is applied before the cut-off, so the newest errors are never the ones left out. As soon as you type, you are *searching*, and only the search is shown: a panel suggests matching people from the loaded data (with their error counts, and a marker for those who also have assignment errors) and always offers "Search Okta for …". A complete email address is looked up automatically after a short pause; anything else needs a click, Enter or **Look up**, so partial words never trigger an Okta search. The person's results show everything about them, and each line under "What is going wrong" has a "What does this mean?" button. Results from an earlier lookup dim once the text no longer matches them. **Clear**, or emptying the box, goes back to browsing. The top search bar opens the same box. There is no separate Person filter on the Overview or People filter bars; the Errors page keeps its own.
- **Apps page: the app lookup is first**, above the App activity sections.
- **Filters on both lookups.** Once you look up an app or a person, a filter bar appears with the error type (with counts for that app or person), failed or denied, "reason contains", "hide errors containing", and a person (app lookup) or an app (person lookup). They only change that lookup's results, are never saved, and reset when you look up something else. They do not touch the dashboard or Errors page filters.
- Long errors (for example one that lists dozens of member ids) are shown on one line with the ids removed and repeats collapsed, with the original in the tooltip, everywhere.

## Security signals: password spray and account compromise, across everyone

The Overview page has a **Security signals** card: a live, read-only sweep of Okta's System Log for two specific patterns, across the whole organization, not one named person. **Run a live security sweep** scans the last 7, 30 or 90 days of failed and denied sign-ins and looks for:
- **Possible password spray** — one IP address failing sign-in against several different accounts.
- **Possible account compromise** — an account with a run of sign-in failures immediately followed by a SUCCESS from a different IP, city or country (the strongest single signal that a credential was guessed or phished, then used). A success Okta logged without any address or location is skipped: it is not flagged, and it does not hide a later one. This only checks the 15 most-failed accounts (half of them the most-failed of the last three days), not every account that ever had one failure, to keep each sweep fast and bounded.

Both also happen every day without any attack, so each find is held against what is normal and, when it fits, listed under **Probably harmless** with the reason instead:
- **Whose address is it?** Where many of your own people were already signing in before the failures began, it is most likely an office, a VPN or a server. For the others the card says whether anyone got in, and the detail names who did.
- **Been there before?** Someone who mistypes on a phone and then signs in from home, as every day, is not a hacked account. The scan looks up to 30 days back for an earlier sign-in from the same address or city.

Nothing is left out because of this, and what could not be checked is never called harmless. One wrong password that Okta logs twice (Active Directory and the sign-in) counts once, and usernames that do not exist in Okta are counted apart: nobody can break into those.

Results show while the scan works, with how far it is. When there were too many failures to read them all, or an account could not be checked completely, the card says so and how far back it got, instead of saying that nothing was found; choose fewer days to see everything. **Scan again** really asks Okta again; the last results stay until the new ones are in.

Click a result to see the detail (sample accounts for a spray IP; each failure-then-success pattern for a flagged account, with a link to open that person on the People page) in the same detail drawer used everywhere else. It is a pattern match, not proof — a success from a new place can just as easily be someone travelling or using a VPN, and it never implies the dashboard can block an IP or lock an account; it can only read. **It does not run on page load**, on purpose: it is a genuinely expensive, multi-call live lookup (its own tighter rate limit; a finished scan is kept for five minutes), and it shares Okta's rate budget with the live polling loop — see "Okta rate limits" below. Iris can run the same sweep from chat (`find_suspicious_activity`) for broad questions like "any suspicious activity"; for one named person, she uses `lookup_user_events` instead, which flags the same failure-then-new-place-success pattern for just that person (`suspiciousPatterns` in its answer).

## Single sign-on with Okta, roles and the audit log

Sightline can sign people in with Okta (OpenID Connect, authorization code flow with PKCE). Set the variables below and everyone is asked to sign in; leave them out and nothing changes (the password if you set one, otherwise open).

**Roles** come from Okta groups, so Okta stays the one place that decides who has what:

| Role | Can do |
| --- | --- |
| **user** | Look at everything (dashboards, errors, apps, people, Google apps, lookups) and use the assistant. Cannot change anything shared. |
| **admin** | Also manage known errors, Google app decisions and the shared alert rules, and read the audit log. |
| **owner** | Also see how access is set up (the Access tab), see who is signed in, and end other people's sessions. |

**In Okta** (Admin Console):
1. Applications, Create App Integration, **OIDC - OpenID Connect**, **Web Application**.
2. Sign-in redirect URI `https://YOUR-ADDRESS/callback`; sign-out redirect URI `https://YOUR-ADDRESS/logged-out`; grant type Authorization Code.
3. Create three groups (for example `sightline-owners`, `sightline-admins`, `sightline-users`), put people in them, and **assign the groups to the app**. Okta then only lets assigned people in at all.
4. Put the groups in the ID token: on the app's Sign On tab (OpenID Connect ID Token) set *Groups claim type* to Filter, claim name `groups`, and a filter such as "Starts with" `sightline-`. If you use a custom authorization server (`/oauth2/default`) add a `groups` claim there instead (Security, API, Authorization Servers, Claims).
5. Copy the Client ID and Client Secret.

**In Coolify** set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` (mark it secret), `PUBLIC_URL`, `SESSION_SECRET` (32+ random characters), and `OIDC_OWNER_GROUPS` / `OIDC_ADMIN_GROUPS` / `OIDC_USER_GROUPS`, then redeploy. `OWNER_EMAILS` names owners directly if you want to get in before the groups exist. The Okta API token that Sightline uses to *read* the System Log is separate and unchanged. Sessions are stored in `DATA_DIR`, so a redeploy does not sign anyone out; keep the persistent volume.

**If sign-in is half set up, Sightline fails closed**: every page is refused with a message naming the missing setting (never a value), and `/healthz` still answers so Coolify stays happy.

**There is no back door.** There is deliberately no emergency password and no special page: everyone, owners included, signs in through Okta, so every sign-in is a named person in the audit log. If sign-in itself breaks, the fix is in the hosting platform: correct the `OIDC_*` settings and redeploy (a half-set-up sign-in tells you exactly which setting is missing). Keep two or more people in the owners group so one absence never matters. `DASHBOARD_PASSWORD` is ignored while sign-in is on. **`REQUIRE_SSO=true`** goes one step further: Sightline then refuses to serve anything unless sign-in is fully configured, so a mistake can never leave it open to the world.

**What is checked on every sign-in:** the ID token's signature against the provider's published keys, its issuer, audience, expiry and nonce, a one-time `state` tied to the browser that started the sign-in, and PKCE. Session cookies are HttpOnly, SameSite=Lax and (on https) Secure; every sign-in gets a fresh session id; requests that come from another site are refused.

**The audit log** (Policy page, Audit log tab, for admins and owners; exportable as CSV) records sign-ins, failed sign-ins and why, people refused for lacking a group, sign-outs, expired and ended sessions, refused requests (who tried what, and which role it needed), and every change to known errors, Google app decisions and alert rules, with the before and after. It is stored in `DATA_DIR/audit-log.jsonl` (the policy store keeps its own older `audit.jsonl` beside it) and also printed to the container log as `AUDIT {json}` lines for a log shipper (set `AUDIT_STDOUT=false` to stop that).

**Alert rules** are per browser until an admin clicks **Publish them for everyone** on the Alerts page. From then on there is one shared set, only admins can change it, and every change is audited. (Notifications themselves, what has fired and been read, stay per person.)

## Iris, the assistant, side by side with the app

The assistant is **Iris**, a friendly guide with her own face and voice (the eye character in the logo): the menu item and the top-bar button say **Ask Iris**. She answers in plain words, answer first, and while she works her face and a changing line show it ("Let me take a look…", "Checking the logs…") instead of one canned message. Her voice is set in the `SYSTEM` instructions in `server.js`; the error explainer keeps its own neutral instructions. She is an AI and says so if asked. When she looks up a person, an app or the loaded events she gets exact counts over everything that was found (per IP address, reason, app and day) next to the newest events, so she can answer "how many, from where, since when" without guessing; if Okta had more than one search may read, she says how far back she got.

**Explain means this error, for this person.** The **Explain** button on an error row (and **Ask Iris** on a person's error on the People page) asks Iris about that one event: the person, the time, the app, the event type, the exact reason, and what else happened for that person in the 15 minutes around it, with one line saying how common it is. The chat shows a short line ("Explain this error for someone@example.com (ServiceNow, 1:05 PM)"). The server puts Iris in focus mode for these questions: she answers in a short fixed shape (what happened, likely cause, what to do), gets no dashboard-wide summary, and can only look up that one person, so she cannot go through every incident of the same error. Any follow-up you type gets all her tools back, so "how widespread is this?" works as usual.

Open her and she docks on the right as a second pane: the app moves over to the left and reflows to fit (the chart redraws, the cards re-wrap), so you can read the data and talk to her at the same time. Her width is fixed, so there is nothing to pick: a third of the window, never under 340 px or over 640 px, and never so wide that the app has less than 420 px. On a window narrower than 1,400 px the menu shrinks to icons while she is open and comes back when you close her (a menu you collapsed yourself stays collapsed). Below 900 px there is no room to split, so she floats over the app instead. Escape or the X closes her.

## Policy: known errors and approved Google apps

The **Policy** page holds the decisions your organisation has made. They are shared (everyone sees the same rules), every change needs a reason, and every change goes in an audit log.

**Known errors.** Open an error (Errors page, or a person's errors on the People page) and choose **Mark as known**. You see what the rule would hide before you save, give a reason (required), an optional ticket, and an expiry (default 90 days). From then on the matching errors are left out of the counts, the charts and the alerts. They are never deleted or hidden silently: the Overview, the Errors page, a person's page and an app's page always say how many are hidden, and one click shows them again, marked "Known". Guardrails: a rule must say which errors it is about (a message, an app, an event type, a person or an error type, never just "failures"); a rule that would hide 40% or more of all errors needs an explicit confirmation; expired rules stop applying by themselves; rules can be switched off without deleting them. **Iris knows about them too:** when she looks something up she still sees every error, is told which are known, by which rule and why, and says so.

**Google apps.** On the Google OAuth page, open an app and choose **Approve** or **Mark as not allowed**. An approval covers exactly the access the app had when it was reviewed. If the app later asks for more, it shows **New access**, counts as needing review again, and the alert "An approved Google app asked for new access" fires. Approved apps do not raise the new-app, high-risk or many-people alerts. A not-allowed app raises "A not-allowed Google app was authorized" whenever someone authorizes it. (Sightline only reads, so "not allowed" is a record and an alarm; block the app in the Google Admin console, Security, API controls.) Approvals can expire (default 1 year), and the page counts apps that still **need review**.

**Who did it.** Sign-in to the dashboard is a shared password, so it cannot say who someone is. If you run the dashboard behind a sign-in proxy that sets a header with the person's email, set `USER_HEADER` and names are verified (shown with a tick), and `POLICY_ADMINS` can limit who may change things. Otherwise the person types their name before changing anything; it is recorded, and the audit log marks it **unverified**. The audit log can be exported to CSV.

**Keeping it across deploys.** Policy is stored in `DATA_DIR` (`/app/data`). In Coolify: open the app, **Persistent Storage**, add a volume with the destination `/app/data`, and redeploy. If the folder cannot be written the Policy page says so in a warning ("These changes will be lost when the server restarts") and still works until the next restart. Run **one replica** only: the policy is stored by the one server.

## Okta rate limits ("This API token has made too many requests")

Okta limits how fast an API token may call each endpoint. By default a token gets **50% of an endpoint's limit** (for the System Log, usually 60 requests a minute). Go over it and Okta rejects the request and writes "This API token has made too many requests" to the System Log, naming the token.

**What Sightline does so it does not cause that:**
- It keeps to `OKTA_MAX_RPM` requests a minute (default 30), in this order: watching for new events comes first and always has room, then what somebody looks up, then the history load. Clicking around can never make an alert late; a lookup may have to wait a moment instead, and the page says so.
- It reads Okta's `x-rate-limit-*` headers on every reply and waits for the window to reset when the allowance is nearly used.
- If Okta ever does answer "too many requests", it halves its real pace, says so in the server log, and speeds up again slowly.
- Data & settings shows the requests per minute, what Okta reports as left, and a warning if anything was rejected recently. The "Loading history…" banner mentions the pace; a full week of history for a busy org is over a thousand requests, so it takes a while, and that is expected.

**If you see the warning in the System Log, check these:**
1. **Which tool is that token for?** The System Log entry names the token. If the name is another tool's (for example a runbook automation), Sightline and that tool are sharing one token and one allowance. Create a separate token for Sightline (Okta: Security > API > Tokens), owned by an admin with the read-only administrator role, and put it in `OKTA_API_TOKEN`.
2. **Is it Sightline?** Search the server log for `too many requests`. If it is there, Sightline is the one being limited; lower `OKTA_MAX_RPM`, or raise the token's share (Security > API > Tokens > the token > Token rate limits) if your policy allows.
3. Okta does not email anyone about these events, so the System Log (or this page) is the only place they show up.

## How the user search works

Searching a person calls `GET /api/user-events`, which runs Okta's System Log keyword search (`q`) for the typed text, plus the part before the `@` so the Okta email and the AD login both match. What Sightline already has loaded shows at once; Okta's answer is added when it comes, and new errors join by themselves. The line under the name says which days the numbers are for and when Okta was asked. Answers are kept for 60 seconds ("Refresh from Okta" always asks again) and there is a limit of 30 searches a minute. If Okta cannot be reached, the page says so, shows what it has and offers "Try again"; without a backend (an uploaded file) it searches the events already loaded. Okta's keyword search matches whole words, so a fragment like `pank` may only be found in loaded events; a full email, username or first or last name works best.

## How the app lookup works

Searching an app resolves its Okta app id from the app list (or from the events), then `GET /api/app-events` asks Okta one question for that app's failures and denies: `target.id` (sign-ins and provisioning) or `actor.id` (OAuth clients) is the app, and `outcome.result` is FAILURE or DENY, newest first. If Okta rejects that filter the server fetches the app's events and keeps the errors itself, and the card says so. Results are cached for 60 seconds and share the 30-searches-a-minute limit with the user search. Without the backend (an uploaded file, sample data) the card lists the errors in the events already loaded.

## How alerts work

Rules live on the Alerts page. There are three kinds:

- **Too many errors**: at least N matching errors within 15 minutes, 1 hour, 6 hours or 24 hours, counted all together, per app, or per person. The rule has its own filter (types, apps, "reason contains", "hide errors containing"), so "10 provisioning failures for one app in an hour" is one rule.
- **A new kind of error**: an error text that appears in the chosen window but was not seen in the earlier history. Ids inside the text are ignored, so the same error for a different person is not "new".
- **An app goes silent**: an app moves into the Silent state. The first check only remembers what is already silent, so you are not told about every dormant app on day one.

There are no starter alerts: **New alert** asks what you want to be told about (too many errors, a new kind of error, an app going silent, Google app activity, or sign-ins from certain places), and you can edit, switch off or delete each one. On the Errors page, "Create an alert from this" turns the current filter into a rule.

**Where alerts are checked.** Once an admin has **published** the alerts for everyone (the Alerts page offers it, and so does the Slack page), the **server** checks them around the clock, about every 30 seconds and after every poll of Okta, so they fire with nobody looking at the page, once for everyone. The checks are the same code the page uses (`public/alerts-core.js`, loaded by the page and required by the server), so the two can never disagree. The server remembers what already fired (`DATA_DIR/alerts-state.json`), so a restart does not repeat an alert, and keeps the alerts themselves in one list with the location alerts (`DATA_DIR/outbox.json`, 500 of each kind). Known-error rules hide errors from the count on the server just as on the page. Two checks stay quiet while old history is still loading (a new kind of error, a silent app), and "silent" is judged with `SILENT_AFTER_DAYS` (7 by default); the "App silent after" choice on the Apps page only changes your own screen.

A firing becomes a notification in the bell (with an unread count, also shown on the Alerts menu item), a pop-up for new ones, and an entry in the Alerts feed with View (opens the matching errors), Explain (asks Iris) and Dismiss. A cooldown per alert stops the same alert repeating. The page does not check shared alerts itself, so nobody sees one twice; it fetches what the server raised (`GET /api/alerts/feed`). Which alerts are also posted to Slack, and to which channel, is chosen under Integrations, Slack, Alert routing (the setting is saved on the alert, with a reason, and audited).

**Limits to know about.** Alerts that have **not** been published (or when single sign-in is off, so nothing can be shared) exist only in one person's browser and are checked only while their page is open; they cannot go to Slack, and the Slack page says so. Sample data and uploaded files never raise alerts. The first time alerts are published, ones for problems that already exist can fire at once, like any alert the first time it runs; Slack sums up a burst in one message.

## Location alerts and Slack

**Location alerts** tell you when sign-ins, failed sign-ins, wrong passwords or MFA failures come from places you consider risky, or from anywhere outside the places you expect. Make them on the Alerts page with **New alert**, then **Sign-ins from certain places** (admins and owners change them; everyone sees them).

A rule says what to watch for (successful sign-ins, failed sign-ins, invalid passwords, MFA failures), where (**from these places** for a watch list, or **from anywhere except these places** for your expected countries), how many (any one, or N within 5 minutes to 24 hours, per person or in total), how serious, and how long to wait before repeating the same alert. Which of them go to Slack is chosen under Integrations (below). Places are one per line: a country, or add a state or city after a slash (`United States / Texas`). Short names work (`RU`, `USA`, `Russian Federation`). **Try it on recent data** shows how many alerts a rule would have raised before you save it, and which of your places have never appeared. Every change needs a reason and is kept in the audit log.

- **They are worked out on the server**, as each new Okta event arrives, so they fire with nobody looking at the page, once, for everyone. They also appear in the bell. (The older alert rules, below, are still worked out in each person's browser.)
- **Only new events count.** An event must be less than `GEO_MAX_AGE_MINUTES` (30) old, and each is looked at once (remembered in `DATA_DIR/geo-alerts.json`), so a restart or redeploy never replays old history as news.
- **Events with no known location are ignored** (an internal address has no country), so they can neither match a watch list nor count as "outside". Only Okta sign-in events are looked at (a session starting, and MFA checks), not single sign-on to apps.
- **How quickly:** a new event is looked at on the next poll (`POLL_INTERVAL_SECONDS`, 60 by default), including while old history is still loading after a restart.

**Integrations.** The **Integrations** page (in the menu) lists what Sightline connects to, in cards grouped by purpose, with Overview, All and Connected tabs, a search box, and a status on each card: Notifications (Slack; Microsoft Teams, Email and Webhook are shown as coming soon), Data sources (Okta, Google Workspace, Device health/osctrl) and AI (Iris, powered by Anthropic). A card opens its page with the details of the connection and how it is set up (by name, never showing a secret).

**Slack app requests** (on the Integrations page, admins only) helps to answer "may this app come into our Slack?". An admin pastes Security's document about Slack apps once; Sightline finds the groups of permissions and the list of uses that are never allowed. After that, paste what an app asks for (a list like `chat:write`, its manifest or its install link) and what it is for, and you get one of six answers: good to approve, ready for Security to review, needs changes first, ask Security, find another way, or won't pass, with the reasons, what to change and a smaller way to do the same. Each permission is judged by the document alone; Iris judges what the app is for. It is advice: nothing is approved or refused in Slack. You can also ask Iris in the chat. Every check is in the audit log.

The requests that wait in Slack can also come in by themselves (Slack Enterprise plans). Create a second Slack app with one **user** permission, `admin.apps:read`, have a Slack org owner or admin install it on the whole organization, and save its User OAuth Token as `SLACK_REQUESTS_TOKEN`. Sightline then reads the list every two minutes and shows one row for each app, however many people asked for it. Iris looks at each app once (at most twenty in an hour) and again only when the app or the rules change; an app nobody asked for in three months waits until somebody clicks. For each check, what the app says about itself, the permissions and the newest messages go to the Anthropic API, but not who asked. The answers are kept in `DATA_DIR/slack-requests.json`.

With that key you approve or deny in Slack. To do it in Sightline, give the same Slack app the user permission `admin.apps:write` too, install it again and save the new token. Then a signed-in admin gets **Approve** and **Deny** on each app. Sightline shows what will happen, asks for a reason, sends it to Slack once and writes it in the audit log. Nothing is ever approved or denied by itself. Two things to know: Slack passes no reason on, so tell the person who asked yourself; and **never subscribe this Slack app to the `app_requested` event**, because Slack then switches off its own approval screen. Slack's documentation is not clear on whether the permission alone could do that too, so ask Slack's support before you add it.

The document is stored in `DATA_DIR/policy.json`, is never shown again, and is sent to the Anthropic API with each check.

**Slack** is optional, set up with one pasted file, and only about where alerts go. On the Integrations page, the Slack card opens a page with the connection (default channel, test message, last problem) and **Alert routing**: for each alert that is checked on the server (location alerts), a switch for "send to Slack" and a channel box (empty means the default channel). Saving routing needs a reason and is audited like any other change to an alert. Alerts that are checked in the browser (the error and Google alerts) cannot go to Slack yet, and the page says so. **Set up Slack** opens a step-by-step guide (admins and owners) that shows what to click, with a simplified picture of each Slack screen, the real manifest ready to copy, a ready-made message for whoever runs Sightline, and a last step that notices by itself when Slack is connected and can send a test message. In short:

1. Open https://api.slack.com/apps, choose **Create New App**, then the option that mentions a **manifest**, pick the workspace, choose the **JSON** tab, and paste `integrations/slack/app-manifest.json` (the guide has a **Copy the manifest** button, and `GET /api/slack/manifest` downloads it). It already asks for exactly the permissions needed: `chat:write` and `chat:write.public` (post to public channels without an invite). Sightline can only post: it cannot read channels or messages, and Slack never calls back.
2. **Create**, then **Install to Workspace** and **Allow**, then copy the **Bot User OAuth Token** (`xoxb-...`) from OAuth & Permissions. Treat it like a password.
3. Set `SLACK_BOT_TOKEN` and `SLACK_CHANNEL` (for example `#it-alerts`) where Sightline runs, and redeploy. A private channel needs `/invite @Sightline` in it first.
4. Click **Send a test message**, then choose which alerts go to it under **Alert routing**.

Messages show who, where, what, when, the IP address (`SLACK_SHOW_IP=false` hides it), and a link back. Names, cities and reasons come from outside, so they are escaped: a name like `<!channel>` cannot ping anyone.

What happens to a message once an alert is raised:

- **Serious ones first.** At most `SLACK_MAX_PER_MINUTE` (20) are posted one by one. High alerts have a limit of their own, just as large, and go before the others. A burst beyond that goes into one message in the same channel, which names the alerts, the serious ones first.
- **It keeps trying.** When Slack is away or broken, a message waits and is tried again for up to six hours, also after a restart or redeploy. A message that is more than ten minutes late says so. If Slack does not confirm a message within 30 seconds, it is sent again a little later: now and then that means the same alert twice, which is better than never.
- **A channel that does not work** (renamed, archived, or private without an invite) does not take its alerts down silently: the default channel gets a short notice, at most once an hour, that says where and why, but not who or what.
- **You can see it.** On the Alerts page each alert that goes to Slack says whether it was posted, is waiting, or was not posted and why. The Slack page counts what is waiting. The alert itself is always raised in the app, whatever Slack does.

The token is only ever read from the environment: no page or API answer contains it.

## Google Workspace OAuth (which apps people connected to their Google accounts)

The **Google OAuth** page shows every app that people have connected to their Google accounts, what access each one asked for (as plain-English scopes coloured by risk), who connected it, when it first appeared, and who revoked or was blocked. It adds three alert rules (a new app is authorized, high-risk access is granted, many people authorize the same app), and a person's lookup also lists the Google apps they connected. It is read-only and cannot change anything in Google.

**Newest first, and how fresh it is.** The grants, requests, revokes and blocks of the last few hours are read and shown first (each kind is saved the moment it arrives), then the API usage hour by hour from the newest hour backwards, then older history day by day, so the page has data within seconds even when the last few hours hold tens of thousands of API calls. Every time range is end-exclusive, so an event sitting exactly on the boundary between two reads is counted once. When Sightline starts it reads the last few hours of the log first, so the page is current within seconds, and then fills in older history behind it, newest day first. While that is going on the line at the top of the Google OAuth page says **"older history still loading (back to …)"**, and the numbers (people per app, first seen) are partial until it clears. The same line shows **"Newest event N ago"**. That can never be fresher than Google allows: Google reports these events a couple of hours after they happen, so a gap of a few hours is normal and a gap of days is not.

**Noise is summarised, not stored.** A busy integration can log the same grant or API call hundreds of times a minute. Identical grants, requests, revokes and blocks by the same person for the same app in the same minute become one line with a count (shown as ×150), and "Used the API" calls are summed per person, app and hour. Each kind has its own cap, so noise cannot push real grants out of memory, and no event is lost: the counts add up to what Google reported. A time slice too big to read in one go is split in half and read again, never cut off. The page keeps in step with the server by a sequence number, not by time, because older history arrives after newer events.

**Why API usage is only read for a few days.** Google logs every API call an app makes ("Used the API") as its own event, and a busy organisation produces millions of them a month (one org here had over 16 million in 30 days). Grants, requests, revokes and blocks are what the page is about and are read for the whole lookback; the API-usage calls are read only for the last `GOOGLE_ACTIVITY_DAYS` days (default 3), which is plenty for "last activity" and the "in use" marker, and cuts the first load from hours to minutes. Nothing is remembered per event: each time range is read and its summary replaced, so re-reading is always safe, and memory depends on the number of summaries, not the number of events. Set `GOOGLE_ACTIVITY_DAYS=0` to skip API usage altogether, or up to the lookback to read it all (slow on a big org).

Settings (all optional): `GOOGLE_POLL_SECONDS` (default 300), `GOOGLE_ACTIVITY_DAYS` (default 3), `GOOGLE_LOOKBACK_DAYS` (30, at most 180), `GOOGLE_RECHECK_HOURS` (6), `GOOGLE_CATCHUP_DELAY_MS` (pause between slices of older history, 1500), `GOOGLE_REQUEST_DELAY_MS` (pause between pages, 250), `GOOGLE_MAX_PAGES_PER_SLICE` (200), `GOOGLE_MAX_EVENTS` (200000 grants and requests) and `GOOGLE_MAX_ACTIVITY` (50000 hourly API-usage summaries).

**What the data is.** The Admin SDK Reports API "token" audit log. It records *consent*: authorize, request, revoke and deny events, each with the app name, client ID and scopes (and some API activity). It is not a record of every later sign-in with an app. Google reports these events a couple of hours late and keeps them for 6 months, so consents older than that cannot be seen. The page does not show whether Google considers an app trusted or verified; that lives in the Admin console.

**Why a service account with domain-wide delegation.** It is Google's standard server-to-server pattern for reading Workspace data: no person's password or refresh token is stored, it runs unattended, and its reach can be limited tightly:

1. One scope only, `https://www.googleapis.com/auth/admin.reports.audit.readonly` (read-only audit logs).
2. It acts as a dedicated admin whose role has only the **Reports** privilege, not a super admin.
3. The service account has no Google Cloud project roles.

**Setup (about 30 to 60 minutes, needs a super admin):**

1. Google Cloud console: pick or create a project, and enable the **Admin SDK API** (APIs & Services > Library).
2. IAM & Admin > Service accounts: create one (for example `sightline-readonly`) and give it no roles. Under Keys, add a JSON key. Note its numeric **Client ID** (on the account's details page).
3. Admin console > Account > Admin roles: create a role with only the **Reports** privilege and assign it to a dedicated admin user (for example `audit-reader@yourdomain`).
4. Admin console > Security > Access and data control > API controls > **Manage domain-wide delegation**: add the Client ID with exactly the one scope above.
5. Add two environment variables in your hosting dashboard (in Coolify: the app > Configuration > Environment Variables), available at runtime, then redeploy: `GOOGLE_ADMIN_EMAIL` (the admin from step 3) and `GOOGLE_SA_KEY` (the JSON key's contents; if pasting the multi-line file causes trouble, paste it base64-encoded, for example `base64 -i key.json | tr -d '\n' | pbcopy` on a Mac). Type the key straight into the hosting dashboard, never into a chat or the repository. Menu names in Google's consoles change from time to time; look for the closest match.

**Handling the key.** The key is a credential: keep it only in the deployment's secret settings, never in the repository, and rotate it periodically. The app never sends it to the browser or logs it, and the status and events endpoints do not include it. If your organisation blocks service account keys (the Google Cloud policy "Disable service account key creation"), tell the person who manages that policy what this is for, or ask for the alternative below.

**If something is wrong, the page says what and how to fix it:**

| Message | Meaning |
|---|---|
| `unauthorized_client` | Domain-wide delegation is missing or has the wrong Client ID or scope (step 4) |
| `invalid_grant` | `GOOGLE_ADMIN_EMAIL` is wrong, not an admin, or suspended |
| 401 or 403 "not authorized to read activity records" / "Not Authorized to access this resource" | The admin in `GOOGLE_ADMIN_EMAIL` is not a Super Admin and has no role with the Reports privilege (step 3). Check Directory > Users > that user > Admin roles and privileges; changes can take a few minutes |
| "Admin SDK API has not been used" | Step 1: enable the API, then wait a minute |

**Sorting and filtering the apps table.** Click a heading (App, Risk, People, First seen, Last activity) to sort by it; click again to reverse. The default is highest risk first, and your choice is remembered. Filters, all of which combine: **Risk**; **Access** (someone has it now, or nobody now); **Can reach** (Gmail, Drive, Calendar, Docs & Sheets, Contacts, Admin & directory, Chat & Meet, Google Cloud, or sign-in only; pick several to see apps that reach any of them); under **More filters**: used by 2, 5, 10 or 50+ people, active in the last 24 hours, 7 or 30 days, new this week, and a person's email (the apps that person has connected). The search box matches app names, client IDs and scope names, so typing `gmail` finds every app with a Gmail scope. The "Apps with access", "High-risk apps" and "New this week" boxes at the top are clickable shortcuts. Filters are not remembered between visits, so a forgotten filter can never hide an app. The table shows 25 apps at a time with "Show 25 more", "Show all" and "Show fewer" (sorting and filtering happen first, so the 25 are always the right 25). The page refreshes itself in the background, but it only redraws this table when something actually changed, and it never moves your scroll position or steals the cursor. "People" counts the people whose consent appears in the part of the log that was read; an app marked "in use" next to 0 people made API calls but its consent is older than that window.

Sample data (Data & settings > Use sample data) includes sample Google apps so you can see the page before connecting.

## Device health (osctrl)

The **Device health** page shows every enrolled Mac from [osctrl](https://osctrl.net/): identity (hostname, serial, model, CPU, memory), OS version, agent (osquery) status, battery, free disk space, uptime and installed apps, plus a 0-100 health score. It is read-only: Sightline signs in to osctrl as a dedicated service-account user that cannot write, carve or remediate anything.

**Setup.** Create a read-only service account in osctrl, then set `OSCTRL_API_URL`, `OSCTRL_API_USER` and `OSCTRL_API_PASSWORD` and redeploy. If osctrl sits behind your own internal CA, trust it with `NODE_EXTRA_CA_CERTS` (the Dockerfile already does this for the certificate in this repo) — never disable certificate verification instead. In the osctrl UI, add the scheduled queries listed in `sightline-osctrl-integration.md` (system info, battery, root disk, OS version, uptime, apps) so the health score stays fresh without Sightline polling devices on demand.

**The health score is honest about what it cannot see.** Two of its components — memory headroom and recent crashes — need osquery data this integration does not schedule a query for yet. Those show as not reported and are not held against the device. When osctrl does not hand over a device's readings, there is no score at all: the page says **Couldn't check**, never "100, Healthy", and a device that was only just enrolled says **No data yet**. A Mac's macOS version is compared with the other Macs only.

**Any number of Macs.** The list shows every enrolled device. The names come at once and the scores follow, a few devices at a time, so a large fleet does not flood osctrl. The search looks through the whole fleet, also by serial number and user name.

**Check this Mac.** Open a Mac on the Device health page and click **Check this Mac** to find out what is wrong with it right now. Sightline asks the Mac itself and shows what stands out, why, and what to try: the apps using the most memory and processor power, programs that look stuck, apps that crashed or had to be force quit, disk space, battery wear, the drive's own health check, temperature, and how long ago it was restarted. It takes a minute or two, because a Mac checks in about once a minute, and the Mac has to be awake. It works without Iris. Sightline only looks: quitting an app or restarting is up to you. It cannot see physical damage, and "may be stuck" is a guess, because a Mac does not report which programs are not responding. The result shows which programs someone has open, so it needs the same role as Iris (`ASSISTANT_MIN_ROLE`), every check is written in the audit log, and only the person who asked sees it.

**Iris can use it too.** With osctrl connected, the assistant can look up one device's full health (`lookup_device_health`) or run one of seven live, read-only troubleshooting checks on a specific device — is the disk full, why is it slow (the apps using the most memory, and the programs using the most processor time over about a minute), battery problems, network issues (including which app has open connections), is it crashing, what's installed, memory pressure (`run_device_check`) — and always says which query produced the answer. A check goes to that one Mac only and is thrown away after an hour. A Mac answers when it next checks in with osctrl, about once a minute, so allow a minute or two; one that is offline or asleep does not answer, and Iris says so.

## How the error explanations work

Clicking a row sends only the error text, the app name, the event type and two counts to `/api/explain-error`. Ids inside the text (member ids, user ids) are replaced by `<id>` first and repeated segments are collapsed, so the same error for ten people is one cache entry and one question to the model. The model is asked for a fixed shape (what it means, likely causes, how to fix, how to confirm), is told to say what to check instead of guessing, and has no access to your data beyond that text. Treat the answer as guidance from an Okta expert who has not seen your tenant: verify before changing a production integration.

## Privacy

Events are kept in memory only, and are not written to disk. When someone uses the assistant, the dashboard summary and any events it looks up are sent to the Anthropic API. Checking a Slack app sends the request and Security's document about Slack apps. If that isn't acceptable for your data, leave `ANTHROPIC_API_KEY` unset and the assistant is switched off.

## API

| Route | Description |
|---|---|
| `GET /healthz` | Liveness check (no auth) |
| `GET /api/status` | Poll health, event count, last error |
| `GET /api/events?since=<ms>` | Events at/after a timestamp |
| `GET /api/apps` | Active apps: labels, ids, and last time each app was seen |
| `GET /api/diagnostics` | Why an app shows "No events": polling state, buffer size, apps with no events, and names that look duplicated |
| `GET /api/user-events?q=…&q=…&days=7` | Live per-user search of Okta's System Log (newest first, max 90 days). Uses the same read-only log permission; ignores `OKTA_LOG_FILTER` |
| `GET /api/app-events?id=…&days=7` | Live per-app errors from Okta's System Log (failures and denies, newest first, max 90 days, up to three ids). Uses the same read-only log permission |
| `GET /api/security/suspicious-activity?days=30` | Live, org-wide password-spray and account-compromise sweep (max 90 days). Waits for the whole answer. Its own tighter rate limit, and a finished scan is good for five minutes: this is the most expensive live lookup in the app |
| `POST /api/security/scan` `{ days, fresh }`, `GET /api/security/scan?days=30` | The same scan as the page uses it: `POST` starts one (or joins the one that runs) and answers at once, `GET` says how far it is and what it found so far, without asking Okta anything |
| `POST /api/explain-error` | `{reason, apps, eventTypes, count, people}` returns `{text, cached}`: a short explanation of one error and how to fix it. No tools, cached 24 hours by error text; shares the assistant rate limit |
| `POST /api/chat` | `{messages, summary, windowMs, focus}` → `{text}` (`focus: true` is the one-event mode the Explain buttons use) |
| `GET /api/geo/alerts?since=<iso>` | Location alerts raised, newest first (any signed-in person) |
| `GET /api/geo/places` | Which countries sign-ins come from in the data held, with counts (any signed-in person) |
| `POST /api/geo/preview` | `{rule}`: what a location rule would have caught in the data held (admin and owner) |
| `PUT /api/policy/geo-rules` | `{baseVersion, rules, why}`: save the location rules; needs a reason, audited (admin and owner) |
| `GET /api/slack`, `GET /api/slack/manifest`, `POST /api/slack/test` | Slack status (never the token), the app manifest, and a test message (admin and owner) |
| `GET /api/slack-apps` | What was found in Security's rules for Slack apps, never the document itself, and the requests that wait in Slack with what Iris says about each (admin and owner) |
| `POST /api/slack-apps/check` | `{name, permissions, purpose}`: one Slack app held against those rules, with the verdict and the advice; audited, shares the assistant's rate limit (admin and owner) |
| `POST /api/slack-apps/requests/check` | `{id}`: have one request that waits in Slack checked again (admin and owner) |
| `PUT /api/policy/slack-rules` `{baseVersion, text, from}`, `DELETE` | Add, replace or remove those rules; audited without the text (admin and owner) |
| `GET /api/osctrl/devices?q=…` | Every device from osctrl that fits `q` (hostname, serial, OS version, last check-in, health). `left` says how many are still being looked at: ask again until it is 0 |
| `GET /api/osctrl/devices/<hostname-or-serial-or-uuid>` | One device's full detail: identity, OS, agent, battery, storage, uptime, apps and the health score breakdown |
| `POST /api/osctrl/devices/<uuid>/check` | Starts "Check this Mac" (the same role as Iris; written in the audit log). `GET` on the same address tells how far it is, only to the person who asked |

## Tests

```bash
bash test/smoke.sh          # Okta side: server, endpoints, lookups, assistant (fake Okta, fake Anthropic)
bash test/smoke-google.sh   # Google side: a strict fake Google that verifies the signed sign-in
node test/geo-unit.js       # location rules and the Slack sender: logic, no servers
node test/slack-apps-unit.js # a Slack app held against Security's rules, with a made-up rulebook
node test/slack-requests-unit.js # the requests that wait in Slack: reading them, one check each, trouble
node test/osctrl-unit.js    # device health: what the readings mean, the score, and a fleet of 1,200 Macs against a fake osctrl
node test/osctrl-session-unit.js # signing in to osctrl: thrown out, wrong password, no answer
node test/mac-checks-unit.js  # the live checks on one Mac: only that Mac is asked, and its answer is read right
node test/mac-checkup-unit.js # "Check this Mac": what it says about a Mac, and who gets to see it
node test/mac-checks-mac.js   # the same checks asked for real on this Mac (needs osquery installed; reads only)
bash test/smoke-geo.sh      # location alerts and Slack end to end (two servers, fake Okta, fake Slack; about 4 minutes)
bash test/browser/run-geo-ui.sh   # the Location alerts section in a real browser (needs: cd test/browser && npm install && npx playwright install chromium)
```

## Roadmap ideas

Persist history (SQLite/Postgres) so restarts are instant and trends go beyond 7 days; alert to Slack when an app goes silent; per-app provisioning health pulled from the Apps API; role-based views; a one-page "Security Posture" view synthesizing Okta, Google OAuth, Device Health and the security-signals sweep into a single executive-legible summary (the pieces all exist separately today; this would be presentation, not new data).
