# Dashboard

Next.js 15 (App Router) SOC dashboard, Tailwind CSS, server-rendered pages that read the api (`services/api`) on the server with the session cookie alone (SPEC-009, SPEC-026).

## Pages

SPEC-026 §Operational §9 brings the pages in four phases, all built.

- `/login`, and `/invitation`, where an invited user enrolls the authenticator and chooses a password.
- `/incidents`: the incidents with their severity (SPEC-011), by status, a page at a time, read again every 30 seconds while open.
- `/incidents/[id]`: an incident's assignee, MITRE mapping, alerts, events and playbook executions; for an admin or an analyst, the status and assignee controls, each alert's status control, the forensic export's and report's downloads, and, in both tabs, its host's isolation with the link to the host's page (SPEC-037), which a viewer's page neither shows nor reads. Its *Timeline* tab (`?tab=timeline`, SPEC-032) reads the incident's agent's events from 30 minutes before its first alert to 30 minutes after its last, at most 7 days, the events its alerts cite marked, a page at a time, the cursor in the address.
- `/events` (SPEC-032): the event explorer, every role's. A search of the org's process, network and logon events by range, agent, class and filters, newest first, or one host's timeline, oldest first; an admin and an analyst also search by a logon's user name and domain, which a viewer's answer never holds. The form posts to `POST /api/events/search` or `/api/events/timeline`, so that no filter is in a URL; the page's address holds the mode, the agent, the classes, the range and a process's uid alone, which a row's pivots set. Each search is recorded in the audit log, and none runs on a timer.
- *End process* (SPEC-037 §Operational §10), for an admin or an analyst, on the row of a process's start (class 1007, activity 1) alone, in an incident's events and timeline and in `/events`: a form with the image, the pid and the host, what the order does not do, a reason and the authenticator's code. It sends the event's id, never a pid or a path.
- `/alerts`: the alerts, by status, severity and agent, a page at a time, read again every 30 seconds while open; for an admin or an analyst, each alert's status control. The suppressed alerts are hidden by default, and shown with the others or alone, each with a *Suppressed* badge (SPEC-031); each alert's title links to its page.
- `/alerts/[id]` (SPEC-031), every role's: an alert's fields, its matched attributes and its suppression; for an alert a logon raised, the logon's user name to an admin or an analyst alone; for an admin or an analyst, its status control; for an admin, the suppression's revocation, or, on an alert without one whose rule is loaded, a *Suppress similar alerts* form prefilled from the alert, with an expiry of 1 to 90 days and a reason.
- `/rules` and `/rules/[id]` (SPEC-031), every role's: the loaded rules with their level, category, ATT&CK mapping, state and 30-day counts, and a rule's suppressions by state, a `user_name` condition withheld from a viewer; for an admin, a rule's disable and enable with a reason, each active suppression's expiry and revocation, and a new suppression on the conditions of the rule's class.
- `/overview`, `/coverage` and `/playbooks`, every role's (SPEC-033): the KPIs of a period of UTC days with the alerts per day and the incidents by severity as charts with their tables, and the period report's download; the ATT&CK coverage of the loaded rules by tactic and technique, with each rule's state and its alerts of 30 days; the org's playbook executions, by status and playbook, a page at a time, each with its steps and incident, a stalled run marked in words.
- `/agents`, for admins and analysts: the agents, by state and enrolling token, a page at a time, each with its host name, its isolation in words and whether it takes orders and why not (SPEC-037), its platform, version, last heartbeat, certificate's end, revocation and copy flag; the isolation and the release of the rows selected, by one reason and one code, answered host by host; for an admin, an agent's revocation with its reason.
- `/agents/[id]` (SPEC-037), for admins and analysts: a host's facts, its isolation and since when, the warning that an order with a false signature reached it, its *Isolate* and *Release* (for a host that takes no order, why), and the orders it was given, a page at a time, read again every 30 seconds while open.
- `/response` (SPEC-037), for admins and analysts: the org's orders, the newest first, by host, order and state, a page at a time, each with who gave it, why, and its outcome in words, read again every 30 seconds while open.
- `/tokens`, for admins: the enrollment tokens, a page at a time, a new token for one use or several shown once with a warning that it will not be shown again, a token's withdrawal and the agents it enrolled.
- `/users`, for admins: the users, their invitations, resets, roles and statuses. A new user, a new invitation, a reset, a change of role and an enable each ask for the admin's own authenticator code (SPEC-037 §Operational §2), in the new user's form or in one the row opens; a disable and an invitation's withdrawal do not.
- `/audit`, for admins: the audit log, by action, user, outcome and time, the triage history, by object and time, and the detection controls' history (SPEC-031), each a view of its own a page at a time; each read is recorded in the audit log, and forwards the request's `X-Forwarded-For`.
- `/account`: the password change.

The role read from `GET /v1/auth/session` shows or hides a page's controls; the api's checks decide.

Every mutation is a route handler under `app/api/` that calls the api on the server (`src/lib/auth/mutations.ts`, which holds each route's fields and their types: a string, or an integer, a boolean, an object of strings or a bounded list of ids); the export and the report, and the period report (`app/api/reports/period/route.ts`), are handlers that stream the api's answer (`src/lib/api/downloads.ts`); the explorer's two handlers read a JSON body and call the api's `GET` routes with its members in their query string, on the internal leg alone (`src/lib/api/explorer-handler.ts`).

## Visual design

Decided in Session 98, on Manuel's request for a SOC's interface:

- **Type.** Two variable faces with a width axis, served from the dashboard's own origin, which the CSP requires: Archivo (`@fontsource-variable/archivo` 5.3.0) for the interface, its titles and labels set wide and in capitals; Martian Mono (`@fontsource-variable/martian-mono` 5.3.0), set narrow, for machine data: ids, times, scores, rule ids, process ids and paths. Both are under the SIL Open Font License 1.1, admitted by name in `.github/scripts/licences-allowed.json`; the system's faces follow in each stack.
- **Colour.** The tokens are RGB triplets in `app/globals.css`, read by `tailwind.config.ts`: a graphite neutral, warm paper in the light theme and deep graphite in the dark, which follows the system's preference (a switch would need an inline script before the first paint, which the CSP refuses). One cool hue, the accent, marks what can be acted on; the warm ramp is reserved for the severities, OCSF 0 to 6, and no warm colour is decorative. A status is neutral with a glyph of its own, so it does not rest on colour.
- **Density.** Tables at 13 px with capitalised headers, tabular numbers, a 3 px severity rail on each incident's and alert's row, times with the date faint over the time of day.
- **Machine data is not translated.** Paths, rule ids, MITRE names, times, process names and emails carry `translate="no"`: a browser's page translation rewrote `C:/Program Files/…` and the rule ids in a test of the pages.
- **Charts.** The overview's charts (SPEC-033 §Operational §4) are inline SVG drawn by the dashboard's own components (`src/components/overview-views.tsx`), with no chart library and no client-side code: bars scaled to the highest, a neutral fill for counts and the warm ramp for the incidents by severity alone. Each chart is an image named for what it shows, and its figures are also in a table beside it, which is what a screen reader and a test read.
- **Orders.** The response's codes are worded in one place, `src/lib/api/response.ts`, which the lists, the forms and the answers share. An order's form says what will happen before it asks for the reason and the code (`src/components/order-form.tsx`); a warning is a `cg-notice`, a refusal a `cg-refusal`. An isolation that did not hold, or not whole, takes the notice's tone besides its glyph and its words.
- **Navigation.** The entries have a row of their own under the mark and the sign-out, since an admin's do not fit beside them; on a narrow window that row scrolls and the page does not.
- **Motion.** One entrance of a page's content, none under `prefers-reduced-motion`; the lists' live mark.
- The accessible names the tests read (labels, roles, the buttons' text) are unchanged; a control's options keep the api's values, their text written for people (`False positive`).

## Configuration

- `API_BASE_URL`: the base URL of the read API (`services/api`), read on the server side. When unset it is `http://127.0.0.1:8081`, the api's own default listener (`API_BIND_HOST` and `API_PORT`). Against the dev stack, whose compose publishes the api on host port `CG_API_PORT` (18081 in `infra/dev/.env.example`), set `API_BASE_URL=http://127.0.0.1:18081`. Set, it must be an `http:` or `https:` URL, not the empty string: the server refuses to start otherwise, with `cg-dashboard: fatal: invalid configuration: API_BASE_URL: <reason>` (`instrumentation.ts`, SPEC-023 §Operational §2).

## Security headers, cookies and health

- `middleware.ts` sets on every response a Content Security Policy with a nonce new per response, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and a `Permissions-Policy`; `next dev` sets no CSP. Every page renders at request time (`app/layout.tsx`), so Next puts the nonce on its scripts (SPEC-023 §Operational §7).
- The browser's cookies are `__Host-cgsess` and `__Host-cgcsrf`; the api's own session cookie keeps the name `cgsess`, which the dashboard sends it.
- `GET /api/health` answers `200 { "status": "ok" }`, calling nothing.

## Image

`dashboard/Dockerfile` builds `cyberguard-dashboard` from the repository's root: Next's standalone server (`output: "standalone"` in `next.config.mjs`), run as uid 1000 with `NEXT_TELEMETRY_DISABLED=1`, listening on `PORT` (3000) of `HOSTNAME` (`0.0.0.0`), its health check `GET /api/health` (SPEC-023 §Data contracts §2). `pnpm run build` copies the static assets beside the standalone server (`scripts/standalone-assets.mjs`). A Windows checkout builds without the standalone output, whose tree is made of symbolic links that Windows refuses to an unprivileged process; there the start-up test runs `next start`, and the image, built on Linux, runs the standalone server.
