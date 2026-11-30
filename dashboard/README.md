# Dashboard

Next.js 15 (App Router) SOC dashboard, Tailwind CSS, server-rendered pages that read the api (`services/api`) on the server with the session cookie alone (SPEC-009, SPEC-026).

## Pages

SPEC-026 §Operational §9 brings the pages in four phases; the first two are built.

- `/login`, and `/invitation`, where an invited user enrolls the authenticator and chooses a password.
- `/incidents`: the incidents, by status, a page at a time, read again every 30 seconds while open.
- `/incidents/[id]`: an incident's assignee, MITRE mapping, alerts, events and playbook executions; for an admin or an analyst, the status and assignee controls, each alert's status control, and the forensic export's and report's downloads.
- `/alerts`: the alerts, by status, severity and agent, a page at a time, read again every 30 seconds while open; for an admin or an analyst, each alert's status control.
- `/users`, for admins: the users, their invitations, resets, roles and statuses.
- `/account`: the password change.

The agents' and tokens' pages (phase 3) and the audit view (phase 4) are not built. The role read from `GET /v1/auth/session` shows or hides a page's controls; the api's checks decide.

Every mutation is a route handler under `app/api/` that calls the api on the server (`src/lib/auth/mutations.ts`); the export and the report are handlers that stream the api's answer (`src/lib/api/downloads.ts`).

## Configuration

- `API_BASE_URL`: the base URL of the read API (`services/api`), read on the server side. When unset it is `http://127.0.0.1:8081`, the api's own default listener (`API_BIND_HOST` and `API_PORT`). Against the dev stack, whose compose publishes the api on host port `CG_API_PORT` (18081 in `infra/dev/.env.example`), set `API_BASE_URL=http://127.0.0.1:18081`. Set, it must be an `http:` or `https:` URL, not the empty string: the server refuses to start otherwise, with `cg-dashboard: fatal: invalid configuration: API_BASE_URL: <reason>` (`instrumentation.ts`, SPEC-023 §Operational §2).

## Security headers, cookies and health

- `middleware.ts` sets on every response a Content Security Policy with a nonce new per response, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and a `Permissions-Policy`; `next dev` sets no CSP. Every page renders at request time (`app/layout.tsx`), so Next puts the nonce on its scripts (SPEC-023 §Operational §7).
- The browser's cookies are `__Host-cgsess` and `__Host-cgcsrf`; the api's own session cookie keeps the name `cgsess`, which the dashboard sends it.
- `GET /api/health` answers `200 { "status": "ok" }`, calling nothing.

## Image

`dashboard/Dockerfile` builds `cyberguard-dashboard` from the repository's root: Next's standalone server (`output: "standalone"` in `next.config.mjs`), run as uid 1000 with `NEXT_TELEMETRY_DISABLED=1`, listening on `PORT` (3000) of `HOSTNAME` (`0.0.0.0`), its health check `GET /api/health` (SPEC-023 §Data contracts §2). `pnpm run build` copies the static assets beside the standalone server (`scripts/standalone-assets.mjs`). A Windows checkout builds without the standalone output, whose tree is made of symbolic links that Windows refuses to an unprivileged process; there the start-up test runs `next start`, and the image, built on Linux, runs the standalone server.
