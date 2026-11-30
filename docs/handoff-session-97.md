# Handoff — Session 97

Session 97, 2026-11-30, landed SPEC-026's phase 2 pages (§Operational §9, item 2; the triage part
of dash_ac_009 and dash_ac_010): the triage mutation handlers, the forensic export's and report's
downloads, `/incidents` with its filter, pages and refresh, an incident's detail with its assignee,
its triage controls, its events and its playbook records, and `/alerts`. It executed #177, the
threat model's Amendment 2026-11-20 (SPEC-026) adds, in the as-built lines. No tag was pushed; the
release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `6858358` (Session 96's close), clean, no stash; the only branch
  `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 53 open debts, no Known CI debt. The tip's CI:
  `markdown-lint -> success`. The repo agreed with Session 96's handoff.
- Claude Code's terminal was unelevated (`whoami /groups` from PowerShell: medium mandatory level,
  `S-1-16-8192`).
- Landed on `main`, one commit per push, CI green on each:
  - `3dc6069`, #177, straight to `main` after its text review;
  - PR #165, by fast-forward: `cbd7f4c` (the pages), `a2f2bf0` (the review's fixes), `94d8ca1` (the
    docs they make true);
  - this close's commit.
- Branches: `main` alone. PR #165 closed (merged by the fast-forward), its branch deleted, local and
  on origin; the reviewers' worktrees removed (no junction). Under `.claude/worktrees/` six
  directories of earlier sessions' workflows remain, registered in no worktree list.
- Catalogs: 22 ADRs / 25 SPECs, unchanged.

## What landed

- **The triage handlers** (`cbd7f4c`, `dashboard/src/lib/auth/mutations.ts`): `incidentStatus`,
  `incidentAssignee` and `alertStatus` on dash_ac_009's generic handler, under
  `app/api/incidents/[id]/status`, `app/api/incidents/[id]/assignee` and `app/api/alerts/[id]/status`;
  a route's `nullable` fields, the assignee's `user_id` among them, which may be `null` and nothing
  else but a string.
- **The downloads** (`dashboard/src/lib/api/downloads.ts`, `app/api/incidents/[id]/forensic-export`,
  `app/api/incidents/[id]/report`): `GET` handlers that read the session cookie (`401` without
  one), check the `[id]` (`404`), call the api with `Cookie: cgsess=<token>` and the request's
  `X-Forwarded-For` and no CSRF token, and stream its `200` as an attachment
  (`incident-<id>-forensic-export.json`, `incident-<id>-report.pdf`) with its `Content-Type`,
  `no-store`; the api's refusals by their status, any other answer `502`, no answer `503`. The 30 s
  bound covers the answer's head.
- **The reads** (`src/lib/api/incidents.ts`, `alerts.ts`, `users.ts`, `types.ts`): `getIncidents`
  with `status` and `cursor`; `getIncidentEvents` and `getIncidentPlaybookExecutions`, whose
  failure other than `401` and `404` is the part's `unavailable`; `getAlerts` with its four
  parameters; `getAssignableUsers`, pages of 200 up to 10, `complete` false past them; `revision`
  and `assignee_email` in the types.
- **The pages**: `/incidents` (a status filter of the six statuses, the pages, `AutoRefresh` every
  30 s); `/incidents/[id]` (the assignee, the email else the stored id else `unassigned`; for an
  admin or an analyst the status control with §6's transitions, the assignee's picker, each
  alert's status control and the two downloads; for every role the events and the playbook
  executions, a part the api cannot answer saying so); `/alerts` (status, severity and agent
  filters, pages, refresh, controls for an admin or an analyst); the navigation's `Alerts` entry
  for every role. A `409` on a control reloads the page and says the incident or the alert
  changed; `400 invalid_assignee` reloads too; `401` goes to the login.
- **Shared**: `src/lib/triage.ts` (statuses, transitions, messages, `canTriage`, `searchParam`),
  `src/lib/client-post.ts` (`postJson`, moved from `users-admin.tsx`), `Pager`, `AutoRefresh`,
  `AlertsTable`, the filters' forms.
- **The review's fixes** (`a2f2bf0`): the assignee's picker takes the assignee a reload brings as
  its choice; a `400` to a list's unfiltered first page is an error, not a redirect to itself.
- **The docs** (`94d8ca1`): `dashboard/README.md` lists the built pages in place of a placeholder's
  expected views; the threat model's §9 as-built line (`:310`), by the Amendment 2026-11-20
  (SPEC-026): `X-Forwarded-For` for the reads that record an address.
- **#177** (`3dc6069`): the Amendment 2026-10-15's §8 line (`:309`) names the invitations and the
  triage history; its accepted threats' line (`:312`) names what a compromised api can do through
  its new rights and the operators' data the assignee's list and the report show, the audit view's
  reading named for its route (phase 4).

## Decisions

### Manuel's

- None this session.

### Anticipated (Claude Code)

- **The downloads are `GET` handlers with no same-origin check**: a navigation sends no `Origin`,
  and the cookies' `SameSite=Strict` keeps a cross-site request from carrying the session; the
  api's role check decides (a viewer's `403` passes through). Discarded: the mutations'
  same-origin check, which a download link would fail.
- **The downloads' bound covers the answer's head only**; the body streams while the browser reads
  it. Discarded: bounding the whole transfer, which would cut a large report mid-stream.
- **The id lower-cased for the api path and the file name of a download.** The mutations pass the
  id as given; the api accepts either.
- **The refresh is `router.refresh()` every 30 s**, the pages' server reads again. Discarded:
  TanStack Query from the browser, which would need a read handler per list, the browser reaching
  the api through the dashboard alone.
- **The picker reads up to 10 pages of 200 assignable users**, and says when the list is cut.
  SPEC-026 names no cap.
- **A part of the detail page the api cannot answer** (events, playbook records, the picker) says
  so and the rest renders; a `404` of a part is the incident's not-found.
- **A filter value the page does not know is not sent**, an agent id that is not a UUID among
  them; a refused page with a cursor returns to its filters' first page.
- **`400 invalid_assignee` reloads**, as a `409` does, since the picker may list a user disabled
  since its read.
- **The `Alerts` entry for every role**, who all read alerts (§Operational §1).
- **#177's adds in the Amendment 2026-10-15's as-built lines**, as the Amendment 2026-11-20
  (SPEC-024) placed R1's residual (`:312`). Discarded: the Phase-0 sections, which the document
  keeps as the plan.

### Reactive corrections

- **The api test's login refused its users**: the login reads the single org `default`
  (`services/api/src/auth/service.ts:516`) and the test had seeded `dash-triage`; the test's org
  became `default`.
- **The code review's two UX findings** (the picker's stale choice, the redirect to itself), seen
  red (3 failed, 44 passed) and fixed in `a2f2bf0`.
- **#177's review**: "besides the plan's assets" and "joins this line with its route" reworded
  before the push. A reviewer's claim that `GET /v1/audit-log` exists was false (`grep audit-log
  services/api/src` finds nothing).
- **One edit script carried escaped backticks in a node template** (dash_ac_009's cases), against
  the session's discipline; its result was read line by line, and the later scripts were written
  with the Write tool or the Edit tool.
- **The red was module-level** for the six test files that name new modules: each failed to
  import the handler, page or read it tests, so no test of theirs ran; the 173 earlier tests of the
  other files passed.

## The review (CLAUDE.md compensating control 5)

Reviewers and verifiers ran on Sonnet, the reviewers in isolated worktrees, with the fixed prompts.

The code (`3dc6069..cbd7f4c`), Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| dash_ac_009, the three triage handlers | `dashboard/test/dash-ac-009-mutations.test.ts` (the cases, the null's block); `dashboard/test/triage-api.test.ts`, "the triage handlers against the api" | covered |
| §9: the downloads stream the api's answer, the session alone and `X-Forwarded-For` | `dashboard/test/incident-downloads.test.ts`; `triage-api.test.ts`, "the downloads against the api" | covered |
| §9: `/incidents`, its filter, pages and 30 s refresh | `dashboard/test/triage-pages.test.tsx`, "/incidents" | covered |
| §9: the detail's assignee, controls, picker, alerts' controls, events, playbook records | `triage-pages.test.tsx`, "an incident's detail" and the controls' blocks | covered |
| §9: `/alerts`, its filters, pages, refresh and controls | `triage-pages.test.tsx`, "/alerts"; `dash-ac-010-navigation.test.tsx`, the alerts page by role | covered |
| §9: a 409 reloads and says it changed | `triage-pages.test.tsx`, the 409 cases of each control | covered |
| §6's transitions offered | `triage-pages.test.tsx`, the tables of each status | covered |
| dash_ac_010, its triage part | `dashboard/test/dash-ac-010-navigation.test.tsx` | covered; its agents, tokens, audit and revocation parts wait for phases 3 and 4 |
| SPEC-009 second Amendment 2026-10-15, items 5 and 6 | `dash-ac-007-pages.test.tsx`, `dash-ac-010-navigation.test.tsx`, `incident-downloads.test.ts` | covered |

- Red first: `Test Files 6 failed | 14 passed (20)`, `Tests 173 passed (173)`, the six on their
  missing modules (*Reactive corrections*).
- Two reviewers, 26 items verified. None blocked. Held as minor and recorded under *Anticipated*:
  the picker's cap, the head-only bound, the id's case, the parts' degradation, the reload on
  `invalid_assignee`, the `Alerts` entry; dash_ac_010's later parts left to their phases. Fixed:
  the picker's stale choice and the redirect to itself (`a2f2bf0`). Not a security fix, so no
  further fresh pass.
- #177's text (`main..9780d25`), two reviewers: list A empty; B's two wordings fixed before the
  push (`3dc6069`).
- The docs (`a2f2bf0..94d8ca1`), one reviewer: list A empty; B: wording (the threat model follows
  the amendment's text, unchanged).

## Gates and CI

- `dashboard`, on `a2f2bf0`'s tree: build, typecheck and lint `0`; "Test Files 20 passed (20)" /
  "Tests 519 passed (519)" (516 on `cbd7f4c`'s).
- The bundle and runbooks bullet: `pnpm install --frozen-lockfile --ignore-scripts` `0`,
  `licences admitted: 432 packages`, deploy tests 64, 60 pass, 0 fail, 4 skipped.
- markdownlint `0` on every Markdown file touched.
- No Rust change, so no cargo run. No elevated gate: the session touched neither the capture path,
  the detection path nor the `alerts` or `cges_events` schema.
- CI, each push, the REST fallback:

```text
SHA 3dc6069 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA cbd7f4c (PR #165)
  ts-ci -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA a2f2bf0 (PR #165)
  ts-ci -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA 94d8ca1 (PR #165)
  markdown-lint -> success
  ts-ci -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA cbd7f4c (push, main)
  ts-ci -> success
Verdict: ALL GREEN
SHA a2f2bf0 (push, main)
  ts-ci -> success
Verdict: ALL GREEN
SHA 94d8ca1 (push, main)
  markdown-lint -> success
  ts-ci -> success
Verdict: ALL GREEN
```

- This close's push: CI on its SHA (`event=push`), reported in the turn.

## Test baselines

- `dashboard`: 519 tests, 20 files (370 in 17 at Session 96's close).
- `services/api`: unchanged, 616 tests, 69 files.
- `services/ingest`: unchanged, 576 tests, 102 files (elevated, Session 95).
- Rust, unelevated: unchanged, 649 passed, 11 ignored.

## Debts

- Closed: **#177**, by `3dc6069`.
- Opened: **#178**, the threat model's Amendment 2026-11-20 (SPEC-025) adds to §8's assets at risk
  (the host name, platform and version each agent sends) and to the accepted threats (one CA for
  ten years with no scheduled rotation; a token for several uses readable wherever it is
  distributed), and the Amendment 2026-10-15's as-built lines carry none of them, though the host
  name's code landed with SPEC-025's server half in Session 91. Found while executing #177.
  Destination: Session 98, with phase 3's tokens and agents, when the token for several uses is
  issued, through the text review.
- Open at close: **53**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines
  (M3); a penetration test; #99, #124 and #125.

## How Session 98 resumes

1. Run the start protocol:
   - `main` is this close's commit; the only branch is `main`; no PR;
   - 53 open debts; 22 ADRs / 25 SPECs;
   - whether the terminal is elevated (`whoami /groups` from PowerShell).
2. **Phase 3, the api's half** (SPEC-026 §Data contracts §3, *Enrollment tokens* and *Agents*;
   dashapi_ac_007, dashapi_ac_008; deploy_ac_004's rows for them), through a branch and a PR, the
   tests seen red first: `POST /v1/enrollment-tokens`, `GET /v1/enrollment-tokens`,
   `POST /v1/enrollment-tokens/:id/withdraw`, `GET /v1/agents`, `GET /v1/agents/:id`,
   `POST /v1/agents/:id/revoke`, each with its audit row (§Data contracts §4) and its role
   (§Operational §1). The commit that lands the token route updates the threat model's token line
   (`:293`) by the Amendment 2026-11-20 (SPEC-026)'s text.
3. **Phase 3's pages** (§Operational §9, item 3; dash_ac_010's agents part, dash_ac_012's token
   half): `/agents` with its filters and the copy flag, the revocation for admins, `/tokens` with
   the token shown once, and the navigation's entries.
4. **The revocation's runbook** (SPEC-026 Amendment 2026-11-22): `docs/operations/agent-identity.md`'s
   *Revoking an agent* and *A copied identity*, through the runbooks' branch and PR; R5's and R18's
   lines as their amendments say once the route revokes.
5. **#178**, with the token route, through the text review.
6. Then phase 4 (the audit view, the rest of `:302` and of `:312`), then F4's agent half after its
   SPEC-024 amendment.
