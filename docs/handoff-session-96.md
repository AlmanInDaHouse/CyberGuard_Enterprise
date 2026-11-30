# Handoff — Session 96

Session 96, 2026-11-30, landed R5's threat-model amendment on Manuel's OK, #176's restatement of
the runbooks from migrations `0008` and `0011`, and the api's triage routes of SPEC-026
(§Operational §6, §8; §Data contracts §3): an incident's status and assignee, an alert's status,
the triage history's read, and the reads' `revision` and `assignee_email`. Unelevated, `cargo
test --all` passed whole, so #175 closed. Phase 2's pages did not start (*How Session 97
resumes*). No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `fc58179` (Session 95's close), clean, no stash; branches `main`
  and `docs/tm-r5-revocation-built` (`57d7d75`, owner review), no open PR. Counts: 22 ADRs / 25
  SPECs, 54 open debts, no Known CI debt. The repo agreed with Session 95's handoff but for CI.
- **The tip's CI was red**: `dependency-audit`'s weekly run of 2026-11-23 on `fc58179`, its job
  *nuget advisories*, `nuget advisory check: fetch failed` 0.3 s into the script, an error of the
  connection with no HTTP answer. The same script passed locally (`nuget advisories: none covers
  the 4 pins`); the failed job, re-run on the same SHA (attempt 2), passed. A transient network
  failure, no advisory.
- Claude Code's terminal was unelevated (`whoami /groups` from PowerShell: medium mandatory level,
  `S-1-16-8192`), so `cargo test --all` ran for #175 (*Debts*).
- Landed on `main`, one commit per push, CI green on each:
  - `445c0a1`, R5's amendment, squashed from `docs/tm-r5-revocation-built` (`cc73abc`), straight to
    `main` after the owner review;
  - PR #163, by fast-forward: `baa9c74`, `0354a04` (#176);
  - PR #164, by fast-forward: `51704a8` (the triage routes), `30a8e23` (the docs they make true);
  - this close's commit.
- Branches: `main` alone. PRs #163 and #164 closed, their branches deleted; `docs/tm-r5-revocation-built`
  deleted, local and on origin, and its worktree `C:\Users\manul\cg-s96-r5` removed (no junction).
- Catalogs: 22 ADRs / 25 SPECs, unchanged.

## What landed

- **R5's amendment** (`445c0a1`, `docs/security/threat-model.md`, the Amendment 2026-11-22
  (SPEC-025, SPEC-026)): the token's line and R4 updated in place by the Amendment 2026-11-20
  (SPEC-025)'s text, R4 closed with debt #89; R5 restated as certificates of 90 days with no
  renewal on the endpoint and a revocation enforced that nothing of this release writes, open until
  SPEC-026's agents route and SPEC-025's agent half; R18 read. Rebased onto `main`, its R3 kept as
  `ec581c0` restated it.
- **#176** (`baa9c74`, `0354a04`): `docs/operations/data-protection.md` restated from `0008`'s and
  `0011`'s grants — the invitations and the triage history in the stores, the tables, the retention,
  the encryption and the backups; `cg_ingest`'s and `cg_api`'s rows grant by grant; the api's
  rights ahead of its routes named; the users managed from the dashboard's page; an expired
  invitation keeping its encrypted pending secret. `docs/operations/agent-identity.md:46`: the api's
  runtime role has the right to write a revocation since `0011`.
- **The triage routes** (`51704a8`, `services/api/src/triage/`):
  - `POST /v1/incidents/:id/status`, `POST /v1/incidents/:id/assignee` and
    `POST /v1/alerts/:id/status`, an admin's or an analyst's, with SPEC-008's checks in order
    (session, role, CSRF, the canonical `:id`, the strict body), `no-store`. Each is one
    transaction: the row read `FOR UPDATE` by id and org (404), its `revision` compared (409
    `incident_changed` or `alert_changed`), §6's transition (409 `transition_refused`) or the
    assignee under `FOR SHARE` (400 `invalid_assignee`), the update with `updated_at = now()`,
    the audit row (`incident.status.change`, `incident.assign`, `alert.status.change`, `{ from,
    to }`); a failure of the audit row rolls back and answers 503. A reopening that meets an open
    incident of the key is 409 `incident_superseded` (the open key's index of `0011`). The answer
    is the incident's detail or the alert, read in the transaction.
  - `GET /v1/triage-history`, an admin's: its filters checked (`object_kind`, `object_id`, `since`
    inclusive, `until` exclusive, a real instant from the year 1, a cursor within `bigint`), then
    `audit.read` with `{ view: "triage_history" }` and the filters given, committed, then the page
    in `history_id` order descending, with `old_email` and `new_email` for an assignee's ids read
    from `users`; 503 and nothing read when the row cannot be written.
  - The reads: `revision` (microseconds since 1970 of `updated_at`, as text) on an incident's list
    item and detail and on an alert; `assignee_email` on the detail; the report's header prints
    the email, else the stored id, else `unassigned`.
  - `inTransaction` moved from the auth service to `services/api/src/stores.ts`, shared;
    `fromStore` no longer wraps a store view's failure twice; `BadRequestError` carries the body's
    code; the assignable users' condition (`ASSIGNABLE_SQL`) shared by the list and the check.
- **The tests**: `dashapi-ac-009-incident-status`, `-010-assignee`, `-011-alert-status`,
  `-012-triage-history`, `-013-reads`, `test/helpers/triage.ts` (the seeds, and a test-only trigger
  that refuses an audit row for one target or one user), the four routes in dashapi_ac_001's table
  and its order of checks, and a deploy_ac_004 case that runs the routes as `cg_api`.
- **The docs the routes make true** (`30a8e23`): `data-protection.md`'s assignee and triage lines;
  the threat model's `:302`, by the Amendment 2026-11-20 (SPEC-026), for the triage history's read
  (its audit view half waits for that route).

## Decisions

### Manuel's

- **R5's amendment ratified**, 2026-11-30: "ok a la enmienda r5", for the text at `57d7d75`; then,
  to the restatement that migration `0011` required (`eb2fd4d`), the option "Sí, con eb2fd4d".

### Anticipated (Claude Code)

- **R5 squashed into one commit on `main`**, its Status recording the ratification, so the landed
  text is true at its SHA. Discarded: the three commits landed apart, whose first two say
  "NOT YET RATIFIED".
- **The revision checked before the transition and the assignee**, the row read `FOR UPDATE` and
  compared in code; SPEC-026 §6 writes it as an `UPDATE ... WHERE revision` read again on no row.
  The outcomes are the same, and a stale view is told it is stale before it is told a transition is
  refused. Discarded: the conditional update, which needs the current status for the transition
  check anyway.
- **The assignee's check is `ASSIGNABLE_SQL`**, the `/assignable` list's condition (a password and
  no open invitation besides §6's active admin or analyst with a confirmed factor). The set is the
  same: a confirmed factor implies a secret and a password (`0008`'s checks), and an open invitation
  exists only for a user with no credentials (an issue refuses `user_has_credentials`, a reset clears
  them, a completion sets them and ends the invitation in one transaction). Discarded: a second,
  differently written condition.
- **A same assignee again is written**: an `incident.assign` row and `updated_at`, no history row
  (the trigger's `IS DISTINCT FROM`). SPEC-026 refuses a same status, not a same assignee.
- **`since` inclusive, `until` exclusive**; `history_id` answered as text (a `bigint`); the
  `audit.read` row carries the four filters, not `limit` or `cursor`; a parameter the route does not
  name is ignored, as the other lists ignore it.
- **The report prints the email, else the stored id**, which SPEC-013's report printed before.
- **`inTransaction` shared from `stores.ts`**. Discarded: a second copy in the triage service.
- **#177 opened rather than executed** (*Debts*): the two adds are threat-model text and get their
  own review with phase 2.

### Reactive corrections

- **R5 contradicted by `0011`**: rebased onto `main`, the amendment said neither running service
  could write a revocation, which `0011_dashboard_rights.ts:124` made untrue; restated (`eb2fd4d`)
  and put to Manuel, who approved it.
- **The R5 review's list A**: `agent-identity.md:46` said the same; fixed in #176's PR.
- **#176's review**: "granted what its code uses" while the api holds rights no route uses; the
  sentence and the list of rights ahead of routes restated (`0354a04`), and an expired invitation's
  pending secret stated.
- **report_ac_006 failed in the full api suite**: it counts the incident read by its text, and the
  new read aliased the table. The alias removed; the test unchanged.
- **The first code review**: a 30 February, the year 0000 or a cursor past `bigint` passed the
  checks and reached Postgres after the `audit.read` row as 503. Seen red, fixed, squashed into
  `51704a8`; and the triage routes run as `cg_api` in deploy_ac_004, which the suites as the
  superuser did not show.
- **The first triage commit (`2410cba`, never pushed) would have been red at its own SHA**
  (report_ac_006); the branch was rebuilt as one code commit and one docs commit, the tree
  unchanged.
- **An edit script carried backslashes in a heredoc**, against the session's discipline; its
  result was checked line by line, and the later scripts were written with the Write tool.

## The review (CLAUDE.md compensating control 5)

Reviewers and verifiers ran on Sonnet, the reviewers in isolated worktrees, with the fixed prompts.

R5's text (`fc58179..eb2fd4d`), two reviewers, one verifier per list-A item: one item held, in
`agent-identity.md:46`, the runbook's side (fixed by #176's PR); the B items recorded (the Status
to restate at landing, done; the agent row's deletion no longer named as a remedy, not changed:
no runbook gives a database step).

Debt #176's change (`445c0a1..baa9c74`), two reviewers: one list-A item held ("granted what its code uses"),
fixed by `0354a04`; B: the pending secret at expiry (stated), the rest wording.

The triage code (`445c0a1..42b4393`, then the fresh pass on `0354a04..51704a8`):

| Criterion | Test | Verdict |
|---|---|---|
| dashapi_ac_001, the four routes | `services/api/test/dashapi-ac-001-roles.test.ts` (the table, the order of checks) | covered (all passes) |
| dashapi_ac_009 | `services/api/test/dashapi-ac-009-incident-status.test.ts` | covered |
| dashapi_ac_010 | `services/api/test/dashapi-ac-010-assignee.test.ts` | covered |
| dashapi_ac_011 | `services/api/test/dashapi-ac-011-alert-status.test.ts` | covered |
| dashapi_ac_012, the triage history's half | `services/api/test/dashapi-ac-012-triage-history.test.ts` | covered; "before it answers" weak in the fresh pass, its verifier: holds false |
| dashapi_ac_013 | `services/api/test/dashapi-ac-013-reads.test.ts` | covered |
| §6 as `cg_api` | `services/api/test/deploy-ac-004-005-postgres.test.ts`, "the triage routes ... as cg_api" | added after the first review |

- Red first, against the tree without the code: 98 failed, 83 passed (181), every new test failing
  for the missing routes and fields, every earlier one passing; the review's validation cases red
  (503 for 400) before their fix.
- First review: two reviewers, 23 items verified; none blocked; held as minor and recorded: the
  revision's order, the assignee's condition, the `fromStore` change, the history's millisecond
  times, `no-store` on the earlier reads (SPEC-026 §3 names its own routes), the audit-log half of
  dashapi_ac_012 (phase 4); fixed: the dates and the cursor.
- Fresh pass after the fixes, one reviewer, 10 items verified: none blocked.
- The docs (`51704a8..30a8e23`), one reviewer: list A empty.

## Gates and CI

- `cargo test --all --no-fail-fast -j 2`, unelevated, `CARGO_PROFILE_DEV_DEBUG=0`,
  `CARGO_PROFILE_TEST_DEBUG=0`: 649 passed, 0 failed, 11 ignored, exit `0`.
- `services/api`, on the code's tree: typecheck, lint, build `0`, entrypoints ok; "Test Files 69
  passed (69)" / "Tests 616 passed (616)".
- The bundle and runbooks bullet, for each runbook change: `pnpm install --frozen-lockfile
  --ignore-scripts` `0`, `licences admitted: 432 packages`, deploy tests 64, 60 pass, 0 fail, 4
  skipped. markdownlint `0` on every Markdown file touched.
- No elevated gate: the session touched neither ingest's detection path nor the `alerts` or
  `cges_events` schema (the api writes an alert's status through `0011`'s grant).
- Docker Desktop was started for the api's suites (29.1.2).
- CI, each push, the REST fallback:

```text
SHA fc58179 (schedule, re-run)
  dependency-audit -> success (attempt 2; attempt 1 failure, nuget fetch failed)
SHA 445c0a1 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA baa9c74 (PR #163)
  markdown-lint -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA 0354a04 (PR #163)
  markdown-lint -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA baa9c74 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 0354a04 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 51704a8 (PR #164)
  ts-ci -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA 30a8e23 (PR #164)
  markdown-lint -> success
  ts-ci -> success
  deploy-ci -> success
Verdict: ALL GREEN
SHA 51704a8 (push, main)
  ts-ci -> success
Verdict: ALL GREEN
SHA 30a8e23 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
```

- This close's push: CI on its SHA (`event=push`), reported in the turn.

## Test baselines

- `services/api`: 616 tests, 69 files (517 in 64 at Session 95's close).
- `services/ingest`: unchanged, 576 tests, 102 files (elevated, Session 95).
- `dashboard`: unchanged, 370 tests, 17 files.
- Rust, unelevated: 649 passed, 11 ignored.

## Debts

- Closed: **#175**, with no commit: unelevated, `cargo test --all` passed whole, so the eight
  failures were the elevated terminal's; CLAUDE.md's *Environment facts* now state the check from
  PowerShell and Git Bash's MSYS `whoami`. **#176**, by `baa9c74` and `0354a04`.
- Opened: **#177**, the threat model's Amendment 2026-11-20 (SPEC-026) adds to §8's assets at risk
  and to the accepted threats, and the body carries neither, though their code landed (`0008` and
  the invitations in Session 93, `0011` in Session 95, the triage routes now). Destination: Session
  97, with phase 2's pages, through the text review.
- Unchanged: #26's second half (an email on a severity raise) with ADR-0017's later increment.
- Open at close: **53**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines
  (M3); a penetration test; #99, #124 and #125.

## How Session 97 resumes

1. Run the start protocol:
   - `main` is this close's commit; the only branch is `main`; no PR;
   - 53 open debts; 22 ADRs / 25 SPECs;
   - whether the terminal is elevated (`whoami /groups` from PowerShell).
2. **Phase 2's pages** (SPEC-026 §Operational §9, item 2; dash_ac_010's triage part), through a
   branch and a PR, each part with its tests seen red first (`dashboard/test/`, vitest):
   - the mutation handlers for `incidents/[id]/status`, `incidents/[id]/assignee` and
     `alerts/[id]/status`, on dash_ac_009's generic handler (`dashboard/src/lib/`);
   - `/incidents` with its status filter, its pages and a refresh every 30 seconds while open;
   - an incident's detail: the assignee, the status and assignee controls (the picker from
     `GET /v1/users/assignable`), its alerts with their status controls, its events, its playbook
     records, the export's and the report's downloads through handlers that stream the api's
     answer and forward `X-Forwarded-For` (§9's clause on the forwarded address);
   - `/alerts`, with its filters, pages, the 30-second refresh and the status controls;
   - a 409 reloads the incident or the alert and says it changed; the controls by role (a viewer
     sees the assignee and no control or download).
3. **#177**: the two adds of the Amendment 2026-11-20 (SPEC-026) executed in the threat model's
   body, with the text review.
4. Then phase 3 (tokens, agents, the revocation with its runbook, R13's restatement), phase 4 (the
   audit view, the rest of `:302`), then F4's agent half after its SPEC-024 amendment.
