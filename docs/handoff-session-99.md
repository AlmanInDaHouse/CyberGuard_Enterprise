# Handoff — Session 99

Session 99, 2026-11-30, landed SPEC-026's Amendment 2026-11-30 (the runbook between the
revocation's route and its page), the api's revocation route, SPEC-026's phase 3 pages (`/agents`
with its revocation, `/tokens`) and its phase 4 (the audit log's route and `/audit`), with the
threat model's R5 in its two steps, R13 restated (#179) and the rest of `:302` and `:312`. F3's
pages are all built. No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `3d68e84` (Session 98's close and its *After the close*), clean,
  no stash; the only branch `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 53 open debts, no
  Known CI debt. The tip's CI: `markdown-lint (push) -> success`. The repo agreed with Session
  98's handoff and its *After the close*: the Amendment 2026-11-30 (SPEC-026) of the threat model
  on `main` (`922a6f5`), the fonts' OFL-1.1 reading met in #130.
- Claude Code's terminal was unelevated (`whoami /groups` from PowerShell: medium mandatory level,
  `S-1-16-8192`).
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - `d16148b`, SPEC-026's Amendment 2026-11-30, straight to `main` after its text review;
  - PR #169 by fast-forward: `e1c2307`, the revocation's route;
  - PR #170 by fast-forward: `39f2a93` (`/agents`), `af7db7b` (its review's fixes), `57445fd`
    (`/tokens`), `b7c1a35` (its review's fixes);
  - PR #171 by fast-forward: `8b6b5cc` (`GET /v1/audit-log`);
  - PR #172 by fast-forward: `59beba3` (`/audit`);
  - this close's commit.
- Branches: `main` alone. PRs #169 to #172 closed (merged by fast-forward), their branches
  deleted, local and on origin. The session's worktrees under `.claude/worktrees/` (`s99-api`,
  `s99-dash`, `s99-red`, `s99-audit`, `s99-aud2`, and one review worktree, `wf_9e0866fa-f63-1`,
  which a reviewer left after a read-only checkout) were removed with `rmdir` after their
  junctions' targets were checked inside them. Five directories of earlier sessions remain
  (`wf_048e4c74-fc0-3` and `-11`, `wf_0e001944-2a6-6` and `-8`, `wf_85e90aad-70a-7`), where
  Session 98's handoff counted six.
- Catalogs: 22 ADRs / 25 SPECs; SPEC-026's catalog row names its Amendment 2026-11-30.

## What landed

- **SPEC-026's Amendment 2026-11-30** (`d16148b`): the text of `docs/operations/agent-identity.md`'s
  *Revoking an agent*, *Undoing a revocation* and *A copied identity* while the api's route exists
  without the dashboard's page, the threat model's Amendment 2026-11-30 (SPEC-026)'s first step,
  and the reason's bound in code points, as the route and the column's `CHECK` count it.
- **The revocation's route** (`e1c2307`, PR #169): `POST /v1/agents/:id/revoke`, an admin's, with
  the CSRF token; a reason of 1 to 500 code points without a NUL; the revocation and its
  `agent.revoke` row, which holds no reason, in one transaction; `409 already_revoked`, 404 for
  another org's agent, 503 with the agent unchanged when the audit row fails. R5 (`:320`) takes
  the first step; the runbook takes the Amendment 2026-11-30's text. The code and tests came from
  `C:/tmp/s98-full/`, carried onto the split `src/fleet/` of `main` (`agents.ts`, `routes.ts`).
- **`/agents`** (`39f2a93`, `af7db7b`): an admin's and an analyst's, by state and enrolling token,
  a page at a time; each agent's host name, platform, version, last heartbeat, certificate's end,
  enrollment and token, revocation and SPEC-025's copy flag; an admin's revocation with its reason
  through `/api/agents/[id]/revoke`; the navigation's **Agents** entry. R5's second step (`:320`),
  from which the Amendment 2026-11-30's read of R18 applies, R18's entry unchanged; the runbook's
  revocation steps and the copy flag on the page (SPEC-026 Amendment 2026-11-22); `install.md`'s
  *Check that the agent reports*, which said the dashboard had no agents page; `data-protection.md`,
  which said no api route writes a token or an agent, false since Session 98's `99d1c91`.
- **`/tokens`** (`57445fd`, `b7c1a35`): an admin's; a token for one use or for 2 to 1000 uses and
  1 to 168 hours, shown once on the page that issued it with a warning that it will not be shown
  again, held in the view's memory alone; a token's withdrawal and the agents it enrolled; the
  handlers `/api/enrollment-tokens` and `/api/enrollment-tokens/[id]/withdraw`, the mutation
  routes taking integer and optional fields; the navigation's **Tokens** entry. R13 (`:328`)
  restated whole (#179); the §9 Dashboard line (`:310`) reads "which the secrets R13 names cross
  too", the Amendment 2026-11-20 (SPEC-026)'s text, which an earlier update of that line had
  left.
- **The audit view** (phase 4, on Manuel's OK of the plan): `GET /v1/audit-log` (`8b6b5cc`), an
  admin's, by action, user, outcome and time, `id` descending, `user_email` read when the page is
  built, its `audit.read` row with its filters written and committed before the page is read, 503
  with nothing read when it fails; `:302` takes the rest of the Amendment 2026-11-20 (SPEC-026)'s
  text and `data-protection.md` the api's read. `/audit` (`59beba3`): the audit log and the triage
  history as two tabs, each one read and one `audit.read` row per load, their filters and pages,
  their reads forwarding the request's `X-Forwarded-For` (`ApiClient.get` takes it); the
  navigation's **Audit** entry for an admin; `:312` no longer waits for the audit view's route.

## Decisions

### Manuel's

- 2026-11-30, the session's work order (his prompt): the SPEC-026 amendment, the route, phase 3's
  pages, and phase 4 if context remained, its plan first.
- 2026-11-30, phase 4's plan: "ok al plan de la fase 4" (the api's route in one PR with `:302`'s
  rest and `data-protection.md`; `/audit` in another with `:312`'s rest; the two views as tabs).

### Anticipated (Claude Code)

- **SPEC-026's Amendment 2026-11-30 gives the runbook's text whole**, quoted, for the first step
  and *Undoing a revocation*, and says which of the Amendment 2026-11-22's items replace which of
  its own at the page. Discarded: a description of the changes, which the threat model's
  amendment already gives.
- **The route lands from `C:/tmp/s98-full/`, carried onto `main`'s split `src/fleet/`**:
  `RevokeBody` and `revokeAgent` in `agents.ts`; the roles' and deploy's rows added to `main`'s
  versions of those tests, not copied over them (they had gained the review's non-canonical id
  tests in Session 98). Discarded: copying the old `service.ts`.
- **The phase 3 pages stacked on the route's branch**, each page a commit with its threat-model
  and runbook text, its review's fixes a commit of their own.
- **The agents' page is an admin's and an analyst's; the revocation an admin's, as a control on
  each active agent's row with a reason and a confirmation** that says nothing in the product
  undoes it.
- **The token's issue through the generic mutation handler**, which learns integer and optional
  fields, rather than a handler of its own. Discarded: the browser sending numbers as text for
  the handler to convert.
- **`install.md:511` corrected in the agents page's commit**, which made it false, though neither
  amendment names it.
- **The audit log's route in `src/triage/`**, beside the triage history's read, whose helpers
  (`isoTime`, the cursor, `audit.read`) it shares; its cursor `{ log }`, so that the history's
  `{ id }` is refused.
- **The audit view as two tabs**, one read and one `audit.read` row per load (Manuel's OK).
- **`ApiClient.get` takes the forwarded address** as a third argument, the audit view's reads
  alone passing it.
- **A filter the page cannot read is not sent** (the audit view, as the lists do); a value the
  api refuses all the same returns to the view's unfiltered first page.

### Reactive corrections

- **The P1 review**: the page refused a reason of spaces alone, which the api takes, a check
  stricter than SPEC-026's (left out); the runbook's first step named a host-name filter the page
  lacks; `data-protection.md:110` said no api route writes a token or an agent, false since
  `99d1c91` (Session 98) (`af7db7b`). The second pass: "nothing undoes it" became "nothing in the
  product undoes it" (in `57445fd`).
- **The P2 review**: a 201 whose token could not be read showed nothing; the §9 Dashboard line
  still said a login's password and code alone cross the leg (`b7c1a35`).
- **A test query's `+00:00`** read as a space in the audit log's test: encoded as `%2B`.
- **The audit page's `Pager` filters** needed an index-signature object: spread.
- **CI**: rust-ci ran on PR #170 and on `39f2a93`'s push because `install.md` changed, each run
  past the 10-minute mark (the Windows job's ignored and SCM tests); waited, each green.
- **Discipline slips**: the JSON of PR #169's body was written in a heredoc with `\n` escapes;
  two draft node scripts held `\n` and were discarded or rewritten before running; later PR
  bodies were built by `C:/tmp/s99-pr.mjs`. The P1 dashboard code was written before its tests
  were seen red: the tests were then run red against `e1c2307` in a clean worktree before the
  commit.

## The review (CLAUDE.md compensating control 5)

Reviewers and verifiers on Sonnet, the reviewers of code in isolated worktrees, the fixed
prompts; one verifier per finding (every list-1 entry not *covered*, every list-2 and list-3
entry); a second fresh pass after the security fixes of the agents' and tokens' pages.

- **SPEC-026's Amendment 2026-11-30** (working tree, before `d16148b`): Claude Code's pass: the
  quoted runbook sentences exist verbatim (`agent-identity.md:40`, `:42`, `:46`, `:57`), the
  `CHECK` at `0010_agent_certificates.ts:51-53`, the threat model's amendment at `:767`, `:774`,
  `:782`. The reviewer: list A empty; list B five, none blocking: B1, the Amendment 2026-11-22's
  item 2 names "the sentences that say the release shows it in a log line alone", which Session
  98 had already reworded (kept: an amendment's text, read as naming the copy flag's sentence).
- **The route** (`d16148b..e1c2307`):

| Criterion | Test | Verdict |
|---|---|---|
| dashapi_ac_008, 204 and the database's time, a second 409 `already_revoked` | `dashapi-ac-008-agents.test.ts:280` | covered |
| dashapi_ac_008, `agent.revoke` written, no reason in it | same, `:310` | covered |
| dashapi_ac_008, the next heartbeat `403 agent_revoked` through ingest | same, `:397` | covered |
| the reason's 1 to 500 code points, NUL refused | same, `:327`, `:338` | covered |
| 503 when the audit row fails, the agent unchanged | same, `:354` | covered |
| dashapi_ac_001, the route's row and its non-canonical id | `dashapi-ac-001-roles.test.ts:169`, `:442` | covered |
| deploy_ac_004, the route as `cg_api` | `deploy-ac-004-005-postgres.test.ts:876` | covered |

  Red first: 19 failed, each on the route not found, 169 passing. The reviewer: every criterion
  covered; four list-2/3 notes verified, none blocking (the `FOR UPDATE` lock briefly orders a
  revocation with the agent's own row update: benign).

- **`/agents`** (`e1c2307..39f2a93`, then `e1c2307..af7db7b`):

| Criterion | Test | Verdict |
|---|---|---|
| dash_ac_010, a viewer: no page, no entry | `dash-ac-010-agents.test.tsx:115`; `dash-ac-010-navigation.test.tsx:99` | covered |
| dash_ac_010, an analyst: the page, no revocation | `dash-ac-010-agents.test.tsx:121` | covered |
| dash_ac_010, an admin: the revocation on an active agent | same, `:130`, `:256` | covered |
| §9 phase 3, the columns and the copy flag | same, `:149`, `:166`, `:176`, `:186` | covered |
| §9 phase 3, the state and token filters | same, `:202`, `:220`, `:227`, `:237` | covered |
| the revocation's reason, code points | same, `:274` | covered |
| dash_ac_009, the handler | `dash-ac-009-mutations.test.ts:144` (the shared table) | covered |
| against the api, org `default` | `fleet-api.test.ts:141` to `:180` | covered |

  Red first: the four files failed on the page, handler and module missing and the entry absent,
  16 earlier tests passing. The reviewer and 13 verifiers: none blocking; three fixed (`af7db7b`).
  The second pass and 11 verifiers: none blocking; the warning's wording fixed in `57445fd`. Kept:
  the 400 message says "characters" (the page speaks to people; the bound is checked in code
  points), the runbook's steps no test reads.

- **`/tokens`** (`af7db7b..57445fd`, then `af7db7b..b7c1a35`):

| Criterion | Test | Verdict |
|---|---|---|
| dash_ac_012, shown on the issuing page with its warning, nowhere else | `dash-ac-012-tokens.test.tsx:123` | covered |
| dash_ac_012, a reload does not show it | same, `:148` | covered (by a remount; the token lives in the view's state alone) |
| §9 phase 3, one use or several, the bounds | same, `:168`, `:180` | covered |
| §9 phase 3, withdrawal, the agents it enrolled | same, `:198`, `:213`, `:222` | covered |
| an unreadable 201 | same, `:234` | covered |
| dash_ac_010, an admin's Tokens entry | `dash-ac-010-navigation.test.tsx:99` | covered |
| dash_ac_009, the two handlers and the integers | `dash-ac-009-mutations.test.ts:152`, `:161`, `:415` | covered |
| against the api | `fleet-api.test.ts:201` to `:236` | covered |
| R13 restated (#179), the §9 line | `threat-model.md:328`, `:310` | covered (by reading) |

  Red first: the four files failed on the page, handlers and module missing and the entry
  absent; the unreadable-201 test failed against `57445fd` (`Unable to find role="alert"`). The
  reviewer and 12 verifiers: none blocking; two fixed (`b7c1a35`). The second pass and 9
  verifiers: none blocking. Kept: a 429 reads as "unavailable"; a token issued stays on screen
  across the list's pages until **Done** (it is still the page that issued it).

- **The audit log's route** (`b7c1a35..8b6b5cc`): dashapi_ac_012's audit half,
  `dashapi-ac-012-audit-log.test.ts:127` (205 as 200 and 5 and more), `:155` (the columns,
  `user_email` at the page's build), `:194` (the filters, another org's rows), `:229` (`audit.read`
  with its filters before the answer, a page with its own row), `:258` (503, no rows), `:271` (400,
  no row); dashapi_ac_001 `dashapi-ac-001-roles.test.ts:146`; deploy_ac_004
  `deploy-ac-004-005-postgres.test.ts:876`: all covered. Red first: 11 failed, each on the route
  not found. The reviewer: ten criteria covered; 7 verifiers, none blocking; no fix.
- **`/audit`** (`8b6b5cc..59beba3`): `dash-ac-010-audit.test.tsx:116` (no page for an analyst or
  a viewer), `:125` (an admin's), `:146`, `:155` (the session alone and `X-Forwarded-For`), `:169`,
  `:192`, `:204` (the filters), `:216` (400), `:225` (503 said, no row), `:236` to `:301` (tabs,
  rows, pages); `audit-api.test.ts` against the api; the Audit entry in the navigation test.
  Red first: the three files failed on the page and module missing and the entry absent. The
  reviewer and 11 verifiers: none blocking; no fix. Kept: the First page link is not asserted;
  a filter dropped is not said (the lists do the same); `detail` values are rendered as strings,
  which `appendAudit` alone writes; Next's prefetch does not render a `force-dynamic` page without
  a `loading.tsx` (so no `audit.read` row is written by a prefetch) — a `loading.tsx` added to
  `/audit` would reopen it.

## Gates and CI

- `services/api`: on `e1c2307`'s tree, typecheck, lint and build `0`, "entrypoints ok", "Test
  Files 71 passed (71)" / "Tests 696 passed (696)"; on `8b6b5cc`'s, the same, "Test Files 72
  passed (72)" / "Tests 707 passed (707)".
- `dashboard`, build, typecheck and lint `0` on each tree: `39f2a93` and `af7db7b` "Test Files 23
  passed (23)" / "Tests 572 passed (572)"; `57445fd` "Test Files 24 passed (24)" / "Tests 647
  passed (647)"; `b7c1a35` "Tests 648 passed (648)"; `59beba3` "Test Files 26 passed (26)" /
  "Tests 668 passed (668)". `af7db7b`'s suite ran on its own clean worktree.
- The bundle and runbooks bullet, on `e1c2307`, `39f2a93`, `af7db7b`, `57445fd`, `8b6b5cc` and
  `59beba3`'s trees: `pnpm install --frozen-lockfile --ignore-scripts` `0`, "licences admitted:
  438 packages", deploy tests 64, 60 pass, 0 fail, 4 skipped.
- Rust, for `install.md` (`39f2a93`, `af7db7b`): `cargo test -p cg-setup --test
  install_ac_002_setup_runbook` "test result: ok. 2 passed; 0 failed".
- markdownlint `0` on every Markdown file touched.
- rust-ci's runs on PR #170 and on `39f2a93`'s push passed the 10-minute mark of *CI monitoring*
  (the Windows job's ignored and SCM tests, run because `install.md` changed); each was waited
  for and ended green, which Manuel was told in the turn.
- No change touched the capture or detection path or the schema of `alerts` or `cges_events`: no
  elevated gate.
- CI, each push, the REST fallback:

```text
SHA d16148b (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA e1c2307 (PR #169)
  markdown-lint, ts-ci, deploy-ci -> success
Verdict: ALL GREEN
SHA e1c2307 (push, main)
  markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA 39f2a93, af7db7b, 57445fd, b7c1a35 (PR #170, one push each)
  ts-ci, markdown-lint, deploy-ci, rust-ci -> success each
Verdict: ALL GREEN
SHA 39f2a93 (push, main)
  ts-ci, markdown-lint, rust-ci -> success
Verdict: ALL GREEN
SHA af7db7b, 57445fd, b7c1a35 (push, main, one push each)
  markdown-lint, ts-ci -> success each
Verdict: ALL GREEN
SHA 8b6b5cc (PR #171)
  markdown-lint, ts-ci, deploy-ci -> success
Verdict: ALL GREEN
SHA 8b6b5cc (push, main)
  markdown-lint, ts-ci -> success
Verdict: ALL GREEN
SHA 59beba3 (PR #172)
  markdown-lint, ts-ci, deploy-ci -> success
Verdict: ALL GREEN
SHA 59beba3 (push, main)
  ts-ci, markdown-lint -> success
Verdict: ALL GREEN
```

## Test baselines

- `dashboard`: 668 tests, 26 files (525 in 21 at Session 98's close).
- `services/api`: 707 tests, 72 files (677 in 71).
- `services/ingest`: unchanged, 576 tests, 102 files.
- Rust, unelevated: unchanged, 649 passed, 11 ignored.

## Debts

- Closed: **#179**, by `57445fd` (R13 restated whole by the Amendment 2026-11-20 (SPEC-026)'s
  text), with the §9 line's clause in `b7c1a35`.
- Opened: none.
- Open at close: **52**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines
  (M3); a penetration test; #99, #124 and #125.

## How Session 100 resumes

1. Run the start protocol: `main` is this close's commit, the branch `main` alone, no PR; 52 open
   debts; 22 ADRs / 25 SPECs; whether the terminal is elevated (`whoami /groups` from PowerShell).
2. **F4's agent half** (roadmap step 4's last part): its SPEC-024 amendment first (the renewal's
   write of the identity, SPEC-025's *Depends on*), then the agent's renewal under the elevated
   gate; the commit that lands it updates R5 (`:320`) to the Amendment 2026-11-20 (SPEC-025)'s
   closing, as the Amendment 2026-11-22 (SPEC-025, SPEC-026) says, and the certificates' line
   (`:311`).
3. **SPEC-026's runbooks branch**, before the release (its *Out of scope*): the users' creation
   from the dashboard in `install.md`, the audit view in `forensic-verification.md`, the personal
   data of `data-protection.md` beyond what this session corrected; and the tokens' page beside
   `issue-token` in `install.md`.
4. Then roadmap step 5, the custody verb for the setup's hosts (#166).

- This close's push: CI on its SHA (`event=push`), reported in the turn.
