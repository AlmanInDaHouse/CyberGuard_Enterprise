# Handoff — Session 101

Session 101, 2026-12-03, landed SPEC-026's runbooks (the users' invitations, the tokens' page, the
audit view and the personal data, PR #175) and SPEC-024's Amendment 2026-12-03, which restates the
custody verb for the setup's hosts (roadmap step 5's contract, debt #166), on Manuel's choices and
approval of that day. The verb's code is next. No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `eea50f3` (Session 100's close and its roadmap line), clean, no
  stash; the only branch `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 51 open debts, no Known
  CI debt. The tip's CI: `markdown-lint (push) -> success`, and the scheduled `deploy-ci` and
  `dependency-audit` on it `success`. The repo agreed with Session 100's handoff.
- Claude Code's terminal was **elevated** this session (`whoami /groups` from PowerShell: high
  mandatory level, `S-1-16-12288`), unlike Session 100's. No Rust suite ran whole in it: the only
  Rust test run was `install_ac_002_setup_runbook`, which reads Markdown. The eight Rust tests that
  expect Windows to refuse an access fail in an elevated terminal (CLAUDE.md, *Environment facts*).
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - PR #175 by fast-forward: `7afc173`, `45020e1`, `f874f44`, SPEC-026's runbooks;
  - `1edb56a`, SPEC-024's Amendment 2026-12-03, straight to `main` after Manuel's approval of
    its text at `babc3ed`;
  - this close's commit.
- Branches: `main` alone. PR #175 closed (merged by fast-forward), its branch deleted, local and on
  origin; the owner-review branch `docs/spec-024-amendment-2026-12-03` (`babc3ed`) deleted after
  its landing passed the guard below. The reviewers' worktrees were removed after their junctions
  were checked.
- Catalogs: 22 ADRs / 25 SPECs; SPEC-024's catalog names its Amendment 2026-12-03.

## What landed

- **SPEC-026's runbooks** (PR #175; its *Out of scope*, and Session 99's handoff for the tokens'
  page):
  - `docs/operations/install.md`: later users created by an admin on the dashboard's users page
    (the invitation's link, 72 hours, the QR code and the password, a new invitation, a
    withdrawal, a reset, roles and status, the audit rows); the host's command kept as the org's
    way back when no admin can sign in, its blocks and ids unchanged; *Recover an interrupted
    confirmation* scoped to a user the host's command created, and its false "authenticated
    TOTP-reset route of SPEC-008" replaced by the reset; the tokens' page beside `issue-token`
    (one use for 15 minutes, or 2 to 1000 uses for 1 to 168 hours, the list, the withdrawal, the
    audit rows); the release's remaining gates.
  - `docs/operations/forensic-verification.md`: the export's and the report's downloads in an
    incident's *Triage* panel; the server's record readable by an admin, its false "No route serves
    it … cannot read it" replaced; a new subsection, *The audit view* (filters, columns, the
    `audit.read` row, the triage history, and its limits: no hash chain, no signature, no copy).
  - `docs/operations/data-protection.md`: the audit log's details, the users' unset credentials,
    the invitation's counter, the assignee list and its conditions, where one user appears, and the
    false "what its later routes will use" removed.
  - `docs/operations/agent-identity.md`: a token's identifier also on the tokens page.
  - `docs/operations/README.md`: the index rows and the release's remaining gates.
- **SPEC-024's Amendment 2026-12-03** (`1edb56a`): `cg-setup custody` restated for the setup's
  hosts, paragraphs A to J. Modes `show`, `in-place` and `aside` (`legacy` and `executable` are 40);
  every staging or legacy directory, `migration.json`, and an `agent.toml`, `server-ca.pem` or
  console file another account owns are foreign; `in-place` takes a `<P>` and data root *in reach*
  (owned by SYSTEM or Administrators, listable, their DACL writable) and `aside` every other `<P>`,
  creating `<P>` again closed; both act with the product service stopped or absent, under the
  instance lock; the verb writes no owner of an object it did not create, and no DACL but `<P>`'s
  and the data root's, the hard-link repair deleting names alone; the dry run names each identity
  it would move, and the runbook has an admin revoke that agent; identification-level opens
  (#171); the threat model's entries quoted whole, landing with the runbook (J), R17 closed with its
  residual accepted.

## Decisions

### Manuel's

- 2026-12-03, the session's work order (his prompt): the start protocol, the runbooks branch, then
  roadmap step 5 with its contract rewritten first, what touches his list presented first.
- 2026-12-03, the four choices put to him before the text, each in the recommended option:
  `legacy` folded into `in-place` ("Plegar en in-place (Recomendado)"); the console installation's
  branches withdrawn, `aside` moving such a `<P>` whole ("Quitarlas; aside lo mueve
  (Recomendado)"); `in-place` refusing a foreign owner and `aside` acting with the service stopped
  ("Estrechar y relajar (Recomendado)"); the whole verb built in step 5 ("Verbo entero en el paso
  5 (Recomendado)").
- 2026-12-03, the amendment's text: "Sí, apruebo babc3ed con R17 cerrado con residual".

### Anticipated (Claude Code)

- **The runbooks keep the host's user command and its blocks.** `install.test.mjs` executes every
  server block in a fixed order; the command stays the org's way back (an admin cannot reset their
  own account). Discarded: removing the `later-user` and `confirm` blocks, which would change
  SPEC-023 deploy_ac_021's test.
- **The tokens' page beside the command, the command first.** The first token is issued before any
  admin can sign in, and the test executes the command. Discarded: the page as the only route.
- **One commit for the runbooks, review fixes as commits of their own.** Discarded: one commit per
  file, which would have tripled the CI runs of `rust-ci` that `install.md` triggers.
- **The custody verb's amendment restates by lettered paragraphs (A to J)** that read, withdraw or
  keep the Amendment 2026-11-19's points and the (second)'s sections, and quotes the threat model's
  entries whole, to land with the runbook. Discarded: a new numbered list, which clashed with
  "point N" (round 1), and a separate threat-model amendment now, which would state a repair before
  it exists.
- **The amendment lands as one commit on `main`**, the reviewed text of `babc3ed` plus the approval
  sentence and the catalog's status (guard below). Discarded: cherry-picking the branch's six review
  commits, which hold intermediate texts.

### Reactive corrections

- **Runbooks, the review:** the downloads sit in the *Triage* panel, not under a *Downloads*
  heading; an `access.denied` row comes only from a request the dashboard never makes; the outcome
  filter's labels; an auditor reads the view with an admin; removing the volumes removes the log;
  a completed or disabled user's invitation is not reissued by *New invitation*; the invitation's
  failures count against the address; enabling ends sessions too; the assignee list's conditions;
  the TOTP replay keys; the report's assignee email; a token's identifier on the tokens page. A
  clause "the forensic exports hold no email address" was written and removed before its commit:
  a logon event may carry a user principal name.
- **The amendment, round 1:** "only a directory's DACL" clashed with the Amendment 2026-11-18,
  point 4's file DACL, and "point N" was ambiguous; `in-place` had no route with the service absent
  on a first installation; `aside` left `<P>`'s name free (it now creates it again).
- **Round 2:** the hard-link repair's protected DACL would have given the service's protection to a
  file of SYSTEM's another account moved in and can write (laundering it into an accepted
  `agent.toml`): the repair now deletes names alone; an entry twice and a directory whose DACL
  cannot be written had no mode (*in reach*; `aside`); the dry run names an identity it would move.
- **Round 3:** a case-sensitive pair, a SYSTEM mark of another kind, a console file another account
  owns diverting a host to `aside`, a missing `<P>`, the inputs' directory's open, R5's renewal of a
  kept key, a token in a moved `agent.toml`, R17's residual.
- **Round 4:** any case-only pair is twice; a staging or legacy directory named in the dry run; the
  staged files in the not-repaired rule; the dry run again after a close; the volume's space.
- **Discipline slip:** one edit of `install.md` ran as a node script from a heredoc holding
  backquotes, against the session's rule (scripts by Write); its output was checked against the
  diff and found intact, and every later edit used Edit or a script written with Write.

## The review (CLAUDE.md compensating control 5)

Reviewers, verifiers and lenses on Sonnet, in isolated worktrees.

- **PR #175**, contract: SPEC-026's *Out of scope* runbooks item and Session 99's handoff, stated as
  a defect (the runbooks describe the dashboard and api as built, and keep every block, id and
  heading the tests read):

| Criterion | Where | Verdict |
|---|---|---|
| Users' creation from the dashboard | `install.md` *Later users*, against `users-admin.tsx`, `invitation-form.tsx`, `auth/service.ts` | covered, as prose (no test reads prose) |
| The tokens' page beside `issue-token` | `install.md` *On the server*, against `tokens-admin.tsx`, `fleet/tokens.ts` | covered, as prose |
| The audit view | `forensic-verification.md` *The audit view*, against `audit/page.tsx`, `audit-views.tsx`, `triage/service.ts` | covered, as prose |
| The personal data | `data-protection.md`, against the migrations and routes | covered, as prose |
| Blocks, ids and headings kept | `install.test.mjs`, `operations.test.mjs`, `upgrade.test.mjs`, `install_ac_002_setup_runbook` | covered (local gate below) |

  The fixed-prompt reviewer: list 2 empty; list 3 the release-gate wording (consistent with the
  handoff), the recovery guidance (matches the code) and five precisions, fixed. Four verifiers,
  one per file, checked every added sentence against the code: 7 partly, fixed in `45020e1`; a
  verifier of `45020e1`: 12 true, 2 partly, fixed in `f874f44`.

- **SPEC-024's Amendment 2026-12-03:** Claude Code's pass (each quoted clause of the Amendments
  2026-11-18, 2026-11-19, 2026-11-19 (second) and 2026-11-20 exists; `log_file.rs:31`,
  `staging.rs:78`, `windows.rs:373`, SPEC-026's revocation route); four rounds of the fixed text
  prompt with a cross-references lens and a security lens, then a final fixed-prompt pass:
  round 1 list A two items, round 2 the laundering item (security lens), rounds 3 and 4 and the
  final pass list A empty. The lenses' remaining items are fixed or disclosed in the threat model's
  entries; as in Sessions 84 and 90, they did not run dry.

## Gates and CI

- The bundle and runbooks bullet, on `7afc173`, `45020e1` and `f874f44`: `pnpm install
  --frozen-lockfile --ignore-scripts` 0, "licences admitted: 438 packages", deploy tests "tests 64,
  pass 60, fail 0, skipped 4"; `cargo test -p cg-setup --test install_ac_002_setup_runbook` "test
  result: ok. 2 passed; 0 failed".
- markdownlint `0` on every Markdown file touched.
- No elevated gate: no change touched the capture or detection path.
- The amendment's landing guard: `git diff --stat babc3ed 1edb56a -- docs/specs` "2 files
  changed, 4 insertions(+), 2 deletions(-)", the approval sentence and the catalog's status alone.
- CI, each push, the REST fallback:

```text
SHA 7afc173 (PR #175)
  rust-ci, markdown-lint, deploy-ci -> success
Verdict: ALL GREEN
SHA 45020e1 (PR #175)
  markdown-lint, deploy-ci, rust-ci -> success
Verdict: ALL GREEN
SHA f874f44 (PR #175)
  deploy-ci, rust-ci, markdown-lint -> success
Verdict: ALL GREEN
SHA 7afc173 (push, main)
  markdown-lint, rust-ci -> success
Verdict: ALL GREEN
SHA 45020e1 (push, main)
  rust-ci, markdown-lint -> success
Verdict: ALL GREEN
SHA f874f44 (push, main)
  markdown-lint, rust-ci -> success
Verdict: ALL GREEN
SHA 1edb56a (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
```

  `rust-ci` ran on each `install.md` change (its path filter), its Windows job taking 25 to 30
  minutes each time; the poll of `f874f44`'s push run was stopped once by the host's memory
  pressure and its wait resumed as a monitor.

## Test baselines

- Unchanged: Rust 690 passed, 11 ignored (Session 100, unelevated); `services/ingest` 576 tests;
  `services/api` 707; `dashboard` 668; the deploy tests 64 (60 pass, 4 skipped locally).

## Debts

- Closed: none.
- Opened: none.
- Destinations changed: **#166**, its contract restated by SPEC-024's Amendment 2026-12-03 (`1edb56a`):
  the verb's code and the runbook of its paragraph J, roadmap step 5; **#171**, the code of that
  amendment's paragraph C, in the same series.
- Open at close: **51**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines (M3);
  a penetration test; #99, #124 and #125.

## How Session 102 resumes

1. Run the start protocol: `main` is this close's commit, the branch `main` alone, no PR; 51 open
   debts; 22 ADRs / 25 SPECs; whether the terminal is elevated (`whoami /groups` from PowerShell).
2. **Roadmap step 5, the custody verb's code**, against SPEC-024's Amendment 2026-12-03, by branch
   and PR, one change at a time, each green: first #171's opens (paragraph C) and the removal of
   `nt.rs`'s owner-writing primitives; then `show` (the CLI, codes 48 and 49, the readings of D, the
   plan of E, the escaping of point 10); then `aside` (G); then `in-place` (F); each `package-ci`
   test seen red on a probe pull request first; then the runbook of J with the release's asset
   (point 11) and the threat model's entries, which close #166 and R17. The tests are the
   amendment's *Tests*; contract before code (CLAUDE.md, *Compensating controls* §1).
3. Then roadmap step 6, release preparation.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
