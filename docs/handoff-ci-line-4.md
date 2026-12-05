# Handoff — CI line 4

The CI line's fourth turn, 2026-12-04 to 2026-12-05, worked beside custody's Session 105, which
ran in the main directory and its own worktrees. The turn's work order was step 2 of
`docs/handoff-ci-line-3.md`'s *How the CI line resumes*: R1. Manuel approved R1's contract and
CLAUDE.md's wording on 2026-12-05. Since R1's change, `cg-setup`'s SCM tests run in a rust-ci job
of their own, beside the Windows job. No tag was pushed, and the release freeze stays.

## Start and resulting state

- **Start:** `main` = `origin/main` = `c5adc4c` (custody's Session 104 close), clean, no stash.
  - The branches: `main`, and the line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `aabb18c`, named by `docs/handoff-ci-line-3.md`. No pull request was open.
  - The tip's CI, by SPEC-027's tool from `main` (`push --sha c5adc4c --before 200aba6`, the
    `before` read from the repository's activity): `markdown-lint → PASS` (run 47397077323),
    every other workflow `NOT_APPLICABLE`, `Verdict: ALL GREEN`.
  - Counts: 22 ADRs / 26 SPECs, 51 open debts, no *Known CI debt*. The repo agreed with both
    series' latest records.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Custody.** Session 105 ran from the turn's start to `b759a1e`, its close. It landed `cb77d3b`,
  `b6dfc87` and `347425f` and its close; this line held its pushes until then. Messages went both
  ways before each push to `main`.
- **Worktrees:** the line worked in `C:/Users/manul/cg-ci-land` (detached HEAD), with
  `C:/Users/manul/cg-ci-review` for the reviewers, removed at the close.
- **Landed on `main`,** one commit per push, CI green on each (`event=push`):
  - `414a374`, docs only, straight to `main`: SPEC-024's Amendment 2026-12-04 (third) and its
    catalog row;
  - `637ad8c` (PR #197, closed as merged by fast-forward): rust-ci's new job, CLAUDE.md's wording,
    the workflows' README and `cg-setup`'s own text;
  - this record's commit.
- **Branches:** `main` alone. The probe's branch (`probe/r1-setup-scm-ab`), the owner-review
  branch (`docs/r1-setup-scm-job`) and PR #197's branch are deleted on origin; the line made no
  local branch.
- **Catalogs:** 22 ADRs / 26 SPECs, unchanged in number. SPEC-024's row names the third
  amendment of 2026-12-04.
- **The release:** no tag; the freeze stays.

## What landed

### SPEC-024 Amendment 2026-12-04 (third), `414a374`

- **The venue.** `cg-setup`'s SCM tests (`package_setup_service`, 42 tests) run in a rust-ci job
  of their own on `windows-latest`, beside the Windows job, with the command they had. The agent's
  service and SYSTEM tests stay in the Windows job.
- **What does not change:** the tests, their feature and command, one test at a time, their guard,
  rust-ci's triggers, clippy's compile of these targets, the local and elevated gates.
- **Red evidence** for a new test of the target is seen on a probe, in this job; CLAUDE.md's
  control 1 says so.
- **What reverts it:** a failure that comes from the job's runner, not from the code under test.
- **Residuals:** one more Windows runner a run, inside the account's cap of 20; the 42 tests'
  shards; the bundle job as the next lever.

### R1's change, `637ad8c` (PR #197)

- **`rust-ci.yml`:** the Windows job loses its step that ran `package_setup_service`. A new job,
  `check-windows-setup-scm` ("cg-setup's SCM tests (windows)"), has the Windows job's pinned
  checkout and toolchain, a Rust cache of its own saved only from a push to `main`, and
  `timeout-minutes: 40`.
- **CLAUDE.md** (Manuel's approval): compensating control 1, two sentences of *Environment facts*
  (`:53`, `:54`), and the *Local pre-commit gate*'s opening paragraph and Windows bullet (now
  *Windows CI jobs*).
- **Other text:** `.github/workflows/README.md`'s rust-ci row; `agent/cg-setup/README.md`, the
  `scm-tests` comment in `agent/cg-setup/Cargo.toml`, and the header of
  `agent/cg-setup/tests/setup_service/mod.rs`.

## The A/B probe and the measurements

**Probe pull request #193** (`0205a66`, run 47425351047, closed without landing) ran both layouts
in one run of rust-ci, on the merge commit `16bef96`:

| Layout | Job | Its `package_setup_service` | Build | Tests |
|---|---|---|---|---|
| A, the step in the Windows job | 27.5 min | 15.1 min | 10.1 s (cache restored) | 894.1 s |
| B, a job of its own | 17.0 min | the whole job | 1 min 38 s (no cache) | 890.3 s |

- The same 42 tests, each passed in both; the two lists of names and results are identical.
- The same runner image (`windows-2025-vs2026` 20261129.326.1), PowerShell 7, the same step
  environment, and the same Cargo hash of the test executable
  (`package_setup_service-5ad0f43e1bc90099`).
- The Windows job without the step: 12.4 minutes.

**The critical path of a change that runs rust-ci and package-ci both,** five runs since D5:

| Run | rust-ci | package-ci | Longer |
|---|---|---|---|
| `8203c9a`, pull request | 28.1 | 17.6 | 28.1 |
| `8203c9a`, push | 25.7 | 21.1 | 25.7 |
| `cb77d3b`, pull request | 25.4 | 22.3 | 25.4 |
| `b6dfc87`, pull request | 26.4 | 20.6 | 26.4 |
| `b6dfc87`, push | 24.4 | 25.2 | 25.2 |

- With R1, an estimate: rust-ci about 16 to 17 minutes. Such a change then waits for package-ci:
  a median of 21.1 against 25.7, about −18 %. A change that runs rust-ci without package-ci gains
  about −40 %.
- **The bundle job under D5:** 16 successful runs, 17.6 to 29.8 minutes, median 21.0. It grew
  after custody's `200aba6` added the custody verb's tests to it (21.9 and 29.8 minutes).

**The first runs with R1** (`637ad8c`), in minutes:

| Run | rust-ci | Its Windows job | Its new job | package-ci | Longer |
|---|---|---|---|---|---|
| Pull request #197 | 17.5 | 11.7 | 17.5, no cache | 21.4 | 21.4 |
| Push to `main` | 16.7 | 9.7 | 16.7, no cache | 21.5 | 21.5 |

- Both waited for package-ci, as estimated: 21.4 and 21.5 minutes, against 25.2 to 28.1 for the
  five runs before R1.
- The push saved the new job's cache, 251 MB (`v0-rust-check-windows-setup-scm-...`), and its next
  runs restore it.

## Decisions

### Manuel's

- **2026-12-05, "si a la rama":** R1's branch, SPEC-024's Amendment 2026-12-04 (third) and
  CLAUDE.md's wording of compensating control 1, *Environment facts* and the *Local pre-commit
  gate*. It landed with the approved trees: the two commits were remade with `git commit-tree` on
  the trees of `ee53ccb` and `7b5ee7c`, the marker stripped from their subjects.

### Anticipated (Claude Code)

- **The A/B as a probe before the contract,** closed without landing, as P0 was for D5. Discarded:
  the A/B inside the implementation's pull request, which would come after the contract and leave
  Manuel without its data.
- **A job of its own with a cache of its own,** saved from `main` alone like the others. Discarded:
  restoring the Windows job's cache by a shared key, which mixes two jobs' keys to save one cold
  build of 1 minute 38 seconds.
- **`timeout-minutes: 40`** for the new job: at least twice the step's p95 (15.4) plus its setup, by
  P1's rule. The Windows job's 60 stays until it is measured without the step.
- **Two commits, each true at its own SHA.** The amendment (a contract) first, straight to `main`;
  CLAUDE.md's wording, which describes where the tests run, with the change that moves them.
  Discarded: CLAUDE.md with the amendment, false until the change landed.
- **The bundle job's timeout not lowered this turn,** though it has 16 runs under D5: custody's
  tests made it longer during the turn, and its p95 is still moving.

### Reactive corrections

- **The first text review found `agent/cg-setup/README.md` still naming the Windows job.** A
  `git grep` found two more, the `scm-tests` comment in `Cargo.toml` and the test module's header.
  The three changed with the code, and the amendment's *Effect* names them.
- **41 tests in the audit's run, 42 on the probe.** The target gained its 42nd test in `200aba6`;
  the amendment says so.
- **The projected gain was first given to Manuel as about −40 %.** The runs of custody's
  `cb77d3b` and `b6dfc87` showed that a change that runs both workflows would wait for package-ci:
  about −18 %. The amendment gained the five runs and the bundle residual, and Manuel was told
  before his approval.
- **An edit that ended mid-line** left a 124-character comment line in `Cargo.toml`; the second
  text review found it, and it was rewrapped.
- **The local gate on the rebased tree was stopped** under memory pressure: a `rustc` exited with
  `STATUS_DLL_INIT_FAILED` (0xc0000142), and Claude Code reaped the script. Run again on the final
  tree (`637ad8c`), it passed.

## The review (CLAUDE.md compensating control 5)

The contract of the code change is SPEC-024's Amendment 2026-12-04 (third). The amendment itself
went through the text review, with CLAUDE.md's wording and `cg-setup`'s own text.

**Claude Code's own pass** (the matrix, the change `73f2bba` against the amendment; the lines are
`.github/workflows/rust-ci.yml`'s on `main`):

| Criterion | Evidence | Verdict |
|---|---|---|
| 1. A job of its own on `windows-latest`, today's command | `:119-136`; probe #193's job B: 42 passed | covered |
| 1. The Windows job no longer runs them | one `package_setup_service` left, in the new job | covered |
| 1. No `needs:`, no `if:`; the same triggers | `:119-136`; `on:` untouched by the diff | covered |
| 1. The runner: built-in Administrator, PowerShell 7 | B's log: `pwsh.EXE`; the same image as A's | weak |
| 1. The Windows job's toolchain; a cache of its own | `:128-133` as `:77-82`; B: "No cache found" | covered |
| 1. rust-ci fails when any job fails | GitHub's semantics; `requiredJobs` gives three jobs | covered |
| 2. Nothing else changes | the agent's steps, `on:` and clippy untouched | covered |
| 3. Red evidence in this job; control 1 says so | CLAUDE.md's control 1 as changed | covered |
| 4. What reverts it | a rule, no code | n/a |

- **The runner's account, weak.** The log does not print it. The tests create and delete services,
  which needs an administrator, not RID 500 as such. Does not block: the job sets no shell and no
  account, as the Windows job sets none, and both ran on the same image.

**The code reviewer** (Sonnet, the fixed prompt, `c5adc4c..73f2bba`): no criterion contradicted,
nothing in list 2, and no change to authentication, authorization, cryptography, privileges or the
data `cg-agent` collects. Dispositions:

- **The runner's account, weak:** as in the own pass.
- **Point 3, missing:** a rule for future tests; this change adds none. Does not block.
- **`:1914` and `:4355-4356` still read "the Windows job".** Does not block: an amendment leaves the
  original text, and its *Effect* supersedes it.
- **CLAUDE.md's wording needs the owner's OK.** Both commits carried `NOT YET RATIFIED` until
  Manuel's approval.
- **The timings and the cap of 20 cannot be checked in the repository.** They are the probe's run
  and the audit's data, cited.

**The text reviewer, round 1** (Sonnet, the fixed prompt, `c5adc4c..73f2bba`): list A empty.
List B and dispositions:

- **B1, `agent/cg-setup/README.md:11` still named the Windows job.** Fixed, with the two other
  places a `git grep` found: the `scm-tests` comment in `Cargo.toml` and the header of
  `tests/setup_service/mod.rs`. The amendment's *Effect* names them.
- **B2, the workflows' README said "in two jobs" and then "a third job".** Fixed: "in two of its
  three jobs".
- **B3, 41 tests and then 42.** Fixed: the target's `TESTS` table has 41 entries at `200aba6^` and
  42 at `200aba6`, and the amendment says so.
- **B4, figures the repository does not hold:** cited.
- **B5, `timeout-minutes: 40` is not in the SPEC.** Does not block: a value of the job, by P1's
  rule, in *Decisions*.
- **B6, whether the verdict tool knows a third job.** It derives the jobs from the workflow file.
- **B7, the new job builds before it tests:** as the probe's job B did.

**The text reviewer, round 2** (`c5adc4c..036a82a`): list A empty. List B and dispositions:

- **B1 and B2, two comments not rewrapped.** Fixed.
- **B3, the figures, and "−40 %" for 27.5 to 16-17 minutes (−38 to −42 %):** an estimate, "about".
- **B4, the timeout:** as round 1's B5.
- **B5, no probe procedure for the new job.** Does not block: control 1 states it, as for the
  Windows job.
- **B6, the new job's first runs on pull requests build cold.** Does not block: a pull request's run
  restores the cache `main` saved. Only the landing pull request's run is cold.
- **B7, point 4's failure mode is a hypothesis.** By design: it names what would revert the change.

**The text reviewer, round 3** (`c5adc4c..5efe6e3`, after the five measured runs and the bundle
residual were added): list A empty; it checked the arithmetic again (−40 %, −18 %, about 2
runner-minutes). List B and dispositions:

- **B1, the figures:** as before.
- **B2, "the first run of each branch builds cold."** Does not hold, as round 2's B6.
- **B3, "Windows job" for the agent's tests and "Windows jobs" for both:** each is true of what it
  names.
- **B4, the timeout:** as before.
- **B5, no bullet in the catalog's *Dependencies*.** Does not block: that list holds cross-SPEC
  dependencies, and neither earlier amendment of 2026-12-04 has one.
- **B6, the verdict tool's fixtures** embed old workflow blobs; the tool derives the jobs from the
  file, and its tests passed 113 of 113 on the change.

**Its limit.** The reviewers share Claude Code's model. Manuel read the branch before his approval.

## Gates and CI

- **Contract before code (compensating control 1).** This change adds no test and changes no test's
  code: it moves the venue of 42 tests that already have their red evidence (probes #101, #103, #105,
  #107 and #108). The A/B probe #193 is the evidence that they run the same in the new job.
- **The local gate, on `637ad8c`'s tree,** before its pull request:
  - `cargo fmt --all -- --check`: exit 0;
  - `cargo clippy --all-targets --all-features -- -D warnings`: exit 0;
  - `cargo test --all`: exit 0, 771 passed, 0 failed, 11 ignored;
  - `node .github/scripts/agent-version-matrix.mjs`: "agent version matrix: all steps passed";
  - the bundle bullet: `pnpm install --frozen-lockfile --ignore-scripts` exit 0, "licences
    admitted: 438 packages", the deploy tests 65, 61 passed, 0 failed, 4 skipped;
  - `node --test .github/ci/test/ci-verdict.test.mjs`: 113 passed;
  - `markdownlint-cli2` on the changed Markdown: 0 issues; `git diff --check`: clean.
  - The same gate had passed on the tree before the rebase onto `b759a1e` (771 passed). Its first
    run after the rebase was stopped under memory pressure (*Reactive corrections*).
- **The amendment** (`414a374`): `markdownlint-cli2` on its two files, 0 issues.
- **The landing guards.** `414a374` and `637ad8c` were remade on the approved trees: `git diff
  --quiet` against `ee53ccb` and `7b5ee7c` returned 0. The rebase onto `b759a1e` kept both
  patches: their `git patch-id --stable` values are equal before and after. `637ad8c` landed by
  fast-forward, its parent `main`'s tip; `git diff --quiet b1299cb 637ad8c`, against the tested
  merge, returned 0.
- **No elevated gate:** no change touched the capture or detection path.
- **The owner-review branch** was pushed five times with no pull request open, so no workflow
  ran. Each push is in the ledger.

**CI,** each SHA judged by the tool from `main` (blob `f8cd4e1`), with every run's jobs:

```text
SHA 0205a66 (pull_request #193; head 0205a66, base c5adc4c, merge 16bef96, tree 47d0832)
  ci-tools → PASS          run 47425351002
  rust-ci → PASS           run 47425351047 (the A/B: job A 27.5 min, job B 17.0 min)
  every other workflow → NOT_APPLICABLE
Verdict: ALL GREEN (a probe, closed without landing)
SHA 414a374 (push; base b759a1e, tree af206ae)
  markdown-lint → PASS     run 47451048372
  every other workflow → NOT_APPLICABLE
Verdict: ALL GREEN
SHA 637ad8c (pull_request #197; head 637ad8c, base 414a374, merge b1299cb, tree 05d146c)
  ci-tools → PASS          run 47451873034
  dependency-audit → PASS  run 47451872899
  deploy-ci → PASS         run 47451872956
  markdown-lint → PASS     run 47451872868
  package-ci → PASS        run 47451872964
  rust-ci → PASS           run 47451872881
  ts-ci → PASS             run 47451873006
Verdict: ALL GREEN
SHA 637ad8c (push; head 637ad8c, base 414a374, merge none, tree 05d146c)
  ci-tools → PASS          run 47454698294
  dependency-audit → PASS  run 47454698359
  markdown-lint → PASS     run 47454698268
  package-ci → PASS        run 47454698269
  rust-ci → PASS           run 47454698297
  ts-ci → PASS             run 47454698319
  deploy-ci → NOT_APPLICABLE (no push trigger); infra-ci, release, schema-validation → NOT_APPLICABLE
Verdict: ALL GREEN
```

## Test baselines

- `cargo test --all` (local, unelevated, on `637ad8c`): 771 passed, 0 failed, 11 ignored.
- `node --test .github/ci/test/ci-verdict.test.mjs`: 113 passed.
- The deploy tests (all but `images.test.mjs`): 65, 61 passed, 0 failed, 4 skipped; the licence
  check: 438 packages admitted.

## Debts

- **Closed:** none. **Opened:** none. **Destinations changed:** none.
- **Open on `main` at this record:** 50, the count of `docs/handoff-session-105.md`.

## Waiting on Manuel

Nothing.

## How the CI line resumes

1. **Start.**
   - Run the start protocol. In Git Bash, the tool's `git show` needs `MSYS_NO_PATHCONV=1`.
   - Read custody's latest handoff and this record.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Work in `C:/Users/manul/cg-ci-land` or another worktree of the line's own, never in the main
     directory, and start reviewers without the Agent tool's worktree isolation.
   - Message custody's running session before any push to `main`.
2. **Measure R1.**
   - Read rust-ci's runs since `637ad8c`: each job's time, the new job's with its cache restored,
     and the jobs' queue times, toward about ten runs.
   - Then, in a change of its own: the Windows job's `timeout-minutes: 60` and the new job's 40 can
     come to at least twice their measured p95, and rust-ci's budget of 45 in CLAUDE.md's table by
     owner review.
3. **The bundle job,** now the longer job of most changes to the agent.
   - Its timeout and package-ci's budget of 90, once custody's tests stop moving its time: at least
     twice the measured p95, in a change of their own (the budget by owner review).
   - Its shards, within the cap of 20, would shorten the critical path; they need a SPEC-024
     amendment like this turn's.
4. **The shards of `package_setup_service`** gain nothing on the critical path until the bundle job
   is shorter than the new job.
5. **Watch, and amend SPEC-027 when a case appears:** the items of `docs/handoff-ci-line-3.md`'s
   step 4 stand unchanged: a pull request whose earlier commit landed before its head's runs, the
   events API's missing pushes, and CLAUDE.md's residual wordings of *CI monitoring*.

- **This record's push:** judged by the tool from `main`, recorded in the ledger.
