# Handoff — CI line 5

The CI line's fifth turn, 2026-12-05, worked beside custody's release preparation (roadmap step 6),
first in the session that closed Session 105, then in Sessions 106 and 107. Both ran in the main
directory and their own worktrees. Manuel's request for the turn asked for four things:

- carry CI's optimization to a critical path of about 10 to 14 minutes, with the same security and
  coverage or better;
- bring the bundle job, then `cg-setup`'s SCM tests, into shards with gates that fail closed;
- prepare `main`'s protection (#181) for his ratification;
- close debt #113.

It authorized incremental optimization inside D1 to D9, SPEC-027 and CLAUDE.md. It reserved to him
the ADRs, the security guarantees, the mandatory tests, GitHub's settings and the release freeze.
No tag was pushed, and the freeze stays.

## Start and resulting state

- **Start:** `main` = `origin/main` = `477e167`, clean, no stash.
  - The branches: `main`, custody's owner-review branch `docs/tm-r6-r7-r10-accepted`, and the
    line's worktree `C:/Users/manul/cg-ci-land`, detached at `6b64852`. No pull request was open.
  - The tip's CI, by SPEC-027's tool from `main` (blob `f8cd4e1`): `push --sha 477e167 --before
    f514fea`, markdown-lint `PASS` (run 47458505881), the rest `NOT_APPLICABLE`, `ALL GREEN`; and
    `f514fea` (before `6b64852`) `ALL GREEN` too.
  - Counts: 22 ADRs / 26 SPECs, 49 open debts, no *Known CI debt*.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Custody.** The two sessions messaged each other before every push to `main`.
  - Custody landed `c8c3181`, `9fa3509`, `0192715` and Session 106's close `fce9448`, then
    Session 107's contracts `56052ce`, `bd953bf` and `b6395fe`, during the turn.
  - It handed #113 to the CI line (`9fa3509`).
  - It agreed that this line's two SPEC-024 amendments of 2026-12-05 take that date and
    "(second)". Its own amendment of the day, on an owner-review branch, will be "(third)".
- **Worktrees:** the line worked in its own worktrees and never in the main directory:
  - `cg-ci-land`, for probe #198;
  - `cg-ci-gate`, for probe #199;
  - `cg-ci-113`, for #113;
  - `cg-ci-shards`, for the bundle's shards;
  - `cg-ci-scm`, for probe #201 and the SCM shards;
  - `cg-ci-review` and `cg-ci-review2`, for the reviewers.

  All but `cg-ci-land` are removed at the close.
- **Landed on `main`,** one commit per push, each green before the next (`event=push`):
  - `cc83ca3`, docs only, straight to `main`: SPEC-027 Amendment 2026-12-05 (#113);
  - `c69af78` (PR #200, closed as merged by fast-forward): #113's pins;
  - `df3fdeb`, docs only: SPEC-024 Amendment 2026-12-05 and SPEC-027 Amendment 2026-12-05 (second);
  - `617bf30` (PR #202, closed as merged by fast-forward): the bundle job in three shards;
  - `b0f76b8`, docs only: SPEC-024 Amendment 2026-12-05 (second);
  - `3e69ab6` (PR #205, closed as merged by fast-forward): `etw_reclaim`'s retry, the fix of the
    flake that turned PR #204 red;
  - `3197deb` (PR #204, closed as merged by fast-forward): `cg-setup`'s SCM tests in two shards;
  - this record's commit.
- **The probes,** pull requests closed without landing, their branches deleted:
  - #198, the bundle job's A/B (run 47460863008, three attempts);
  - #199, the gate's semantics on GitHub (run 47461345310, three attempts);
  - #201, the SCM job's A/B (run 47463110430, three attempts).
- **Catalogs:** 22 ADRs / 28 SPECs at this record. Custody's Session 107 added SPEC-028 and SPEC-029;
  this line added none. SPEC-027's row names its two amendments of 2026-12-05, and SPEC-024's row
  this line's two.
- **The release:** no tag; the freeze stays.

## What landed

### Debt #113: `cc83ca3` and `c69af78` (PR #200)

- **`cc83ca3`, SPEC-027 Amendment 2026-12-05.** Scope item 3's hygiene covers `markdown-lint.yml`,
  `schema-validation.yml` and `infra-ci.yml`: a timeout on every job, and every action pinned by
  commit.
- **`c69af78`:** each action of the three is pinned by the commit its major tag resolved to on
  2026-12-05, so no step runs other code than before:
  - `actions/checkout` v5.1.0, the commit the other workflows already pin;
  - `actions/setup-node` v5.0.0, the same;
  - `DavidAnson/markdownlint-cli2-action` v24.2.0, which bundles markdownlint-cli2 0.23.2, the
    version CLAUDE.md names.
- **Also in `c69af78`:** each job gains `timeout-minutes: 10` (its p95 over 30 runs is 15 to 19
  seconds), and each checkout gains `persist-credentials: false`. ci-tools' hygiene list gains the
  three workflows. The workflows' README, `ci-tools.yml`'s header and
  `docs/security/dependency-review.md` say so.
- **Every workflow of the repository now pins its actions by commit.**

### The bundle job in three shards: `df3fdeb` and `617bf30` (PR #202)

- **`df3fdeb`, the contracts.**
  - SPEC-024 Amendment 2026-12-05: the setup's host test in three shards, with a gate.
  - SPEC-027 Amendment 2026-12-05 (second): a test target's shards and their gate, in scope.
    The verdict tool needs no change, built files are not passed between jobs, and no ADR changes.
- **`617bf30`, the change:**
  - **package-ci's `bundle` job** is a matrix of three shards on `windows-latest`, with
    `fail-fast: false` and `timeout-minutes: 40`.
  - **Each shard** runs the job's steps as before. It checks that its token is an elevated
    administrator's, printing its account. Then `.github/ci/test-shards.mjs` lists the target, checks
    the manifest `.github/ci/shards/package_bundle_host.json`, and runs each of its scenarios by its
    exact name in a cargo invocation of its own.
  - **`bundle-gate`,** named "The setup on the host", the single job's name, runs on `ubuntu-24.04`
    under `if: always()` with `needs: bundle`. It fails unless each of the target's tests passed
    exactly once, for the run's commit and attempt.
  - **ci-tools** runs the tool's tests.
  - **CLAUDE.md's facts** (*Environment facts*, the *Windows package* and *CI tools* bullets) and
    the workflows' README say so.

### `etw_reclaim`'s retry: `3e69ab6` (PR #205)

- **The defect.** On PR #204's run 47472925574 (job 145525539079), rust-ci's Windows job failed in
  `agent/cg-agent/tests/etw_reclaim.rs:41`. `logman query -ets` exited `0x80071068`
  (`HRESULT_FROM_WIN32(ERROR_WMI_GUID_NOT_FOUND)`) right after `logman start` had succeeded.
  - `b6dfc87` (Session 105) had moved the test from the query by name to the list after the same
    error on `cb77d3b`'s push. The list fails the same way.
  - The job and the agent's tree were unchanged by #204, and the job had passed on `844d72b`.
- **Who fixed it.** Custody's Session 107, whose test it is, asked the CI line to fix it, on terms it
  set: retry on that exit code alone, with a bound, and the assertions unchanged.
- **The fix.** A query answered `0x80071068` is asked again, up to 20 times 250 ms apart, the marquee
  harness's bound for the same answer (`11c3832`, debt #161). Past that, or on any other failure,
  the same assertion fails.
- **The evidence.** A flake shows no red on demand: the failed run and the retry's bound are the
  evidence. A re-run of #204 would have read `RERUN`, which does not land.

### `cg-setup`'s SCM tests in two shards: `b0f76b8` and `3197deb` (PR #204)

- **`b0f76b8`, the contract:** SPEC-024 Amendment 2026-12-05 (second).
- **`3197deb`, the change:**
  - **rust-ci's `check-windows-setup-scm`** is a matrix of two shards, `timeout-minutes: 30`, with
    the same account check and runner.
  - **`check-windows-setup-scm-gate`,** named "cg-setup's SCM tests (windows)", is the gate.
  - **The wiring test** covers both workflows. CLAUDE.md's *Environment facts* and *Windows CI
    jobs* bullet, and the workflows' README, say so.

## Measurements

### Before the turn

- **R1's runs since `637ad8c`:** none. Its pull request's and push's runs are the whole sample:
  rust-ci 17.5 and 16.7 minutes, package-ci 21.4 and 21.5.
- **The bundle job, the critical path.** Eight runs with the target's 21 tests (`200aba6` to
  `637ad8c`) took 20.6 to 29.8 minutes, and package-ci 20.6 to 29.9.
  - Before its tests the job spends about 4.7 minutes.
  - Its scenarios' medians sum to about 970 seconds. Four scenarios are most of it: the fresh
    installation (257 seconds, 223 to 739), the wizard's pending configuration (187), the wizard's
    installation (124) and the failed upgrades (79).
  - The fresh installation's tail is the first canary scan's cold read of 8.75 GB.
- **The SCM job:** 42 tests, 889 to 891 seconds in each run. Nine tests of 48 to 162 seconds each
  make up most of it.

### The probes: three A/B runs each

**#198** (run 47460863008), wall minutes per layout, the probe's jobs built cold:

| Attempt | O, the job | A3 | A2 | B3 |
|---|---|---|---|---|
| 1 | 24.1 | 13.6 | 18.3 | 16.0 |
| 2 | 19.3 | 14.0 | 16.7 | 17.3 |
| 3 | 23.9 | 15.4 | 18.7 | 16.1 |

- **Results.** In each attempt the 21 scenarios passed in every layout, under the same names, and
  each gate passed.
- **Runner-minutes:** O 24.1, 19.3 and 23.9; A3 39.5, 38.4 and 44.2; A2 34.2, 31.1 and 34.6; B3
  32.0, 34.0 and 33.5.
- **A cold scan per runner.** The wizard scenarios, each the first canary scan of its shard, took
  189 to 288 seconds, against 93 to 189 on one runner.

**#201** (run 47463110430), wall minutes:

| Attempt | The job | Shard 1 | Shard 2 | Tests' seconds, job / shards |
|---|---|---|---|---|
| 1 | 15.8 | 9.8 | 9.9 | 890 / 912 |
| 2 | 15.9 | 9.4 | 9.6 | 891 / 905 |
| 3 | 15.7 | 9.8 | 9.8 | 889 / 908 |

- **Results.** In each attempt the 42 tests passed in the job and in the shards, under the same
  names.
- **The runner's account.** The shards printed it: `runneradmin`, SID ending in 500,
  `BUILTIN\Administrators` enabled, the high mandatory level `S-1-16-12288`. This answers the
  point `docs/handoff-ci-line-4.md`'s review left weak.

**#199** (run 47461345310), on `ubuntu-24.04` with a stand-in binary:

- **Attempt 1.** g1's gate passed. g2 to g6's gates failed, each naming its cause:
  - g2, a failed assertion;
  - g3, a timed-out shard, which GitHub concluded `cancelled` and which still uploaded its
    incomplete record;
  - g4, a missing leg;
  - g5, an unassigned test;
  - g6, an ignored filter.
- **Attempt 2,** a re-run of the failed jobs: g2's shard 2 passed and its gate failed, since the
  other shards had no record for attempt 2.
- **Attempt 3,** a re-run of every job, cancelled at 25 seconds: g3's gate ran under `always()` and
  failed with `needs` = `cancelled`.

### The change, measured

| Run | package-ci | Its bundle shards | The gate |
|---|---|---|---|
| PR #202, `b288851` (run 47463693868) | 13.7 | 9.7, 11.8, 13.4 | 0.2 |
| PR #202, `617bf30` (run 47468784953) | 12.6 | 10.5, 12.4, 12.4 | 0.1 |
| Push `617bf30` (run 47470029542) | 15.6 | 15.3, 11.1, 11.8 | 0.1 |
| PR #205, `3e69ab6` (run 47474741205) | 13.0 | 9.2, 11.1, 12.7 | 0.3 |
| Push `3e69ab6` (run 47476205130) | 12.5 | 9.6, 11.7, 12.1 | 0.3 |

- **Against the eight runs before the change** (package-ci 20.6 to 29.9 minutes, a median of 21.8),
  the bundle's shards bring package-ci to 12.5 to 15.6 minutes, a median of 13.0 in these five runs.
- **The tail now sets the critical path.** In the push of `617bf30`, shard 1 took 15.3 minutes
  because the fresh installation took 534 seconds. In the eight runs before, that scenario took 223
  to 739 seconds, and 3 of the 8 were over 400.
  - On one runner its tail lengthened the whole job. Now it lengthens its own shard, which is then
    the longest.
  - The tail is the first canary scan's cold read. It is the next lever (*How the CI line
    resumes*).

| Run | rust-ci | Its SCM shards | The gate | The Windows job |
|---|---|---|---|---|
| PR #204, `844d72b` (run 47471721122) | 11.3 | 9.0, 8.8 | 0.1 | 11.3 |
| PR #204, `09e70ba` (run 47472925574) | red: `etw_reclaim` | 8.9, 8.7 | 0.1 | failed at 3.9 |
| PR #204, `3197deb` (run 47477734961) | 10.1 | 8.5, 8.9 | 0.1 | 10.0 |
| Push `3197deb` (run 47478731164) | 9.1 | 8.6, 8.8 | 0.2 | 8.8 |

- **Against R1's two runs** (rust-ci 17.5 and 16.7 minutes, its SCM job the longer), rust-ci takes
  9.1 to 11.3 minutes. It waits for its Windows job, which took 8.8 to 11.7 minutes in the runs since
  R1.

### The critical path

- **A change to the agent** runs rust-ci, package-ci, ts-ci and, on a pull request, deploy-ci. It waited
  20.6 to 29.9 minutes for package-ci before the turn, and 21.4 to 21.5 with R1. It now waits 12.5 to
  15.6 minutes, for package-ci's longest bundle shard. rust-ci takes 9.1 to 11.3, ts-ci about 4.5 and
  deploy-ci about 8.3.
- **A change to rust-ci's paths alone** waits for rust-ci: 9.1 to 11.3 minutes, against 16.7 to
  17.5.
- **The variance** is the fresh installation's cold scan. It took 534 seconds in one of the five
  runs and pushed that run's package-ci to 15.6 minutes.

### Capacity

- **The account ran up to 25 jobs at once,** 18 on Windows, at 01:26 on 2026-12-05, during the
  probes.
- **No job of the turn's runs waited more than 13 seconds to start** (median 2, p95 9). GitHub's
  documented cap is 20.

## Decisions

### Manuel's

None this turn.

His request of 2026-12-05 authorized the optimization inside D1 to D9, SPEC-027 and CLAUDE.md. It
reserved the decisions this record leaves to him (*Waiting on Manuel*).

### Anticipated (Claude Code)

- **A3: each shard builds its own setups.** It was measured against B3 and A2 in three attempts.
  - B3 finished 0.7 to 3.3 minutes later and saved 4.4 to 10.7 runner-minutes. The minutes are not
    billed on a public repository, and B3 adds an artifact every shard must trust.
  - Two builds of one commit never have the same bytes (`CgBuildId` is a new GUID per build), so B3
    would not give identical setups to the release either.
  - A2 finished 3 to 5 minutes later than A3.
  - Discarded: B3, and A2.
- **One cargo invocation per scenario, by `--exact`.** Each scenario's evidence is then its own
  exit code and libtest summary.
  - In Rust 1.93 libtest's `--logfile` is deprecated: it warned on the local check.
  - An `--exact` name the binary lacks is ignored with exit 0, so the runner checks every count.
  - Discarded: one process per shard with names read from interleaved output.
- **A static manifest by longest processing time first, over measured medians,** stored at full
  precision so that the assignment can be recomputed from the file.
  - A cold-scan-aware assignment would save about 40 seconds. It is left to a change of its own,
    from the times the shards now record.
  - Discarded: a dynamic assignment.
- **Three bundle shards, two SCM shards.** Three bundle shards put the bundle near the release dry
  run, which took 5.5 to 12.8 minutes in 30 runs (median 8.8). Two SCM shards bring that job under the bundle's shards; a third would
  add a runner for no gain on the critical path.
- **The gate a job of its own under the single job's name.** It has `if: always()`, and its records
  are scoped to the run's attempt.
  - The matrix keeps the job's id, so that it restores the cache `main` already saved.
  - Discarded: a check inside each shard alone, which leaves no single stable job. A stable job is
    what #181's design needs.
- **The verdict tool unchanged.** It already requires every job of the file, the matrix legs by
  their names, and a skipped or absent job blocks. The gate is the candidate's code, and the tool
  reads the jobs itself.
- **#113 as a change of its own,** with the same commits as the tags resolved to, and the hygiene
  extended. Discarded: newer versions in the same change.
- **The SCM shards after the bundle's.** They share the runner and land in order. They touch no
  file under `agent/`, so that their pull request runs rust-ci, not the whole agent CI.
- **Timeouts:** 40 minutes for a bundle shard, 30 for an SCM shard and 10 for a gate. Each is at
  least twice the longest measured run. CLAUDE.md's budgets stay until about ten runs are measured.

### Reactive corrections

- **A wrong `--before`.** The first watch of `cc83ca3`'s push passed a `--before` that Claude Code
  had completed from memory. The tool failed closed (404, exit 3), and the watch ran again with
  `9fa35095e2f3`.
- **The probe's hash step printed nothing,** because of `Get-ChildItem`'s wildcards. The question
  of identical builds was answered from `CgBuildId` instead.
- **The test file's muting of `process.stdout` hid node:test's own report.** The runner and gate
  now take an `io` object.
- **A wait loop never ended.** A `node -e` that called `process.exit` inside a fetch aborted on
  Windows (a libuv assertion), so the loop never saw success. `run-done.mjs` sets `exitCode`
  instead.
- **The manifests' medians were first rounded,** and the assignment could not be recomputed from
  the file. They are stored at full precision.
- **The text reviews** found, among others (*The review*):
  - a cite of this record before it existed;
  - a residual attributed to the Amendment 2026-12-04 (third) that `docs/handoff-ci-line-4.md`'s
    review had recorded;
  - "no command changes" beside a changed command;
  - SPEC-027 Scope item 2's sentence on `.github/ci/`;
  - stale shard totals (442 and 443).
- **The reviewer's worktree was touched.** A `git stash` in `cg-ci-shards` ran while a text reviewer
  read that worktree. It was restored within a second, and that review's findings did not cite the
  stashed state.
- **A push before its ancestor's verdict.** PR #202's branch was force-pushed with `617bf30` seven
  seconds after `df3fdeb` reached `main`, before `df3fdeb`'s verdict. CLAUDE.md's *Work while CI
  runs* forbids pushing a commit whose ancestor is still pending. `df3fdeb` was green
  (markdown-lint, run 47468768574).
- **PR #204 turned red on a flake outside its change.** Its head rebased onto custody's contracts
  (`09e70ba`) failed `etw_reclaim` in rust-ci's Windows job. The job was not re-run, since `RERUN`
  does not land. Custody's Session 107 asked the line to fix the test, which `3e69ab6` (PR #205)
  did, and #204 was rebased onto it.
- **An unverified line in the ledger.** The ledger first recorded #198's verdict at its close as
  `FAILURES`, a verdict the tool had not given. The line was corrected to "not judged at close".

## #181: the protection of `main`, proposal

Nothing below changes a GitHub setting. Each step waits for Manuel's explicit yes to it.

### Facts read on 2026-12-05 (read-only)

- **The repository** is public and owned by a personal account on the Free plan. Its rulesets work:
  the tag ruleset 25923038 is active. `main` has no branch protection and no branch ruleset.
- **Actions settings:** `default_workflow_permissions: read`; `sha_pinning_required: false`.
  Since `c69af78` every action of every workflow is pinned by commit.
- **The credential Claude Code uses** is an OAuth token with the scopes `repo`, `workflow` and
  `gist`, no expiry, and the admin role on the repository. It is Manuel's identity. With it, Claude
  Code can create, edit or delete any ruleset or setting: no GitHub-side protection binds an agent
  that holds it.
- **A `pull_request` run's check runs attach to the pull request's head commit,** not to its merge
  commit. Read on PR #199: 24 check runs on head `c356461` from the app `github-actions` (15368),
  none on the merge commit `0af7288`.
- **A required check of a workflow its path filters skip** stays pending and blocks merging. This
  comes from GitHub's documentation, *Troubleshooting required status checks*. So the path-filtered
  workflows cannot be required directly.
- **A required check can be pinned to the app that must set it** (`integration_id` in the
  rulesets API). A check of the same name set by another app does not satisfy it.
- **A job with `if: always()` runs even when the run is cancelled.** This is GitHub's
  documentation, and probe #199's attempt 3 showed it.
- **Not established:** whether a user-owned repository can use the rulesets' "require workflows to
  pass" rule, which SPEC-027's Open question 1 proposed. GitHub's pages read do not say. Nor do they
  state that a ruleset admits a direct push of a commit whose required checks already passed. Both
  can be tested only by creating a ruleset.

### The proposal, in three steps

**Step 1: a ruleset against destruction, no checks.**

- **Rules:** `main` gets a branch ruleset that blocks force pushes and deletion and requires linear
  history. It has no bypass actors.
- **Effect on the integration:** none. Every landing is already a fast-forward
  (`git push origin <sha>:main`).
- **Recovery:** Manuel, as owner, can edit or disable the ruleset from his own session.
- **Decision 1:** create it.

**Step 2: a credential of least privilege for Claude Code.** Without it, steps 1 and 3 bind
nothing an agent does.

- **The token:** Manuel creates a fine-grained personal access token for this repository alone,
  with an expiry. Its permissions:
  - Contents: read and write;
  - Pull requests: read and write;
  - Workflows: read and write;
  - Actions: read and write (to re-run or cancel a probe);
  - Checks, Commit statuses and Metadata: read.
  - It has no Administration, Secrets, Environments or Variables.
- **The install:** the token replaces the OAuth token in the git credential helper.
- **Effect:** Claude Code can no longer change a ruleset, a setting or a secret. Manuel's own
  session keeps them.
- **Decision 2:** the token and its expiry. This is a credentials decision: Manuel's alone.

**Step 3: one required check that every pull request has and that a pull request cannot forge.**

- **A GitHub App of the project's own** (free), installed on this repository alone. Its
  permissions are Checks: write, Actions: read, Contents: read and Pull requests: read. Its
  private key is a secret of an environment `verdict`, whose deployment branches are `main` alone.
- **A workflow `verdict.yml` on `workflow_run`** (`completed`), for every workflow that runs on a
  pull request or a push to `main`.
  - It runs from `main`'s copy, as `workflow_run` always does, so a pull request cannot edit the
    copy that judges it.
  - It checks out `main` and runs SPEC-027's tool, `main`'s copy, for the pull request or push
    whose run completed.
  - It sets one check run, `verdict`, on the candidate's head commit, with the App's token:
    success for `ALL GREEN`, in progress while the verdict is `IN PROGRESS`, failure otherwise.
  - It never checks out or runs the candidate's code.
- **A small workflow with no path filter,** one job of a few seconds, runs on every pull request and
  push to `main`. Its completion triggers the verdict when no other workflow runs, as for a change
  outside every filter.
- **The ruleset on `main` adds** "require status checks": `verdict`, with `integration_id` set to
  the App. A pull request's own workflow can name a check `verdict`, but GitHub Actions sets it,
  not the App, so it does not count. The App's key is out of reach of a pull request's run (the
  environment) and of Claude Code (step 2).
- **The landing stays as it is:** the tested head, fast-forwarded to `main`. Linear history and no
  force push mean that the landed commit descends from `main`'s tip, so its tree is the tree the
  pull request's merge was tested with.
  - **CLAUDE.md's *Integration path* §1 changes.** A docs-only commit can no longer be pushed
    straight to `main`, because it carries no `verdict`. It goes through a pull request like code.
    This is CLAUDE.md text, by owner review.
- **What it does not cover:**
  - A change to `verdict.yml` or to the tool is judged by `main`'s copy until it lands. It is read
    in review, as today.
  - A candidate that deletes a workflow from its own tree removes that workflow from what the tool
    expects. That is SPEC-027 §3 as it stands. An amendment can make the tool expect `main`'s
    workflows too.
- **Decision 3:** the App, the environment and the ruleset's required check. Claude Code then
  writes the contract: a SPEC-027 amendment, the workflows, and CLAUDE.md's §1 by owner review.
  Each setting is applied by Manuel, or by Claude Code on his yes, before step 2's token removes
  that power.

**Also, after #113's close: `sha_pinning_required: true`.** GitHub then refuses any workflow that
uses an action not pinned by commit. Every workflow already complies.

- **Decision 4:** turn it on.

### Why not a required job of the path-filtered workflows, or a `pull_request` gate

- **Requiring the workflows' own jobs** blocks every pull request that a filter skips them for, by
  GitHub's documentation.
- **A gate job on `pull_request`** runs the pull request's own copy of its workflow. A pull request
  could replace that copy with one that passes, under the same app's name.

## SPEC-027's residuals

- **A pull request whose base changed when an earlier commit landed:** no case this turn. Its
  reopen condition has not been met.
- **`--before` from the events API: a demonstrated defect.** Of the last 40 pushes to `main` in the
  repository's activity, the events API listed 5. The tool's own reading of `--before` therefore
  fails in most cases. It fails closed (exit 3), and CLAUDE.md's ledger is the first source.
  - **The fix,** for the line's next turn: a SPEC-027 amendment, then the tool reading the
    repository's activity (`activity?ref=refs/heads/main`), which lists every push with its
    `before`, with fixtures.
  - **CLAUDE.md's step 4 wording** follows it, by owner review.
- **CLAUDE.md's `UNEXPECTED` wording** omits a workflow outside the candidate's tree. It joins the
  same owner review.

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompts verbatim, in the line's own
review worktrees.

### Debt #113

**Claude Code's own pass** (the change `c69af78` against the Amendment 2026-12-05):

| Criterion | Evidence | Verdict |
|---|---|---|
| 1. The hygiene covers the three workflows | `.github/ci/test/ci-verdict.test.mjs`, the `HYGIENE` list and its per-file test; red against the unpinned files (3 failing) | covered |
| 2. The pins are the commits the tags resolved to | resolved over the API on 2026-12-05 (this record) | weak: a record, not a test, by design |
| 3. A 10-minute timeout per job | the diff; the hygiene asserts a timeout, not its value | weak |
| 4. `persist-credentials: false` | the diff; the amendment states it is no rule of Scope item 3 | n/a |

**The code reviewer:**

- `persist-credentials` untested. Disposition: item 4 says it is a property of the change.
- The "refuses a changed copy" test changes `rust-ci.yml` alone. Disposition: the three files run
  through the same function, and the red run used them.
- **`dependency-review.md` called #113 closed while the register held it open.** Fixed: the wording
  no longer claims the close.

**The text reviewer, round 1:**

- **A:** "as the other workflows' checkouts do" was false. Fixed: the workflows that set it are
  named.
- **A:** whether `persist-credentials` is a rule. Fixed: it is a property of the change, untested.
- **B:** the unpinned `npm install`, now disclosed. The markdownlint engine, checked: 0.23.2.

**The text reviewer, round 2:**

- **A:** `dependency-audit.yml` sets it in two of its five jobs. Fixed.
- **A:** Scope item 3's original list. Does not block: the amendment supersedes it.
- **B:** the rule of `34531df`, now cited to `docs/handoff-ci-line-1.md`.

### The bundle's shards

**Claude Code's own pass** (`617bf30` against SPEC-024's Amendment 2026-12-05 and SPEC-027's
Amendment 2026-12-05 (second); lines are `.github/ci/test/test-shards.test.mjs`'s):

| Criterion | Evidence | Verdict |
|---|---|---|
| The manifest: static, each name once, its digest | `:70`, `:77`; LPT recomputed from the file | covered |
| `run` stops on a wrong count, index, target or other selector | `:142`, `:161` | covered |
| `run` stops on an unassigned or an absent test | `:128`, `:136`; probe #199 g5 | covered |
| A scenario's pass rule | `:94`, `:178`; probe #199 g6 | covered |
| Every scenario runs; the shard fails if one fails | `:171`; probe #199 g2 | covered |
| The evidence, rewritten after each scenario | `:230`; probe #199 g3's incomplete record | covered |
| The gate's checks | `:192` to `:301`; probe #199 | covered |
| The gate job: `needs`, `if: always()`, this attempt's records | the wiring test; probe #199 attempts 2 and 3 | covered |
| The venue: matrix, `fail-fast`, timeouts, runners | the wiring test | covered |
| The account check: it stops the shard, before the tests | the wiring test; PR #202's logs print the account | covered |
| The verdict tool requires each shard and the gate | the wiring test (`requiredJobs`); PR #202's verdict | covered |
| Nothing else changes | the diff: steps added (the account, the evidence), the test step replaced | covered |

**The code reviewer, round 1:**

- **`--index` was optional.** Fixed: it is required.
- **"Alone" did not refuse `--lib`, `--tests` and the like.** Fixed.
- **The workflow's wiring had no test.** Fixed: the wiring test, which caught eight mutations of
  `package-ci.yml`.
- The shared cache key: stated in the amendment. The README's edit: noted.

**The code reviewer, round 2:** no defect.

- Two weak points: the evidence read midway, and the account check read as text. Each is covered by
  a real run, probe #199's g3 and PR #202's log.
- The Burn logs' new names and `running 1 tests` were added to the contracts.

**The text reviewer, round 1:**

- **A:** a cite of this record. Fixed: the run is cited instead.
- **A:** a residual attributed to the Amendment 2026-12-04 (third). Fixed: it is cited to
  `docs/handoff-ci-line-4.md`.
- **B:** the sum of 971 (fixed), the manifest's rounding (fixed: full precision), and the full
  re-run (added).

**The text reviewer, round 2:**

- **A:** "no command changes". Fixed.
- **A:** SPEC-027 Scope item 2's sentence on `.github/ci/`. Fixed: the *Effect* narrows it.
- **B:** wording (fixed) and the shared cache (stated).

**The text reviewer, round 3:** list A empty.

- **B, applied:**
  - the manifest's informative fields;
  - its path in place of "below";
  - the measured concurrency in place of "inside the cap";
  - a pass on a re-run does not land.
- **B, not applied:** the gate's fixed `--of 3`. The wiring test ties it to the manifest.

### The SCM shards

**Claude Code's own pass** (the SCM change against SPEC-024's Amendment 2026-12-05 (second)):

| Criterion | Evidence | Verdict |
|---|---|---|
| The venue: two shards, timeouts, the account check | the wiring test's rust-ci call; red against the old `rust-ci.yml` | covered |
| The assignment: about 446 seconds each, in `TESTS` order | the manifest, recomputed | covered |
| The gate | the wiring test; the shared gate tests | covered |
| The target's harness selects by `--exact` | `agent/cg-setup/tests/setup_service/mod.rs`'s `Selection`; probe #201 | covered |
| Nothing else changes | no file under `agent/`; rust-ci's other jobs untouched | covered |

**The code reviewer, round 1:**

- The account check, timeouts and the gate's runner asserted weakly or not at all. Fixed: the shared
  wiring test asserts each, and three mutations of `package-ci.yml` were caught.
- `cache-save-if` is kept by ci-tools' hygiene (ci_ac_008).

**The code reviewer, round 2:**

- **"442 and 443" was contradicted.** Fixed: about 446 each.
- **The service names were framed as a change.** Fixed.

**The text reviewer, round 1:**

- **A:** 442 and 443. Fixed.
- **B:** the harness's report, "gain the runner" and which job a revert returns to. Each fixed.

**The text reviewer, round 2:** list A empty.

- **B, applied:** the re-run sentence, and 0.3 to 0.5 seconds.
- **B, not applied:** the amendment's leaked-service reasoning, which is shown by the code, not a
  run.

**Its limit.** The reviewers share Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

- **Contract before code (compensating control 1).** Each amendment landed on `main` before its
  code:
  - `cc83ca3` before `c69af78`;
  - `df3fdeb` before PR #202's change;
  - `b0f76b8` before the SCM change.
- **Red evidence, each run against the tree without the change:**
  - **#113:** the extended hygiene tests against the three unpinned workflows. 3 failed, for the
    missing timeouts and pins, and 113 passed.
  - **The runner and gate:** `test-shards.test.mjs` against a stub whose exports throw. 25 of 25
    failed, each with "not implemented".
  - **The wiring tests,** against the workflows before each change. `package-ci`'s test failed
    against `c69af78`'s `package-ci.yml`, and `rust-ci`'s against the bundle change's `rust-ci.yml`.
    Eight mutations of `package-ci.yml` were each caught: `if`, the download pattern, the matrix,
    `fail-fast`, `--needs`, the account check's `throw`, the timeout and the gate's runner.
  - **The gate's GitHub semantics:** probe #199, above.
  - **No new product test:** the change adds none, and the 21 and 42 tests keep the red evidence of
    their own probes.
- **The local gate, before each pull request:**
  - `node --test .github/ci/test/ci-verdict.test.mjs`: 116 passed;
  - `node --test .github/ci/test/test-shards.test.mjs`: 27, then 28 with the SCM change;
  - `node --test "deploy/windows/test/*.test.mjs"`: 91, 81 passed, 10 skipped. Its tests read
    `package-ci.yml`'s release job and paths, which the change keeps;
  - `markdownlint-cli2` on each changed Markdown file: 0 issues, exit 0.
  - No file under `agent/` changed, so the Rust bullet does not apply.
- **No elevated gate:** no change touched the capture or detection path.
- **The landing guards.**
  - Each landing was a fast-forward of the tested head. Its tree equals the tested merge's: `c69af78`'s
    `f1d2d07`, `617bf30`'s `458e71e`, `3e69ab6`'s `415dc2c`
    and `3197deb`'s `fd36289`.
  - The rebases onto custody's `0192715`, `fce9448` and `b6395fe`, and onto `3e69ab6`, kept each
    patch: `git patch-id --stable` was equal before and after.

**CI,** each SHA judged by the tool from `main` (blob `f8cd4e1`):

```text
SHA cc83ca3 (push; base 9fa3509; verifier f8cd4e1)
  markdown-lint → PASS     run 47462135921
  every other workflow → NOT_APPLICABLE
Verdict: ALL GREEN (a first watch passed a wrong --before: TOOL ERROR, exit 3)
SHA c69af78 (pull_request #200; head c69af78, base cc83ca3, merge 3b2b331, tree f1d2d07)
  ci-tools → PASS          run 47462162899
  infra-ci → PASS          run 47462162721
  markdown-lint → PASS     run 47462162771
  schema-validation → PASS run 47462162694
Verdict: ALL GREEN
SHA c69af78 (push; base cc83ca3, tree f1d2d07)
  ci-tools → PASS          run 47462313862
  infra-ci → PASS          run 47462313772
  markdown-lint → PASS     run 47462313812
  schema-validation → PASS run 47462313809
Verdict: ALL GREEN
SHA b288851 (pull_request #202; head b288851, base c69af78, merge f065364, tree bb6ca9c)
  ci-tools → PASS          run 47463693994
  markdown-lint → PASS     run 47463693859
  package-ci → PASS        run 47463693868
Verdict: ALL GREEN (superseded by the review fixes and the rebase onto 0192715)
SHA df3fdeb (push; base 0192715)
  markdown-lint → PASS     run 47468768574
Verdict: ALL GREEN
SHA 617bf30 (pull_request #202; head 617bf30, base df3fdeb, merge 2bd9ed9, tree 458e71e)
  ci-tools → PASS          run 47468784903
  markdown-lint → PASS     run 47468784938
  package-ci → PASS        run 47468784953
Verdict: ALL GREEN
SHA 617bf30 (push; base df3fdeb, tree 458e71e)
  ci-tools → PASS          run 47470029573
  markdown-lint → PASS     run 47470029543
  package-ci → PASS        run 47470029542
Verdict: ALL GREEN
SHA b0f76b8 (push; base fce9448)
  markdown-lint → PASS     run 47471636421
Verdict: ALL GREEN
SHA 844d72b (pull_request #204; head 844d72b, base b0f76b8)
  ci-tools, markdown-lint, rust-ci → PASS, then STALE (runs 47471721135, 47471721158, 47471721122):
  main moved to b6395fe while they ran
Verdict: FAILURES (STALE); rebased as 09e70ba
SHA 3e69ab6 (pull_request #205; head 3e69ab6, base b6395fe, merge 5e81b13, tree 415dc2c)
  deploy-ci → PASS        run 47474741133
  package-ci → PASS       run 47474741205
  rust-ci → PASS          run 47474741138
  ts-ci → PASS            run 47474741147
Verdict: ALL GREEN
SHA 3e69ab6 (push; base b6395fe, tree 415dc2c)
  package-ci → PASS       run 47476205130
  rust-ci → PASS          run 47476205123
  ts-ci → PASS            run 47476205079
Verdict: ALL GREEN
SHA 09e70ba (pull_request #204; head 09e70ba, base b6395fe)
  ci-tools → PASS         run 47472925587
  markdown-lint → PASS    run 47472925613
  rust-ci → FAIL          run 47472925574 (job 145525539079: etw_reclaim.rs:41, logman 0x80071068)
Verdict: FAILURES (not re-run; fixed by 3e69ab6, then rebased as 3197deb)
SHA 3197deb (pull_request #204; head 3197deb, base 3e69ab6, merge c3dc774, tree fd36289)
  ci-tools → PASS         run 47477734955
  markdown-lint → PASS    run 47477735038
  rust-ci → PASS          run 47477734961
Verdict: ALL GREEN
SHA 3197deb (push; base 3e69ab6, tree fd36289)
  ci-tools → PASS         run 47478731181
  markdown-lint → PASS    run 47478731087
  rust-ci → PASS          run 47478731164
Verdict: ALL GREEN
```

## Test baselines

- `node --test .github/ci/test/ci-verdict.test.mjs`: 116 passed.
- `node --test .github/ci/test/test-shards.test.mjs`: 28 passed.
- `node --test "deploy/windows/test/*.test.mjs"`: 91, 81 passed, 10 skipped (the release files'
  tests, which need built assets).
- `cargo test --all` (local, unelevated, on `3e69ab6`): 771 passed, 0 failed, 11 ignored; the agent
  version matrix: all steps passed.
- The deploy tests (all but `images.test.mjs`, on `3e69ab6`): 65, 61 passed, 0 failed, 4 skipped;
  the licence check: 438 packages admitted.

## Debts

- **Closed:** #113, by `c69af78` (with `cc83ca3`). Every workflow pins its actions by commit.
- **Opened:** none. **Destinations changed:** none.
- **Open on `main` at this record:** 48.

## Waiting on Manuel

1. **#181,** the four decisions of the proposal above: the ruleset against destruction; Claude
   Code's credential of least privilege; the App, environment and required check; and
   `sha_pinning_required`.
2. **`schema-validation.yml` installs `ajv-cli` and `ajv-formats` at no pinned version** (`npm
   install -g`). These are packages, not actions, outside #113 and the hygiene. Should they be
   pinned in a change of their own, or recorded as a debt? This record opens no debt for them.
3. **Later, by owner review:**
   - CLAUDE.md's monitoring budgets (package-ci 90, rust-ci 45), once about ten runs of the shards
     are measured;
   - the wordings of SPEC-027's residuals.

## How the CI line resumes

1. **Start.**
   - Run the start protocol. In Git Bash the tool's `git show` needs `MSYS_NO_PATHCONV=1`.
   - Read custody's latest handoff and this record.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Work in `C:/Users/manul/cg-ci-land` or another worktree of the line's own, never in the main
     directory, and start reviewers without the Agent tool's worktree isolation.
   - Message custody's running session before any push to `main`.
2. **Measure the shards** toward about ten runs of each: package-ci's and rust-ci's walls, each
   shard's time, the queue times.
   - Then, in a change of its own: the shards' timeouts at twice their p95, and CLAUDE.md's
     budgets by owner review.
   - Then close the performance line if the critical path stays within about 10 to 14 minutes.
3. **Rebalance the bundle's manifest** from the shards' recorded seconds, with the cold scan
   counted. About 40 seconds are in reach.
4. **SPEC-027's `--before`:** the amendment, the tool's reading of the activity API, and CLAUDE.md's
   wording (step 4, `UNEXPECTED`) by owner review.
5. **#181,** as Manuel decides.

- **This record's push:** judged by the tool from `main`, recorded in the ledger.
