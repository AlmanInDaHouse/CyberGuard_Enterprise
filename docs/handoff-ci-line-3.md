# Handoff — CI line 3

The CI line's third turn, 2026-12-04, worked beside custody's Session 104, which ran in the main
directory and its own worktrees. The turn's work order was step 2 of `docs/handoff-ci-line-2.md`'s
*How the CI line resumes*: P2, SPEC-027's verdict tool, its tests and fixtures, `ci-tools.yml`, and
the backtest over at least 100 candidates. The tool is on `main` since `730fc32`, and CLAUDE.md's *CI
monitoring* now runs through it. No tag was pushed, and the release freeze stays.

## Start and resulting state

- **Start:** `main` = `origin/main` = `dda242a` (the line's second record), clean, no stash.
  - The only branch was `main`, and no pull request was open.
  - The tip's CI: `markdown-lint (push) -> success` (run 47358908490, job 145130786035), read over
    REST by the bootstrap.
  - Counts: 22 ADRs / 26 SPECs, 52 open debts, no *Known CI debt*. The repo agreed with both
    series' latest records (`docs/handoff-ci-line-2.md`, `docs/handoff-session-103.md`).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Custody.** Session 104 started during the turn, on `feat/custody-in-place` in the main
  directory. It held its pushes to `main` while this line landed, and this line held its own while
  custody's `2efc683` (PR #190) landed (*Decisions*). Messages went both ways before each push.
- **Worktrees:** the line worked in `C:/Users/manul/cg-ci-land` (detached HEAD), with
  `C:/Users/manul/cg-ci-docs` for the amendment and `C:/Users/manul/cg-ci-review` for the
  reviewers. The last two are removed at the close.
- **Landed on `main`,** one commit per push, CI green on each (`event=push`):
  - `57cbbbb`, docs only, straight to `main`: SPEC-027's Amendment 2026-12-04, "the verdict tool as
    built", and its catalog entry;
  - `730fc32` (PR #188, closed as merged by fast-forward): the tool, its tests and fixtures, the
    backtest, `ci-tools.yml` and the workflows' README;
  - this record's commit.
- **Branches:** none of the line's is left. PR #188's branch, on origin alone, is deleted.
- **Catalogs:** 22 ADRs / 26 SPECs; SPEC-027's row names its amendment.
- **Open debts:** 52, unchanged.
- **The line's CI ledger:** `C:\tmp\ci-line-1-ci-ledger.md`, section *CI line, turn 3*.

## What landed

### SPEC-027 Amendment 2026-12-04, `57cbbbb`

The amendment states, before the code that relies on it, what the implementation met that §2 to
§4 leave open, and every check the code makes beyond the text (a check stricter than the text is
a contract change). Its eight points:

1. **A job's state.** A job is read by its conclusion: push `3d727f2`'s dependency-audit job
   144633164995 reads `in_progress` with conclusion `success` and an end time, the day after. A
   job absent from a run still going, or a workflow with an earlier run still going, is
   `PENDING`; a run concluded other than `success` is `FAIL` even when its jobs passed.
2. **The jobs required.** Matrix jobs are named as GitHub names them (probe #180's
   `... passes ${{ matrix.order }}`), and the cases where the jobs cannot be derived are listed.
3. **§3.** A backslash and a duplicate key are not implemented; the further cases where the tool is
   not sure; `UNEXPECTED` for a run of a workflow outside the tree; no changed file; the compare
   API's three-dot form.
4. **The runs and the logs.** A pull request's run counts only on its own head branch; the
   exception to `STALE` needs the head to be the merge's second parent, with one parent of its own; lists past the
   tool's cap are a tool error; the logs' checkouts; the log read without the token, over https,
   with no further redirect.
5. **The backtest,** a script of its own, and the pull requests it skips.
6. **The fixtures'** two fields set to the state at the time of the runs.
7. **The budget** reported on a `PENDING` workflow.
8. **The push event:** no change of behaviour; the events API omitted the pushes of `3d727f2`,
   `954c11e` and `dda242a`.

### P2, `730fc32` (PR #188)

- **`.github/ci/ci-verdict.mjs`,** one file, Node's built-in modules alone. It judges a push to
  `main` or a pull request as SPEC-027 and its amendment state, and only as `main`'s copy.
  - A YAML reader for the workflows' shapes, which refuses what it does not implement.
  - The path matcher, the event and branch decision, the required jobs.
  - The API reader: read-only, the token to `api.github.com` alone and never printed (each output
    is also scrubbed of it), a job's log fetched from its redirect without the token.
  - The verdict, its exit code, the human report in CLAUDE.md's format and `--json`.
- **`.github/ci/test/ci-verdict.test.mjs`** (113 tests) over **`fake-github.mjs`,** a GitHub that
  answers from the fixtures; no test calls the network. The workflows' hygiene checks are there
  too, each also seen refusing a copy changed for it.
- **`.github/ci/test/fixtures/`:** trimmed copies of real responses for PRs #177, #179 and #180
  and the pushes of `3d727f2` and `954c11e` (with their README), the workflow texts by blob, and
  the events API's `PushEvent`s. **`record-fixtures.mjs`** records them again.
- **`.github/ci/ci-backtest.mjs`:** the backtest (ci_ac_009).
- **`.github/workflows/ci-tools.yml`:** the tests on `ubuntu-24.04`, Node 22, `contents: read`, on
  a pull request or a push to `main` that changes `.github/ci/**` or `.github/workflows/**`.
  - Actions pinned by commit.
  - `package-manager-cache: false` (*Reactive corrections*).
- **`.github/workflows/README.md`:** its row, and the sentences on its trigger and hygiene.
- **`.github/ci/README.md`:** what each file is and how it runs.

## The backtest (ci_ac_009, SPEC-027 Operational item 2)

`node .github/ci/ci-backtest.mjs` against the API, at `730fc32`'s tree, every push to `main` in the
repository's activity and every pull request:

```text
SKIP  pull request #166: its commit ec34c83 landed on main at 2026-11-30T05:11:15Z, before its runs of 2026-11-30T05:11:17Z
SKIP  pull request #135: its commit a2b2016 landed on main at 2026-11-15T15:27:35Z, before its runs of 2026-11-15T15:27:38Z
SKIP  pull request #83: its base was changed at 2026-11-04T00:25:15Z, after its runs of 2026-11-04T00:08:46Z
candidates judged 870 (pushes to main 686, pull requests 184; 863 with at least one run), matched 870, different 0, skipped 3, errors 0
```

- **Coverage.** The pushes run from 2026-05-20 to 2026-12-04, all of `main`'s pushes, and the
  pull requests are #1 to #187. Every workflow GitHub ran is in the expected sets, two probe
  workflows of their pull requests among them (`s70-probe.yml`, `package-spike.yml`). No candidate
  reached the API's limits.
- **The first run gave two differences,** PRs #166 and #83. Each was diagnosed from the timeline
  before any change. GitHub filtered against a base the closed pull request no longer reports:
  - #166's first commit `ec34c83` reached `main` two seconds before its runs;
  - #83's base was retargeted after its runs (a stacked pull request).

  The backtest now skips such a pull request and prints why (amendment point 5). That rule also
  skips #135, which had matched.
- **The first run also counted #88 and #89 twice,** from overlapping pages. The backtest keeps each
  pull request once.
- **The YAML reader, checked against `yaml` 2.9.0** by a local script that is not committed:
  - every workflow blob in the local history, 75, equal;
  - every workflow blob the backtest read from the API, 108, equal.

## Decisions

### Manuel's

None this turn.

### Anticipated (Claude Code)

- **The fixtures are the five candidates SPEC-027 names.** Two fields of the pull requests' are set
  to the state at the time of their runs, and the fixtures' README says which. Discarded: recording
  open pull requests instead, which the SPEC does not name.
- **A YAML subset reader in the tool,** checked differentially against `yaml` 2.9.0 outside the
  repo. Discarded: importing `yaml`, which SPEC-027's decision record rules out.
- **The backtest is a script of its own.** §1's check refuses any copy of the tool but `main`'s,
  and the backtest must run the tree under change. Discarded: a mode of the tool.
- **The backtest reads the pushes' `before` from the repository's activity,** not from the events
  API, which omits pushes.
- **A job's log is fetched with `redirect: "manual"`,** and its location without the token, over
  https, with no further redirect. Discarded: letting `fetch` follow the redirect, which would leave
  the token's fate to the runtime.
- **The fixtures' recorder is committed,** so that the fixtures can be recorded again. Discarded:
  keeping it outside the repository.
- **The amendment lands before the code,** docs only, straight to `main`, and P2 is rebased onto
  it.
- **Landing order with custody.** Custody's #190 landed first; this line's two commits followed.
  Custody asked for it, and it cost this line one CI run of about two minutes against custody's
  rust-ci and package-ci of about 28.

### Reactive corrections

- **`ci-tools.yml` failed on its first run** (`a2260b8`, run 47371167613, job 145174125161).
  `actions/setup-node`'s `package-manager-cache` defaults to true in v5. It found `pnpm` in
  `package.json`, and no `pnpm` on the runner: `##[error]Unable to locate executable file: pnpm`.
  The tests never ran. Fixed with `package-manager-cache: false`. The commit was rewritten on the
  branch, since it had not landed, so that each commit is green at its own SHA.
- **Two fixtures showed GitHub's own records:**
  - a job whose status lags its conclusion (3d727f2), now read by its conclusion;
  - matrix jobs named by a key (#180), now named as GitHub names them.
- **Two tests expected `MISSING` with no run of the candidate's event at all,** where §3 says
  `PENDING`. The tests were wrong and were corrected.
- **The YAML differential found 20 of 74 blobs different,** all in block scalars' chomping and
  folding. Fixed; 74 then 75 equal.
- **A run still going whose jobs read `success`** gave `PASS`. §4 says `PENDING`; fixed.
- **`STALE`'s reason was repeated once per job.** Fixed, with a test seen failing against the
  defect.
- **The fixture tokens looked like GitHub tokens** (`ghp_...`). They were renamed, so that push
  protection has nothing to match.
- **The first reviewer ran with the Agent tool's worktree isolation,** which created its worktree
  and a branch inside custody's main directory. Both were clean and were removed, and later
  reviewers ran in `cg-ci-review` (memory: the CI line's reviewer worktree).
- **The P2 review found checks beyond SPEC-027's text,** which led to the amendment and its four
  review rounds (*The review*).
- **The backtest's two differences and its duplicate pull requests** (*The backtest*).

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompt verbatim, each in a worktree
of the line's own.

### SPEC-027 Amendment 2026-12-04

**Claude Code's own pass:** each fact checked against the fixtures (the lagging job's ID and
fields, #180's job names, the events fixture) and each point against `ci-verdict.mjs` and
`ci-backtest.mjs`; the catalog row names the amendment.

- **Round 1 (`75181cd`): three list-A items, all fixed.**
  - A1: "the tests also assert points 1 to 4" was not true. Ten tests were added.
  - A2: a job absent from a run still going is `PENDING`. Now stated.
  - A3: the *Effect* section misclassified points. It was rewritten.
  - List B: B1 to B3 applied (every check beyond the text listed, the cases where the tool is not
    sure, the backtest against Scope).
- **Round 2 (`62e7b94`): one list-A item, fixed.** The `PENDING` cases make the verdict wait
  where the text gave `FAILURES` early. They are now their own line of *Effect*.
  - List B applied: the diff's form, the log's location as a tool error and no further redirect
    (also a code change), ci_ac_006 and a completed run, the budget's report.
- **Round 3 (`9334744`): list A empty.** List B applied: the series exception's details, the
  duplicate key, the lists' caps (code: a tool error, not a list cut short), `matrix: {}` (code:
  `UNDETERMINED`), the empty trigger, a job without a conclusion in a completed run.
- **Round 4 (`4659c10`): list A empty.** List B applied: three tests (the 300-job cap, the
  merge's second parent, a head of two parents), and two wordings (no changed file applies to a
  workflow with a path filter; a filter may be a single pattern).
- **Residuals, disclosed and not changed:**
  - CLAUDE.md's *CI monitoring* describes `UNEXPECTED` as a run of a workflow found not
    applicable, while the amendment adds a workflow outside the tree. CLAUDE.md's step 4 still
    names the tool's reading of the push event as a source of `--before`. Both are CLAUDE.md text,
    which changes by owner review.
  - SPEC-027's original §1, §3 and Operational item 2 keep their words ("90 days and 300 events",
    "two-dot", "backtest mode"); the amendment supersedes them where they differ.
  - The budget is looked up by the workflow's name, then its file's stem; all names equal their
    stems today.
  - `dda242a`'s absence from the events and PR #188 cannot be checked from the tree.

### P2

**Claude Code's own pass,** at `730fc32`. Lines are `.github/ci/test/ci-verdict.test.mjs`.

| Criterion | Tests | Verdict |
|---|---|---|
| ci_ac_001: each state and verdict, with its exit code | `:94` (`ALL GREEN`, the five candidates), `:132` (`PENDING`), `:143` (`FAIL`, `CANCELLED`, `TIMED_OUT`), `:153` (`MISSING`), `:161`, `:173` (`UNDETERMINED`), `:182` (`STALE`), `:191` (`MERGE_DIFFERS`), `:199` (`UNVERIFIED`), `:208`, `:221` (`UNEXPECTED`), `:234` (`RERUN`), `:247`, `:254`, `:262`, `:271`, `:280` (`TOOL ERROR`) | covered |
| ci_ac_002: `STALE`, the series exception after a fast-forward and a cherry-pick, `MERGE_DIFFERS` | `:291`, `:300`, `:310`, `:320`, `:332`, `:345` | covered |
| ci_ac_003: no transfer between events; another SHA, branch or number ignored; `PENDING` beside runs; scheduled runs; `release.yml` | `:359`, `:369`, `:377`, `:395`, `:403`, `:416`, `:426`, `:445`, `:458`, `:466`, `:474` | covered |
| ci_ac_004: the matcher on the repository's filters, `**/`, a rename, a deletion, the root, unsupported constructs | `:495`, `:519`, `:526`, `:537`, `:544`, `:551`, `:558`, `:568`, `:582`, `:590`, `:595`, `:602`, `:613`; the five recorded candidates `:94` | weak: `:495` derives its paths from the patterns themselves. The agreement with GitHub is `:94` on five real candidates and the backtest on 870 |
| ci_ac_005: the API's limits | `:626`, `:631` | covered |
| ci_ac_006: `RERUN`, a skipped job, an absent job | `:234`, `:648`, `:664`, `:673`, `:696` | covered |
| ci_ac_007: main's copy; no token in any output | `:765`, `:774`, `:779`, `:793`, `:800`; every scenario's helper checks the token reaches the API alone | covered |
| ci_ac_008: the hygiene; the budgets read, a row missing, a table unreadable | `:870`, `:876`, `:888`, `:807`, `:816`, `:826`, `:841` | covered |
| ci_ac_009: the backtest | `ci-backtest.mjs`, its output in *The backtest* | covered by the record |
| ci_ac_010: no early green | `:900`, `:910`, `:921`, `:933`, `:941`, `:949`, `:958`, `:973`, `:979` | covered |
| Amendment points 1 to 4 | `:696`, `:708`, `:718`, `:737`, `:749`, `:682`, `:757`, `:221`, `:551`, `:558`, `:332`, `:262`, `:271`, `:958`, `:973`, `:921` | covered |
| The YAML reader | `:1030` (every workflow of the tree), `:1039` (shapes and refusals); the local differential, 183 blobs | covered |

**The reviewer, round 1 (`a2260b8`):**

- **List 1:** ci_ac_001 to 008 and 010 covered, ci_ac_003 and 004 weak, ci_ac_009 missing from the diff.
- **List 2:** no contradiction; it listed the checks beyond the text.
- **List 3:** no change to authentication, authorization, cryptography, privileges or the data
  `cg-agent` collects.

Dispositions:

- **ci_ac_009 missing.** The backtest's output is this record's (*The backtest*), as the criterion
  says.
- **ci_ac_004 weak.** Does not block. The baseline tests (`:94`) assert, for five real
  candidates, that the expected set equals what GitHub ran, and the backtest does it for 870.
- **ci_ac_003 weak:** a candidate with no run of its event never turns `MISSING`. A test a day
  later was added (`:377`).
- **The checks beyond the text.** They went into SPEC-027's amendment before the code (*What
  landed*).
- **A log's redirect followed to any host.** Now https alone and no further redirect, in the code
  and the amendment.
- **Redaction by the exact token.** Does not block: the tool never puts the token in a message, and
  `:793` covers an API message that echoes it.
- **A stale `origin/main` makes an old tool valid.** Does not block: CLAUDE.md's command fetches
  `origin main` first.
- **The backtest's own runs list no pull request when closed.** Stated in the amendment's point 5.
- **The backtest's cache, outside the repository.** By design; it holds API bodies, never the
  token.

**The reviewer, round 2 (`368f843`)** gave no criterion *missing* or *contradicted*, nothing in list
2, and no change to authentication, authorization, cryptography, privileges or collected data.
Dispositions:

- **ci_ac_004 weak, as in round 1.** Same disposition. A loose `]` gained its own case (`:582`).
- **The backtest swallowed API errors as skips.** Fixed: an error fails the run (`errors 0` in its
  output).
- **The backtest's series check compares SHAs, so a cherry-picked series is not skipped.** Does not
  block. A cherry-pick does not move a pull request's merge base, so its closed file list is the
  diff GitHub filtered, and the backtest found no difference.
- **The backtest's cache never expires.** By design: a new directory reads the API anew, as its
  header says.
- **`pull_request_target`, `workflow_run` and `merge_group` are read before the event.** Does not
  block: §3's list makes them expected whatever the event, and the order only makes more expected.
- **A push trigger with `tags-ignore` alone is `NOT_APPLICABLE`,** as GitHub's documentation
  states for a trigger that names tags alone. Does not block: if GitHub ran it, it would be
  `UNEXPECTED`.
- **A cancelled earlier run gives `RERUN`.** It is a run that did not pass, as §2 says.
- **With no run of the candidate, the tool cannot say "over budget".** Does not block: the ledger
  records the push's time, and CLAUDE.md's escalation runs from it.
- **The candidate line of a pull request with nothing expected reads "tree not read yet".** No log
  to read. Does not block.
- **Node 22 in CI against Node 24 locally.** ci-tools ran the suite green on Node 22.
- **After round 2,** the code changed in the backtest alone, the errors above and `]`'s case.
  Claude Code read that diff against the amendment's point 5.

## Gates and CI

- **Contract before code (compensating control 1).** The tests were run against a stub of the tool
  before the implementation. The result was "tests 96 / pass 0 / fail 96":
  - 93 failed on "not implemented";
  - 2 failed because `ci-tools.yml` did not exist yet;
  - 1, the token check over every output, had no output to read.
- **Before each push** of the pull request and the amendment:
  - `node --test .github/ci/test/ci-verdict.test.mjs`, at the end "tests 113 / pass 113 / fail 0";
  - `markdownlint-cli2` on the five Markdown files, "Summary: 0 issues in 0 files";
  - `git diff --check`, clean.
- **The landing guard.** The first guard compared `refs/pull/188/merge` and stopped the push:
  GitHub had already recomputed that ref to `4aae8fd`, on the new `main`. The guard then ran by the
  tested merge's SHA: `git diff --quiet d3bf18f 730fc32` returned 0.
- **The rebase onto `2efc683`** kept both patches: their `git patch-id --stable` values are equal
  before and after.
- **No elevated gate:** no change touched the capture or detection path.
- **CI.** Until `730fc32`, every job of every run was read over REST, by the bootstrap, and its log's
  checkout read. `730fc32`'s push was judged by the tool from `main` (blob `f8cd4e1`), and by hand.
- **Git Bash and the tool's command.** In Git Bash, `git show origin/main:.github/ci/ci-verdict.mjs`
  fails: MSYS rewrites the argument as `origin\main;.github\ci\ci-verdict.mjs`. It runs with
  `MSYS_NO_PATHCONV=1`, and CLAUDE.md's *Environment facts* now say so. The tool's own `git` calls,
  from Node, are not affected.

```text
SHA a2260b8 (pull_request #188; head a2260b8, base dda242a, merge 67f7cbc)
  markdown-lint → PASS     run 47371167440
  ci-tools → FAIL          run 47371167613 (job 145174125161: setup-node's pnpm cache; the tests never ran)
Verdict: FAILURES (the commit was rewritten on its branch and never landed)
SHA 8c66aac (pull_request #188; head 8c66aac, base dda242a, merge fc540b0, tree 0b49b8c)
  ci-tools → PASS          run 47371364229 (99 tests)
  markdown-lint → PASS     run 47371364003
Verdict: ALL GREEN (superseded by the review rounds)
SHA ad85eb9 (pull_request #188)
  ci-tools → PASS          run 47375525312
  markdown-lint → PASS     run 47375525140
Verdict: ALL GREEN (superseded)
SHA 857903c (pull_request #188)
  ci-tools → PASS          run 47377079916
  markdown-lint → PASS     run 47377080294
Verdict: ALL GREEN (superseded by the rebase onto 2efc683)
SHA 730fc32 (pull_request #188; head 730fc32, base 57cbbbb, merge d3bf18f, tree 07fc5cd)
  ci-tools → PASS          run 47385728759 (113 tests)
  markdown-lint → PASS     run 47385728733
  every other workflow → NOT_APPLICABLE
Verdict: ALL GREEN (the merge's base is 2efc683; main's tip 57cbbbb is the head's parent, the series exception)
SHA 57cbbbb (push; before 2efc683)
  markdown-lint → PASS     run 47385743327
  every other workflow → NOT_APPLICABLE (docs/specs alone)
Verdict: ALL GREEN
SHA 730fc32 (push; head 730fc32, base 57cbbbb, merge none, tree 07fc5cd; verifier f8cd4e1)
  ci-tools → PASS          run 47386058713
  markdown-lint → PASS     run 47386059045
  every other workflow → NOT_APPLICABLE
Verdict: ALL GREEN
```

- **ci-tools' time.** Its job ran 9 to 21 seconds in each of the six runs. That is well inside
  SPEC-027's estimated budget of 5 minutes and the job's `timeout-minutes: 10`.

## Test baselines

- `node --test .github/ci/test/ci-verdict.test.mjs`: 113 tests, 113 passed, locally and in
  ci-tools.
- `node .github/ci/ci-backtest.mjs`: 870 judged, 870 matched, 3 skipped.

## Debts

- **Closed:** none. **Opened:** none. **Destinations changed:** none.
- **Open on `main` at this record:** 52.

## Waiting on Manuel

1. **R1's contract,** when it is drafted: a SPEC-024 amendment and CLAUDE.md's wording of
   compensating control 1 and *Environment facts*, by owner review. Unchanged.

## How the CI line resumes

1. **Start.**
   - Run the start protocol. Its step 4 now uses the tool from `main`. In Git Bash, its `git show`
     needs `MSYS_NO_PATHCONV=1` (*Gates and CI*).
   - Read custody's latest handoff and this record.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Work in `C:/Users/manul/cg-ci-land` or another worktree of the line's own, never in the main
     directory, and start reviewers without the Agent tool's worktree isolation.
   - Message custody's running session before any push to `main`.
2. **R1.**
   - Put the contract on owner review: a SPEC-024 amendment, and CLAUDE.md's wording of
     compensating control 1 and *Environment facts*.
   - Then split rust-ci's Windows job, after an A/B run of both layouts. `cg-setup`'s SCM tests go
     to a job of their own.
   - Shards come after that, within the 20-job cap.
3. **Measure.** The bundle job's runs under D5, toward about ten: then its `timeout-minutes: 90`
   and package-ci's budget of 90 can come down to at least twice the measured p95, in a change of
   their own. Custody's pushes since this line's second record count.
4. **Watch, and amend SPEC-027 when a case appears:**
   - **A pull request whose earlier commit landed on `main` before its head's runs were created,**
     the backtest's #166 and #135. GitHub filtered against the new base. The files API may still
     list the landed commit's files, as it did for PR #188 after `57cbbbb` landed. If it does, the
     tool may read a workflow `MISSING` that GitHub rightly did not run. That fails closed.
     - Reopen condition: the first such case.
     - The fix would read a pull request's files by the compare API, from main's tip to its head.
   - **`--before` from the events API,** which omitted pushes of `3d727f2`, `954c11e` and
     `dda242a`. The repository's activity lists every push to `main` with its `before`, and the
     backtest reads it. An amendment can make it the tool's fallback.
   - **CLAUDE.md's residual wordings,** for the next owner review that touches *CI monitoring*:
     - `UNEXPECTED` also covers a workflow outside the tree;
     - step 4 names the push event as a source of `--before`.

- **This record's push:** judged by the tool from `main`, recorded in the ledger.
