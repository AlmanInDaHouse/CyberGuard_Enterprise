# SPEC-027: The CI's evidence — the verdict tool, the monitoring budgets and the workflows' hygiene

- **ID:** SPEC-027
- **Title:** The CI's evidence — the verdict tool, the monitoring budgets and the workflows' hygiene
- **Status:** Accepted (Manuel ratified it with CLAUDE.md's *CI monitoring* change that adopts it on 2026-12-04: "ratifico la rama", then "ok" to review rounds 3 to 10)
- **Depends on:**
  - CLAUDE.md *CI monitoring*, *Session protocol*, *Environment facts* and *Local pre-commit gate*, which the change that landed with this SPEC amends to use its tool and budgets (Manuel's D2 and D3, 2026-12-04).
  - ADR-0001 — the repository's layout: `.github/` holds the CI's workflows and scripts.
  - Debt #113 — the workflows' actions pinned by commit; `docs/security/release-protection.md` — the release-tag freeze, unchanged.
- **Authors:** Manuel (project owner; decisions D1 to D9 and conditions 1 to 15 of 2026-12-04), Claude Code (proposal and implementation)

## Context

CLAUDE.md's *CI monitoring* asks the agent to poll every workflow of a pushed SHA about every ten seconds, with a hard timeout of ten minutes per workflow, and to read `skipped` as green. The CI audit of 2026-12-04 measured 40 completed runs of each workflow, its times taken over the successful ones. In those runs `package-ci` took a median of 42.1 minutes (p95 57.2) and `rust-ci` 25.6 (p95 28.6), so the ten-minute timeout is passed by every normal run of both, and the sessions waited past it without escalating. The rule has three further gaps:

1. **"Skipped" hides "missing".** A workflow that path filters leave out and a workflow that should have run and did not both show as no run at all. GitHub's own documentation names cases where a filtered workflow does not run although a matching file changed, such as a diff of more than 3,000 files.
2. **The evidence's candidate is not named.** A pull request's run checks out GitHub's merge commit of the head into the base at the time of the event (`refs/pull/<n>/merge`). PR #179's run checked out `520fa33` = `Merge 954c11e into f834a06`. That run proves the tree that lands only while the base is still `main`'s tip and the head descends from it.
3. **Per-job states are not read.** A run's conclusion summarises its jobs. A job skipped by a condition, a re-run attempt that passed after a failed one, or a run of another event for the same SHA can each pass for green.

Manuel decided on 2026-12-04, in his words, "D2: Sí. Apruebo los nuevos presupuestos de monitorización, los estados explícitos y el diseño del script de veredicto, siguiendo el procedimiento de owner review", and "D7: … Mantén el CI de la PR y el CI de main. No transfieras resultados entre eventos". His conditions 4 to 6 set what the verdict must distinguish and how conservative it must be. This SPEC states the tool those decisions describe. Two more defects of the same audit, jobs without a timeout and Rust caches saved by pull requests and failed jobs, are fixed as defects, without this SPEC, by `34531df` (pull request #181, not debt #181), which landed before the tool. This SPEC adds the tests that keep them fixed.

## Scope

### In scope

1. **The verdict tool**, `.github/ci/ci-verdict.mjs`:
   - a single file importing only Node's built-in modules;
   - run from `main`'s copy;
   - it reports, for one candidate, the state of each workflow and job (§Data contracts §1 to §5).
2. **The tool's tests and fixtures**, under `.github/ci/`, and a workflow `ci-tools.yml` that runs them.
   - Its trigger is a pull request, or a push to `main`, that changes `.github/ci/**` or any workflow file. Like its siblings, it never runs on a branch push alone.
   - `.github/ci/` sits outside `.github/scripts/**`, so a change to the tool does not run package-ci, whose filter names that directory.
   - `.github/workflows/README.md` gains its row, and CLAUDE.md's *Local pre-commit gate* a bullet.
3. **The workflows' hygiene, as tests of the same suite.**
   - Every job of `rust-ci.yml`, `ts-ci.yml`, `dependency-audit.yml`, `package-ci.yml` and `ci-tools.yml` has a `timeout-minutes`.
   - Every action those workflows use is pinned by a 40-hex commit.
   - Every `setup-rust-toolchain` step of theirs sets `cache-on-failure: "false"` and saves only on a push to `main`.
   - `release.yml` and package-ci's `release` job keep their own tests (`deploy/windows/test/release-workflow.test.mjs`, `deploy/docker/test/release.test.mjs`).
4. **The monitoring budgets.**
   - CLAUDE.md's *CI monitoring* holds one budget per workflow, the only copy the tool or a test reads. §6's table records the figures as drafted.
   - The tool reads the table from `main`'s CLAUDE.md at each call (§Data contracts §6).

### Out of scope

- **Splitting jobs into shards, gate jobs and passing built files between jobs.** A later amendment of this SPEC covers them, with SPEC-024's and ADR-0010's amendments, after the measurements of the probe PR #180 (Manuel's condition 1).
- **The bundle test's canary scan built with an optimized profile.** This is Manuel's D5, SPEC-024's Amendment 2026-12-04, landed after the probes.
- **The protection of `main`** (required checks, a ruleset): Manuel's D8 makes it a requirement of roadmap step 6, before the first release. Its design is *Open questions* 1.
- **`release.yml`, and the pins of `markdown-lint.yml`, `schema-validation.yml` and `infra-ci.yml`.** They stay with debt #113's sweep in step 6.
- **Transferring a result between events or candidates.** The tool never counts a pull request's run as evidence for a push, nor the reverse (D7).

## Data contracts

### §1 Invocation

```text
node <main's copy of .github/ci/ci-verdict.mjs> push --sha <40-hex> [--before <40-hex>] [--json]
node <main's copy of .github/ci/ci-verdict.mjs> pr --number <n> [--json]
```

A push to a branch with no pull request open runs no workflow, so it has no form here: the report says so (CLAUDE.md *Integration path* §4).

- **Main's copy.** The tool reads its own bytes, computes their git blob ID and compares it with `git rev-parse origin/main:.github/ci/ci-verdict.mjs`. If they differ, it says so and exits `3`. A change to the tool is therefore judged by the tool already on `main`. The pull request that first adds it is judged by CLAUDE.md's REST procedure.
- **Token.** It reads `GH_TOKEN`, or else the git credential helper. The token is never printed, and a test checks the output for a fixture token.
- **`push` form.**
  - `--sha` is the pushed commit.
  - `--before` is the branch's tip before the push, which the agent records in its CI ledger before it pushes.
    - When it is omitted, the tool reads it from the push event in the repository's events (the `before` of the `PushEvent` whose `head` is `--sha` on `refs/heads/main`).
    - If no such event is found, the tool exits `3` and asks for `--before`. GitHub keeps a repository's events for 90 days and at most 300 of them, so an old tip needs the ledger's value.
    - It never assumes the commit's first parent, because one push may carry several commits.
  - The tool checks through the API that `--before` is an ancestor of `--sha`, and stops with exit `3` if it is not.
- **`pr` form.**
  - The head is the pull request's current head commit.
  - The base is `main`'s tip read from the API at the time of the call. It is not an argument, so a stale base cannot be passed in.

### §2 The candidate and its evidence

- **Push.**
  - Evidence is a run with `head_sha` equal to the SHA, `event` `push` and `head_branch` `main`.
  - In each of its jobs' logs, the checkout's fetch line names the full SHA (`+<sha>:refs/remotes/origin/main`).
  - Runs of the same SHA from `schedule` or `workflow_dispatch` are listed too: they report on `main`'s tip as it is today.
    - One still going makes the verdict at most `IN PROGRESS`.
    - One that concluded other than `success` makes it `FAILURES`.
    - A red run of another event can only block; a green one never stands in for a push run.
- **Pull request.** Evidence is a run with `head_sha` equal to the head, `event` `pull_request`, and the pull request's number in `pull_requests`.
  - In each of its jobs' logs, the fetch line names the merge commit (`+<merge>:refs/remotes/pull/<n>/merge`). Every job of every run that counts (the latest of each workflow, as *Several runs* below says) must name the same merge commit; otherwise the state is `UNVERIFIED`.
  - The merge commit's parents, read from the API, must be `main`'s current tip and the head. Otherwise the state is `STALE`: the run tested another base. One case is not `STALE`: a head whose parent's tree equals the tree of `main`'s current tip, as the next commit of a series does once the commit before it has landed, by fast-forward or by CLAUDE.md *Integration path* §3's cherry-pick under its tree guard. Landing the head on that tip, by either path, lands the head's tree, and the tree check below makes that the tree the run tested.
  - Its tree must equal the head's tree. Otherwise the state is `MERGE_DIFFERS`: what was tested is not what lands.
  - The report names the head, the base, the merge commit and the tree tested.
- **Logs.** They are read only once every run of the candidate has completed, so `UNVERIFIED`, `STALE` and `MERGE_DIFFERS` can appear only then. A job whose log lacks the fetch line is `UNVERIFIED`. Before then the verdict is `FAILURES` as soon as any job has concluded red, and `IN PROGRESS` otherwise. `ALL GREEN` needs every run completed and every log read.
- **Several runs of one workflow for the candidate** (a second push of the same SHA, a re-run). The latest run counts, by `created_at`, at its latest attempt. Earlier runs and attempts are listed. If the latest attempt passed after an earlier run or attempt of the same workflow and candidate did not, the state is `RERUN`, which blocks: a retry must not hide a failure (conditions 6 and 12, and CLAUDE.md's hard rule on failures).

### §3 The workflows expected

The tool reads every file under `.github/workflows/` at the candidate's tree. For a pull request that is the head's tree, which equals the merge commit's when the state is not `MERGE_DIFFERS`. For each workflow it decides whether GitHub must run it, as follows:

- **Event, decided first.** The event decision comes before any path filter, and filters a branch push never evaluates are not read: a tag pattern's syntax cannot make a workflow expected.
  - A workflow with no trigger for the event is `NOT_APPLICABLE`, with the reason "no `<event>` trigger".
  - A `branches` filter that excludes `main` gives the same result. For a pull request the filter is matched against the base.
  - A push trigger with `tags` and no `branches` gives the same result for a push to `main` (`release.yml`).
- **Changed files.**
  - For a push, the two-dot diff `--before..--sha`, from the compare API.
  - For a pull request, the pull request's files, from the API, which is the three-dot diff GitHub uses.
  - A renamed file counts under both its old and its new name.
- **Path filters**, matched as GitHub's documentation states:
  - `*` matches within one path segment, `**` across segments, and `**/` also matches zero segments.
  - The patterns are read in order: a negated pattern (`!`) after a match excludes the path, and a positive pattern after it includes the path again.
  - A workflow with `paths` runs if at least one changed file is included. A workflow with `paths-ignore` runs unless every changed file is ignored.
- **Expected when not sure.** The tool cannot rule a workflow out, so it counts it as expected and never as `NOT_APPLICABLE`, when any of these holds:
  - a path or branch pattern it must evaluate uses a construct the matcher does not implement (`?`, `[`, `]`, `+`);
  - the trigger is `pull_request_target`, `workflow_run` or `merge_group`;
  - the workflow cannot be parsed;
  - the changed files reach the API's limits (3,000 files for a pull request, 300 in a compare response) or the push carries more than 1,000 commits.
- **An expected workflow with no run** is `PENDING` while no run of the candidate's event exists yet, or while any run of the candidate is not completed: GitHub creates a push's runs over some seconds. It is `MISSING` once every run of the candidate has completed and at least 2 minutes have passed since its first run was created, so that a fast workflow that ends before GitHub creates the others cannot make one look missing. A candidate none of whose runs ever appears stays `PENDING` until its budget, and CLAUDE.md's escalation, end it; it never turns green.
- **`UNDETERMINED`.** A run exists, but the tool cannot derive the jobs it must hold (§4), because the file cannot be parsed or a matrix's size cannot be read statically. It blocks.
- **`UNEXPECTED`.** A run of the candidate's event exists for a workflow the tool found `NOT_APPLICABLE`. The tool's reading disagrees with GitHub's, and the state blocks until it is explained. Runs of other events, `schedule` or `workflow_dispatch`, are judged by §2 alone and are never `UNEXPECTED`.
- **`NOT_APPLICABLE` carries its evidence:** the event or branch reason, or the changed files and the patterns none of them met.

### §4 The jobs required

- **The required jobs** are the jobs of the workflow file at the candidate. A job with a static `strategy.matrix` counts once per combination.
- **A job's state:**
  - `success` is `PASS`;
  - `failure`, `cancelled` and `timed_out` are `FAIL`, `CANCELLED` and `TIMED_OUT`;
  - `skipped`, `neutral` or `action_required`, or a required job absent from the run, is `FAIL` with the reason given;
  - a run that is not completed is `PENDING`.
- **A workflow's state** is the worst state of its jobs, or §3's state when it has no run. The order of severity is `MISSING`, `UNDETERMINED`, `UNVERIFIED`, `STALE`, `MERGE_DIFFERS`, `UNEXPECTED`, `TIMED_OUT`, `CANCELLED`, `FAIL`, `RERUN`, `PENDING`, `PASS`.

### §5 The verdict and its exit codes

| Verdict | When | Exit |
|---|---|---|
| `ALL GREEN` | every workflow is `PASS` or `NOT_APPLICABLE` | 0 |
| `IN PROGRESS` | no workflow blocks and at least one is `PENDING` | 2 |
| `FAILURES` | any workflow is in a state other than `PASS`, `NOT_APPLICABLE` or `PENDING` | 1 |
| `TOOL ERROR` | an API error, a rate limit, a missing object, or not main's copy (§1) | 3 |

- **Only `ALL GREEN` allows a landing**, and only for the candidate and event it names. The one exception is CLAUDE.md's: a red workflow that Manuel has accepted as *Known CI debt*, whose verdict stays `FAILURES`, never green. A `PENDING` workflow past its budget (§6) is reported as `PENDING (over budget, <min> of <budget>)`.
- **Human output** follows CLAUDE.md's report format and adds the candidate line: event, head, base, merge commit, tree, and the verifier's blob ID.
- **`--json`** prints the same data as one object. The handoff can record it.

### §6 The budgets

| Workflow | Budget |
|---|---|
| markdown-lint, schema-validation, infra-ci, ci-tools | 5 min |
| dependency-audit | 10 min |
| ts-ci | 15 min |
| deploy-ci | 20 min |
| rust-ci | 45 min |
| package-ci | 90 min |

- **Origin of the figures.** Each is at least 1.5 times the workflow's measured p95, rounded up to a round figure. Where a workflow's jobs set `timeout-minutes`, the budget is never above the longest of them. The measured p95, in minutes: rust-ci 28.6, package-ci 57.2, deploy-ci 8.9, ts-ci 4.8, dependency-audit 3.5, the rest under 1. ci-tools has no measurement yet; its 5 is an estimate.
- **One copy, read at run time.** CLAUDE.md's *CI monitoring* holds the table, and the tool reads it from `git show origin/main:CLAUDE.md` at each call. It parses that table's form, the one above: the header `| Workflow | Budget |`, a first cell naming one workflow or several separated by commas, and a budget `<n> min`. This SPEC's table records the figures as drafted; where it and CLAUDE.md's differ, CLAUDE.md's holds. An expected workflow without a row, such as one a pull request adds, takes the table's largest budget, and the report says so; a table the tool cannot read is a tool error (exit `3`). A budget only times the escalation: it never makes a state green. No test in CI reads CLAUDE.md, so a change to CLAUDE.md stays a document change (*Integration path* §1).
- **When a budget changes.** A later change that moves a workflow's p95, such as a split into shards, changes its row in CLAUDE.md under the same owner review.

## Operational

1. **Integration.** CLAUDE.md, as amended with this SPEC, makes the tool the mechanism of *CI monitoring* after every push, and of *Session protocol*'s start step 4. Its verdict, the run URLs and the verifier's blob ID go in the turn's report and in the handoff.
2. **Backtest.** Before the tool lands, and on every later change to §3's matcher, it is run in a backtest mode over at least 100 historical candidates of both events, pushes to `main` and pull requests. For each, its set of expected workflows must equal the set of workflows GitHub ran, scheduled and dispatched runs aside. The output is recorded in the handoff. It needs the API, so it runs locally; CI runs the recorded fixtures of §Test scenarios.
3. **Failure semantics are unchanged.** A red verdict is CLAUDE.md's hard rule on failures. The tool never turns a red state into debt, never retries, and never re-runs a job.

## Security considerations

- **Permissions.** The tool reads the API with the developer's token, read-only in use: it calls no endpoint that writes. The `ci-tools.yml` workflow has `permissions: contents: read`, runs only on `pull_request` and `push`, never on `pull_request_target` or `workflow_run`, and executes no artifact (condition 10).
- **The verifier from main.** §1's self-check means a pull request that weakens the tool cannot use the weakened tool to judge itself.
- **Conservative by default.** Absence of evidence is never success: `MISSING`, `UNDETERMINED`, `UNVERIFIED` and `UNEXPECTED` all block (condition 5).

## Acceptance criteria

- **ci_ac_001**: for each state of §4 and verdict of §5, a fixture produces it and the expected exit code.
- **ci_ac_002**: a pull request's evidence whose merge commit's first parent is not `main`'s current tip gives `STALE`, unless the head's parent has that tip's tree, which fixtures of a series' next commit after a fast-forward and after a cherry-pick assert; and one whose merge tree differs from the head's tree gives `MERGE_DIFFERS`; neither is `ALL GREEN`.
- **ci_ac_003**:
  - a push run is never evidence for `pr`, nor a pull request's run for `push`;
  - a run of another SHA, branch or pull request number is ignored, and the workflow is `MISSING` once the candidate's runs have completed;
  - an expected workflow with no run yet, beside other runs still going, is `PENDING`;
  - a red `schedule` run of a pushed SHA makes the push verdict `FAILURES`, a green one changes nothing, and neither is `UNEXPECTED`;
  - `release.yml` is `NOT_APPLICABLE` for every push to `main`.
- **ci_ac_004**: the path matcher agrees with GitHub on the repository's own filters:
  - every `paths` list of `.github/workflows/` at `main` (including deploy-ci's negation);
  - fixtures for `**/`, a rename, a deletion and a file at the root;
  - every unsupported construct makes the workflow expected (§3), never `NOT_APPLICABLE`: with no run it is `PENDING`, then `MISSING`.
- **ci_ac_005**: a diff at the API's limits, or a push of more than 1,000 commits, makes every workflow whose filters the known files do not meet expected (§3), never `NOT_APPLICABLE`.
- **ci_ac_006**:
  - a latest attempt that passed after a failed earlier attempt, or after a failed earlier run of the same workflow and candidate, gives `RERUN`;
  - a skipped job gives `FAIL`;
  - a required job absent from the run gives `FAIL`.
- **ci_ac_007**: the tool run from a copy whose blob differs from `origin/main`'s exits `3`; and the output of every fixture contains no fixture token.
- **ci_ac_008**: the hygiene of Scope item 3 holds for the workflows it names. The tool reads the budgets from a CLAUDE.md fixture, a fixture that lacks an expected workflow's row gives that workflow the table's largest budget and says so, and a fixture whose table it cannot read exits `3`.
- **ci_ac_009**: the backtest of Operational item 2 matches on at least 100 historical candidates, recorded in the handoff that lands the tool. Each candidate is judged with its own commit's workflow files. The backtest compares expected sets alone and reads no log, so the logs' retention of 90 days does not limit it.
- **ci_ac_010**: while a run is still going, a job already concluded red gives `FAILURES`, and `ALL GREEN` is never given before every run has completed and every log has been read.

## Test scenarios

`node --test .github/ci/test/ci-verdict.test.mjs`, in `ci-tools.yml` on `ubuntu-24.04`. The tool takes its fetch function and its git reader as parameters, so the tests run against fixtures of recorded API responses and job logs. Those are trimmed copies of real responses from PRs #177, #179 and #180 and pushes `3d727f2` and `954c11e`, with the token removed. No test calls the network.

## Risks

| Risk | Mitigation |
|---|---|
| The matcher disagrees with GitHub on a pattern the repository adds later | `UNEXPECTED` and `MISSING` block; the backtest runs on every change to the matcher; an unsupported construct makes the workflow expected (§3) |
| An API change breaks the log fetch line's form | `UNVERIFIED` blocks; the tool exits `3` on unexpected shapes rather than guessing |
| The tool's strictness blocks a legitimate landing | The blocking states name their reason; the way out is a new push or Manuel's decision under the hard rule, never a flag of the tool |
| Rate limits during a long watch | The tool reads logs once, at the end; CLAUDE.md's cadence is every 15 s for 2 minutes, then every 60 s |

## Open questions

1. **The protection of `main` (Manuel's D8, roadmap step 6).** Today `main` has no branch protection and no branch ruleset; only the tag ruleset 25923038 exists. The gate is CLAUDE.md's procedure.
   - **Proposal for step 6:** a repository ruleset on `main` with these parts.
     - **Required workflow.** A small `ci-gate` workflow with no path filter, required "from `main`" so that a pull request cannot edit the copy that judges it. It runs this tool's logic under the default read-only token and fails unless the verdict for the pull request is `ALL GREEN`.
     - **Linear history and a status for every landing.** This keeps landing by fast-forward of the tested head, with the push to `main` still running its own CI (D7).
     - **Force-push and deletion forbidden.**
     - **No bypass actors.**
   - **What step 6 must check:** whether a user-owned public repository on the Free plan can require a workflow by ruleset; how a direct push of a tested head interacts with required checks; and the procedure for the release tag. Until then the gate stays procedural. The landing of this SPEC records the gap as debt #181 in `docs/debts.md` and names it in `docs/product/roadmap.md` step 6.
   - **Reopen condition:** roadmap step 6 begins.
2. **`RERUN` and infrastructure failures.** A runner lost mid-job is not a test failure. §2 still blocks on `RERUN`, and CLAUDE.md's hard rule decides.
   - **Reopen condition:** a `RERUN` whose first attempt's log shows a runner or network failure and no test failure.

## Decision record

**Load-bearing decisions (Claude Code, under D2, D3 and D7).**

| Decision | Alternative discarded and why |
|---|---|
| A single-file tool with no npm dependency, run from main's copy | A package with a YAML parser: main's copy would import the branch's modules or `node_modules`, so a branch could change the judge |
| The budgets read at run time from main's CLAUDE.md | A copy in the tool checked by a CI test: CLAUDE.md would become a document a CI test reads, so every change to it would need a pull request |
| `--before` from the ledger or the push event, never the first parent | The first parent: one push may carry several commits, and a narrower diff would misread GitHub's filters |
| A small YAML reader for the `on:` and `jobs:` shapes the repository uses, with anything else read as not sure (§3) | `yaml` 2.9.0 is in the lockfile, but loading it breaks the single-file property |
| The pull request's base read from the API at the call | An argument, which could be stale |
| `RERUN` blocks | Reading the latest attempt alone, which hides a flake (condition 12) |
| Logs read once, when everything is terminal | Reading logs on every poll: a waste of the API budget for no earlier signal |

**Manuel's decisions (2026-12-04).** D2: the budgets, the explicit states and this tool's design, by owner review. D3: independent work while CI runs, with the ledger. D4: no pipelined landing. D7: keep both the pull request's and `main`'s CI, and no result is transferred between events. D8: `main`'s protection and required checks are a requirement of step 6. Conditions 4, 5, 6 and 10 are §1 to §4 and *Security considerations*.

## Amendment 2026-12-04: the verdict tool as built

**What surfaced it.** The tool's implementation and its fixtures (pull request #188) met cases that §2 to §4 leave open. The review of that pull request also listed the checks the code makes beyond the text.

- **A job's status that lags its conclusion.** In the recorded runs of the push of `3d727f2`, dependency-audit's job 144633164995 reads status `in_progress` with conclusion `success` and an end time. It was read the next day; its run had completed with `success`.
- **A matrix job named by its key.** The probe pull request #180's `package-ci.yml` named its two jobs `P0 probe: the setup on the host, passes ${{ matrix.order }}`. GitHub named them by the key's values, `... passes AB` and `... passes BA`.
- **Checks beyond the text.** The code makes states the text does not name, among them `UNEXPECTED` for a run of a workflow the candidate's tree does not hold and `UNDETERMINED` for a job the workflow file does not hold. A check stricter than the text is a contract change, so points 1 to 4 state each one before the code lands.
- **The events API omits pushes.** On 2026-12-04, pages 1 to 3 of the repository's events held no `PushEvent` of `3d727f2` or `954c11e`, two pushes to `main` of 2026-12-03 and 2026-12-04 (`.github/ci/test/fixtures/events.json`), nor of `dda242a`, read the same day.

**The amendment.**

1. **§4, a job's state.**
   - A job is read by its conclusion once GitHub has set one, mapped as §4 maps it. A job without a conclusion is `PENDING`, even in a run that has completed; the budget's escalation ends that wait.
   - A required job absent from a run that is not completed is `PENDING`; absent from a completed run, it is `FAIL`, as §4 says.
   - A workflow is at least `PENDING` while its latest run, or an earlier run of it for the candidate, is not completed, unless a job has already concluded red (§2's early `FAILURES`).
   - A workflow whose latest run concluded other than `success` is `FAIL`, even when every required job passed.
2. **§4, the jobs required.**
   - A matrix job is named as GitHub names it: its name with each `${{ matrix.<key> }}` replaced by the combination's value. When the name holds no expression, its name is followed by the combination's values in parentheses, in the matrix's key order.
   - The tool cannot derive the jobs, and a run of the workflow is `UNDETERMINED`, also in these cases:
     - `jobs:` is not a mapping of jobs, or a job is not a mapping;
     - a job's name is not a string, or holds an expression other than a matrix key;
     - a job's `strategy` is an expression, or its matrix has no key, uses `include` or `exclude`, or has a key whose values are not a non-empty list of literals;
     - a job calls a reusable workflow;
     - two jobs of the file share a name;
     - the run holds a job the workflow file does not hold, or two jobs of one name.
3. **§3.**
   - A backslash joins `?`, `[`, `]` and `+` among the constructs the matcher does not implement, and a workflow file with a duplicate key is one the reader cannot parse.
   - The list of cases where the tool is not sure, and counts the workflow as expected, also holds these: its `on:` is not a trigger the reader implements; its trigger for the event is neither empty nor a mapping, or sets a key other than `branches`, `branches-ignore`, `paths` and `paths-ignore`, and for a push `tags` and `tags-ignore` (`types` among them); it sets both `branches` and `branches-ignore`, or both `paths` and `paths-ignore`; or one of those filters is neither a pattern nor a non-empty list of patterns.
   - A run of the candidate's event for a workflow the candidate's tree does not hold is `UNEXPECTED`.
   - With no changed file, no `paths` pattern is met and no file escapes `paths-ignore`, so a workflow with a path filter is `NOT_APPLICABLE`; one without stays expected.
   - A push's two-dot diff is read from the compare API's three-dot form, `--before...--sha`. Once `--before` is an ancestor of `--sha` (§1), the two list the same files.
4. **§2, the runs and the logs.**
   - A pull request's run counts only when its head branch is also the pull request's.
   - The exception to `STALE` also needs the merge commit's second parent to be the head, and the head to have one parent, whose tree is compared with the tip's.
   - More runs of the candidate, or jobs of a run, than the tool reads (1,000 runs, 300 jobs) is a tool error (exit `3`), never a list cut short.
   - A push's job log checks out the pushed SHA as `refs/remotes/origin/main`, and no other commit.
   - A pull request's job log checks out `refs/remotes/pull/<n>/merge` alone, at one commit.
   - Otherwise, or when GitHub no longer serves the log, the job is `UNVERIFIED`.
   - The log is read at the location GitHub's API redirects to, without the token and without following a further redirect. A location that is not https is a tool error (exit `3`).
5. **Operational item 2, the backtest.** It is `.github/ci/ci-backtest.mjs`, a script of its own: §1's check refuses any copy of the tool but `main`'s, and the backtest must run the tree under change.
   - It reads each push to `main`, its `before` and `after`, from the repository's activity.
   - It reads each pull request's last head and its files from the pull requests' API.
   - It compares with the runs of the candidate's event, head and branch: a closed pull request's runs list no pull request.
   - A closed pull request's files are its diff against its last base. When that base changed after its last head's runs were created, GitHub filtered another diff, which the API no longer gives. The backtest skips such a pull request and prints why. Either its base was retargeted after those runs (a stacked pull request), or one of its commits landed on `main` before them (a series landed one commit per push).

   Scope item 1's single file is the tool itself. The backtest, the tests and `.github/ci/test/record-fixtures.mjs` import it, and none of them judges a candidate.
6. **§Test scenarios, the fixtures.** Two fields of each recorded pull request are set to their state when its runs were created, not as the API reads them today:
   - `main`'s tip, the first parent of the merge commit its logs name;
   - `pull_requests` of its own runs, which the API lists only while a pull request is open.

   `.github/ci/test/fixtures/README.md` states both, and `record-fixtures.mjs` records the fixtures again.
7. **§6, the budget's report.** A workflow's budget, and the note that it has no row, are reported while the workflow is `PENDING`, the only state a budget times.
8. **§1, the push event.** No change of behaviour. Without `--before`, the tool reads the repository's events and exits `3` when the push is not there, which the observation above shows is common. The ledger's `--before` is the source in practice.

**Effect.**

- **Where it blocks more than the text:**
  - point 1, a run concluded other than `success`;
  - point 2, the cases of `UNDETERMINED`;
  - point 3, the backslash, the duplicate key, the further cases where the tool is not sure, and `UNEXPECTED` for a workflow outside the tree;
  - point 4, the head branch, the exception to `STALE`, the lists' caps, the logs' checkouts and the log's location.
- **Where it waits longer than the text:** point 1's `PENDING` cases.
  - A required job absent from a run still going no longer gives `FAILURES` before the run completes. The text would have, though the run may not have created the job yet.
  - A workflow with an earlier run still going waits for it.
  - Neither is ever green sooner, and once every run has completed the verdict is the text's or stricter.
- **Where it reads what the text left open, and changes no state:**
  - point 2, the matrix jobs' names;
  - point 3, no changed file and the diff's form;
  - point 7, where the budget is reported.
- **Point 1's reading by conclusion** can read a job `PASS` whose status still says `in_progress`. It does so on the field §4 maps, the conclusion GitHub sets when the job ends. `ALL GREEN` still waits for every run to complete and every log to name the candidate's commit.
- **The rest.**
  - The acceptance criteria are unchanged. ci_ac_006's absent job is a completed run's, and `.github/ci/test/ci-verdict.test.mjs` also asserts points 1 to 4.
  - §5's verdicts and exit codes are unchanged; a location that is not https and a list past its cap are two more tool errors. The security considerations and the open questions are unchanged.
  - Status stays **Accepted**.

## Amendment 2026-12-05: the hygiene of markdown-lint, schema-validation and infra-ci (debt #113)

**What surfaced it.** Debt #113: `markdown-lint.yml`, `schema-validation.yml` and `infra-ci.yml` pin their actions by major tag (`docs/debts.md`, #113's row). *Out of scope* left their pins to debt #113's sweep in roadmap step 6. Step 6 has begun, and on 2026-12-05 the session that closed Session 105 handed #113 to the CI line.

**The amendment.**

1. **Scope item 3's hygiene covers these three workflows too.** Every job has a `timeout-minutes`, and every action is pinned by a 40-hex commit. None of them installs Rust, so the cache rule does not apply to them.
2. **The pins are the commits that the major tags resolved to on 2026-12-05.** No step runs other code than before:
   - `actions/checkout@v5` resolved to v5.1.0, `fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09`;
   - `actions/setup-node@v5` resolved to v5.0.0, `a0853c24544627f65ddf259abe73b1d18a591444`;
   - `DavidAnson/markdownlint-cli2-action@v24` resolved to v24.2.0, `21c1be1b93ad9ed58fa840aacc3f279cde2a72ff`.

   The first two are the commits the other workflows already pin.
3. **Each job's timeout is 10 minutes,** at least twice its p95, the rule P1 (`34531df`) set for the other workflows' timeouts (`docs/handoff-ci-line-1.md`, *Reactive corrections*). Over the last 30 successful runs of each workflow, the job's p95 was 15 seconds for markdown-lint, 19 for schema-validation and 19 for infra-ci.
4. **Each of the three checkouts also sets `persist-credentials: false`,** as the checkouts of `package-ci.yml`, `ci-tools.yml`, `deploy-ci.yml` and `release.yml` do. No step of these jobs uses git after the checkout. This is a property of the change, not a rule of Scope item 3, and no test asserts it. The checkouts of `rust-ci.yml` and `ts-ci.yml`, and of three of `dependency-audit.yml`'s five jobs, do not set it, and this amendment leaves them as they are.

**Effect.**

- **Scope item 3** names eight workflows: `rust-ci.yml`, `ts-ci.yml`, `dependency-audit.yml`, `package-ci.yml`, `ci-tools.yml`, `markdown-lint.yml`, `schema-validation.yml` and `infra-ci.yml`.
- ***Out of scope*'s fourth bullet** is narrowed to `release.yml`. Its own tests keep its pins, as item 3's last line says.
- **ci_ac_008** asserts the hygiene for the eight workflows.
- **Unchanged:** §Data contracts, the other acceptance criteria and CLAUDE.md. CLAUDE.md's *CI tools* bullet runs the same test file.
- **Not covered:**
  - `deploy-ci.yml` stays outside the list, as before; its actions are pinned by commit.
  - `schema-validation.yml` installs `ajv-cli` and `ajv-formats` with `npm install -g` at no pinned version. They are packages, not actions, and the hygiene reads actions alone.
  - The markdownlint engine does not change: v24.2.0 bundles `markdownlint-cli2` 0.23.2, the version CLAUDE.md's *Environment facts* name.
- Status stays **Accepted**.

## Amendment 2026-12-05 (second): a test target's shards and their gate

**What surfaced it.** *Out of scope*'s first bullet left three things to a later amendment of this SPEC: splitting jobs into shards, gate jobs, and passing built files between jobs. SPEC-024's Amendment 2026-12-05 now splits package-ci's bundle job, the longest job of most changes to the agent, into three shards and a gate. Two probe pull requests, closed without landing, measured and tested the design:

- **#198** (run 47460863008) ran the bundle job beside three layouts of shards. SPEC-024's Amendment 2026-12-05 gives its results.
- **#199** ran six groups of shards on `ubuntu-24.04` (run 47461345310), with `.github/ci/test/fake-libtest.mjs` standing in for the test binary:
  - g1 passes, and its gate passed;
  - g2 fails an assertion on the first attempt alone;
  - g3 times out in a scenario. GitHub concluded the shard `cancelled`, and the shard still uploaded its incomplete record;
  - g4 runs two legs of a three-shard manifest;
  - g5's target holds a test no shard is assigned;
  - g6's binary ignores the filter.
  - The gates of g2 to g6 failed, each naming its cause.
  - **Re-running the failed jobs** (attempt 2) re-ran g2's shard 2, which passed, and its gate, which failed. Shards 1 and 3 had left no record for attempt 2.
  - **Re-running every job and cancelling the run** (attempt 3) still ran g3's gate under `if: always()`, which failed with the shards' `needs` result `cancelled`.

**The amendment.**

1. **The shards' runner and gate are in scope:** `.github/ci/test-shards.mjs`, a single file importing only Node's built-in modules, with its tests `.github/ci/test/test-shards.test.mjs` and its stand-in `.github/ci/test/fake-libtest.mjs`, which ci-tools runs. A workflow whose job uses it names the tool and the target's manifest in its path filters.
   - **The manifest,** `.github/ci/shards/<target>.json`, is versioned and static. It holds the target and one list of test names per shard, each name in exactly one list, and may hold fields that only inform, such as the medians the lists came from. Its digest is the SHA-256 of its target and shards, whatever the file's line endings.
   - **`run`.** It takes the shard, the job's shard count and matrix index, an evidence file, and after `--` the cargo command without its libtest options. First it lists the target's tests (`-- --list`), and stops before running anything unless:
     - the job's shard count and index are the manifest's, and the command runs `--test <target>` alone;
     - every listed test is assigned to exactly one shard, and every assigned name is a listed test.
   - **Then each of the shard's scenarios runs, in the manifest's order,** in a cargo invocation of its own: `-- --exact <name> --test-threads=1`.
     - A scenario passes only if all of these hold: the invocation exits 0; its output has one `running 1 test` line (`running 1 tests` from a target's own harness that prints it so), one summary `ok. 1 passed; 0 failed; 0 ignored; 0 measured; <N−1> filtered out` with `N` the listed tests, and its own name once with no other test's.
     - Every scenario runs whatever the others concluded. The shard fails if any scenario fails.
   - **The evidence** (`cg-test-shard/1`): the repository, commit, ref, workflow, run, attempt and job; the runner; the shard and count; the target, manifest digest and command; the list; the assigned scenarios; each scenario's exit code, seconds, summary and problems; and whether it completed. It is rewritten after each scenario, so a shard stopped midway leaves an incomplete record.
   - **`gate`.** It reads every record of the run's current attempt and fails unless all of these hold:
     - the shards' jobs, as `needs` reports them, concluded `success`;
     - each shard of the manifest left exactly one record, complete and without error, and no record names another shard;
     - each record's repository, commit, run, attempt and workflow are the gate's own, and its target, shard count, manifest digest and command are the gate's;
     - every shard listed the same tests, and the manifest assigns each of them to exactly one shard;
     - each shard recorded exactly its assigned scenarios, in order;
     - each test of the list passed exactly once across the shards, and nothing else passed.
   - **The gate job** runs with `needs` on the shards and `if: always()`, so that it runs, and fails, when a shard fails, times out or is cancelled. Its records come from the artifacts of the run's own attempt. A re-run of the failed jobs alone therefore leaves the gate without the other shards' records, and it fails.
2. **The verdict tool needs no change.**
   - §4 already requires every job the workflow file names: each shard as GitHub names a matrix job, and the gate.
   - §4 already makes a skipped or absent job `FAIL`. The gate's `if: always()` means it is never skipped while the run goes on, and a gate that does not run blocks.
   - §2's log check reads each shard's and the gate's checkout of the candidate's commit.
   - The tool stays main's copy and the authority. The gate and the runner are the candidate's own code, read in review like any other: the tool never takes the gate's records as evidence in place of the jobs it reads itself.
3. **Built files are not passed between jobs.** Probe #198's layout B3 built the installers once and passed them to its shards as an artifact checked by SHA-256. It finished later than A3, where each shard builds its own, and it adds an artifact to trust. SPEC-024's Amendment 2026-12-05 keeps each shard's own build. Passing built files stays out of scope.
4. **No ADR changes.** ADR-0010 decides the agent's privilege model and the CI's assumption about the runner's ETW privilege, and its amendments place the agent's service tests. It decides nothing about `cg-setup`'s package tests, nor about how many runners run them. SPEC-024's Amendment 2026-12-04 (third) found the same for `cg-setup`'s SCM tests.

**Effect.**

- **Scope** gains this amendment's item 1. *Out of scope*'s first bullet is superseded, but for the passing of built files, which stays out (item 3).
- **§Data contracts §1 to §6 and the acceptance criteria are unchanged.** `test-shards.test.mjs` asserts item 1, among its cases each failure the gate refuses. It also reads package-ci's wiring of the shards and the gate, and the job names the verdict tool derives from it.
- **Scope item 2's sentence** that a change to the tool does not run package-ci now holds for the
  verdict tool and its tests alone. A change to `.github/ci/test-shards.mjs` or to a manifest runs
  every workflow whose path filters name it (item 1).
- **CLAUDE.md's *CI tools* bullet** runs the new test file too.
- Status stays **Accepted**.

## Amendment 2026-12-17: the tool's tests on a self-hosted runner

**What surfaced it.** On 2026-12-16 GitHub stopped starting the account's hosted jobs for its billing, and Manuel moved the jobs of `ts-ci`, `markdown-lint`, `schema-validation`, `ci-tools`, `infra-ci` and `dependency-audit` to a Linux runner of his own, `[self-hosted, Linux, X64]`, in WSL on the development host (CLAUDE.md, *Environment facts*). *Test scenarios* says the tool's tests run in `ci-tools.yml` on `ubuntu-24.04`.

**The amendment.**

1. `ci-tools.yml` runs on `[self-hosted, Linux, X64]`. Its tests are unchanged.
2. The tool reads no runner's identity: it derives a candidate's jobs from the candidate's workflows by their names (§Data contracts §2), which the move keeps, so it changes none of the states the tool reports.
3. A budget counts from a run's creation, so the queue of one runner counts against it; CLAUDE.md's table gives each of the six workflows 60 minutes (Manuel's decision, 2026-12-17).

**Effect.** §Data contracts and the tool's code are unchanged. The record of #199's shards on `ubuntu-24.04` (Amendment 2026-12-05 (second)) is history and stays as written. Status stays **Accepted**.

## Amendment 2026-12-20: the tool's tests back on GitHub's runners

**What surfaced it.** On 2026-12-20 the owner's self-hosted runner was no longer registered in the repository, and pull requests' jobs waited with no runner; GitHub had started the account's hosted jobs again since 2026-12-18. Manuel chose GitHub's runners for the six workflows the Amendment 2026-12-17 had moved ("Volver a los runners de GitHub").

**The amendment.**

1. `ci-tools.yml` runs on `ubuntu-24.04` again, as *Test scenarios* and the Amendment 2026-12-05 (second) state. Its tests are unchanged.
2. The tool reads no runner's identity (the Amendment 2026-12-17, point 2), so it changes none of the states the tool reports.
3. CLAUDE.md's table keeps each of the six workflows at 60 minutes, Manuel's decision of 2026-12-17.

**Effect.** §Data contracts and the tool's code are unchanged. The Amendment 2026-12-17 is history and stays as written; where it and this one differ, this one holds. Status stays **Accepted**.

## References

- CLAUDE.md *CI monitoring*, *Integration path*, *Session protocol*.
- GitHub documentation: workflow syntax, `on.<push|pull_request>.<paths|paths-ignore>` and "Git diff comparisons"; Actions limits (20 concurrent jobs on the Free plan; 256 jobs per matrix); dependency caching (10 GB per repository, least recently used evicted first).
- The CI audit of 2026-12-04 and its runs: 47201990357, 47212457932, 47226661582, 47226661729 and 47233347888.
- Debt #113; `docs/security/release-protection.md`; `docs/security/dependency-review.md`.
