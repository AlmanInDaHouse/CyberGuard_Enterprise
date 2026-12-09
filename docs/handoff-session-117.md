# Handoff — Session 117

Session 117, 2026-12-09, ran Session 116's *How Session 117 resumes*. Manuel had not ratified #180's
amendments in chat, so the session took the pre-release sweep's other items. It first measured the
three items Session 116 observed and did not measure.

- **The measurements:**
  - an enrollment's U+0000 failed with `500`: **#194**, opened and closed;
  - node-pg's pre-1901 offset holds on this host alone;
  - the api's JSON parse snippet stays #193's residual.
- **#194:** SPEC-004's Amendment 2026-12-09 (`3ebf7fc`), then the code (`444765c`, PR #231).
- **#154:** the query of an ETW session in install_ac_009's service test now names `logman`'s
  answer on failure, and asks again on WMI's transient (`df4c86d`, PR #232). Its cause is still not
  diagnosed, so it stays open with a new destination.
- **#180:** still on owner review, its branch unchanged.

The CI line had no live session at either push to `main` (`ListAgents` before each), so there was
nobody to message; `main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `1f59224`, Session 116's close. The tree was clean, with no
  stash.
  - **Branches:**
    - `main`;
    - the owner-review branch `docs/s116-180-superseded-fallback` (`86eeea1`), which
      `docs/handoff-session-116.md` names;
    - the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at `a0214a5`, which
      `docs/handoff-ci-line-5.md` names.

    No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 1f59224 --before
    68b3eae`) gave `markdown-lint → PASS` (run 48210452690), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 38 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-116.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-09). The latest are those
    of 2026-12-07, which `docs/handoff-session-116.md` reads.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 18 GB free at the start, and 15 GB after the Rust gate. The build
  ran with `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0`, and `target/debug` holds
  3.7 GB.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `3ebf7fc` | docs only | SPEC-004 Amendment 2026-12-09: U+0000 in an enrollment's text (#194) |
| `444765c` | PR #231, by fast-forward | #194's code |
| `df4c86d` | PR #232, by fast-forward | #154: the query's retry and `logman`'s answer |
| this close's commit | docs only | the session's close |

- **Branches at the close:**
  - `main`;
  - the owner-review branch `docs/s116-180-superseded-fallback` (`86eeea1`), unchanged;
  - the CI line's `cg-ci-land`, detached at `a0214a5`.

  PR #231's and PR #232's branches are deleted, local and on origin, and GitHub records both PRs
  as merged. The reviewers' worktree `C:/Users/manul/cg-s117-review` is removed.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-004's catalog list gains its Amendment 2026-12-09.

## The measurements

- **An enrollment's U+0000.** A probe test, removed afterwards and never committed, ran against
  the real server and Postgres.
  - A U+0000 in `agent_hostname`, `agent_platform` or `agent_version` was answered `500`, each with
    its token left `issued` with 0 uses.
  - A lone surrogate in `agent_hostname` was answered `200` and stored as U+FFFD.
  - Only the host name reaches it from the agent: its configuration's `agent.hostname`, a TOML
    string. The setup writes Windows' host name there, read with `GetComputerNameExW`. The
    platform and the version are constants of the build. So a configuration written by hand
    reaches the case. This is #194.
- **node-pg before 1901.** node-pg writes a JavaScript `Date` parameter in the host's local time,
  with an offset of hours and minutes (`pg/lib/utils`'s `prepareValue`).
  - Here, `Europe/Madrid`'s local mean time before 1901 (`-00:14:44`) is written as `-00:14`:
    `1899-12-31T23:59:59.000Z` became `1899-12-31T23:45:15.000-00:14`, 44 s off.
  - With `TZ=UTC` it is exact. Its parser reads `+00` exactly either way.
  - The services' images run `FROM scratch` with no `TZ`, and the compose sets none, so production
    writes UTC. No debt is opened.
- **The api's JSON parse snippet:** unchanged, #193's residual. Each read pins the setting that
  writes ClickHouse's exception as a whole row.

## Debt #194: U+0000 in an enrollment's text (`3ebf7fc`, `444765c`)

- **The contract,** SPEC-004's Amendment 2026-12-09:
  - at enrollment the agent's row takes each U+0000 of the three fields as U+FFFD, as SPEC-017's
    Amendment 2026-12-08, item 2, writes a heartbeat's;
  - a lone surrogate stays as it was;
  - its criterion is AC-008.
- **The code:** `agentRowText` in `services/ingest/src/agent-request.ts`, the cut and the
  replacement, used by `services/ingest/src/routes/enroll.ts`. `heartbeat.ts` keeps its own
  `rowText`, the same rule (*Decisions*).
- **The test:** `services/ingest/test/ac-008-enroll-text.test.ts`. One enrollment carries the three
  fields with a U+0000 each, and the test asserts:
  - its `200` with a certificate;
  - the row's three values with U+FFFD;
  - its token `consumed` with 1 use.
- **Red before green (compensating control 1):** against `3ebf7fc`'s code the test failed with
  `Error: enroll failed: 500` (`Tests  1 failed (1)`), for the missing behaviour.

## Debt #154: the query of an ETW session (`df4c86d`)

- **The debt:** `install_ac_009_a_held_lock_stops_the_service_with_code_10` failed once in rust-ci's
  Windows job, on probe #105, with `left: [false, true]`. The unrelated session's `logman query
  <name> -ets` answered as not running, and `logman`'s answer was not recorded. Its destination
  was the next run that fails it, or a sweep that records that answer.
- **The change:** `common::etw_session_query` in `agent/cg-agent/tests/common/mod.rs`.
  - It returns `logman`'s last answer, its exit status, stdout and stderr, and the assertion's
    message carries it.
  - It asks again on `0x80071068` (`ERROR_WMI_GUID_NOT_FOUND`) alone, up to 20 times 250 ms
    apart. That is the answer the same query gave on that runner right after a start (`etw_reclaim`,
    `cb77d3b`'s push), and `etw_reclaim`'s bound. A stopped session answers another code, so the
    retry hides no stop.
  - `install_ac_009_instance_lock.rs`'s `session_running` uses the same query.
- **What it does not establish:** whether #154's failure was that answer. The debt stays open
  (*Debts*).
- **Red before green:** none on demand. A flake shows no red, and the CI line's fifth record took
  the same position for `etw_reclaim`. rust-ci's Windows job on PR #232 (job 148001283630) logged
  `test install_ac_009_a_held_lock_stops_the_service_with_code_10 ... ok`.

## Decisions

### Manuel's

None this session. #180's amendments still wait for his reading.

### Anticipated (Claude Code)

1. **The sweep's scope.** These open debts whose destination this session could meet without
   Manuel, the isolated machines or SPEC-023's Linux baseline: Session 116's three observed items,
   then #154.
   - #172 (deploy-ci's `freePort()`) waits by its own destination: the bundle's tests did not
     change, and the race did not recur.
   - #138 (`detect_ac_001`'s residuals) and #66 (the gate's output noise) are left. #138 waits for
     the next change to the marquee. #66's harness half logs "stopped" only for a session that ran,
     since `stopEtwSessions` checks it first. What is left of #66 is cosmetic, and does not earn a
     full agent CI cycle.
   - Discarded: #138 with its elevated gate in this session.
2. **#194 by a SPEC-004 amendment, not SPEC-025's.** SPEC-025 has its own Amendment 2026-12-09 on
   owner review. Discarded: a defect statement alone, which leaves SPEC-025's "what the agent
   sent" row contradicted by the U+FFFD.
3. **U+FFFD, not a refusal.** This is the heartbeat's rule, Claude Code's choice inside the shape
   Manuel approved for SPEC-017's Amendment 2026-12-08. Discarded: `400`, which narrows FR-003's
   schema, a public API change on Manuel's list.
4. **`heartbeat.ts` untouched.** It is on the elevated gate's list. `agentRowText` lives in
   `agent-request.ts`, and `heartbeat.ts`'s `rowText` takes it at its next change under the
   gate. Discarded: the shared helper now, which needs an elevated gate for an output-identical
   refactor.
5. **#154's retry beside the record.** Discarded: the record alone, which leaves the change open to
   a RERUN on the transient the same query showed on the same runner.
6. **#154 stacked on #194.** Its pull request was opened after `444765c`'s push verdict, so its
   run was not STALE.

### Reactive corrections

- **The probe's config field:** it named `postgresUrl`, where the config has `INGEST_PG_URL`.
- **`cargo fmt`** rewrapped the new assertion in `install_ac_007_service.rs`.
- **`crate::common`** in `install_ac_009_instance_lock.rs`'s `mod real`, for the path.
- **The text review's two points,** below.
- **#154's wording:** the code review found its doc presenting `0x80071068` as #154's cause. The
  doc and the commit message now say it is not known, and the debt stays open.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt. Each
reviewer ran in the isolated worktree `C:/Users/manul/cg-s117-review`, detached at the change's
commit. The worktree was checked (status, HEAD) and removed after each review.

### SPEC-004's Amendment 2026-12-09 (text)

- **Claude Code's pass:** each cite checked against the code, and corrected:
  - `enroll.ts:106-121`, the insert;
  - `enrollment.rs:83-85`;
  - `config.rs:286-296`;
  - SPEC-017's items 1.4 and 2.
- **The reviewer, List A:** empty.
- **The reviewer, List B:**
  - fixed: the setup's cite, which now names `staged.rs:47` and `GetComputerNameExW`
    (`custody.rs:1362-1366`);
  - fixed: the Decision's "a text the heartbeat stores", narrowed to a U+0000;
  - recorded: #194's register row, added at this close;
  - recorded: the lone surrogate, measured, not checkable from the repo;
  - recorded: AC-008's single request, in which any one field left unfixed still fails the insert.

### #194 (code)

Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| AC-008, `200` with a certificate | `ac-008-enroll-text.test.ts:30-35` | covered |
| AC-008, the row's three values with U+FFFD | `:39-49` | covered |
| AC-008, the token consumed | `:50-54` | covered |
| Otherwise unchanged (FR-005, FR-007) | renew_ac_011, AC-006, AC-007, the suite | covered |
| A lone surrogate as before (*What it does not do*) | none | weak: not a criterion, and the diff does not touch it |

The reviewer found no blocking point. Dispositions:

- **No test of a U+0000 at the 255-point cut:** recorded. The replacement is one code point for
  one, so the order cannot change the result, and renew_ac_011 covers the cut.
- **`agentRowText` beside the heartbeat's `rowText`:** recorded (*Decisions* 4).

### #154 (code)

Claude Code's matrix, against the debt's text:

| Claim | Evidence | Verdict |
|---|---|---|
| The failure's message names `logman`'s answer | `install_ac_007_service.rs:530-546`; `common/mod.rs` | covered (a message) |
| The retry on `0x80071068` alone, bounded | `common/mod.rs`, by reading | weak: needs `logman`, no unit test |
| A stopped session still fails the assertion | another exit code, no retry | covered by reading |
| The test still passes on the runner | PR #232's rust-ci, job 148001283630 | covered |

The reviewer:

- **(b) instance_lock's `session_running` drops the answer:** recorded. The debt's test is the
  service's.
- **(a) No probe red against the old code:** recorded. A flake shows no red on demand.
- **(c) The cause not diagnosed:** accepted. The doc and the message corrected, and #154 kept
  open.
- **The retry loop beside `etw_reclaim`'s:** recorded. `etw_reclaim` reads the list of sessions,
  not one by name.
- **About 5 s per query answered `0x80071068`:** intended.

**Its limit.** The reviewers share Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

### Local gates

- **#194, `services/ingest`, on the branch's tree:**
  - `ingest typecheck exit=0`, `ingest lint exit=0`, `ingest build exit=0`, `ingest entrypoint
    exit=0` (`entrypoints ok: [ 'dist/index.js', './dist/cli/issue-token.js',
    './dist/cli/export-ca.js' ]`);
  - `ingest test exit=1`, with `Test Files  4 failed | 114 passed | 2 skipped (120)` and `Tests  4
    failed | 678 passed | 4 skipped (686)`: the four capture marquees, the expected unelevated
    result.
- **The deploy bullet,** with #154's edits in the working tree: `install exit=0`, `licences
  admitted: 438 packages`, `deploy tests exit=0` (`tests 110`, `pass 106`, `fail 0`, `skipped 4`).
- **#154, the Rust bullet,** on `c55b3ee`'s tree, which differs from `df4c86d`'s in comments
  alone: `fmt exit=0`, `clippy exit=0`, `test exit=0` (`cargo test --all`: 781 passed, 0 failed,
  11 ignored), `matrix exit=0` (`agent version matrix: all steps passed`). On `df4c86d`'s tree:
  `fmt exit=0`, `clippy exit=0`.
- **The amendment:** `markdownlint-cli2` on its two documents, `0 issues`, `lint exit=0`.
- **No elevated gate:** no change touched its paths (`enroll.ts` and `agent-request.ts` are not
  on them, and #154 is test code).

### CI (the session's ledger, `C:\tmp\s117-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| 1f59224 | main (start) | push | 68b3eae | ALL GREEN (markdown-lint 48210452690; tool blob f8cd4e1) |
| 3ebf7fc | main (SPEC-004 Amendment 2026-12-09) | push | 1f59224 | ALL GREEN (markdown-lint 48211807108) |
| 444765c | fix/s117-194-enroll-nul (PR #231) | pull_request | - | ALL GREEN (deploy-ci 48213193369, ts-ci 48213193457; merge 46ceedb, tree cc99f2a) |
| 444765c | main (PR #231 by fast-forward) | push | 3ebf7fc | ALL GREEN (ts-ci 48214460591) |
| df4c86d | fix/s117-154-logman (PR #232) | pull_request | - | ALL GREEN (deploy-ci 48215247020, package-ci 48215246964, rust-ci 48215246931, ts-ci 48215246956; merge 2f10a2a, tree f975bde) |
| df4c86d | main (PR #232 by fast-forward) | push | 444765c | ALL GREEN (package-ci 48217152924, rust-ci 48217152906, ts-ci 48217152945) |

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | `444765c`'s | 120 | 686: 4 failed (the capture marquees), 678 passed, 4 skipped |
| the deploy tests | `444765c`'s, with #154's edits | — | 110: 106 passed, 4 skipped |
| `cargo test --all`, unelevated | `c55b3ee`'s | — | 781 passed, 11 ignored |

## Debts

- **Opened and closed:** **#194.** An enrollment whose `agent_hostname`, `agent_platform` or
  `agent_version` held a U+0000 was answered `500`, its token left unused: the `agents` insert
  failed, since PostgreSQL's `text` holds no U+0000. Measured from Session 116's observation;
  closed by `444765c` (PR #231), under SPEC-004's Amendment 2026-12-09 (`3ebf7fc`).
- **Destination changed:** **#154.** Since `df4c86d` (PR #232), the failure's message names
  `logman`'s answer, and `0x80071068` is asked again. Its cause is still not diagnosed. Its
  destination is now the next run that fails it, whose message names the cause.
- **Open at close: 38** (38 at the start; #194 opened and closed).

## Waiting on Manuel

1. **#180's two amendments,** unchanged since Session 116: read them on GitHub
   (`https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/s116-180-superseded-fallback`),
   and ratify or ask for changes. The branch's base is `1f59224`. SPEC-004's amendment touches
   neither document, so a landing rebases cleanly.
2. **Docker's data disk:** C: at 15 GB free. The compaction is `C:\tmp\s112-compact.ps1`, elevated,
   with Docker Desktop quit.
3. **Unchanged from Session 116:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 118 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **#180, if Manuel has ratified its amendments:**
   - rebase the branch onto `main`, and land them squashed, the marker stripped, with his words;
   - then the agent's code, on a branch:
     - `agent/cg-agent/src/delivery.rs`: `attempt_within`'s `403` with `agent_superseded` while
       an older pair is kept goes through `fall_back`, and the start's choice between two pairs
       goes back on that refusal too;
     - renew_ac_103 and 104's new cases;
     - ingest's renew_ac_014 test;
     - the two runbooks' restore lines.
   - The gates: the Rust, TypeScript and deploy bullets; the elevated gate (`delivery.rs` is on
     its list); rust-ci, package-ci, ts-ci and deploy-ci.
3. **If he has not ratified them,** roadmap step 6's remaining items, none of which this session
   found due:
   - #138, at the next change to the marquee or the elevated gate, with `heartbeat.ts`'s move to
     `agentRowText` if that change runs the gate anyway;
   - #172, when the bundle's tests change or the race recurs.
4. **#187 and #188** wait for the Linux baseline; #32's remainder stays as narrowed.
5. **Reminders kept from Session 113:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
