# Handoff — Session 115

Session 115, 2026-12-08, ran the two items of Session 114's *How Session 115 resumes* in order:
debt #191 and then #190, and roadmap step 6's next item that does not wait for SPEC-023's Linux
baseline, which was #32.

- **#191 closed:** cg-agent's purge and adoption and cg-setup's custody verb were read for the
  objects they wait on and who can hold an oplock on them in production, measured with a probe on
  this host, and the SPEC-024 amendment proposed. Manuel chose to declare the limit ("A: declarar
  el límite (Recommended)") and ratified the text, "Sí, apruebo ead55b7": SPEC-024's Amendment
  2026-12-08 and the threat model's Amendment 2026-12-08 (SPEC-024) landed as `b3926aa`, with a
  filter that holds a cancellation longer as an accepted threat, the debt's residual.
- **#190 closed:** install_ac_013's bounds admit one cancellation request a file-system filter
  holds (the amendment's item 4), `70070a6` (PR #228). On `main`'s tree the test failed at 10.24 s
  against its 10 s bound on this host; with the change it passed three runs out of three.
- **#32 narrowed, and #192 opened and closed:** SPEC-017's Amendment 2026-12-08 (the second),
  `49be128`, the shape Manuel chose ("Ingest isolates the row (Recommended)") with two points
  beyond it he approved ("Yes, both points (Recommended)"): an element ClickHouse refuses is
  isolated by halves and kept apart in `cges_quarantine`, and its POST answered `200`;
  ClickHouse's errors about its own state answer `503`. Its code, PR #229: `f054002` (#192) and
  `7b04161` (#32; the pull request's second and third commits squashed, the tree the elevated
  gate ran), after Manuel's elevated gate. Writing the tests found **#192**: ingest's ClickHouse
  client wrote each failed insert's error, which
  quotes the refused row, to the console through the client's default logger, contrary to SPEC-020
  §Operational §7; its fix is the PR's first commit.

The CI line had no live session at any push (`ListAgents`), so there was nobody to message;
`main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `529f948`, Session 114's close. The tree was clean, with no
  stash.
  - **Branches:** `main`; the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 529f948 --before
    97ab1ba`) gave `markdown-lint → PASS` (run 48112443031), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 40 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-114.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-08).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. Before the first Rust build C: had 8.1 GB free; `cargo clean --profile dev`
  freed 22.2 GiB, leaving 30 GB.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `b3926aa` | docs, the owner-review branch squashed, straight to `main` | SPEC-024's and the threat model's Amendments 2026-12-08 (#191) |
| `70070a6` | PR #228, by fast-forward | #190: install_ac_013's bounds |
| `49be128` | docs, squashed, straight to `main` | SPEC-017's Amendment 2026-12-08, the second (#32) |
| `f054002` | PR #229, by fast-forward | #192: the ClickHouse client's own log lines carry no row |
| `7b04161` | PR #229, by fast-forward, after Manuel's elevated gate on its tree | #32 narrowed: an element ClickHouse refuses kept apart |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`, and the CI line's `cg-ci-land`, detached at `a0214a5`.
  The owner-review branch `docs/s115-cancel-filter-hold` and the branches of PRs #228 and #229
  are deleted, local and on origin, and GitHub records each PR as merged; the reviewer's worktree
  `C:/Users/manul/cg-s115-review` is removed. The probe crate `C:\tmp\s115-probe` and its run
  directories stay outside the repository; `run/reach/P1/agent.toml` could not be deleted.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-024's row gains its Amendment 2026-12-08, and the
  dependency list gains SPEC-017's second Amendment 2026-12-08.

## Debt #191: the cancellation a filter holds (`b3926aa`)

### The reading

A throwaway probe crate outside the repository (`C:\tmp\s115-probe`, windows-sys 0.59, built
offline), unelevated, with logs `C:\tmp\s115-191-reach.log`, `-waits.log` and `-filter1.log` to
`-filter6.log`:

1. **Who reaches the objects.** `%ProgramData%` grants `BUILTIN\Users` `(OI)(CI)(RX)`; the setup
   creates `<P>` and the data root as `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
   (`agent/cg-setup/src/staging.rs:78`). An ordinary user opens a closed directory or file with
   `NtCreateFile` for `FILE_READ_ATTRIBUTES` alone, granted through the parent's list right, and
   gets an RH or R oplock on a closed directory, and RH, R or batch on a closed file in a listable
   directory; a child of a closed directory is `0xC0000022`. (`CreateFileW` adds `SYNCHRONIZE`,
   which only the object's own DACL grants: error 5.)
2. **What such a lock makes wait.** Under an attributes-only RH on a directory: a security change,
   a rename and a deletion of that directory. Not: the opens of the product's paths, nor the
   creation or deletion of an entry in it.
3. **Which cancellations a filter held.** 11 of 60 renames or moves of a directory whose freshly
   written entry another process held under an RH oplock; each hold lasted 8.995 to 9.024 s and
   ended in `ERROR_ACCESS_DENIED` (5), the holder still holding its lock. None with the entries
   aged 3 s (0 of 15), none under a load of 8 threads (0 of 10), none for a 64 MB child, and none
   of the 50 operations of the service's shapes (a file's rename, a child's deletion, a
   directory's security change or deletion). Session 114's logs show 9.2 s at most; its "20 s" is
   not in them.
4. **Which paths have that shape.** The service starts through `prepare_start`, with no
   migration's renames (`prepare` and `copies` are test-only since SPEC-024's Amendment
   2026-11-20, point 2); the purge renames nothing; the adoption renames two files. Only the
   custody verb's moves of a directory have it, and the verb is an operator's command that neither
   the bundle nor the MSI runs.

### The contract

SPEC-024's Amendment 2026-12-08 (`docs/specs/SPEC-024-agent-installer-service.md`) states the
requests every 100 ms for 5 s after the 30 s, the operation then left to its thread, no bound
on a request a filter holds; how each case fails (48 or 49, a move that so ends 49 with its NT
status); which bounds end a wait, not the held request (the setup's 60 s and 300 s, the stop's
60 s, the operator's wait); and the tests' bounds (#190). The threat model's Amendment 2026-12-08
(SPEC-024) adds the hold to §1 and accepts a filter that holds longer. No product code changed.

## Debt #190: the tests' bounds (`70070a6`, PR #228)

`agent/cg-agent/tests/install_ac_013_interrupted.rs`: `FILTER_HOLD` of 15 s (`:2334`);
`assert_waited`'s bound `WAIT * 10 + FILTER_HOLD` (`:2340`); the harness's waits `WAIT * 20 +
FILTER_HOLD * 2` (`:2312`, `:2327`). On `main`'s tree (`b3926aa`) the target failed
`a_completion_an_oplock_makes_wait_is_cancelled` at 10.239 s (72 passed, 1 failed); with the change
it passed three runs out of three, 73 each.

## Debts #32 and #192: SPEC-017's second Amendment 2026-12-08 (`49be128`) and its code

### The measurement first

Against ClickHouse 24.8.14.39, the deployment's image, in a throwaway container:

- an insert of three rows on three days, one breaking a `CHECK`, stored none (`469
  VIOLATED_CONSTRAINT`); one whose second row's time could not be parsed stored none (`27`): an
  insert is refused whole, so halving isolates;
- a lone surrogate's escape is `25`; a `throwIf` constraint `395`, in neither list;
- more partitions than `max_partitions_per_insert_block` and more parts than
  `parts_to_throw_insert` are both `252 TOO_MANY_PARTS`;
- the error's message quotes the row (`Column values: name = 'poison'`);
- `@clickhouse/client` raises `ClickHouseError` with `code` a string of digits and `type` the name,
  and its default logger writes the error, message included, with `console.error`.

### The contract

SPEC-017's Amendment 2026-12-08, the second (`docs/specs/SPEC-017-agent-capture-normal-run-path.md`,
before *References*): ClickHouse's state errors (159, 202, 241, 242, 243, 252) `503` with nothing
isolated; any other failure isolated by halves, the first ⌈n/2⌉ rows then the rest, ending with
`500` when both halves of a split fail outside the data errors or after 128 inserts; a row refused
alone kept apart when its error is one of 14 data errors or another row of the POST was stored;
`cges_quarantine` (the element in base64, under `cges_events`' retention, no grant to `cg_api`);
one `error` line per element kept apart, nothing of its content. Debt #32 narrows to the POSTs its
*What it does not do* names.

### The code (PR #229)

1. `f054002`, **#192**: `clickHouseLogger` (`services/ingest/src/store-events.ts`) logs the
   client's module and message with the error's name, code and type; `services.ts` gives it to
   ingest's client. Detection's own clients are the tests' and the marquee's (production passes
   the services client, `src/detect/stores.ts:4-9`), and the migration's runs DDL.
2. `c7687b1`, with `74f8c4d`'s count, landed squashed as `7b04161`, **#32**:
   `src/routes/isolate.ts` (the isolation, its two lists and the bound),
   `src/routes/heartbeat.ts` (the elements by index, the quarantine's insert and lines),
   `src/db/clickhouse-bootstrap.ts` (the table and its time-to-live), `src/server.ts` (a test seam,
   `appLogStream`), `test/capture-ac-020-024-kept-apart.test.ts`, `test/isolate.test.ts`,
   `test/helpers/test-client.ts` (`retryAfter`), `docs/operations/data-protection.md`,
   `docs/operations/backup-and-restore.md` and `deploy/docker/test/stack.test.mjs` (`cg_api`'s
   denial and the table's time-to-live in deploy_ac_011).

## Decisions

### Manuel's

- **2026-12-08, "A: declarar el límite (Recommended)":** #191's amendment declares the limit, with
  no product code; discarded: a cancellation that does not depend on the filter, in
  `custody::bounded` and `nt::within`, or in the verb alone.
- **2026-12-08, "Sí, apruebo ead55b7":** the ratification of SPEC-024's and the threat model's
  Amendments 2026-12-08, which is the acceptance of their accepted threat.
- **2026-12-08, "Ingest isolates the row (Recommended)":** #32's shape; discarded: the agent caps
  the 500 (an ADR-0009 §1 amendment), both, or #180 first.
- **2026-12-08, "Yes, both points (Recommended)":** the two points of the text beyond that option
  (a row refused for its data kept apart even alone in its POST; ClickHouse's state errors not
  isolated, `503`).
- **2026-12-08 and 2026-12-09 (UTC), "gate ejecutado" and "Gate corrido":** his elevated runs
  of `C:\tmp\s115-gate1.ps1` and `C:\tmp\s115-gate2.ps1`.

### Anticipated (Claude Code)

1. **#191's reading by measurement, then the contract:** a probe of who reaches each object and
   which operation a filter held, before any text. Discarded: proposing a bound from Session 114's
   one measurement, which had not separated the shapes.
2. **The owner-review branch squashed into one commit on `main`,** its tree the ratified one plus
   his words, as Session 107 did. Discarded: three commits, two of them review rounds.
3. **`FILTER_HOLD` of 15 s,** a margin over the 9.02 s measured. Discarded: the measured value,
   which a slower host exceeds.
4. **install_ac_013's 45 s bound of `read_checked` and install_ac_012's `WAIT * 15` unchanged:**
   both time an open, which no filter held. Discarded: widening every bound.
5. **#32 before #180:** #32 stops an agent's delivery, #180 is a corner of the renewal; both need
   the elevated gate.
6. **The isolation's design** (the amendment's *Decision*): state errors not isolated, a stored
   sibling or a data error as the evidence, the stop when both halves fail outside the list, 128
   inserts, base64, ClickHouse, the quarantine written once.
7. **#192 fixed in the same pull request, in its own commit first,** since the isolation multiplies
   failed inserts. Discarded: a separate pull request after #32, which would have landed the
   multiplication first.
8. **A test seam for the listeners' log** (`appLogStream`), as `serverCert` is one. Discarded:
   asserting the line through a pure function alone, which does not show the route writes it.

### Reactive corrections

- **The amendment's first draft said an insert of at most 1024 rows was ingest's largest;** the
  server bounds the body (4 MiB), not the count. Rewritten in ClickHouse's block size.
- **#188 "measures"** the parts: it describes them. Corrected before the review.
- **`git reset --soft` kept the index,** so the squashed #191 commit first lacked the Status words;
  amended before any push.
- **The test's read of `cges_quarantine`** aliased `agent_id` and compared the alias with a UUID
  (the alias trap); the agent's rows are now selected in a subquery.
- **`StoreLog` widened with `error`** broke a fixture that implements it; `clickHouseLogger` takes
  an interface of its own, `ClientLog`.
- **A push named a mistyped SHA** (`f054002e`) and failed, and the PR's creation with it; pushed
  again by the full SHA.
- **The elevated gate's capture_ac_023 counted 108 of 128 inserts** in `system.query_log`.
  Diagnosed before any fix: instrumented, each of the 128 inserts received ClickHouse's 469, and
  no other error, in eight runs; the query log held fewer (78, 97, 108) in three of fourteen
  runs, a query's start and its exception missing together. `74f8c4d` counts with
  `system.events`' `FailedInsertQuery` (eight runs of eight green, the counts exact); no product
  code changed. Discarded: a looser bound, which the criterion's "after 128 inserts" forbids.
- **PR #229's second and third commits squashed for the landing** (`7b04161`, the tree of
  `74f8c4d`), so that `main` never carries the count that flakes; pushed to the pull request
  with `--force-with-lease`, CI ALL GREEN on it before the landing.
- **Slip of discipline:** a shell probe for ClickHouse was written with Write holding a
  backslash-u escape (`s115-32-probe2.sh`); the file kept the six bytes, checked with `od`.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt, in an
isolated worktree (`C:/Users/manul/cg-s115-review`, detached), checked (status, HEAD, reflog) and
removed after each.

- **#191 (texts).** Round 1, List A: A1, "the product sets no bound" omitted the requests every
  100 ms and the abandonment, fixed; A2, #190 "closed" by a text that did not change the test,
  fixed to close with item 4's change. List B: B1 and B2 (the tests' numbers, a broken
  threat-model sentence) fixed. Round 2: List A empty; B5 (item 3's bounds end the wait, not the
  held request) applied; B1 (#191's row's "as long as an oplock held", rewritten at the close), B2
  (the sequencing, recorded), B3 (15 s a margin), B4 (the probe's measurements not checkable in
  the repo), B6 (the verb's line paraphrased) and B7 (R17's extension fair, an oplock needing an
  open handle) recorded.
- **#190 (code).** Claude Code's matrix: item 4's first bound → `:2340` covered; the harness's
  waits → `:2312`, `:2327` covered; no test asserts the hold → none added. The reviewer: no
  contradiction, nothing outside the contract; "gains two" read as two held requests (the
  amendment's); #190's row moved at the close; the 45 s and `WAIT * 15` bounds time opens
  (Anticipated 4).
- **#32 (text).** List A empty. List B applied: the stored-rows test read at the isolation's end,
  one bound of 128 stated once, the client's code a string, each test POST on one day, a criterion
  for two refused elements in different halves, the query log's copies in the data-protection
  document. Recorded: the probe's measurements not checkable in the repo (B7); the agent reads
  500 to 599 as transient (`agent/cg-agent/src/delivery.rs:719`) (B8).
- **#32 and #192 (code).** Claude Code's matrix: item 1 → capture_ac_022 and `isolate.test.ts`
  (every state code, the connectivity) covered; item 2 → capture_ac_021 and 023, `isolate.test.ts`
  (the halves' order, 21 inserts for one in 1024, the bound across blocks) covered; item 3 →
  capture_ac_020 and 021 covered; item 4 → capture_ac_020 (columns, base64) and 024 (time-to-live)
  covered, the stack test (`cg_api`'s denial, non-default periods) in deploy-ci; item 5 →
  capture_ac_020 (one line each, its fields, no content; the agent's row) covered; #192 →
  auth_ac_005's new test and capture_ac_020's console spy covered; a failed insert into the
  quarantine has no test (weak, recorded). The reviewer: List 2 empty. Its points: the console
  spy against the pre-fix code, probed (with the client's `log` option removed the test fails on
  the `[ERROR][@clickhouse/client]` line naming the refused element); `last_seen` covered
  (enrollment leaves it null, as capture_ac_016 asserts); the other codes covered by
  `isolate.test.ts`; capture_ac_024 at the defaults only (the stack test covers others); the
  `appLogStream` seam dormant unless given; the other two ClickHouse clients (*The code*, item
  1); the dropped `trace`, `debug` and `info` (the client logs at `WARN` by default).

## Gates and CI

### Local gates

- **#190 (`70070a6`, tree `946318f`).** With `CARGO_INCREMENTAL=0` and debug info off: `fmt exit
  0`, `clippy exit 0`, `test exit 0` (781 passed, 0 failed, 11 ignored), `matrix exit 0`
  (`agent version matrix: all steps passed`). The deploy bullet: `licences admitted: 438
  packages`; `tests 110`, `pass 106`, `fail 0`, `skipped 4`.
- **#32 and #192 (`c7687b1`, tree `838521b`).** `services/ingest`: `typecheck exit 0`, `lint exit
  0`, `build exit 0`, `entrypoint exit 0` (`entrypoints ok: [ 'dist/index.js',
  './dist/cli/issue-token.js', './dist/cli/export-ca.js' ]`), `test exit 1` with `Test Files  4
  failed | 111 passed | 2 skipped (117)`, `Tests  4 failed | 645 passed | 4 skipped (653)`, the
  four capture marquees (the expected unelevated result), before `isolate.test.ts` was added (`Tests
  28 passed (28)` alone, then `tsc exit 0`, `biome exit 0`). `f054002` alone: `tsc exit 0`, `biome
  exit 0`, auth_ac_005 `Tests  3 passed (3)`. `74f8c4d`: `tsc exit 0`, `biome exit 0`, `build exit
  0`, `entrypoint exit 0`, and eight runs of the file, `Tests  9 passed (9)` each. The deploy
  bullet: `licences admitted: 438 packages`; `tests 110`, `pass 106`, `fail 0`, `skipped 4`.

### The elevated gate (Manuel's run of `C:\tmp\s115-gate1.ps1`)

- **Gate 1, `c7687b1` (tree `838521b`), 23:01Z to 23:21Z:** `net session exit=0`, `S-1-16-12288`,
  `status []`, `docker 29.1.2`; `build exit=0`, `binary written 2026-12-08 02:13:12Z` (cargo
  found it fresh: the session's only change under `agent/` is a test); `ignored exit=0`, eight
  results `ok` (1, 1, 4, 1, 1, 1, 1 and 1 passed); `install exit=0`; `vitest exit=1`, `Test Files
  1 failed | 117 passed (118)`, `Tests 1 failed | 678 passed | 2 skipped (681)`: capture_ac_023,
  `AssertionError: expected 108 to be 128`. Diagnosed and fixed by `74f8c4d` (*Reactive
  corrections*).
- **Gate 2, `74f8c4d` (tree `a08584d`), 23:41Z to 23:54Z:** the same header and binary;
  `ignored exit=0`, the same eight results; `install exit=0`; `vitest exit=0`, `Test Files 118
  passed (118)`, `Tests 679 passed | 2 skipped (681)` (the two in-file skips of
  `servercert-ac-renewal` and `deploy-ac-014`, as in Session 114's gate);
  - `detect_ac_001 captured image_file_name — probe:
    C:\Users\manul\AppData\Local\Temp\cg-detect-probe-YzI8qe\winword.exe; child:
    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; `detect_ac_001 drained 43 rows
    in 1 cycles; capture checked at 35.251 s, drained at 39.099 s`;
    `detect_marquee_elapsed_seconds 39.11`;
  - `spec_005 captured image_file_name — launch: C:\Windows\System32\cmd.exe; terminate:
    cmd.exe`, `marquee_elapsed_seconds 35.238` of 45;
  - `auth_ac_013_marquee_complete`, 25.282 s of 45;
  - `sessions left: []`, `status after []`.
- **The evidence carries to `7b04161` by tree identity:** `git diff --quiet 74f8c4d 7b04161`
  returned 0.

### CI (the session's ledger, `C:\tmp\s115-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| 529f948 | main (start) | push | 97ab1ba | ALL GREEN (markdown-lint 48112443031; tool blob f8cd4e1) |
| ead55b7 | docs/s115-cancel-filter-hold (owner review, NOT YET RATIFIED) | branch push, no PR | - | no workflow runs (no PR open) |
| b3926aa | main (ead55b7 squashed, marker stripped, Status words) | push | 529f948 | ALL GREEN (markdown-lint 48167216444; rest NOT_APPLICABLE) |
| 70070a6 | fix/s115-190-filter-hold (PR #228) | pull_request | - | ALL GREEN (deploy-ci 48170223700, package-ci 48170223540, rust-ci 48170223918, ts-ci 48170223355) |
| 70070a6 | main (PR #228 by fast-forward) | push | b3926aa | ALL GREEN (package-ci 48172873090, rust-ci 48172873087, ts-ci 48172873086) |
| 49be128 | main (SPEC-017 Am. 2026-12-08 (second), squashed) | push | 70070a6 | ALL GREEN (markdown-lint 48175498960) |
| f054002 | fix/s115-32-quarantine (PR #229, commit 1 of 2) | pull_request | - | ALL GREEN (deploy-ci 48178780625, ts-ci 48178780608) |
| c7687b1 | fix/s115-32-quarantine (PR #229, commit 2 of 2) | pull_request | - | ALL GREEN (deploy-ci 48180548218, markdown-lint 48180547957, ts-ci 48180548169) |
| 74f8c4d | fix/s115-32-quarantine (PR #229, commit 3 of 3) | pull_request | - | ALL GREEN (deploy-ci 48187941626, markdown-lint 48187941579, ts-ci 48187941617) |
| 7b04161 | fix/s115-32-quarantine (PR #229, c7687b1+74f8c4d squashed, tree a08584d) | pull_request | - | ALL GREEN (deploy-ci 48191481642, markdown-lint 48191481634, ts-ci 48191481667) |
| f054002 | main (PR #229 commit 1, by fast-forward) | push | 49be128 | ALL GREEN (ts-ci 48191504595) |
| 7b04161 | main (PR #229 commit 2, by fast-forward) | push | f054002 | ALL GREEN (markdown-lint 48193084729, ts-ci 48193084509) |

The weekly runs of 2026-12-14 had not run at the close.

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `install_ac_013_interrupted`, unelevated | `b3926aa`'s | — | 72 passed, 1 failed (10.239 s) |
| the same | `70070a6`'s | — | 73 passed, three runs |
| `cargo test --all`, unelevated | `70070a6`'s | — | 781 passed, 0 failed, 11 ignored |
| `services/ingest`, unelevated | `c7687b1`'s without `isolate.test.ts` | 117 | 653: 4 failed (the capture marquees), 645 passed, 4 skipped |
| `services/ingest`, elevated | `74f8c4d`'s (`7b04161`'s) | 118 | 681: 679 passed, 2 skipped |

## Debts

- **Closed:**
  - **#191,** by `b3926aa` (SPEC-024's and the threat model's Amendments 2026-12-08), its residual
    the accepted threat of a filter that holds a cancellation longer.
  - **#190,** by `70070a6` (PR #228).
  - **#192,** by `f054002` (PR #229).
- **Opened:**
  - **#192, ingest's ClickHouse client logged a failed insert's error, which quotes the refused
    row, through the client's default console logger** (SPEC-020 §Operational §7). Found by
    capture_ac_020's first red run; closed in the same pull request.
- **Destination changed:**
  - **#32,** narrowed by `7b04161` to the POSTs SPEC-017's second Amendment 2026-12-08 leaves
    answered `500`: an element refused alone with an error outside its data list and no stored
    sibling (an element alone in its POST included), two halves both refused outside that list,
    or an isolation past 128 inserts. Its destination unchanged.
- **Open at close: 38** (40 at the start; #191 and #190 closed, #192 opened and closed).

## Waiting on Manuel

1. **Docker's data disk:** the compaction is still available, `C:\tmp\s112-compact.ps1`, elevated,
   with Docker Desktop quit.
2. **Unchanged from Session 114:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 116 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **Roadmap step 6's next item** that does not wait for SPEC-023's Linux baseline: #180 (a
   stuck swap renews nothing until a restart, and a chunked answer to a renewal is discarded),
   a SPEC-025 amendment first, then agent code in `delivery.rs`, under the elevated gate; or the
   pre-release sweep. #187 and #188 wait for the baseline; #32's remainder stays as narrowed.
3. **Observed, not measured:**
   - the api's ClickHouse client (`services/api`) keeps the client's default logger: its reads
     of class 1007 rows could print a value in a failed query's message (#192 fixed ingest's);
   - `services/ingest/src/routes/enroll.ts:117-119`: a hostname holding U+0000 likely fails
     enrollment's insert;
   - node-pg reads a `timestamptz` before 1901 in the host's local mean time (44 s off here).
4. **Reminders kept from Session 113:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
