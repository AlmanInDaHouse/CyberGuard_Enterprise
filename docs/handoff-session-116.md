# Handoff — Session 116

Session 116, 2026-12-09, ran Session 115's *How Session 116 resumes*: first the measurement it
asked for, whether the api's ClickHouse client prints values in its errors, then roadmap step 6's
next item that does not wait for SPEC-023's Linux baseline.

- **The measurement:** the api's ClickHouse client prints no stored value of a class 1007 row in
  its errors. Measuring it found **#193**: ClickHouse wrote an exception raised after a result's
  first rows as one more row, and the reads took it for data. The forensic drill, export and
  report answered and sealed a timeline cut short, and detection could resolve a child's parent
  from a truncated list and move its cursor past the child.
- **#193 opened and closed:** `68b3eae` (PR #230), after Manuel's elevated gate on its tree.
- **#180:** Manuel chose that a swap refused as superseded go back to the older pair ("Fall back to
  the older pair (Recommended)"). ADR-0004's and SPEC-025's Amendments 2026-12-09 are on the
  owner-review branch `docs/s116-180-superseded-fallback`, NOT YET RATIFIED, for his reading.

The CI line had no live session at the push to `main` (`ListAgents`), so there was nobody to
message; `main` was read again before the landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `c428954`, Session 115's close. The tree was clean, with no
  stash.
  - **Branches:** `main`; the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha c428954 --before
    7b04161`) gave `markdown-lint → PASS` (run 48194080901), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 38 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-115.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-09). The latest, of
    2026-12-07 on `246b37b`: `dependency-audit` red, which Session 113 fixed (`716728b`), and
    `deploy-ci` green.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 6.2 GB free before the suites. `cargo clean --profile dev` freed
  18.8 GiB then, and 15.0 GiB after the elevated gate, which had rebuilt the debug test binaries
  and left C: at 3.8 GB. Docker Desktop's data holds 118 GB (*Waiting on Manuel*).
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `68b3eae` | PR #230, by fast-forward, after Manuel's elevated gate on its tree | #193: a read ClickHouse ends with an exception after its first rows fails |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`; the owner-review branch `docs/s116-180-superseded-fallback`
  (`cfb6179`, `f4d6f2f`, `86eeea1`), pushed for Manuel's reading, with no pull request; and the CI
  line's `cg-ci-land`, detached at `a0214a5`. PR #230's branch is deleted, local and on origin, and
  GitHub records the PR as merged. The reviewers' worktree `C:/Users/manul/cg-s116-review` is
  removed.
- **Catalogs:** 22 ADRs / 28 SPECs on `main`. On the owner-review branch, ADR-0004's and SPEC-025's
  rows gain their Amendments 2026-12-09.

## The measurement: the api's ClickHouse client and its errors

A probe outside the repository (`C:\tmp\s116-probe\probe.mjs`) ran against a throwaway ClickHouse
24.8.14.39, set up with ingest's own bootstrap. It called `eventTimelineOf` from
`services/api/dist`, through a client created as `services/api/src/services.ts:102` creates it.
The rows' process name, image and process uid carried a sentinel. It ran twelve cases:

- the failures: a refused connection, a failed authentication, an unknown database, an unknown
  table and a denied access;
- the limits: `max_rows_to_read`, `max_memory_usage`, `max_execution_time`, `max_result_rows` and
  a result limit after the first rows;
- odd ids, and a success.

What it showed:

- `@clickhouse/client` 1.19.0 logs every failed query through its default logger with
  `console.error`: the error, with its message and stack, and arguments that carry no query
  parameter. The api's handler logs the cause's message and stack too
  (`services/api/src/app.ts:35-39`, `:101`).
- No case put a stored value in either. The unknown table (60) quotes the query in scope with its
  parameters substituted, which are the org and the event ids: identifiers. No debt is opened for
  it.

## Debt #193: an exception after a result's first rows (`68b3eae`, PR #230)

### The measurement

ClickHouse 24.8.14.39, throwaway containers:

- **The api's query, with a result limit reached after its first rows:** a `200`, the rows, and
  then `{"exception": ...}` as the last JSONEachRow line, five runs of five. `eventTimelineOf`
  returned the events before it and an empty one, with no error. The client 1.19.0 detects an
  in-body exception only by the exception tag that ClickHouse 25.11 writes (its `result_set.js`).
- **`KILL QUERY` after a query's first rows:** a `200`, 2000 rows, then `{"exception": "Code: 394.
  DB::Exception: Query was cancelled. (QUERY_WAS_CANCELLED) ..."}`.
- **A server's stop during a query:** the stop waited for the query's end; no exception was
  written.
- **When ClickHouse has sent its `200`:** with one-row blocks, after 2 to 4 rows at random, and
  from 8 rows on in 25 runs of 25. With tiny rows of one part, a sort gives one block, refused
  whole with a `500`.
- **The forward read's shape** (no `FINAL`, no aggregation) refuses `max_result_rows` and
  `max_result_bytes` before any row, with a `500`. Bandwidth with a timeout gave no exception.
- **The other two shapes:** the parent reads' (`GROUP BY`) and the drill's (`FINAL`) end with the
  exception row under `max_threads = 1`, `preferred_block_size_bytes = 1` and rows of about
  100 KB, ten runs of ten.
- **The deployment** sets no query limit (`deploy/docker/clickhouse/`), and neither service sends
  one: in production the trigger is a cancellation, the server's memory, or a limit an operator
  sets.
- **What each read did with it:**
  - the drill answered `200` with the timeline cut short and an empty event, which the export
    and the report sealed;
  - the parent reads resolved a child against a truncated candidate list, and the cycle advanced
    its cursor: a missed alert, measured by the cycle resolving and the cursor moving;
  - the forward read's cycle failed only at the watermark's `NOT NULL`.

The contract of the change (CLAUDE.md compensating control 5) was the defect statement, written
before the code and recorded here.

- **The four reads and the clauses they broke:** SPEC-010's Amendment 2026-10-14 (a ClickHouse
  failure answers `503`), SPEC-016 §Operational §1 and SPEC-018 §Operational §1.
- **Its five criteria:**
  1. each read sends `http_write_exception_in_output_format = 1`;
  2. a result holding the exception row fails the read as ClickHouse's, and none of its rows is
     used;
  3. the drill, the export and the report answer `503`, with no document sealed or sent and no
     audit row;
  4. a cycle whose read so fails writes no alert and leaves its cursor, and the next whole cycle
     evaluates the child against its parent;
  5. the error names ClickHouse's code and name, never the exception's text.

### The code

- `services/api/src/clickhouse-rows.ts` and its twin `services/ingest/src/clickhouse-rows.ts`
  hold `EXCEPTION_AS_ROW` and `clickHouseRows`. `clickHouseRows` throws `ClickHouseResultError`,
  with the code and the name parsed from the text and never the text itself.
- The reads that use them:
  - `eventTimelineOf`, in `services/api/src/read/queries.ts`;
  - the forward read, the Launches and the Terminates, in
    `services/ingest/src/detect/read-model.ts`. The last two are read together with
    `Promise.all`, so a failed one leaves no stream open.
- The tests are `services/api/test/clickhouse-in-body-exception.test.ts` (6) and
  `services/ingest/test/clickhouse-in-body-exception.test.ts` (4).
  - Their limited client sets the setting to 0, as a server's profile may, so only each read's own
    setting keeps the exception a row.
  - The forward read's test adds the measured `QUERY_WAS_CANCELLED` row at the client's boundary,
    since ClickHouse cannot be made to write it there.

### Red before green (compensating control 1)

- **The final tests against `c428954`'s code:**
  - ingest, 4 failed of 4. Three resolved instead of rejecting. The forward read rejected with
    ClickHouse's "Cannot read DateTime", once the exception row's undefined time reached the parent
    query.
  - api, 4 failed. The timeline returned, and the drill, the export and the report answered `200`;
    the precondition and the control passed.
- **The setting's probe:** with `EXCEPTION_AS_ROW` stripped from the four reads, ingest had 3
  failures and api 4. The forward read's injected test passed, as it must. The files were restored
  identical (`git diff --stat` the same before and after).

## #180: ADR-0004's and SPEC-025's Amendments 2026-12-09, on owner review

- **Manuel's choice, 2026-12-09: "Fall back to the older pair (Recommended)".** During a swap, a
  request under the new certificate refused with `403 agent_superseded` sends the agent back to
  its older pair, as a refusing TLS alert does. It changes the consequences that ADR-0004's
  Amendment 2026-11-20, item 4, states, hence an ADR amendment.
- **A correction to the question's wording,** stated to Manuel. Its option said a copy that renews
  first no longer silences the original. The rule acts only during a swap:
  - a restore recovers an agent that was in its swap, when the backup holds its older certificate;
  - a copy's renewal during the original's swap leaves the original on its older pair only until
    the copy's certificate is promoted.
- **The SPEC-025 amendment's other two points,** Claude Code's:
  - a promotion whose rename keeps failing, stated as today's behaviour;
  - an answer's framing: ingest's `Content-Length` required, with a server criterion,
    renew_ac_014. A chunked answer cannot reach the agent: ingest terminates the agents' TLS on
    its own port, and no proxy stands in their path
    (`docs/adr/0022-single-node-production-deployment.md:38`).
- **The order once ratified:**
  1. the two amendments land on `main`, the marker stripped;
  2. then the agent's code in `agent/cg-agent/src/delivery.rs` (renew_ac_103 and 104), ingest's
     renew_ac_014 and the two runbooks, under the elevated gate.

## Decisions

### Manuel's

- **2026-12-09, "gate ejecutado":** his elevated run of `C:\tmp\s116-gate1.ps1` on `68b3eae`.
- **2026-12-09, "Fall back to the older pair (Recommended)":** #180's swap refused as superseded.
  Discarded: declaring the limit, which keeps the agent on the new pair until it is revoked and
  enrolled anew.

### Anticipated (Claude Code)

1. **#193 before #180** (the order inside step 6): a sealed export over a truncated timeline, and
   detection's silent misses, against a corner of the renewal. Discarded: #180 first, with #193 in
   the register.
2. **No SPEC amendment for #193:** a defect against SPEC-010's Amendment 2026-10-14, SPEC-016 §1
   and SPEC-018 §1, with the defect statement as the contract, as #192 had. Discarded: an
   amendment stating how a reader recognises the exception, which is an internal.
3. **A guard on the rows, and the setting each read sends.** Discarded:
   - `wait_end_of_query`, which buffers every read on the server, to a temporary file at the
     default buffer size;
   - the setting at 0 alone, under which the read fails as a JSON parse whose message can quote a
     snippet.
4. **Twin modules in the two services,** as `store-events.ts` is. Discarded: a package shared by
   the services, of which there is none.
5. **The parent reads consumed together,** so that the failure of one leaves the other's stream
   read.
6. **The forward read's test at the client's boundary, with the measured row.** Discarded: the
   server, which refuses that read's result limits before any row.
7. **No debt for the api's analyzer messages quoting parameters:** they quote identifiers alone.
8. **#180's other halves, Claude Code's:** the rename limit declared, the framing required. The
   fallback was Manuel's, through ADR-0004.

### Reactive corrections

- **The tests' setup**, four times:
  - one INSERT's rows formed one part, which ClickHouse refused whole with a `500`;
  - tiny rows stayed in ClickHouse's buffer, so the rows grew to about 100 KB;
  - `max_threads = 1` and `preferred_block_size_bytes = 1` were added for determinism;
  - a precondition counted 20 against 19 rows, and the cycle's alert needed its agent enrolled.

  Each was diagnosed from its output before the red counted.
- **The reviewer's gap on criterion 1:** the limited client's setting set to 0, and the probe that
  shows it.
- **Criterion 5 in ingest:** `String(err)` asserted.
- **The question's wording on the copy case:** it was too broad. The amendment and the report to
  Manuel correct it.
- **The amendment's first draft** cited SPEC-003 for an answer read to its close. That rule is
  `response_complete`'s, in `agent/cg-agent/src/tls.rs`.
- **The text review**, its rounds below.
- **Slips of discipline:** two `node -e` carried backslashes (an edit of the ingest test, and the
  probe's `blocks2.mjs`); both worked, and the later scripts were written with Write.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt, in the
isolated worktree `C:/Users/manul/cg-s116-review`, detached. The worktree was checked (status,
HEAD, reflog) and removed after each review.

### #193 (code)

Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| 1, the setting | the limited clients at 0 (api `:97`, ingest `:65`); the probe's 7 failures | covered for three reads; the forward read's weak |
| 2, the read fails | api `:146`; ingest `:167`, `:210`, `:222` | covered |
| 3, `503`, nothing sealed | api `:162` to `:186` | covered |
| 4, the cycle | ingest `:244` to `:267` | covered (the parent read) |
| 5, no text | api `:159`, `:185`; ingest `:203` | covered |

The reviewer: no contradiction, and nothing outside the contract. Dispositions:

- **The forward read's setting, weak:** recorded. ClickHouse cannot write the exception there, and
  a test of the parameter would assert the call. The setting is at `read-model.ts:146`.
- **The cursor after the forward read fails, missing:** recorded. `readNewEvents` throws before
  the cycle's `advanceCursor` (`index.ts:55` against `:112`).
- **A JSON parse error quoting a snippet in the api's log:** recorded as a residual. It is
  pre-existing, and the pinned setting writes the exception as a whole row.
- **Code and name unparsed:** "unknown", by design; the read still fails.
- **`Promise.all`:** the other read is still consumed.

### #180 (texts)

- **Round 1, List A:**
  - SPEC-024's Amendment 2026-11-30, item 5 (the start's "only on a TLS alert"), was not named.
    Fixed.
- **Round 1, List B:**
  - fixed: the Depends-on sentence; renew_ac_014's place and SC-F4-005; "recovers", now accepted
    again with the flag kept; the refusal's count; the rename's window; ADR-0022:38 cited; the
    residual of a trusted server stated in ADR-0004; the Risks line on a copy;
  - recorded: the ratification pending.
- **Round 2, List A:** empty.
- **Round 2, List B:**
  - fixed: the restore holds only when the backup holds the older certificate; renew_ac_014 also
    asserts a heartbeat's `403`;
  - recorded: the superseded sentences named in the effect; the runbooks to change in the code's
    pull request.

## Gates and CI

### Local gates

- **#193, before its last test edits.** `services/api`:
  - `api typecheck exit=0`, `api lint exit=0`, `api build exit=0`, `api entrypoint exit=0`
    (`entrypoints ok: [ 'dist/index.js', './dist/cli/create-user.js', './dist/cli/forensic-key.js',
    './dist/cli/verify-export.js' ]`);
  - `api test exit=0`, with `Test Files  80 passed (80)` and `Tests  753 passed (753)`.
- **The same, `services/ingest`:**
  - `ingest typecheck exit=0`, `ingest lint exit=0`, `ingest build exit=0`, `ingest entrypoint
    exit=0`;
  - `ingest test exit=1`, with `Test Files  4 failed | 113 passed | 2 skipped (119)` and `Tests  4
    failed | 677 passed | 4 skipped (685)`: the four capture marquees, the expected unelevated
    result.
- **After the last test edits:** `tsc exit=0` and `biome exit=0` in each; the api file `Tests  6
  passed (6)`, the ingest file `Tests  4 passed (4)`. The api's whole suite on the final tree ran
  in ts-ci, and ingest's in the elevated gate.
- **The deploy bullet:** `licences admitted: 438 packages`; `tests 110`, `pass 106`, `fail 0`,
  `skipped 4`.
- **#180's texts:** `markdownlint-cli2` on the four documents, `0 issues`, at each of the three
  commits.

### The elevated gate (Manuel's run of `C:\tmp\s116-gate1.ps1`, 01:23Z to 01:43Z)

- **The header:** `net session exit=0`, `S-1-16-12288`, `head 68b3eaed8bd5…`, `tree 3810b129…`,
  `status []`, `docker 29.1.2`.
- **The build:** `build exit=0`, `binary written 2026-12-08 02:13:12Z` (no change under `agent/`).
- **The ignored tests:** `ignored exit=0`, eight results `ok`.
- **vitest:** `install exit=0`; `vitest exit=0`, `Test Files 119 passed (119)`, `Tests 683 passed
  | 2 skipped (685)`.
- **The marquees:**
  - `detect_ac_001 captured image_file_name — probe:
    C:\Users\manul\AppData\Local\Temp\cg-detect-probe-dmMHIG\winword.exe; child:
    C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
  - `detect_ac_001 drained 60 rows in 1 cycles; capture checked at 35.249 s, drained at
    35.385 s`, and `detect_marquee_elapsed_seconds 35.395`;
  - `spec_005 captured image_file_name — launch: C:\Windows\System32\cmd.exe; terminate: cmd.exe`,
    `spec_005_marquee_complete` 35.244 s of 45;
  - `auth_ac_013_marquee_complete` 25.27 s and `net_ac_010_marquee_complete` 25.34 s.
- **After:** `sessions left: []`, `status after []`.

### CI (the session's ledger, `C:\tmp\s116-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| c428954 | main (start) | push | 7b04161 | ALL GREEN (markdown-lint 48194080901; tool blob f8cd4e1) |
| 68b3eae | fix/s116-193-in-body-exception (PR #230) | pull_request | - | ALL GREEN (deploy-ci 48204239163, ts-ci 48204239089; merge 511585f, tree 3810b12) |
| 68b3eae | main (PR #230 by fast-forward, after the elevated gate on its tree) | push | c428954 | ALL GREEN (ts-ci 48208077043; rest NOT_APPLICABLE) |
| 86eeea1 | docs/s116-180-superseded-fallback (owner review, NOT YET RATIFIED) | branch push, no PR | - | no workflow runs (no PR open) |

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/api`, unelevated | `68b3eae`'s before its last test edit | 80 | 753 passed |
| `services/ingest`, unelevated | the same | 119 | 685: 4 failed (the capture marquees), 677 passed, 4 skipped |
| `services/ingest`, elevated | `68b3eae`'s | 119 | 685: 683 passed, 2 skipped |
| the deploy tests | `68b3eae`'s | — | 110: 106 passed, 4 skipped |

## Debts

- **Opened and closed:** **#193,** an exception ClickHouse writes after a result's first rows was
  read as a row by the four JSONEachRow reads of `cges_events`: the drill, export and report sealed
  a truncated timeline, and detection could resolve a parent from a truncated list and move its
  cursor past the child. Found measuring the api's client; closed by `68b3eae` (PR #230).
- **Destination changed:** **#180,** to its contract on owner review (ADR-0004's and SPEC-025's
  Amendments 2026-12-09, branch `docs/s116-180-superseded-fallback`), then the agent's code under
  the elevated gate, in roadmap step 6.
- **Open at close: 38** (38 at the start; #193 opened and closed).

## Waiting on Manuel

1. **#180's two amendments:** read them on GitHub
   (`https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/s116-180-superseded-fallback`),
   and ratify or ask for changes. The SPEC amendment's first point rests on the ADR's.
2. **Docker's data disk:** 118 GB, and C: reached 3.8 GB free in this session. The compaction is
   available, `C:\tmp\s112-compact.ps1`, elevated, with Docker Desktop quit.
3. **Unchanged from Session 115:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 117 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **#180, if Manuel has ratified its amendments:**
   - land them, the marker stripped from the squashed commit, with his words;
   - then the agent's code, on a branch:
     - `agent/cg-agent/src/delivery.rs`: `attempt_within`'s `403` with `agent_superseded` while
       an older pair is kept goes through `fall_back`, and the start's choice between two pairs
       goes back on that refusal too;
     - renew_ac_103 and 104's new cases;
     - ingest's renew_ac_014 test;
     - the two runbooks' restore lines.
   - The gates: the Rust, TypeScript and deploy bullets; the elevated gate (`delivery.rs` is on
     its list); rust-ci, package-ci, ts-ci and deploy-ci.
   - If he has not ratified them, the pre-release sweep's other items.
3. **#187 and #188** wait for the Linux baseline; #32's remainder stays as narrowed.
4. **Observed, not measured:**
   - `services/ingest/src/routes/enroll.ts:117-119`: a hostname holding U+0000 likely fails
     enrollment's insert;
   - node-pg reads a `timestamptz` before 1901 in the host's local mean time (44 s off here);
   - the api's handler logs a store error's message: a JSON parse error's would quote a snippet
     of the text (#193's residual).
5. **Reminders kept from Session 113:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
