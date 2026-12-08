# Handoff — Session 114

Session 114, 2026-12-08, ran the two items of Session 113's *How Session 114 resumes* in order,
then roadmap step 6's next item that does not wait for SPEC-023's Linux baseline.

- **#190 diagnosed, not closed:** `install_ac_013_interrupted` failed twice more on `main` after
  Manuel's reboot. The cause, measured and then confirmed by two elevated runs of Manuel's:
  Defender's real-time protection makes `CancelSynchronousIo` block for about 9.2 s on a rename an
  oplock holds, when the files under it are fresh. #190 stays open for the test's bound on this
  host. The same cancellation serves two live paths, so SPEC-024's promise of a cancellation after
  30 s does not hold under such a filter: debt **#191**, opened.
- **#189 closed:** its fix, rebased, landed (`9d23e32`, PR #226), with #190 as its local gate's
  only expected red (none came: the test passed in that run).
- **#114 closed and #32 narrowed:** SPEC-017's Amendment 2026-12-08 (`d2d6ea8`) and its code
  (`97ab1ba`, PR #227), after Manuel's elevated gate on the code's tree: the server refuses
  with 400 a heartbeat whose own fields are malformed or whose text holds a lone surrogate, writes
  U+0000 of the agent block as U+FFFD, and stores a POST whose events fall on more than 100 days.
  Debt #32 stays open for the unknown 500 alone.

The CI line had no live session at any push (`ListAgents`), so there was nobody to message;
`main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `f769bfb`, Session 113's close. The tree was clean, with no
  stash.
  - **Branches:** `main`; `fix/s113-test-holds` at `bcc5209`, on origin with no pull request, which
    Session 113's handoff names; the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha f769bfb --before
    9afcf84`) gave `markdown-lint → PASS` (run 47980148031), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 41 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-113.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-08).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. The host had booted at 11:34Z; C: had 26.9 GB free and Docker Desktop was
  stopped.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `9d23e32` | PR #226, by fast-forward | #189: the tests' exclusive holds retry a sharing violation |
| `d2d6ea8` | docs only, straight to `main` | SPEC-017's Amendment 2026-12-08 (#32, #114) |
| `97ab1ba` | PR #227, by fast-forward, after Manuel's elevated gate on its tree | #114, #32 narrowed |
| this close's commit | docs only | the session's close |

- **Branches at the close:**
  - `main`;
  - the CI line's `cg-ci-land`, detached at `a0214a5`.
  - The branches of PRs #226 and #227 are deleted, local and on origin, and GitHub records
    each PR as merged.
  - The diagnosis worktree `C:/Users/manul/cg-s114-diag` (#190's instrumentation, never committed)
    is removed; its instrumentation is kept as `C:\tmp\s114-190-diag-instrumentation.patch`.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-017's catalog entry gains its Amendment 2026-12-08.

## Debt #190: the cancellation a filter holds, and #191

### The rerun

After Manuel's reboot (11:34Z), `cargo test -p cg-agent --test install_ac_013_interrupted` on
`main` (`f769bfb`) failed twice, each time on one test alone,
`install_ac_013_a_completion_an_oplock_makes_wait_is_cancelled`: 10.2875 s and 10.2818 s against
`assert_waited`'s bound of 10 s (`agent/cg-agent/tests/install_ac_013_interrupted.rs:2322`); 72
passed. Logs `C:\tmp\s114-190-run1.log` and `run2.log`.

### The measurement

In a diagnosis worktree, `custody::bounded` and the migration's phases were instrumented (the
patch above), with hooks for a settle time, the oplock's thread and the outer wait.

1. **The cancellation itself blocks.** `bounded`'s wait expires on time and `CancelSynchronousIo`
   is called at 1.004 s, but it returns at 10.211 s (`s114-190-cancel1.log`: `agent.migrating
   returned after 10.2114577s: cancels [0:1/0 called@1.0038819s returned@10.2113766s wait=1s`);
   the rename then fails with `ERROR_ACCESS_DENIED`.
2. **The staged files are fresh.** With 3 s between creating the staging directory and the oplock
   and rename, the suite passed 73 of 73, twice; without it, it failed 2 of 2.
3. **Not the oplock's thread:** requested from a dedicated thread, it failed 3 of 3.
4. **Concurrent load is needed.** Alone the test passed 50 of 51, the cancellation returning in
   under 1 ms; either half of the suite beside it triggers it, so no single test is the cause.
5. **The block can last as long as the oplock:** in the one failure alone, the cancellation waited
   about 20 s, until the test's panic released the oplock.

### The confirmation (Manuel's elevated runs, Defender's exclusion)

Manuel ran two scripts elevated, each running the whole target with `main`'s test binary (SHA-256
`E9CA661B…4572B`) and `TMP` set to `C:\tmp\cg190-tmp`, with Defender's exclusion of that directory
added and removed in a `finally`. Touching Defender needs his confirmation (CLAUDE.md *Local
environment operations*); his running each script was it.

- `C:\tmp\s114-gate1.ps1` (13:53Z-13:55Z): control1 and control2 FAILED; excluded1 FAILED (run
  just after the exclusion was added); excluded2 `ok. 73 passed`. It did not separate a late
  exclusion from an order effect.
- `C:\tmp\s114-gate2.ps1` (13:56Z-14:01Z), the order swapped, 30 s after each change: excluded1 to
  excluded4 each `test result: ok. 73 passed; 0 failed`; then, the exclusion removed, control1 to
  control4 each `test result: FAILED. 72 passed; 1 failed`, the target test.
- `exclusions before:` and `exclusions after:` empty in both. `fltmc` listed on C: bindflt, UCPD,
  WdFilter (altitude 328010), storqosflt, CldFlt, bfs, luafv, Wof and FileInfo.
- **Confirmed:** Defender's real-time protection (WdFilter) is what holds the cancellation. Its
  signatures were updated at 01:39Z and 11:45Z on 2026-12-08; Kernel-Power logged a session change
  (566) at 02:27:39Z, just before the failures began. Which update changed the behaviour is not
  known.
- In #189's gate (below), with a fresh test binary and the default `TMP`, the target test passed:
  the failure is frequent on this host, not certain.

### What it reaches

- **No direct product impact:** the migration this test drives is dormant in the product (SPEC-024
  Amendment 2026-11-20, point 2).
- **Two live paths use the same cancellation,** 50 cancellations 100 ms apart: cg-agent's
  `custody.rs` (the purge and the adoption) and cg-setup's `custody/nt.rs` (the custody verb).
  SPEC-024's Amendment 2026-11-05 promises an operation "cancelled after 30 seconds"; under such a
  filter the cancellation can block as long as the oplock holds. Who could hold an oplock on those
  paths' objects in production was not read.
- **Manuel's choice, "Registrar + confirmar (Recommended)":** #190 stays open for the test on this
  host, #191 opens for the live paths, and #189 lands with #190 as its gate's only red.

## Debt #189: the exclusive holds (`9d23e32`, PR #226)

- `bcc5209` rebased onto `f769bfb` as `9d23e32`, with the same patch-id (`fc39970…`).
- The change: a `hold_exclusive` helper in `install_ac_013_interrupted.rs` and in cg-setup's
  `package_preflight.rs` retries error 32 alone, every 50 ms for 100 tries, then once more, failing
  the test on any other error or the last one; the four exclusive holds use it.
- Landed by fast-forward after PR #226's ALL GREEN and the reviewer below.

## Debts #32 and #114: SPEC-017's Amendment 2026-12-08 (`d2d6ea8`) and its code (`97ab1ba`)

### The measurement first

A probe against the real ingest at `f769bfb` (23 cases, `C:\tmp\s114-probe.jsonl`) gave the facts
the amendment's *What surfaced it* records: an inner `sent_at` of `x`, month 13 or year 10000 is
answered 503 and resent without bound; 30 February, 1899 and 2300 are stored shifted or clamped; an
inner `sequence_number` or `uptime_seconds` of 1e21 is 503; 2^64 is stored as 384; an uptime of
2^53 leaves the agent's row unchanged with 200; a lone surrogate in an event is 500 after the
heartbeat was stored; U+0000 in the hostname leaves the row unchanged with 200; 101 days of events
are 500.

### The contract

SPEC-017's Amendment 2026-12-08 (`docs/specs/SPEC-017-agent-capture-normal-run-path.md:333`):

1. 400 `invalid_request`, structural, before identity, nonce and signature, for an inner `sent_at`
   not exactly `YYYY-MM-DDTHH:MM:SS.sssZ` naming a real time from 1900 to 2299, an inner
   `sequence_number` above 2^53 - 1, an uptime that puts the start before 1900, and a lone
   surrogate in any string value of the heartbeat's request;
2. U+0000 in the agent block's hostname, platform and version written as U+FFFD in the agent's row;
3. the `cges_events` insert made in blocks of at most 100 days, with the same 503/500
   classification.

The agent is unchanged. The unknown 500 stays, and #32 narrows to it.

### The code

- `services/ingest/src/schemas.ts`: `SentAtSchema` (the exact form, the range and a round trip
  through `toISOString`), `SafeNonNegativeIntegerSchema` for the inner sequence, the uptime refine,
  and `wellFormedStrings` (an explicit UTF-16 walk: `isWellFormed` is not in the package's ES2023
  `lib`).
- `services/ingest/src/routes/heartbeat.ts`: the surrogate check beside FR-009's 400, `rowText`
  for the agent row's three texts, and `blocksOfDays` with the insert loop inside the existing
  `try`.
- Tests: `services/ingest/test/capture-ac-016-019-heartbeat-fields.test.ts` (23 tests; 19 red
  against `d2d6ea8`'s code, `C:\tmp\s114-ac016-red.log`, each for the missing behaviour);
  `wire-formats.test.ts` follows the narrowed inner fields; `test-client.ts` gains the `agent` and
  `body` options.

## Decisions

### Manuel's

- **2026-12-08, "Registrar + confirmar (Recommended)":** #190 stays open, #191 opens, #189 lands
  with #190 as its gate's only red.
- **2026-12-08, "Sí, #32/#114 (Recommended)":** step 2 is #32/#114, contract first: a SPEC-017
  amendment, 400 for the heartbeat's own fields and lone surrogates, the insert split for more
  than 100 days, the agent unchanged, the unknown 500 left open.
- **2026-12-08, his runs of `s114-gate1.ps1` and `s114-gate2.ps1`:** the confirmation for the
  temporary Defender exclusion.
- **2026-12-08, "si"** to Claude Code's reading of his "Sí, #32/#114", put to him before the
  amendment landed and after the elevated gate (Anticipated 1): the inner `sent_at` in the
  agent's exact form only, the uptime bounded by 1900, U+0000 in the agent block written as
  U+FFFD.

### Anticipated (Claude Code)

1. **The reading of "Sí, #32/#114"** (put to Manuel before landing): the inner `sent_at` only in
   the agent's exact form, not any RFC 3339 form (discarded: accepting the forms SPEC-001:97's
   words allow, which ClickHouse stores converted, and which no agent writes); the uptime bounded
   by the 1900 floor (discarded: no bound, which leaves 2^53 with the row unchanged); U+0000 in
   the agent block written as U+FFFD, not refused (discarded: refusing it, since the hostname comes
   from `agent.toml`, `agent/cg-agent/src/config.rs:286`, which an operator writes, and a refusal
   would silence the agent).
2. **The insert split by days:** a POST carries one org, so each of its days is one partition of
   `cges_events`. Discarded: refusing a spread over 100 days, which loses honest events after a
   long outage.
3. **Item 1.4 walks string values, not keys:** an unknown key is dropped by the schema.
4. **The enroll route untouched:** a U+0000 hostname at enrollment is left as observed (below,
   *Waiting*), outside the amendment's scope.

### Reactive corrections

- **The instrumentation's first timestamps** were taken after `CancelSynchronousIo` returned, so
  the wait looked like the receive timeout; a timestamp before the call showed the call blocks.
- **The bisect script** first read another test's cancel line; it reads the target's panic time.
- **Gate 1 was inconclusive** (a late exclusion or an order effect): gate 2 swapped the order.
- **Manuel's "ya lo he ejecutado"** after gate 2 was written meant gate 1: no gate 2 log existed;
  Claude Code said so and gave the line again.
- **An amendment draft said the hostname came from `GetComputerNameExW`;** it comes from
  `agent.toml`. The text was corrected and U+0000 moved from refused to replaced.
- **A test of `process_started_at` = 1900-01-01** read `1899-12-31T23:59:16Z` through node-pg (the
  host's local mean time before 1901, 44 s off); it was removed, the contract not asking it.
- **biome's import order and a `tsc` possibly-undefined** in the new test, fixed before the commit.
- **`git worktree remove` of the probe's worktree** failed on pnpm's junctions; each junction's
  target was checked to lie inside it before `rmdir /s /q`.
- **`gh-pr.mjs` hit a libuv assertion** from `process.exit` with fetch handles open; it sets
  `process.exitCode`.
- **Slip of discipline:** one `node -e` patch of the throwaway probe held escaped quotes with
  backslashes. It applied as meant; later edits went through Write and Edit.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt, in an
isolated worktree (`C:/Users/manul/cg-s114-review`, detached), removed after; Claude Code checked
the worktrees, the branches and the reflog after each review.

- **#189 (code).** Contract: #189's row, Session 113's #189 bullet and its Anticipated decision 5.
  - Claude Code's matrix: error 32 alone retried (both helpers); the four holds wrapped (`grep
    share_mode(0)` finds only the helpers); the fixtures' `hold` untouched; each test's assertions
    unchanged.
  - **The reviewer:** each criterion covered; lists 2 and 3 empty but for the helper's duplication
    in two crates and its doc comments. "Missing evidence": the 30 of 30 runs (Session 113's
    record) and `bcc5209` against `9d23e32` (the rebase, same patch-id). Dispositions: both
    recorded here; no change.
- **SPEC-017's Amendment 2026-12-08 (text).**
  - Claude Code's pass: each `path:line` it cites read (SPEC-001:97, `envelope.rs:66`,
    `config.rs:286`, `heartbeat.ts:290-298`, SPEC-004 FR-009, SPEC-025 §2 and §6).
  - List A: none.
  - List B, each disposed:
    - the exact form narrows SPEC-001's words: stated in the amendment;
    - item 1.4's scope: the heartbeat's request, the renewal route out of scope, stated;
    - item 2's "already": now "before this amendment";
    - the probe's results, ClickHouse's 100-partition limit, Manuel's words and this handoff: not
      checkable in the worktree, recorded here;
    - `sequence_number` 0 against SPEC-001:96's "≥ 1": unchanged by the amendment;
    - the older 100-day exceptions: records, not edited;
    - the partial store on a failed block: the amendment states the resend.
- **#32/#114 (code).** Contract: the amendment.
  - Claude Code's matrix: 1.1 to 1.4, 2 and 3 covered by capture_ac_016 to 019; "no nonce spent"
    and the classification of a failed middle block weak, by construction.
  - **The reviewer:** every criterion covered but capture_ac_016's "the agent's row as it was",
    weak (only `last_seen` read), and the nonce not asserted. **Fixed before the push:**
    `expectRefused` compares the whole row before and after and posts the same nonce again, which
    must answer 200. List 2: no contradiction; the structural order and a failed middle block have
    no test of their own (both by construction). List 3: no change to authentication, privileges
    or collected data; the test options; keys not walked (Anticipated 3); enroll untouched
    (Anticipated 4); `rowText` cuts then replaces, as before for a split pair.

## Gates and CI

### Local gates

Each step's exit code was read on its own line before each commit.

- **#189 (`9d23e32`, tree `73db7db`).** With `CARGO_INCREMENTAL=0` and debug info off: `cargo fmt
  --check` 0; `cargo clippy --all-targets --all-features -D warnings` 0; `cargo test --all
  --no-fail-fast` 0, 781 passed, 0 failed, 11 ignored (#190's test passed in this run); the agent
  version matrix 0 (`agent version matrix: all steps passed`); `pnpm install --frozen-lockfile
  --ignore-scripts` 0; `licences admitted: 438 packages`; deploy: 110 tests, 106 pass, 0 fail, 4
  skipped.
- **SPEC-017's amendment (`d2d6ea8`).** `markdownlint-cli2` on the SPEC and the catalog: 0 issues,
  exit 0; no line begins with a number sign and digits.
- **#32/#114 (`97ab1ba`, tree `1c74ecc`).** `pnpm install --frozen-lockfile` 0; typecheck 0;
  lint 0; build 0; `entrypoints ok`; `Test Files 4 failed | 110 passed | 2 skipped (116)`, `Tests
  4 failed | 635 passed | 4 skipped (643)`, the four capture marquees as CLAUDE.md's *Environment
  facts* say. That suite ran before the reviewer's fix to the new test; after it, `tsc` 0, biome 0
  and the file `Tests 23 passed (23)`. The whole suite on the landed tree is the elevated gate's.

### The elevated gate (Manuel's run of `C:\tmp\s114-gate3.ps1`)

- **Before** (16:06:23Z): `net session exit=0`; elevation `S-1-16-12288`; branch
  `fix/s114-heartbeat-fields`, `97ab1ba8ec23303436705be99f7e0da05c54979b`, tree
  `1c74ecc5a9df3e1003ccd2bba2612f4b85591009`; `status []`; Docker 29.1.2.
- **The release build:** `Finished release profile [optimized] target(s) in 5.01s`, exit 0;
  `binary written 2026-12-08 02:13:12Z`, Session 113's gate build: no agent source changed since
  (`9d23e32` touched tests alone), and cargo found the binary fresh.
- **`--ignored`:** exit 0, eight `test result: ok.` lines, 11 passed, 0 failed.
- **Vitest:** exit 0, `Test Files 116 passed (116)`, `Tests 641 passed | 2 skipped (643)`,
  `Duration 740.66s`; `capture-ac-016-019-heartbeat-fields.test.ts (23 tests)` passed.
  - detect_ac_001:
    `captured image_file_name — probe: C:\Users\manul\AppData\Local\Temp\cg-detect-probe-SdIChD\winword.exe;
    child: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; `drained 72 rows in 1 cycles; capture checked at 35.257 s, drained at 35.374 s`; `alerts from
    other rules (logged, not asserted): 0`; `detect_marquee_elapsed_seconds: 35.385`.
  - spec_005: `launch: C:\Windows\System32\cmd.exe; terminate: cmd.exe`, 35.247 s of 45.
  - net_ac_010 25.403 s and auth_ac_013 25.272 s of 45; `ac-001-marquee` passed, not skipped.
- **After** (16:24:19Z): `sessions left: []`, `status after []`. The code landed with this tree.

### CI (the session's ledger, `C:\tmp\s114-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| `f769bfb` | `main` | push (start) | `9afcf84` | ALL GREEN (markdown-lint 47980148031) |
| `9d23e32` | PR #226 | pull_request | — | ALL GREEN (deploy-ci 48077927801, package-ci 48077927825, rust-ci 48077927734, ts-ci 48077927812) |
| `9d23e32` | `main` | push | `f769bfb` | ALL GREEN (package-ci 48081217464, rust-ci 48081217039, ts-ci 48081217105) |
| `d2d6ea8` | `main` | push | `9d23e32` | ALL GREEN (markdown-lint 48108257819) |
| `97ab1ba` | PR #227 | pull_request | — | ALL GREEN (deploy-ci 48108452423, ts-ci 48108452432) |
| `97ab1ba` | `main` | push | `d2d6ea8` | ALL GREEN (ts-ci 48111071167) |

- **This close's commit** is in the ledger; its verdict is reported in the chat that pushed it.

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | `1c74ecc`'s, before the test fix | 116 | 643: 4 failed (the capture marquees), 635 passed, 4 skipped |
| `services/ingest`, elevated | `1c74ecc`'s | 116 | 643: 641 passed, 2 skipped |
| `cargo test --all`, unelevated | `9d23e32`'s | — | 781 passed, 0 failed, 11 ignored |

- **The agent's `--ignored` tests,** elevated: 11 passed.
- **The deploy tests:** 110, 106 passed, 4 skipped. The licence check: 438 packages.
- **`install_ac_013_interrupted`** on this host: fails often, not always, with Defender's real-time
  protection on (#190).

## Debts

- **Closed:**
  - **#189,** by `9d23e32` (PR #226).
  - **#114,** by `97ab1ba` (PR #227), its contract `d2d6ea8`.
- **Opened:**
  - **#191, SPEC-024's cancellation after 30 s is not guaranteed while a file-system filter holds
    it.** cg-agent's custody purge and adoption and cg-setup's custody verb cancel a waited
    operation with `CancelSynchronousIo`; on this host Defender's real-time protection held that
    call about 9.2 s, and as long as an oplock held, on fresh files under load. Destination: roadmap
    step 6, before the first release: read who can hold an oplock on each live path's objects, then
    a SPEC-024 amendment if one is exposed.
- **Destination changed:**
  - **#190,** its cause confirmed (above): the test's 10 s bound against a cancellation Defender
    holds on this host. Destination: with #191; once #191's reading settles the cancellation's
    contract, the test's bound or its fixture follows it, and until then its red on this host is
    this debt (Manuel's acceptance of 2026-12-08).
  - **#32,** narrowed to the 500 the server cannot classify, resent without bound (ADR-0009 §1);
    its destination unchanged.
- **Open at close: 40** (41 at the start; #189 and #114 closed, #191 opened).

## Waiting on Manuel

1. **Docker's data disk:** the compaction is still available, `C:\tmp\s112-compact.ps1`, elevated,
   with Docker Desktop quit.
2. **Unchanged from Session 113:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 115 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **#191, then #190.** Read, for cg-agent's purge and adoption and cg-setup's custody verb, which
   objects each waits on and who can hold an oplock on them in production; if one is exposed, a
   SPEC-024 amendment (the bound, or a cancellation that does not depend on the filter) before
   code. #190 follows its result.
3. **Then step 6's next item** that does not wait for SPEC-023's Linux baseline (#180 is agent
   code); #187 and #188 wait for that baseline.
4. **Observed, not measured:**
   - `services/ingest/src/routes/enroll.ts:117-119`: a hostname holding U+0000 likely fails
     enrollment's insert; the amendment's item 2 covers the heartbeat only;
   - node-pg reads a `timestamptz` before 1901 in the host's local mean time (44 s off here).
5. **Reminders kept from Session 113:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
