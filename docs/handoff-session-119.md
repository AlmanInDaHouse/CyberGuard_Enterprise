# Handoff — Session 119

Session 119, 2026-12-09, ran Session 118's *How Session 119 resumes*: debt #180's code, under ADR-0004's
and SPEC-025's Amendments 2026-12-09, which Manuel ratified after Session 118's close (`1b5867e`).

- **#180 closed:** renew_ac_014 (`6f26033`), then the agent's fallback with its tests, the two
  runbooks and `heartbeat.ts`'s move to `agentRowText` (`c063cda`), both in PR #237, after Manuel's
  elevated gate on the second commit's tree.
- **Step 6's other items** came due for none: #172 waits for a change to the bundle's tests or the
  race again, #66's remainder for a change to `etw_reclaim.rs`.

The CI line had no live session at either push to `main` (`ListAgents` before each), so there was
nobody to message; `main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `5ca8ea4`, Session 118's last commit after its close. The tree
  was clean, with no stash.
  - **Branches:** `main`, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 5ca8ea4 --before
    9001899`) gave `markdown-lint → PASS` (run 48346709952), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 37 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-118.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-09).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 12 GB free at the start; `cargo clean --profile dev` removed 18.8
  GiB of `target/debug`, leaving 30 GB. The Rust builds ran with `CARGO_PROFILE_DEV_DEBUG=0` and
  `CARGO_PROFILE_TEST_DEBUG=0`. Docker Desktop was running (29.1.2).
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `6f26033` | PR #237's first commit, by fast-forward | renew_ac_014, an answer's framing |
| `c063cda` | PR #237, by fast-forward | #180: a renewed certificate refused as superseded goes back to the older pair |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`, and the CI line's `cg-ci-land`, detached at `a0214a5`. The
  branch of PR #237 is deleted, local and on origin, and GitHub records the PR as merged. The
  reviewer's worktree `C:/Users/manul/cg-s119-review` is removed.
- **Catalogs:** 22 ADRs / 28 SPECs, unchanged. Neither catalog row said the code was pending.

## Debt #180: the code (`6f26033`, `c063cda`)

- **The contract:** ADR-0004's Amendment 2026-12-09 and SPEC-025's, points 1 to 3, ratified by
  Manuel on 2026-12-09 ("ratifico").
- **`6f26033`, renew_ac_014** (point 3). `services/ingest/test/renew-ac-014-framing.test.ts`: one
  enrolled agent's heartbeat `200`, its renewal's `409 renewal_not_due` with 90 days left, its
  renewal's `200` at 45, and, once the new certificate is the agent's, a heartbeat's `403
  agent_superseded` under the old one: each answer has a `Content-Length` equal to its body's bytes
  and no `Transfer-Encoding`. `test-client.ts`'s answer gains those headers and the body's length.
  No server code changes.
- **`c063cda`, the agent** (point 1). `agent/cg-agent/src/delivery.rs`:
  - `attempt_within`'s answer `403` whose `error` is `agent_superseded` goes through
    `Pairs::fall_back`, the alert's path: with an older pair kept, the next set is withdrawn
    (SPEC-024's Amendment 2026-11-30, item 4), the older pair presented again, a `warn` line names
    `403 agent_superseded`, and the attempt is `Attempt::Transient`, so the batch is sent again
    under the older pair after SPEC-001's backoff, not counted as a rejection.
  - Without an older pair the refusal stays `Attempt::Rejected`, §11's, and so does any other
    refusal, `agent_revoked` included.
  - A start that finds both pairs builds `Pairs` with the older one (`lib.rs`, unchanged), so the
    same path covers it.
  - The kept connection of the pair given up closes as the pair is dropped: `close_kept` is that
    drop (`tls.rs:301`).
- **The tests** (`agent/cg-agent/tests/renew_ac_101_105_renewal.rs`):
  - `:578` renew_ac_103, superseded: the new pair presented once and refused; the same
    `sequence_number` delivered under the old pair; the next set withdrawn; the copy flag kept; one
    renewal in the run; no `signed envelope rejected by server`, a `secure heartbeat retry`.
  - `:642` renew_ac_103, revoked under the new pair: no request under the old pair after it, both
    sets kept, the rejection's reason `agent_revoked`.
  - `:691` refused under both pairs: the new pair presented once, then the older pair's refusal a
    rejection, the batch dropped, no exit.
  - `:878` renew_ac_104: a start holding both pairs, the restored row holding the older
    certificate, presents the newer, is refused as superseded, and is accepted on the older.
  - `renew_server`'s `Restore` knob restores the row once a renewal has stored its pending
    certificate, before the agent's next request: holding the older certificate, or another one (a
    backup that predates the older too).
- **The runbooks.** `docs/operations/agent-identity.md`: the agent goes back on `agent_superseded`
  as on the handshake's refusal, the exception in *Reading a refusal*, and *A restore of the
  server*'s bullet split into an agent still in its swap and any other.
  `docs/operations/backup-and-restore.md`'s *Agents renewed after the backup* follows.
- **`heartbeat.ts`'s move.** Its own `rowText` gave way to `agentRowText` (`agent-request.ts`), the
  same body, under this commit's elevated gate (*Decisions* 1). `agentRowText`'s comment names both
  callers.
- **Red before green:**
  - the three superseded tests failed against the tree without `delivery.rs`'s change: the two
    that wait for the old pair's acceptance timed out on it, and the one refused under both pairs
    found the new pair presented 4 times, not once;
  - the revoked test passes without the change, as it should. Against a fallback on any `403` it
    failed ("the agent does not go back"), and the change was restored;
  - renew_ac_014 passes without a server change. With the renewal's `200` sent as a stream it
    failed (`expected 'chunked' to be undefined`), and `renew.ts` was restored, its diff empty.

## Decisions

### Manuel's

- **The elevated gate:** Manuel ran `C:\tmp\s119-gate1.ps1`.

### Anticipated (Claude Code)

1. **Two commits, one elevated gate.** renew_ac_014 first, on no gated path; then the agent's change
   with `heartbeat.ts`'s move, the gate on its tree. Discarded: the move in a commit of its own, or
   with renew_ac_014, either of which makes two gated trees for an output-identical refactor.
2. **The refusal read where the other answers are,** in `attempt_within`, through the alert's
   `fall_back`. Discarded: a new `SendResult` variant in `tls.rs`, which reads no `error`.
3. **The refused attempt a transient failure,** as point 1 says: for a batch without events it
   counts toward `max_retries`.
4. **The test server restores its row once the renewal has stored its pending certificate,** so
   that the first request under the new pair meets the restore. Discarded: restoring it while heartbeats under the new pair
   answer `503`, which raced the batch's transient failures: an empty batch is given up after
   `max_retries` of them, so the same `sequence_number` under the old pair was not certain.
5. **A third renew_ac_103 case** for point 1's "once per swap", which the criteria do not list.
6. **The runbooks' restore bullet in two cases,** keyed on whether a request under the newer
   certificate was accepted before the restore.

### Reactive corrections

- **`cargo fmt`** reformatted two lines of the new tests after the gate's `fmt --check` failed;
  `fmt`, `clippy` and the renewal file ran again.
- **Biome** reformatted renew_ac_014's helper signature.
- **The runbooks' "no request had used yet"** became "no request accepted before the restore": a
  request answered `503` uses the certificate and is not accepted.

## The review (CLAUDE.md compensating control 5)

Claude Code's own pass, then a fresh Sonnet reviewer with the fixed prompt, in the isolated
worktree `C:/Users/manul/cg-s119-review`, detached at `c063cda`, over `5ca8ea4..c063cda`. The
worktree was checked (HEAD, status) after the review and removed.

### Claude Code's matrix

| Criterion | Test | Verdict |
|---|---|---|
| renew_ac_103: superseded under the new pair, the old pair, running, the next set withdrawn, the batch under the old | `renew_ac_101_105_renewal.rs:578` | covered |
| Point 1: a transient failure, not §11's rejection | `:578` (no rejection line; a retry line) | covered |
| Point 1: a `warn` line naming the reason | `:558`, `:578`, `:878` | covered |
| Point 1: once per swap; the older pair's refusal is §11's | `:691` | covered |
| Point 1: from the older pair, the last attempt is the renewal | `:578` (one renewal) | covered in the run; the hour is renew_ac_101's (`:223`) |
| renew_ac_103: `agent_revoked` under the new pair, no going back | `:642`; red against a fallback on any `403` | covered |
| Without an older pair, `agent_superseded` is §11's | `:762` (unchanged) | covered |
| renew_ac_104: a start with both pairs, superseded | `:878` | covered |
| SC-F4-005's restore in a swap, flagged | `:578`, `:878` (`copy_flag`) | covered |
| SPEC-024 Am. 2026-11-30 item 4's withdrawal on the refusal | `fall_back` → `withdraw`; next files gone at `:578`, `:878`; the order in `renew_ac_104_identity_sets.rs` | covered |
| renew_ac_014 | `renew-ac-014-framing.test.ts:65`; red against a streamed `200` | covered |
| `heartbeat.ts`'s move output-identical | the same body; the ingest suite and the elevated gate | covered |

### The reviewer

- **List 1:** every criterion covered. Weak points, each recorded:
  - the hour after the fallback is not shown: renew_ac_101 asserts it with the time injected;
  - point 3's agent side has no new test: it is SPEC-003's Amendment 2026-12-06 (`response_complete`),
    and point 3's criterion is renew_ac_014, a server test;
  - `max_retries` of 1 drops an empty batch after the fallback: what "one of the batch's transient
    failures" says.
- **List 2:** none.
- **List 3:** `heartbeat.ts`'s refactor, which the contract does not ask for. Recorded: it is the
  move Sessions 117 and 118 left for the next gated change (*Decisions* 1), and "changes no server
  code" is renew_ac_014's, whose commit changes none. The test helper and the test server's knob are
  test-only. No change to authentication, authorization, cryptography, privileges or collected data.

**Its limit.** The reviewer shares Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

### Local gates

- **Rust,** on the working tree with `c063cda`'s change: `fmt exit=1` (two lines of the new tests),
  then, after `cargo fmt`, `fmt exit=0` and `clippy exit=0`; `test exit=0`, 785 passed, 0 failed,
  11 ignored; `matrix exit=0` (`agent version matrix: all steps passed`); the renewal file after
  the format, 23 passed.
- **`services/ingest` on `6f26033`'s tree:** `ingest typecheck exit=0`, `ingest lint exit=0`,
  `ingest build exit=0`, `ingest entrypoint exit=0`, `ingest test exit=1` with `Test Files  4 failed
  | 115 passed | 2 skipped (121)` and `Tests  4 failed | 679 passed | 4 skipped (687)`: the four
  capture marquees, the expected unelevated result.
- **`services/ingest` on `c063cda`'s tree:** the same lines and counts.
- **The deploy bullet** on `c063cda`'s tree: `install exit=0`, `licences admitted: 438 packages`,
  `deploy tests exit=0` (`tests 110`, `pass 106`, `fail 0`, `skipped 4`); `markdownlint exit=0` on
  the two runbooks, `0 issues`.

### The elevated gate (Manuel, elevated PowerShell)

| Gate | Head, tree | Result |
|---|---|---|
| 1, #180 | `c063cda`, `f45b69c` | `net session exit=0`, `S-1-16-12288`, `status []`, `build exit=0` (binary 17:07:45Z), `ignored exit=0` (11 passed), `install exit=0`, `vitest exit=0`, `Test Files  121 passed (121)`, `Tests  685 passed \| 2 skipped (687)`, `sessions left: []`, `status after []` |

detect_ac_001 captured the probe as `C:\Users\manul\AppData\Local\Temp\cg-detect-probe-M9Pz4P\winword.exe`
and its child as `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, drained 92 rows in 1
cycle, and wrote `{"level":"info","detect_marquee_elapsed_seconds":36.472,"alerts_read":true}`. The
tree is the one CI tested and landed.

### CI (the session's ledger, `C:\tmp\s119-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| 5ca8ea4 | main (start) | push | 9001899 | ALL GREEN (markdown-lint 48346709952; tool blob f8cd4e1) |
| 6f26033 | fix/s119-180-superseded-fallback (PR #237, first commit) | pull_request | - | ALL GREEN (deploy-ci 48354457094, ts-ci 48354457151; merge 2a999ab, tree 630b271) |
| 6f26033 | main (PR #237 first commit, by fast-forward) | push | 5ca8ea4 | ALL GREEN (ts-ci 48356464421) |
| c063cda | fix/s119-180-superseded-fallback (PR #237, second commit) | pull_request | - | ALL GREEN (deploy-ci 48356425989, markdown-lint 48356426252, package-ci 48356426226, rust-ci 48356426070, ts-ci 48356426037; merge 4ff6094, tree f45b69c) |
| c063cda | main (PR #237, by fast-forward) | push | 6f26033 | ALL GREEN (markdown-lint 48361913955, package-ci 48361914025, rust-ci 48361914011, ts-ci 48361914148) |

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `cargo test --all`, unelevated | `c063cda`'s change | — | 785 passed, 11 ignored |
| `services/ingest`, unelevated | `c063cda`'s | 121 | 687: 4 failed (the capture marquees), 679 passed, 4 skipped |
| `services/ingest`, elevated | `c063cda`'s | 121 | 687: 685 passed, 2 skipped |
| the deploy tests | `c063cda`'s | — | 110: 106 passed, 4 skipped |

## Debts

- **Closed:** **#180,** by `c063cda` (PR #237, with `6f26033`), under ADR-0004's and SPEC-025's
  Amendments 2026-12-09 (`1b5867e`). Its promotion that keeps failing is closed by SPEC-025's point
  2, which states what the agent does and changes no code.
- **Opened:** none. **Destinations changed:** none.
- **Open at close: 36** (37 at the start; #180 closed).

## Waiting on Manuel

Unchanged from Session 118:

1. **The threat model's R12** (`:327`), which predates #113's close, `dcb5524` and the production
   audit's moderate threshold: a threat-model amendment for him to read and ratify.
2. **The Docker VM's clock,** which runs fast and is stepped back: a change to the Windows Time
   service or to WSL is his to confirm. The tests no longer depend on it (#196).
3. **Docker's data disk:** the compaction is `C:\tmp\s112-compact.ps1`, elevated, with Docker
   Desktop quit.
4. notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF; the engine header fields point
   5 does not list; the CI line's #181 and its other items; the Authenticode purchase, the
   commercial licence, a penetration test, the isolated machine (M3), the Windows assets' SBOM, and
   the lawyer's reading before the first sale.

## How Session 120 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before any
     push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, with the production audit from a
     moderate advisory, and `deploy-ci`): read them, on whatever SHA they carry, with step 4.
2. **Roadmap step 6's remaining items,** none of which this session found due:
   - #172, when the bundle's tests change or the race recurs;
   - #66's remainder, at the next change to `etw_reclaim.rs`.
3. **#187 and #188** wait for the Linux baseline; #32's remainder stays as narrowed; #154 waits for
   a run that fails it.
4. **Then** step 6's owner items (*Waiting on Manuel*) and step 7, the isolated machines, which need
   Manuel's hardware and his reading.
5. **Reminders kept from Sessions 113 and 118:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters;
   - a detection test that reads with no settle margin stamps its rows through the insert helpers'
     lead (debt #41), never at ClickHouse's present.
