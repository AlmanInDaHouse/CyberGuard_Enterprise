# Handoff — Session 110

Session 110, 2026-12-06, worked roadmap step 6 in the order its prompt gave.

- **Debt #42**, a POST per batch interval when the server shares the agent's host, was measured
  first, elevated, on the development host. Its contract landed as SPEC-003's Amendment
  2026-12-06 (`849859c`): the agent keeps its connection between requests, and the server checks
  the client certificate's `notAfter` on every request. Its implementation landed as `3917900`
  (PR #214) after Manuel's elevated gate on its tree, and #42 is closed.
- **The sizing note** of #25, #35 and #61 landed (`2510e93`), and Manuel set its N, 500
  endpoints per org.
- **Debt #39**, the CGES examples against the wire, closed (`d4d3b89`, PR #213).
- **#21** waits for the next change under `services/ingest/src/detect/`, as the prompt said:
  the session made none.

The CI line had no live session: there was nobody to message before the pushes to `main`, and
`main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `93a379e`, Session 109's close. The tree was clean, with no
  stash.
  - The branches: `main` alone, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, named by `docs/handoff-ci-line-5.md`. No pull request was open.
  - The tip's CI, by SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 93a379e --before
    597d15c`): `markdown-lint → PASS` (run 47520904659), the rest NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - Counts: 22 ADRs / 28 SPECs, 45 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-109.md` and `docs/handoff-ci-line-5.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Memory** was short all session (about 0.6 to 5 GB free of 16 GB, Docker's VM about 6 GB).
  Claude Code stopped three background runs for it: the first full ingest suite of #39, and the
  full Rust gate of #42 twice over (the second time after `cargo test --all` had finished).
- **Disk:** `C:` had 34 GB free, then 27 GB.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:
  - `849859c`, docs only, straight to `main`: SPEC-003's Amendment 2026-12-06;
  - `2510e93`, docs only: `docs/product/sizing-note.md`;
  - `d4d3b89` (PR #213), by fast-forward: #39;
  - `3917900` (PR #214), by fast-forward, after Manuel's elevated gate on its tree: #42;
  - this close's commit.
- **Branches:** `main` alone. The branches of PRs #213 and #214 are deleted, local and on origin;
  GitHub records #214 as merged (`merged_at` 2026-12-06T07:03:45Z). The session's
  worktrees (`cg-s110-39`, `cg-s110-docs`) and the reviewers' are removed. The CI line keeps
  `cg-ci-land`, detached at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs; SPEC-003's catalog entry gains its Amendment 2026-12-06.

## The measurement of #42 (before the contract)

The prompt asked for the measurement first. Claude Code wrote it as a test file kept outside the
repository, `C:\tmp\s110-measure-42.test.ts` (SHA-256 `1850b7aa…2a80`), and a script that Manuel
ran from an elevated PowerShell, `C:\tmp\s110-gate1.ps1`. The script built the release agent from
`main` (`93a379e`, tree `7c5170a`, clean), copied the file into `services/ingest/test/`, ran it
alone and removed it.

- **The first run was not elevated.** `net session` answered *Acceso denegado* and the mandatory
  level was medium (`S-1-16-8192`), so the loop test skipped itself (1 passed, 1 skipped). Manuel
  ran it again elevated.
- **The second run was elevated** (`S-1-16-12288`): both tests passed, nothing skipped.
  - **The loop.** In-process ingest, the real agent, a 30 s interval, a 240 s window:
    - 40 POSTs in 3.9 minutes, about 10 a minute, where the heartbeat interval alone gives about
      8 in that time. Only the first carried no events; the other 39 were batches, so the 30 s
      heartbeat never fired.
    - Each of those 39 carried exactly one accept of the agent's previous connection on the
      heartbeat listener (inbound, pid of the test process), from 39 distinct source ports: a TCP
      and TLS connection per POST.
    - On the events' clock the accepts came a median 6027 ms apart (min 5448, max 6122): ETW's
      flush, the 5000 ms batch latency and the POST.
    - The agent logged 506 events and 506 were stored; no warn or error.
  - **The harness's confound.** On each POST the in-process server also reconnected to ClickHouse
    (62 outbound, 62 inbound at `wslrelay.exe`) and Postgres (34 and 34). A replay of the agent's
    batching on the captured times gave:
    - 39 POSTs with every event;
    - 39 without the agent's accepts: the server's reconnections alone keep the loop going here;
    - 19 without any induced event: the host's own activity, 1.07 process events a second and
      0.10 connection events a second.
    So in this harness an acceptance test counts the agent's connections, not its POSTs
    (SPEC-003's AC-016).
  - **The listener's keep-alive.** On one raw mTLS connection:
    - every answer carried `Connection: keep-alive` and `Keep-Alive: timeout=72`;
    - a request after 30 s idle was answered, and so was one after a `401` on the same
      connection;
    - the server closed the idle connection after 73.0 s.

## What landed

### SPEC-003's Amendment 2026-12-06, the connection kept between requests (`849859c`)

The contract of #42, in SPEC-003, which owns the agent's transport; it amends SPEC-004 FR-008
and FR-010's step 1 and SPEC-025 §2, §3 and §10 by scope, and leaves ADR-0004 unchanged.

- **The agent** (items 1 to 3):
  - no `Connection: close`;
  - after an answer read whole by its `Content-Length`, at most `MAX_RESPONSE` and without
    `Connection: close`, it keeps the connection while:
    - its handshake is less than 10 minutes old;
    - it has been idle less than 60 s, or 2 s less than the server's `Keep-Alive` `timeout` when
      that is less;
    - its certificate is the presented pair's and not past `notAfter`.
  - A kept connection that fails before any byte of its answer is not FR-012's refusal: the
    request is made again at once over a new connection, as a new envelope, and counts toward
    neither the backoff nor `max_retries`. The final POST stays one attempt, and the connection
    closes after it.
- **The server** (items 4 and 5):
  - the heartbeat listener keeps an idle connection 72 s, set by ingest;
  - before any other check of a request it compares the presented certificate's `notAfter` with
    its clock; past it, it ends the connection without an answer and logs `warn` `agent request
    refused: certificate expired`.
- **Security.** Item 5 closes a gap that exists without the agent's change. Ingest already kept a
  connection for any client (Fastify 5's default), and a handshake checks the certificate's
  validity once, so a client keeping a connection could present a certificate past its
  `notAfter`. Revocation and supersession were and are checked on every request. Manuel was told
  of it as a first-class item before the contract; he did not object.
- **Criteria:** AC-011 to AC-018. AC-016 is a marquee of the elevated gate: one TLS connection
  from the agent in 240 s on its own host.

### The sizing note (`2510e93`, and N in this close)

`docs/product/sizing-note.md`, for #25 (a client per detection cycle), #35 (the drain ceiling)
and #61 (the ETW session's buffering mode). For each debt it states:

- the code as it stands;
- what is measured, under which load and on which host;
- the threshold that decides the change, and the change it decides.

The thresholds come from the Blueprint's 30 s and NFR-018-003's 15 s: an arrival-to-alert lag
whose bound is 25 s.

- **The load.** The detection cycle reads class 1007 alone (`read-model.ts:131`, `:216`, `:247`),
  so the cycle and the drain follow Tp, the process rows, and the store follows T, all classes.
- **N is 500**, Manuel's choice of 2026-12-06. This close's commit records it in the note's
  *The size the release states*, which replaces its open question.
- **A first reading of r** on the development host, from #42's measurement: 1.07 process events a
  second and 0.10 connection events a second. That gives T about 585 rows a second and Tp about
  535 at N = 500.

### #39, the agent classes' CGES examples against the wire (`d4d3b89`, PR #213)

- **The examples.** `01_process_start.json`, `02_process_terminate.json` and
  `03_process_start_unresolved_parent.json` (1007), `02_network_connection.json` (4001) and
  `03_auth_login_success.json` (3002) carry the wire's members in its forms (SPEC-017, SPEC-019,
  SPEC-020 §Data contracts). Besides them they keep only the members `event.json` requires and no
  wire element carries (#58).
  - `command_line` and `subject_user_sid` are empty (ADR-0020).
  - A Terminate's `parent_pid` is `null`.
- **The test.** `services/ingest/test/cges-examples-wire.test.ts` parses each example, without
  those members, with `OuterEnvelopeSchema`. It fails on a member the wire lacks (zod drops it and
  the comparison differs) and on a member the server requires that the example lacks. An optional
  wire member an example leaves out is not caught, and the README says so.
- **The trigger.** `ts-ci.yml` runs on `schemas/cges/v0.1/examples/**`.
- **Red evidence:** the five cases failed against the old examples. A probe that adds a member the
  wire lacks to two examples failed both.

### #42's code (`3917900`, PR #214)

SPEC-003's Amendment 2026-12-06, implemented in one commit on `d4d3b89`, with its tests.

- **The agent's transport** (`agent/cg-agent/src/tls.rs`):
  - a request no longer carries `Connection: close`;
  - `SecureSender` holds at most one kept connection, with its handshake's time, the start of its
    idle time and its limit:
    - `keep_limit` takes the server's `Keep-Alive` `timeout` less 2 s, capped at 60 s
      (`KEEP_MAX_IDLE`);
    - `may_reuse` requires a handshake under 600 s old (`KEEP_MAX_AGE`), an idle time under that
      limit, and the presented certificate not past its `notAfter` (`presenting_until`);
  - an answer keeps its connection only when it was read whole by its `Content-Length`, is at most
    `MAX_RESPONSE`, carries no `Connection: close`, and the server has not closed it;
  - a failed write or flush, an alert, or no answer on a kept connection is
    `SendResult::KeptClosed`, and the connection is dropped.
- **Delivery** (`agent/cg-agent/src/delivery.rs`):
  - on `KeptClosed` the batch is sent again at once over a new connection, as a new envelope, with
    what is left of the first attempt's budget, counting toward neither the backoff nor
    `max_retries` (item 2). A renewal's request is built again for the same new key and sent once
    more over a new connection;
  - the swap to a new pair closes the old pair's kept connection, and the final POST closes the
    connection after it (items 1 and 3);
  - `signed heartbeat sent` carries `connection = kept | new`.
- **Ingest** (`services/ingest/src/app.ts`, `services/ingest/src/agent-request.ts`):
  - the heartbeat listener's `keepAliveTimeout` is `HEARTBEAT_KEEP_ALIVE_MS`, 72 s (item 4);
  - an `onRequest` hook reads the presented certificate (`expiredPresentedCertificate`). Past its
    `notAfter`, it logs `warn` `agent request refused: certificate expired` with `cn` and
    `not_after`, takes the reply over and destroys the socket. The request gets no answer and
    reaches no route (item 5).
- **The tests:**
  - the agent: `mtls_ac_011` to `mtls_ac_013` (files of their own), `mtls_ac_014` (two unit tests
    in `tls.rs`) and `mtls_ac_015` (in `renew_ac_101_105_renewal.rs`). The TLS mock server
    (`tests/common/mod.rs`) and the renewal server (`tests/renew_server/mod.rs`) now serve several
    requests per connection and record each request's connection;
  - ingest: `mtls-ac-016-marquee.test.ts` (elevated) and `mtls-ac-017-018-kept-connection.test.ts`.

## Decisions

### Manuel's

- **2026-12-06, "Te doy el ok y sigo tus recomendaciones"**, to Claude Code's report that
  Claude Code had stopped #42's full Rust gate for low memory. It covered:
  - the OK to run the rest of #42's local gate again: `cg-setup`'s `package_verbs`, the version
    matrix and the ingest suite;
  - the sizing note's N, the recommended 500 against 250 or 1000.

  Claude Code read the reply as covering these two points alone. On the Session 109 watcher still
  running (`C:/tmp/s109-watch.sh pr --number 212`, polling a closed pull request), Claude Code had
  told Manuel that he could end it. The reply does not cover it, and Claude Code left it running.

### Anticipated (Claude Code)

1. **#42's contract in SPEC-003, ADR-0004 unchanged.**
   - The transport is SPEC-003's. The server's per-request check amends SPEC-004 and SPEC-025 by
     scope.
   - ADR-0004's validation order begins "mTLS handshake completed with a valid client
     certificate". Item 5 keeps that true of each request on a kept connection.
   - Discarded: an ADR amendment, which nothing in ADR-0004 required.
2. **Keeping one connection, not TLS session resumption alone.** A resumed session is still a new
   TCP connection, whose accept the agent captures.
3. **The server ends the connection on an expired certificate (item 5), rather than refusing with
   a new `403` reason.**
   - A `403` never ends the agent (ADR-0004 Amendment 2026-11-20, item 6), while the handshake's
     refusal of an expired certificate does.
   - Ending the connection sends the agent to a handshake, and the API gains no reason.
   - `server.ts` already destroys a connection for an expired *server* certificate, so the design
     follows that precedent.
4. **The second attempt as a new envelope, not the same bytes.** FR-008 never reuses a nonce
   across retries, and the same bytes would be a `409` whenever the first had been processed.
5. **The keep limit from the server's `Keep-Alive`, capped at 60 s, and a handshake at least every
   10 minutes.**
   - Discarded: a fixed limit, which costs a failed write on each reuse behind a shorter idle
     timeout.
   - The 10 minutes bound how long the agent relies on a server certificate it validated.
6. **The listener's 72 s set by ingest** (`HEARTBEAT_KEEP_ALIVE_MS`), not left to Fastify's
   default.
7. **AC-016 counts the agent's connections, not its POSTs.** Counting POSTs would be meaningless
   in this harness, as the measurement showed. The server's side is the count of its accepts in
   `cges_events`, at most one.
   - Discarded: a test seam in `startIngest` to count TLS connections. It would add a production
     surface for a test.
8. **#39's guard is a test of ingest's suite, reading the server's zod schema.**
   - The wire is defined by `services/ingest/src/schemas.ts`, not by the JSON Schemas that
     `schema-validation` runs.
   - Discarded: an ajv check against a wire JSON Schema the repo does not have.
9. **The landing order:** the two docs commits first, then #39's pull request, so that its
   verdict was not STALE behind a docs landing. #42's pull request is opened after the local gate
   and its reviews.
10. **The sizing note's thresholds.**
    - #25: 20 % of a cycle in connections, or a p95 cycle of 2.5 s, at T and f = 1 %.
    - #35: a lag p95 over 25 s, or a median drift of 5 s in 15 minutes, with the ceiling log line
      on most passes.
    - #61: lost events at a step of at most twice P.
    - Each is a measurement plan, not a change. Its change comes under a contract of its own.

### Reactive corrections

1. **#39's guard broke `harness-uuid-literals`.** Its envelope's `agent_id` repeated a literal of
   `helpers/eval.ts`. It is now drawn per run with `crypto.randomUUID()`; the schema reads any
   non-empty string.
2. **#39's wording.** The reviewer showed that "fails on a wire member the example lacks"
   overstated the test. The README, the comment and the commit say what it catches and what not.
3. **The ingest suite's 40 failures in `deploy-ac-013-config.test.ts`**, in the first run that
   was killed, came from memory pressure. Each `spawnSync` of `node --import tsx` failed in 7 to
   12 ms with 0.6 GB free. Run alone, the file passed 69 of 69.
4. **The sizing note, after its review:**
   - the load split into T and Tp, since the cycle reads class 1007 alone;
   - #61's threshold compares event rates;
   - #43 is named as closed.
5. **SPEC-003's amendment, after its review** (List A empty):
   - item 3's referents named (SPEC-001 FR-008, SPEC-017 §4, the diagram);
   - SPEC-025 §2 added to the by-scope list;
   - the server-clock-ahead case stated;
   - the resumed-session claim narrowed to what the repo shows.
6. **AC-014 and RFC 5280.** A certificate is valid through its `notAfter`. The unit test first
   asserted no reuse at `notAfter` exactly; it now asserts reuse there and none past it, and
   item 5's server check refuses only past it.
7. **AC-018's last assertion.** A diagnosis run showed that a new connection under an expired
   certificate ends after Node's client reports `secureConnect`, without an `error` event, and
   that no request reaches the app. The handshake refuses it: in TLS 1.3 the client finishes its
   half first. The test asserts no answer and no request in the server's log, not an alert's
   text.
8. **The first code review found a defect.** After a kept connection's failure, the second
   attempt got the full `timeout` again, so `finish`'s final POST could outlast a stop's deadline.
   It now gets what is left of the first's budget. The same review's weak points led to:
   - AC-013 with `max_retries = 1`, so the second attempt is shown not to spend one;
   - AC-012's case of a certificate past its `notAfter`, through `send`;
   - AC-018's renewal with a malformed body on a second kept connection, which gets no answer
     instead of its `400`, and its check that the app logs requests.
9. **Clippy's `manual_unwrap_or_default`** in the renewal mock.
10. **A commit made with `core.hooksPath=/dev/null`** (the contract's, before its amend). The
    repository has no hooks, so nothing was skipped. The flag was not used again.
11. **A heredoc with backslashes** in one append to this handoff. It was quoted and came out
    right, but it went against the session's rule. The other appends used files.

## The reviews (CLAUDE.md compensating control 5)

Each reviewer ran on Sonnet with the fixed prompt, in a detached worktree of its own at the commit
reviewed. A setup note followed the prompt: work only there, change no tree or ref. Each worktree
was found clean at its commit and removed.

### #39 (code)

The reviewer's actionable verdict was a *weak* one: the README, the test's comment and the commit
message said the test fails on "a wire member the example lacks", which it does not catch for an
optional member. Fixed before the push (reactive 2). The later fix of the UUID literal, reactive
correction 1, changes the test's envelope id alone and was not reviewed again.

### The sizing note (text)

- **List A, one entry:** the load was stated over all classes while the cycle and the drain read
  class 1007 alone. Fixed: T and Tp.
- **List B, seven entries:**
  - fixed: #61's units, and #43 named as closed;
  - this close: the debts' destinations;
  - not blocking: handoff 37's "both sessions", a record; what the repo cannot check (ferrisetw's
    defaults, Microsoft's advice, the measurement before its handoff); the verified citations; the
    cost of the measurements.

### SPEC-003's amendment (text)

- **List A:** none.
- **List B, six entries:**
  - fixed: item 3's referents, SPEC-025 §2's order in the by-scope list, the resumed session's
    claim narrowed, the server's clock ahead, and the catalog line;
  - no change: AC-016's "at most one", which already allows for it.

### #42 (code), the own pass

The matrix, from the diff against the amendment:

| Criterion | Test | Verdict |
|---|---|---|
| AC-011 | `agent/cg-agent/tests/mtls_ac_011_connection_kept.rs` | covered |
| AC-012 | `agent/cg-agent/tests/mtls_ac_012_connection_not_kept.rs`, four cases | covered |
| AC-013 | `agent/cg-agent/tests/mtls_ac_013_kept_connection_fails.rs`, two cases | covered |
| AC-014 | `agent/cg-agent/src/tls.rs`, `mtls_ac_014_*` | covered |
| AC-015 | `agent/cg-agent/tests/renew_ac_101_105_renewal.rs`, `mtls_ac_015_*` | covered; a probe without the swap's close turned it red |
| AC-016 | `services/ingest/test/mtls-ac-016-marquee.test.ts` | covered in the elevated gate; skipped unelevated |
| AC-017 | `services/ingest/test/mtls-ac-017-018-kept-connection.test.ts` | covered; no red phase possible, since Fastify's default already held |
| AC-018 | the same file | covered |

Weak, with no criterion of their own:

- item 2 on the renewal path;
- item 3's final POST over a kept connection, and the close after it;
- item 2's boundary (a timeout, or a failure after part of an answer);
- `MAX_RESPONSE`;
- the close at a fall back, which drops the pair.

### #42 (code), the reviewer, twice

- **The first reviewer** (on `0958453`) found the second attempt's budget defect and the weak
  points of reactive 8. Fixed.
  - Its List 2: the anchors `tls.rs:249` (the amendment's *Context*, a record of the code before)
    and `app.ts:43` (item 4: the option is now at `:56`, the constant at `:39`). This is anchor
    drift in a file still right; it was left as it is.
  - Its List 3, not blocking:
    - the expired-certificate check yields to the later checks when no certificate can be read,
      and those refuse such a request (`403 agent_superseded`);
    - a TLS alert on a kept connection counts as a closed connection, as item 2 has it;
    - a `notAfter` the agent cannot read lets it keep a connection, and the server's item 5 backs
      that.
- **The second reviewer** (on `3917900`, after the fixes, the change being security-relevant)
  found no contradiction beyond the same anchor.
  - It rated AC-016 weak: the "one connection" half is read from the agent's log, and the server's
    half is the accepts in `cges_events`. Not blocking (anticipated 7).
  - Its other weak points are the own pass's list above.

## Gates and CI

### Local gates

- **#39** (tree of `85fac90`, then `7ef1222` with the UUID fix; landed as `d4d3b89` on the new
  base, with the same change):
  - `services/ingest`:
    - typecheck 0, lint 0, build 0, the entrypoint check 0;
    - `pnpm test` `Test Files  4 failed | 104 passed | 1 skipped (109)`, `Tests  4 failed | 601
      passed | 3 skipped (608)`. The four failures are the unelevated capture marquees; in that
      worktree they failed on "cg-agent binary not found", having no `target/`.
  - `task validate-schemas`, the ci-tools tests, and markdownlint on the README.
  - The guard and the test alone after the UUID fix: 8 passed.
- **#42** (tree of `3917900`):
  - `cargo fmt --all -- --check` 0, and `cargo clippy --all-targets --all-features -- -D warnings`
    0.
  - `cargo test --all`: 768 passed, 1 failed, 11 ignored. The failure was `cg-setup`'s
    `package_verbs_configure_checks_the_staged_configuration`, whose fixture's `mklink /J`
    failed under memory pressure. With Manuel's OK the target ran again alone: `27 passed; 0
    failed`.
  - `node .github/scripts/agent-version-matrix.mjs` 0.
  - The deploy bullet:
    - `pnpm install --frozen-lockfile --ignore-scripts` 0;
    - `licences admitted: 438 packages`;
    - the tests but `images.test.mjs`: 95, 91 passed, 0 failed, 4 skipped.
  - `services/ingest`:
    - typecheck 0, lint 0, build 0, the entrypoint check 0;
    - `pnpm test` `Test Files  4 failed | 105 passed | 2 skipped (111)`, `Tests  4 failed | 603
      passed | 4 skipped (611)`. The four failures are the unelevated capture marquees (exit 1 and
      no `identity.json`, as CLAUDE.md states). The new skip is AC-016's marquee, unelevated.
  - **Red evidence**, before the code:
    - AC-011 (3 connections, not 1), AC-012's three first cases, AC-013's resend ("the dropped
      request is sent again"), AC-014's two (stubs), AC-015 (the new pair's requests on
      connections `[2, 3, 4]`) and AC-018 ("promise resolved { status: 200 }").
    - Already green: AC-013's exit 7 and AC-017, both regression guards.
    - AC-016's red is gate 2's first step.
  - The probe: without the swap's `close_kept`, AC-015 failed ("closed before the new pair's first
    request arrived").

### The elevated gate (#42)

Manuel ran `C:\tmp\s110-gate2.ps1` from an elevated PowerShell with Docker Desktop up. Its logs
are `C:\tmp\s110-gate2-{head,red,build,ignored,vitest}.log`, in UTF-16.

- **Elevation and tree.**
  - `net session` answered "No hay entradas en la lista." and `whoami /groups` gave
    `S-1-16-12288`, the high mandatory level.
  - The branch was `feat/s110-42-connection-kept`, at `39179005743af7485265ca594b28388dad031cdf`,
    tree `c2b389a704b20a6e3250cabcf0b06c637351cd79`; `git status --porcelain` printed nothing.
  - Docker `29.1.2`.
- **The red phase.** AC-016 ran alone against the release agent built from `93a379e` at 00:20:36,
  before the change.
  - `Test Files  1 failed (1)`, with `AssertionError: the agent opened one connection: expected
    undefined to be 1`.
  - Its line: `"posts_stored":40,"posts_by_connection":{"(none)":40}`, and 39 accepts on the
    listener's port, about 6 s apart. The agent before the change opened a connection per POST and
    logged no `connection`.
- **The build.** ``Finished `release` profile [optimized] target(s) in 48.59s``, exit 0;
  `cg-agent.exe` written at 07:42:35, after the commit.
- **The `--ignored` tests.** Exit 0, 11 passed and 0 failed over 91 test binaries:
  - the gate's seven: `process_ac_004`, `process_ac_007`, `process_ac_009`, `capture_ac_006`'s
    elevated case, `net_ac_008`, `net_ac_009` and `auth_ac_012`;
  - `install_ac_009`'s four `real::` tests.
- **The ingest suite.** `install exit 0`, then `Test Files  111 passed (111)` and `Tests  609
  passed | 2 skipped (611)`, exit 0.
  - The two skips are the `skipIf(win32)` tests of `servercert-ac-renewal.test.ts` and
    `deploy-ac-014-server-names.test.ts`, the two of Sessions 98's and 100's gates.
  - `mtls_ac_016`: `"posts_stored":41,"posts_by_connection":{"new":1,"kept":40}`, one accept on
    the listener's port, 241050 ms.
  - `detect_ac_001`: the probe's `winword.exe` and its child
    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` captured in Win32 form;
    `detect_ac_001 drained 60 rows in 1 cycles; capture checked at 35.264 s, drained at 35.396 s`;
    `"detect_marquee_elapsed_seconds":35.409`.
  - `spec_005`: launch `C:\Windows\System32\cmd.exe`, terminate `cmd.exe`.
  - `auth_ac_013` 25694 ms, `net_ac_010` 25702 ms, `ac-001-marquee` 4707 ms, and
    `mtls-ac-017-018-kept-connection.test.ts`'s two tests.
- **After the run.** `git status --porcelain` printed nothing, no `cg-agent` process was left, and
  `logman query -ets` listed no `CGAgent` session.

The gate covers `3917900`'s tree, which landed unchanged.

### CI (the session's ledger)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| `93a379e` | `main` | push (start) | `597d15c` | ALL GREEN (markdown-lint PASS 47520904659) |
| `849859c` | `main` | push | `93a379e` | ALL GREEN (markdown-lint PASS 47592353368) |
| `2510e93` | `main` | push | `849859c` | ALL GREEN (markdown-lint PASS 47592451724) |
| `d4d3b89` | PR #213 | pull_request | — | ALL GREEN (ts-ci 47592607483, schema-validation 47592607491, ci-tools 47592607497, deploy-ci 47592607479, markdown-lint 47592607477) |
| `d4d3b89` | `main` | push | `2510e93` | ALL GREEN (ts-ci 47593530326, schema-validation 47593530311, ci-tools 47593530347, markdown-lint 47593530898) |
| `3917900` | PR #214 | pull_request | — | ALL GREEN (rust-ci 47596423050, package-ci 47596423045, ts-ci 47596423008, deploy-ci 47596423098; merge tree `c2b389a`, the head's) |
| `3917900` | `main` | push | `d4d3b89` | ALL GREEN (rust-ci 47620970496, package-ci 47620970445, ts-ci 47620970453) |

This close's commit is in the ledger, `C:\tmp\s110-ci-ledger.md`; its verdict is reported in the
chat that pushed it.

The CI line had no live session at any push (`ListAgents` listed none), so there was no message to
send; `main` was read again before each landing.

## Test baselines

- `services/ingest`, unelevated, on #42's tree: 111 files, 611 tests. 4 failed (the capture
  marquees), 603 passed, 4 skipped: the 3 of #39's tree and AC-016's marquee. With its output
  redirected vitest names no skipped file.
- `cargo test --all`, unelevated, on #42's tree: 768 passed, 11 ignored. The one failure was
  environmental (above).
- The deploy tests: 95, 91 passed, 4 skipped. The licence check: 438 packages.
- Elevated, on #42's tree (gate 2): `services/ingest` 111 files, 611 tests, 609 passed, 2 skipped
  (the `skipIf(win32)` pair); the agent's `--ignored` tests 11 passed.

## Debts

- **Closed:**
  - **#39,** by `d4d3b89` (PR #213): the agent classes' examples carry the wire's members, and
    ingest's suite parses each with the server's wire schema.
  - **#42,** by `3917900` (PR #214): SPEC-003's Amendment 2026-12-06 is implemented, and Manuel's
    elevated gate on its tree was green.
- **Destinations changed:** #25, #35 and #61 now go to the sizing note's measurements
  (`docs/product/sizing-note.md`, N = 500), in roadmap step 6, and for #61's release numbers step
  7's isolated machine. Each threshold decides its debt's change, under a contract of its own.
- **#21** keeps its destination: the session made no change under `services/ingest/src/detect/`.
- **Opened:** none. The weak points of #42's own pass and reviews (*The reviews*) have no
  criterion of their own; none is a defect against the amendment, and none is a debt.
- **Open at close: 43.**

## Waiting on Manuel

1. **Unchanged from Session 109:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale, with Session
     109's two items for it.
2. **The Session 109 watcher** (`C:/tmp/s109-watch.sh pr --number 212`) still polls a closed pull
   request; Manuel may end it, and Claude Code left it running, his reply not covering it.

## How Session 111 resumes

1. **Start.** Run the start protocol, and read the CI line's latest record. Message the CI line
   before any push to `main`.
2. **#42 is closed.** The agent keeps its connection, and ingest checks the presented
   certificate's `notAfter` on each request. A change to either side reads SPEC-003's Amendment
   2026-12-06. Its item 4 cites `app.ts:43`; the option is now at `:56` and the constant at `:39`,
   anchor drift in a text still right.
3. **Reminders kept from Session 109:** a bump of `next` needs
   `.github/scripts/vendored-licences.json` reviewed again; a change of a base image needs each
   root stage's kept list and the images test's `KEPT` measured again.
4. **Next, from roadmap step 6:**
   - the sizing note's measurements: #25 and #35 first, unelevated, by a harness over
     `startIngest`'s driver at T/2 to 4T on the development host; then #61's script for Manuel's
     elevated run. r is read on the development host first, its highest 1-second rate included;
   - the remaining sweeps (#132, #133, #148);
   - ingest's `NotImplementedError` (#21) with the next change under `services/ingest/src/detect/`
     and its elevated gate;
   - #181 is the CI line's, as Manuel decides.
