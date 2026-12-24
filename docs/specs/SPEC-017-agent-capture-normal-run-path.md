# SPEC-017: Agent capture on the normal run path — startup, delivery, path translation

- **ID:** SPEC-017
- **Title:** Agent capture on the normal run path — startup, delivery, path translation
- **Status:** Accepted
- **Depends on:**
  - SPEC-005 — realises on the normal run path what SPEC-005 specified and only the test-mode path partly had; amends it **by scope** where §Data contracts and §Operational below differ (the wire shape, the rejected-envelope row of §Failure modes, AC-007's `parent_process`, where the cache is consulted, where the timestamp is converted); NFR-005-003 is deferred (§Out of scope).
  - SPEC-003 — amends its Amendment 2026-05-23 part (a) **by scope**: events travel inside the signed `body`; there is no `batch_hash`.
  - SPEC-001 — its Amendment 2026-05-23 (one `sequence_number` per POST) is implemented here; FR-009 is amended **by scope** for the two startup lines of §Operational §1.
  - ADR-0004 and ADR-0011 — amended in place on 2026-10-04 (the wire shape; the realized field names and the Win32 form).
  - ADR-0009 §1 and §3 — at-least-once delivery and the ephemeral ring, implemented here.
  - ADR-0010 §1 — the elevated-process privilege model; exit code 9.
  - SPEC-005, SPEC-019 and SPEC-020 — their event elements amended **by scope** by the Amendment 2026-10-16 (the shape the server accepts).
  - `docs/product/roadmap.md` — §G, the phase this SPEC is the contract for; §H, a destination named below.
- **Authors:** Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

SPEC-005 specified process capture for the agent. Observed at `e19f782`:

1. **Capture runs only in test mode.** `main.rs` reaches `run_test_mode`, the only caller of `EtwSession::open`, only when `CG_AGENT_TEST_MODE=1`. The normal secure path, `run_secure`, sends heartbeats and captures nothing.
2. **A failed session start is swallowed.** `EtwSession::open` returns `Ok` before `trace.start()` runs on its own thread; a failure there, such as a missing privilege, is only logged, and the agent stays alive sending nothing. Exit code 9 (SPEC-005 AC-002) is unreachable with real ETW, and `main.rs` would map an ETW error to exit code 1.
3. **Delivery loses events.** The test-mode loop drains the whole ring into one envelope each second, drops the batch on any transient failure or rejection, sends nothing while no events are drained, and skips the going-offline handshake. Nothing stops the ETW session on shutdown.
4. **The realized wire differs from SPEC-003.** Events travel inside `body` (`body.events`), which the signature covers; no `batch_hash` exists on the agent or the server. The event element has the shape of `CgesProcessActivitySchema` (`services/ingest/src/schemas.ts`), with a flat `process.parent_pid`, where SPEC-005 AC-007 and ADR-0011 §4 name `process.parent_process.pid`.
5. **No path translation.** `process.image_file_name` carries ETW's device path unchanged; the S31 marquee recorded `\Device\HarddiskVolume3\…`.
6. **The harness is blind.** `rust-ci` runs on Linux only, so the Windows ETW code is never compiled, linted or tested in CI. The three Rust tests that reach real ETW (`process_ac_004` hit, `process_ac_007`, `process_ac_009`) fail on Windows even elevated. No CI test posts events to the heartbeat endpoint, and `ts-ci` does not run on changes under `agent/`, although it builds and launches the agent.

## Scope

### In scope

- Capture on the secure run path on Windows; the test-mode path and its environment switch are removed (§Operational §1).
- A session start that reports its result: exit code 9 or 1 on failure (§Operational §1).
- Delivery: bounded batches, in-order at-least-once retry, liveness, the going-offline handshake, a clean session stop (§Operational §2–§4).
- The device-path → Win32 translation of SPEC-005 §Operational §3 (§Operational §5).
- Hygiene for a long-running agent: the cache sweep, the `events_lost` poll, a throttled overflow warning, UUIDv7 event ids (§Operational §6).
- The wire contract, ratified as realized (§Data contracts).
- The server accepts a full batch (§Operational §7).
- The harness: the ETW tests repaired, delivery tests that run without ETW, a Windows job in `rust-ci`, `ts-ci` on `agent/**`, a CI test that posts events, and both marquees on the normal path (§Acceptance criteria).

### Out of scope

Each item has its destination in brackets.

- `events_dropped_total` on the wire (SPEC-005 NFR-005-003): the counter stays agent-side, in the log [a later agent-health SPEC, with the dashboard surface that reads it].
- The log file of ADR-0010 §2 [roadmap §F].
- Server-side offline detection (ADR-0004 §Heartbeat and degraded mode) [a later agent-health SPEC].
- Events that arrive after the detection watermark has passed their `time` [roadmap §H].
- Capture on the plain path (`run`, no trust anchor): events need the signed envelope [not planned].
- Capture on non-Windows platforms [ADR-0002 Rule 2; post-MVP].
- Two agents, or an agent and a test, sharing a host: the session name is fixed and the startup reclaim stops a live session of the same name [not planned for the MVP].
- `CommandLine` and `User` capture, and the parent stamped by the agent [roadmap §B2].
- The persistent disk buffer [ADR-0009 §4, unchanged].
- Refreshing the prefix map on volume changes [SPEC-005 NFR-005-007, unchanged].

## Data contracts

Ratified as realized; amends SPEC-003 Amendment 2026-05-23 part (a) and SPEC-005 by scope.

- **Envelope.** The outer signed envelope is SPEC-003's original shape: `outer_envelope_version`, `agent_id`, `sequence_number`, `nonce`, `sent_at`, `body`, `signature`. There is no top-level `events` and no `batch_hash`.
- **Events.** `body` is the SPEC-001 heartbeat envelope plus one optional member, `events`: an array of event elements, omitted when empty. The signature covers the canonical envelope minus `signature`, which contains `body`, so the events are signed directly. SPEC-003 FR-011 ("verbatim and unchanged") holds for a heartbeat without events.
- **Event element.** The shape `CgesProcessActivitySchema` validates: `event_id`; `class_uid` 1007; `activity_id` 1 or 2; `time` (string-encoded Unix nanoseconds); and `process` with `pid`, `uid`, `name`, `created_time` (string or `null`), `exit_code` (absent on Launch), `parent_pid` (integer, or `null` when ETW reports 0), `command_line`, `subject_user_sid` and `image_file_name`.
- **`event_id`** is a UUIDv7 generated at capture (ADR-0009 §1).
- **`process.image_file_name`** carries the Win32 form when the translation resolves, and the device form verbatim otherwise (§Operational §5). `process.name` is its last path segment in either form.
- **A resent event is byte-identical.** Each event is rendered once, when its batch is formed; a retry resends the same elements, so `event_id`, `time` and `process.uid` never change between attempts and the server's `ReplacingMergeTree` collapses the copies.

## Operational

### 1. Startup

- On the secure path (`server.trust_anchor_path` set) on Windows, the agent loads or enrolls its identity, then opens the ETW session, then enters the delivery loop. `run_test_mode` and `CG_AGENT_TEST_MODE` are removed.
- `EtwSession::open` returns only when the session has started or failed; the Win32 result of the start reaches the caller.
- Start refused for privilege (Win32 error 5 or 1314): the agent exits with code **9**, after writing the SPEC-005 AC-002 line to stderr and logging it at `error`. It sends no heartbeat and no event POST. The enrollment that preceded it persists, so the elevated rerun needs no new token.
- Any other start failure: exit code **1**, with `cg-agent: ETW session open failed: <code> <message>` on stderr and in the log.
- On a non-Windows build there is no capture backend: the secure path sends heartbeats only and logs once, at `info`, that capture is unavailable on this platform. Release builds for non-Windows stay a compile error.
- Events captured before the delivery loop starts are delivered like any others; nothing is captured before the identity exists.

### 2. Batching and liveness

One POST is in flight at a time, and POSTs go out in order.

- A POST is formed, when none is in flight, as soon as one of these holds: **1024** events are buffered; a buffered event is **5000 ms** old; or a heartbeat tick is due.
- Heartbeat ticks follow SPEC-001 FR-011's absolute timeline (`start_time + k · interval_seconds`, the first at startup). A tick sends a POST without events only if no POST was sent since the previous tick: every POST is a heartbeat (SPEC-001 Amendment 2026-05-23).
- A POST carries at most 1024 events, the oldest first, and takes the next `sequence_number` (one per POST).

### 3. Retry

A retry is the same POST: same `sequence_number`, same events; fresh `nonce`, `sent_at` and signature.

- **Transient failure** (connection error, timeout, reset, or a 5xx): the POST is retried with the SPEC-001 backoff. A POST that carries events is retried until it is delivered or rejected; later events wait behind it in the ring, which keeps its FIFO drop. A POST without events follows SPEC-001: `max_retries`, then the next tick.
- **Rejection** (a 4xx): retried up to `heartbeat.max_retries` attempts in total; then the batch is dropped, its events are added to the agent's dropped count, and one `error` line records the status and the count. The loop continues with the next batch. This replaces "the events remain in the ring" of SPEC-005 §Failure modes, which had no bound.
- Fatal TLS and signing failures keep their SPEC-003 exit codes (6, 7, 8).

### 4. Shutdown

On the shutdown signal the agent stops the ETW session and waits for its thread, then makes one attempt at a final POST with status `going_offline`. That POST carries the batch in flight, or else the next batch, or no events. Events still undelivered are lost (the ring is ephemeral, ADR-0009 §3); their count is logged at `warn`.

### 5. Path translation

As SPEC-005 §Operational §3 specifies (a prefix map built once at startup with `QueryDosDeviceW`, the UNC rule, the fallthrough cases), with two precisions: the translated value is `process.image_file_name`, the only path field on the wire; and it is applied when the event is rendered, never in the dispatch callback. A match requires the device prefix to end at a path separator, and the longest prefix wins.

### 6. Capture hygiene

- **Dispatch callback** (amends SPEC-005 NFR-005-001 by scope): it parses the record, converts the timestamp, generates the `event_id`, inserts into the cache on Launch or consults and purges it on Terminate (SPEC-005 §Operational §2), and enqueues. It does no I/O and takes no lock beyond the cache's and the ring's. The ring does not log while it holds its lock.
- **Cache sweep** every 60 s, as SPEC-005 NFR-005-006 specifies.
- **`events_lost` poll** every 60 s: an increase is logged at `warn` with the new total.
- **Ring overflow** is logged at `warn`, at most once per 60 s, with the dropped total.

### 7. Server

The heartbeat listener accepts bodies up to **4 MiB** (a constant), so a batch of 1024 events with long paths is not refused by the framework's 1 MiB default. Nothing else changes on the server: the route already persists `body.events`.

## Acceptance criteria

Each maps to a test named `capture_ac_NNN_*`, under `agent/cg-agent/tests/` or `services/ingest/test/`. The delivery criteria run without ETW, on every platform, by feeding the ring synthetic events against the TLS mock.

- **capture_ac_001 (startup failure).** A privilege failure exits 9 with the AC-002 line and no heartbeat POST; another start failure exits 1 with its line; `EtwSession::open` returns the failure. One test launches the real binary unelevated on Windows and expects exit code 9 (developer-local; skipped when elevated or not on Windows).
- **capture_ac_002 (batching).** With 1024 or more events buffered, a POST carries exactly 1024, without waiting; a single event is delivered within 5000 ms plus scheduling tolerance; events keep their order across POSTs.
- **capture_ac_003 (at-least-once).** After a transient failure or a 5xx the same POST is retried: same `sequence_number`, events byte-identical, a fresh `nonce`; no later event is sent before it; it is delivered once the server recovers.
- **capture_ac_004 (rejection).** A 4xx is retried up to `max_retries` attempts, then the batch is dropped, counted and logged, and the next batch is sent.
- **capture_ac_005 (liveness).** Without events, one POST per tick on the absolute timeline; a POST with events since the previous tick suppresses the empty one; `sequence_number` grows by one per POST.
- **capture_ac_006 (shutdown).** The final POST has status `going_offline` and carries the remaining events up to 1024; on Windows, elevated, no ETW session of the agent's name is left behind.
- **capture_ac_007 (render once).** A Terminate carries the `created_time` resolved at dispatch; a PID reused before the next batch does not change it.
- **capture_ac_008 (translation).** The pure translation function maps a drive prefix, prefers the longest prefix, respects the separator boundary, applies the UNC rule, and leaves an unresolved path verbatim.
- **capture_ac_009 (platform).** On a non-Windows build the secure path sends heartbeats only and logs the notice once; `mtls_ac_001`–`009` stay green.
- **capture_ac_010 (hygiene).** The sweep evicts entries per NFR-005-006; an `events_lost` increase and a ring overflow each produce their `warn`, the latter throttled; `event_id` is a UUIDv7.
- **capture_ac_011 (server).** A signed POST with events persists them; the same events posted again leave the `FINAL` count unchanged; a 1024-event batch with 1 KiB paths is accepted. Runs in CI.
- **capture_ac_012 (marquees).** `spec-005-marquee` and `detect_ac_001` pass with the agent on the normal path and no environment switch, and assert that the captured image path is in Win32 form. Developer-local and elevated, run by Manuel.
- **capture_ac_013 (harness).** `cargo test --all` is green on Linux and on unelevated Windows; the tests that need real ETW (`process_ac_004` hit, `process_ac_007`, `process_ac_009`) run with one documented command in the elevated gate and are green there; `rust-ci` has a Windows job (format, lint, unelevated tests); `ts-ci` runs on `agent/**`.

## Test scenarios

No detection scenario changes. The SPEC-016 scenarios and fixtures already cover both path forms, and stay green.

## Risks

| Risk | Mitigation |
| --- | --- |
| A long outage fills the ring and drops the oldest events | By design (ADR-0009 §3); the overflow warning and the dropped count make it visible in the agent log |
| A retried batch delays the events behind it | In-order delivery is the point: the server never sees a later event first; the backoff is capped by `backoff_max_ms` |
| The Windows CI job cannot run the ETW tests | They stay in the elevated developer-local gate (§Open questions 1) |
| Translation changes `image_file_name` for new events while old rows keep the device form | Every rule matches both forms (SPEC-016); the stored rows are not rewritten |
| An unelevated agent no longer appears in the dashboard | It exits with code 9 and a stderr line that names the cause; ADR-0010 §1 already requires elevation |

## Open questions

1. **ETW tests on the hosted Windows runner.** ADR-0010 §3 left the runner's ETW privilege untested. **Reopen once the Windows job exists:** if the runner can open the session, move the ETW tests into CI.
2. **`events_dropped_total` for the operator.** Deferred with NFR-005-003. **Reopen with the agent-health surface.**
3. **Batch size in bytes.** The cap is in events; the server limit is in bytes. 4 MiB leaves about 4 KiB per event. **Reopen if a field larger than that reaches the wire (roadmap §B2 adds `command_line`).**

## Ratification record

Load-bearing decisions for Manuel's gate. Manuel delegated the four owner decisions explicitly ("elige tú", 2026-10-04); the advisor decided, and Manuel's ratification of this SPEC ratifies them.

1. **An unelevated agent exits with code 9** (SPEC-005 AC-002, ADR-0010 §1), instead of degrading; no new configuration key.
2. **Scope: the honest core** — capture, real startup failure, at-least-once delivery, translation, hygiene, and the harness. `events_dropped_total` on the wire, the log file and offline detection are deferred, each with its destination.
3. **The realized wire is the contract** — events inside the signed `body`, no `batch_hash`, a flat `process.parent_pid`. SPEC-003 and SPEC-005 are amended by scope; ADR-0004 and ADR-0011 in place.
4. **Late events are their own phase** — roadmap §H, after G and before D.
5. **A rejected batch is dropped after `max_retries` attempts**, where SPEC-005 kept it in the ring without a bound.
6. **`image_file_name` carries the Win32 form**; no second path field.
7. **The test-mode path is removed**, not kept beside the normal one.
8. **Doc-only gate first.** The code is the next gate (a review branch, relay rule 5) and includes the elevated gate: the Rust ETW tests and both marquees.

## Amendment 2026-10-09: a Terminate carries the image base name

**Surfaced by** the elevated gate on the review branch (S32, 2026-10-04): the SPEC-005 marquee's Terminate row had `image_file_name` `cmd.exe` while its Launch row was in `C:\…` form. ETW's ProcessStop event carries in `ImageName` only the image's base name, not a path.

**Amendment.** §Data contracts, `process.image_file_name`: on a Launch it carries the Win32 form when the translation resolves, and the device form verbatim otherwise; on a Terminate it carries ETW's base name unchanged, which has nothing to translate (the SPEC-005 §Operational §3 rule for a value no prefix matches). `process.name` is its last path segment in every case. **capture_ac_012:** the Win32 form is asserted on the Launch; the Terminate must not be in device form.

**Effect.** No change to the agent's behaviour or to the wire; the agent always emitted this. Rules evaluate Launch events only (SPEC-016), so detection is unaffected. Carrying the Launch's path to the Terminate is recorded as debt #29 (`docs/handoff-session-32.md`).

## Amendment 2026-10-11: the dispatch callback's locks and output

**What surfaced it.** Debt #44 (`docs/handoff-session-35.md`). SPEC-019's Amendment 2026-10-10 restated what its network callback locks and writes, and noted that §Operational §6 here makes the same statement for the process path without changing it. Read against `agent/cg-agent/src/etw/session.rs`, `dispatch.rs` and `ring.rs` at `cbd3742`, the first bullet of §6 says the callback "does no I/O and takes no lock beyond the cache's and the ring's". For a process record, the code also:

- takes the locks inside the crates it calls: ferrisetw's schema lookup and parser caches, which call TDH, and the uuid crate's version-7 generator. ferrisetw also takes locks of its own around each callback it makes. These are the locks the network path takes (SPEC-019 Amendment 2026-10-10);
- writes an `error` line, through the logger, for the two kinds of record it drops with a line: a timestamp before 1970 (SPEC-005 §Operational §1, the conversion being in the callback by §6), and an empty `image_file_name` (SPEC-005 AC-006, checked in the ring's enqueue before the ring's lock is taken). Both are anomalies, not the path of every record. The other records it drops, an event id other than 1 and 2 or a record without a schema, it drops without a line;
- writes a `trace` line for every record the process provider delivers, when the configured log level (`log.level`) enables `trace` for the agent's ETW target. At the default level, `info`, that line is not written.

The first two are work that SPEC-005 and this SPEC already require, and §6 is restated to include them. The third is not restated: ADR-0009 allows the callback only the enqueue and the `event_id` (§Consequences, §Compliance), and a line per record is the per-event work SPEC-005 NFR-005-001 keeps off it. It is a defect of the code, recorded as debt #52 (`docs/handoff-session-36.md`), whatever the level that turns it on.

**Amendment.** The first bullet of §Operational §6 reads: the dispatch callback parses the record, converts the timestamp, generates the `event_id`, inserts into the cache on Launch or consults and purges it on Terminate (SPEC-005 §Operational §2), and enqueues. It takes no lock of its own beyond the cache's and the ring's; the locks inside ferrisetw and the uuid crate, and those ferrisetw takes around the callback, are those the network path takes. Its only output is the `error` line of a record it drops for a pre-1970 timestamp or an empty `image_file_name`; writing a line takes the logger's locks. The ring does not log while it holds its lock. The other bullets of §6 are unchanged.

**Effect.** No change to the agent's behaviour, to the wire or to any test. SPEC-005 NFR-005-001 holds as §6, so amended, amends it by scope, and SPEC-019 NFR-019-001 keeps its reference to §6. The `trace` line contradicts the amended bullet until debt #52 is closed. Taken by Claude Code under CLAUDE.md §SPEC amendment workflow: it states what ratified text already requires and adds no work to the callback, so it touches nothing on Manuel's list. Status stays **Accepted**.

## Amendment 2026-10-13: a failed start leaves no session

**What surfaced it.** Debt #60 (`docs/handoff-session-37.md`), read against the code at `009b103`. On Manuel's machine, unelevated, `StartTraceW` creates the agent's session and `EnableTraceEx2` of Kernel-Process then fails with access denied; ferrisetw 1.2's `TraceBuilder::start` returns that failure without stopping the session it created (`enable_provider(control_handle, prov)?`, ferrisetw 1.2.0 `src/trace.rs:524`). After a failed start, `EtwSession::open` stops the session by name only when the failure is not a privilege one (`agent/cg-agent/src/etw/session.rs:276-283`, whose comment says a privilege failure creates none), and not when the pump thread ends before it reports the start (`:286-293`). So a start refused for privilege at `EnableTraceEx2`, which exits 9, leaves a session named `CGAgent-KernelProcess` running with no provider until a later start of the agent stops it or the host restarts. The exit 9 of the Security log (SPEC-020) comes after a start that succeeded, and `open_logons` stops that session (`agent/cg-agent/src/lib.rs:348-359`). capture_ac_006 asks for no leftover session only at shutdown, elevated; no criterion covers a failed start.

**Amendment.** §Operational §1 gains a bullet after its second: after any failed start that reached `trace.start()`, a pump thread that ends before it reports included, `EtwSession::open` and `open_excluding` stop the session of the agent's name before they return the failure. A start refused before the session exists, as `StartTraceW` may refuse a user outside Administrators and Performance Log Users, leaves nothing to stop; nor does a pump thread that could not be spawned (`session.rs:239-242` at `abde0a5`), which never reached `StartTraceW`. A stop that ends a session is logged at `info` and one that fails at `warn`; the start's failure is returned all the same. **capture_ac_001** adds, on Windows, from a host where no session of the agent's name is running: after `EtwSession::open` returns a failure for privilege, and after the real binary exits 9, no ETW session of the agent's name exists.

**Effect.** The exit codes, the stderr lines and the wire are unchanged; the log gains the `info` or `warn` line of the stop. The stop already followed every failure of a start that reached `trace.start()` except a failure for privilege and a pump thread that ended before its report. A stop by name ended, unelevated, a session the same user had started: `logman stop` did it in S37, and refused, unelevated, one that an elevated agent had started (`docs/handoff-session-37.md`, the side effects under *Progress*); hence the criterion's precondition. The assertions this amendment adds to capture_ac_001 check the agent's own stop by name, unelevated. They run wherever a start fails for privilege: developer-local unelevated, and on the Windows `rust-ci` runner if its start fails there, its ETW privilege being still untested (Open questions 1). The fix is `abde0a5`. Taken by Claude Code under CLAUDE.md §SPEC amendment workflow: it closes a gap that the privilege failure of SPEC-005 AC-002 left, and touches nothing on Manuel's list. Status stays **Accepted**.

## Amendment 2026-10-16: an event's time, id, pids and exit code at ingest

This amendment is a document change: until the code that implements it lands, the server behaves as *What surfaced it* says.

**What surfaced it.** Debt #31 (`docs/handoff-session-33.md:157`, widened by `docs/handoff-session-35.md:565`), threat model R9. The server checks an element's `time` only as a string (`services/ingest/src/schemas.ts`) and converts it with JavaScript's `BigInt` (`services/ingest/src/routes/heartbeat.ts`, `stringNanosToChDateTime`), so:

- A `time` that `BigInt` reads though it is not decimal digits (`""`, `" 1 "`, `"0x10"`, `"0b11"`) is stored, dated 1970, and the POST is answered `200`.
- A `time` of `"-1"`, or one at or above 2^63 nanoseconds (`cges_events.time`, a `DateTime64(9, 'UTC')`, holds up to 2^63 - 1), fails the insert, and one that `BigInt` cannot read at all fails the conversion. The POST is answered `500`, or `503` when the error's message reads like a lost connection (`isConnectivityError`), and the agent resends a POST so answered until it is delivered (§Operational §3): one such element stops its agent's delivery (debt #32). A `process.created_time` that is not `null` goes the same way, into a column of the same type.
- For class 1007, `event_id` is checked only as non-empty, and a value that is not a UUID fails the insert. `process.pid` and `parent_pid` are checked only as non-negative integers, and `process.exit_code` only as an integer: a value beyond the `UInt32` or `Int32` column is stored wrapped, and one of 1e21 or more, which JSON writes in exponent form, fails the insert. Class 4001 already checks its `event_id` and its pid (SPEC-019 Amendment 2026-10-10), and class 3002 its `event_id` (SPEC-020).

**Amendment.** §Operational §7, the server: an element of `body.events` is also refused when

1. its `time` is not 1 to 19 decimal digits, the first not 0, whose value is below 2^63, whatever its class; or its `process.created_time`, when not `null`, is not. The digits without a leading 0 are the pattern CGES gives `created_time` (`schemas/cges/v0.1/objects/process.json`);
2. for class 1007, its `event_id` is not a UUID; its `process.pid` or `process.parent_pid` (when not `null`) lies outside 0 to 4294967295; or its `process.exit_code` (when present) lies outside -2147483648 to 2147483647.

As for any other invalid element, the POST is answered `400 { error: "invalid_request" }` as a whole and stores nothing, the heartbeat included (SPEC-019 §Operational §6, and net_ac_002 as its Amendment 2026-10-10 states it). An honest agent does not send such an element: it renders `time` and `created_time` from an unsigned 64-bit count of nanoseconds since 1970 (`agent/cg-agent/src/etw/types.rs`, `agent/cg-agent/src/logon/mod.rs`), which SPEC-005 AC-004 requires to fit a signed 64-bit integer, true until the year 2262; its `event_id` is a UUIDv7; its pids are `u32` and its exit code an `i32` (`agent/cg-agent/src/cges/emit.rs`). A host clock past 2262 makes the agent's conversion saturate, and that batch is refused.

**What this amendment does not do.** It does not bound an element's `time` against its arrival, the other half of #31, and that half's destination changes: it is Manuel's decision.

- A bound behind arrival is a lateness horizon. ADR-0012 states the system has none ("with no lateness horizon", `docs/adr/0012-normalize-before-correlate-pipeline.md:300`), and SPEC-018 decided against one for the MVP (owner decision 2), keeping it as its Open question 2 with a reopen condition.
- Dropping elements while answering `200` changes what ADR-0004 and ADR-0009 §1 call acceptance.
- The process and network events' times come from an ETW session clocked by the performance counter (ferrisetw's `ClientContext = 1`), and the logons' from the Security log's `TimeCreated`. Whether an honest agent's ETW times can drift from the server's after its system clock is corrected is not known, so a bound ahead of arrival needs that evidence first.

**Decision.** Claude Code's, inside SPEC-017 and SPEC-019's rule for an invalid element. It breaks a public API contract and sets what the server accepts from an agent, the security posture, both on Manuel's list (CLAUDE.md *Decision authority*); he delegated them on 2026-10-15 ("Lo que dependa de mí, decídelo tú en beneficio del proyecto", the opening of Session 40), restated at the opening of Session 41 (`docs/handoff-session-41.md`).

- **Below 2^63, not 2^64**, what the columns hold, so that no value the check passes can fail the insert. Alternative: 2^64, the agent's type, which leaves a `500` between the two.
- **Decimal digits without a leading 0**, not what `BigInt` reads, so that a value is stored as the number it reads as, and as CGES writes it. Alternative: `BigInt`'s reading, which stores `"0x10"` as 16.
- **The POST refused as a whole**, as SPEC-019 refuses any invalid element. Alternative: dropping the element alone, which would hide a defect or a forgery no honest agent produces.

**Acceptance criteria.** CI-able, against the real server, Postgres, Redis and ClickHouse, with a signed POST from an enrolled test identity.

- **capture_ac_014 (the shape).** Each of these makes its POST `400 invalid_request` and stores nothing, its valid element and the heartbeat included:
  - a 1007 `time` of `"0x10"`, `" 1"`, `"-1"`, `"0"`, `"0123"`, `"9223372036854775808"` (2^63) or 20 digits;
  - a 4001 `time` of `"1.5e18"` or of 2^63, and a 3002 `time` of `""` or of 2^63;
  - a 1007 `created_time` of `"x"`, and one of 2^63;
  - a 1007 `event_id` of `"not-a-uuid"`;
  - a 1007 `pid` of 4294967296, and a `parent_pid` of 4294967296;
  - a 1007 Terminate whose `exit_code` is 2147483648, and one whose `exit_code` is -2147483649.
- **capture_ac_015 (the edges pass).** A POST whose elements carry a `time` and a `created_time` of `"9223372036854775807"` (2^63 - 1), a `pid` and a `parent_pid` of 4294967295, and `exit_code`s of -2147483648 and 2147483647 is answered `200`, and each is stored with the value it carried. This already holds before the code: it guards the edges against a bound set one too tight.

**Effect.**

- §Operational §7: "Nothing else changes on the server" is replaced by the two items above.
- SPEC-005 by scope: its event shape gains the checks of `time`, `created_time`, `event_id`, the pids and `exit_code`.
- SPEC-019 and SPEC-020 by scope: their elements' `time` gains item 1's check. Their other checks, and SPEC-019 §Operational §6's refusal of the POST, are unchanged.
- CGES (debts #39, #40): `event.json`'s `time` gains `minLength: 1`, which its description already stated, and the class files of 1007, 4001 and 3002 give `time` item 1's pattern of digits without a leading 0; the examples of those classes carry `time` in nanoseconds, and `examples-invalid/` holds events the schema must refuse, which CI checks. SPEC-019's out-of-scope line on the examples (`:50`) no longer says they show ISO 8601. Both are constraints tightened, which ADR-0006's Amendment 2026-10-13 lets land without a version bump while CGES is 0.x, with the SPEC that states them, this one. No ClickHouse migration follows: no runtime code reads the JSON Schemas.
- SPEC-018 (`:51`), SPEC-019 (`:47`) and SPEC-020 (`:49`) leave "validating or bounding an event's `time`" to #31: the validating half is done here, the bounding half stays #31. SPEC-018's lateness horizon is unchanged.
- Existing tests are unchanged: their elements carry decimal times below 2^63 with no leading 0.
- The threat model's §2 record of the system as built, when the code lands: an element's time, 1007 `event_id`, pids and exit code are checked. R9 stands, since the agent still sets its events' time with no bound against arrival, and its destination becomes Manuel's decision. The threat model is Manuel's; `docs/handoff-session-41.md` lists the change for his audit.
- Debt #31 narrows, when the code lands, to the bound against arrival, Manuel's to decide. Debt #32 narrows: a malformed `time`, `created_time`, `event_id`, pid or exit code no longer makes a `500`. A POST still does when its times spread over more than 100 days, failing ClickHouse's limit of partitions per insert (`cges_events` is partitioned by day of `time`), or when a text member the schemas check only as a string holds a lone surrogate (`"\ud800"`), which ClickHouse refuses; an honest agent sends neither, its strings being Rust's valid UTF-8. A heartbeat whose own `body.sent_at` cannot be converted, or whose `sequence_number` or `uptime_seconds` is 1e21 or more, is answered `503` and resent the same way (debt #114).
- Not backward-compatible for a client that sent such elements: their POST is now `400`, where it was stored, stored wrapped or answered `500`. The code runs in the capture path, so it lands after the elevated gate (CLAUDE.md, *Developer-local SPEC-005 marquee validation* §5).
- Status stays **Accepted**.

## Amendment 2026-10-19: an event's time against its arrival

**What surfaced it.** Debt #31's other half. The Amendment 2026-10-16 checks an element's `time` for its shape only, and gave its bound against arrival to Manuel (*What this amendment does not do*).

**Amendment.**

1. **No bound behind arrival in the MVP.** An element whose `time` lies far before its arrival is accepted, as now, unless its POST's times spread over more than 100 days, which still fails the insert (debt #32; the Amendment 2026-10-16, *Effect*). A bound behind arrival would keep late events from detection, which is a lateness horizon. ADR-0012 states the system has none (`docs/adr/0012-normalize-before-correlate-pipeline.md:300`), and SPEC-018 decided against one for the MVP and keeps it open with its reopen condition (Open question 2). An agent that was offline delivers the events its buffer kept, and detection reads them by their arrival.
2. **No bound ahead of arrival until it is measured.** The agent's process and network times come from an ETW session clocked by the performance counter (the Amendment 2026-10-16), and its logons' from the Security log's `TimeCreated`. Before a bound ahead of arrival is specified, a measurement answers what an honest agent's times do when its host's system clock is corrected while the agent runs. It steps a test host's clock by a known amount, in each direction, during a capture, and records the offset of each class's times from the server's arrival. Its steps stay inside the window the server already holds the envelope's `sent_at` to (ADR-0004, ±5 min of the server's clock): beyond it every envelope is refused, whatever its events' times.

   The bound is specified with that measurement, and so is what happens to an element beyond it. One option is to refuse its POST, as the Amendment 2026-10-16 refuses a malformed element. The other is to store it with its arrival as the time that places it, which would change what partitions the events and what places them in the incident windows. ADR-0003 (Rule 2) and ADR-0013 decide those, so that change would go to Manuel as an ADR amendment.

Until then R9 stands in the threat model: the agent sets its events' time, which places them in ClickHouse's partitions and in the incident windows.

**Decision.** Decided by Manuel on 2026-10-19, in chat: "Sin cota atrás; adelante tras medir (Recommended)", his answer to the question that put the bound to him with three options. Its reason: no event of an honest agent is refused or dropped for its time on a guess. The other options were:

- a bound ahead of arrival of 5 minutes now, which could refuse an honest agent's events after its clock is corrected, by an amount no one has measured;
- leaving #31 as it was, with nothing decided.

A bound behind arrival, of 7 days for instance, contradicts ADR-0012 and SPEC-018, and would drop what a returning agent's buffer kept.

**Effect.**

- No code changes; the server behaves as the Amendment 2026-10-16 says.
- The Amendment 2026-10-16's *What this amendment does not do* gave the bound to Manuel; he decided it here.
- The threat model's R9: its destination becomes the measurement and the bound ahead of arrival, with no bound behind it in the MVP.
- Debt #31 narrows to the bound ahead of arrival, after the measurement. Changing a test host's system clock is a change to that host, which waits for Manuel's OK when the measurement is run.

## Amendment 2026-10-19: the real-ETW tests in CI

This is SPEC-017's second amendment of 2026-10-19. A reference to "SPEC-017 Amendment 2026-10-19" written before it means the first, *Amendment 2026-10-19: an event's time against its arrival*. This amendment is a document change: until the workflow change that implements item 1 lands, `rust-ci` runs none of these tests.

**What surfaced it.** Debt #30 (`docs/handoff-session-32.md:196`) and Open question 1: whether the hosted Windows runner can open the agent's sessions, now that `rust-ci` has its Windows job. A probe answered it: pull request #31, closed without landing, added, after the Windows job's `cargo test --all`, a step running `cargo test -p cg-agent --no-fail-fast -- --ignored --test-threads=1` that could not fail the job. In the run of its commit (`0c47945`, job 117804210704, 2026-10-18 at 22:11 UTC), all seven tests passed:

- `auth_ac_012`, the real Security log;
- `capture_ac_006`, its elevated case;
- `net_ac_008` and `net_ac_009`;
- `process_ac_004`, the cache hit, `process_ac_007` and `process_ac_009`.

None passes by skipping: each fails when it cannot open its session or its subscription, through an `expect` or through an assertion that the agent heartbeats within 10 s. The job's log has the seven `... ok` lines. The job runs as the runner's built-in Administrator (CLAUDE.md, *Environment facts*).

**Amendment.**

1. **`rust-ci`'s Windows job runs the real-ETW tests.** After `cargo test --all`, it runs `cargo test -p cg-agent --no-fail-fast -- --ignored --test-threads=1`, which fails the job when a test fails. These are the tests that need real ETW, the real Security log and elevation.
2. **They stay `#[ignore]`d.** `cargo test --all` runs none of them, on Linux or on an unelevated Windows.
3. **The elevated gate is unchanged.** It still runs them on the developer's machine, with the vitest marquees. The marquees stay out of CI: the hosted Windows runner has no container runtime for testcontainers (ADR-0010 §Decision part 3, Amendment 2026-05-29).

**Acceptance criteria.** capture_ac_013 now reads: `cargo test --all` is green on Linux and on unelevated Windows; the tests that need real ETW or the real Security log run in `rust-ci`'s Windows job and in the elevated gate, and are green in both; `rust-ci` has a Windows job (format, lint, the tests, and the real-ETW tests); `ts-ci` runs on `agent/**`.

**Decision.** Open question 1 set the rule: "if the runner can open the session, move the ETW tests into CI". It is Claude Code's, inside SPEC-017 and ADR-0010. Alternatives:

- leave them to the elevated gate alone, where a regression in capture is found only when Manuel runs it;
- run them in CI without failing the job, which shows a red test as green.

The cost is the step's time, 25 s in the probe's run. A real-ETW test that flakes on the hosted runner, or an update of the runner's image that changes what a test needs (the Security log's audit policy, for `auth_ac_012`), turns `rust-ci` red on the commit that meets it: the hard rule on failures then applies (CLAUDE.md, *CI monitoring*). What a failing test prints reaches the job's log: data about the runner, its sessions, its connections and its logons, the logons redacted as SPEC-020 prints them; none is about a person.

**Effect.**

- Open question 1: resolved, and debt #30 closes with the workflow change that implements item 1.
- §Risks, its row "The Windows CI job cannot run the ETW tests": the risk did not occur.
- The Amendment 2026-10-13's *Effect* says the assertions it adds to capture_ac_001 run on the Windows `rust-ci` runner "if its start fails there, its ETW privilege being still untested". The start succeeds there, so they run developer-local, unelevated, only.
- ADR-0010, Amendment 2026-05-29, constraint 2, records the runner's ETW-open privilege as untested in CI; the run above tests it for the agent's own tests. ADR-0010 named the SPEC-005 marquee in CI as the validation point of that assumption (§Decision part 3), and constraint 1, no container runtime, still keeps the marquee out of CI. ADR-0010 is not amended: the evidence is recorded here. Its *Consequences* (`docs/adr/0010-agent-privilege-model-mvp.md:97`) still read the assumption as unvalidated until the marquee's first run in CI, which does not come; correcting that is an amendment to ADR-0010, which waits for Manuel (debt #115).
- CLAUDE.md, *Environment facts*, the *Windows CI job* of the *Local pre-commit gate*, and *Developer-local SPEC-005 marquee validation*, both its introduction, which says the privilege model "has not been validated on `runneradmin`", and its §4: the tests are `#[ignore]`d and run in the elevated gate, as before, and in CI's Windows job too. The workflow change states it there, and in `.github/workflows/README.md` and the comment on `rust-ci.yml`'s Windows job.

## Amendment 2026-10-27: installed service lifecycle (SPEC-024)

[SPEC-024](SPEC-024-agent-installer-service.md) takes the log-file deferral in
§Out of scope and adds the Windows service wrapper around the secure runtime.
Its installed-mode startup validates SYSTEM custody before reading identity,
and its shared service/console live-instance guard runs before reclaiming the
fixed ETW session. The old out-of-scope note about two agents sharing a host
does not permit a second live instance to stop the first one's capture.
Multiple concurrent capture agents remain unsupported.

The shutdown ordering of §Operational §4 and SPEC-020 remains: stop the
capture sources, then one best-effort going-offline POST, counting undelivered
events. In service mode SCM STOP/SHUTDOWN initiates that path and a 60-second
total deadline bounds teardown and the remaining final-request timeout;
expiration is a reported failed/incomplete stop, not success. Console Ctrl+C
semantics are unchanged. File rotation and Windows Application-log diagnostics
follow SPEC-024; the capture classes, wire, memory ring and normal delivery
semantics do not change. Its lifecycle and real Windows tests supplement,
rather than replace, the standing elevated capture/detection gate.

This amendment contracts future implementation. It does not assert that the
service, instance guard, logs or new tests exist yet.

## Amendment 2026-12-08: the heartbeat's own fields, its text and the spread of its times at ingest

This amendment is a document change: until the code that implements it lands, the server behaves as *What surfaced it* says.

**What surfaced it.** Debts #32 and #114, the cases the Amendment 2026-10-16 left (its *Effect*). Session 114 measured each against the real server, Postgres, Redis and ClickHouse, with signed POSTs from enrolled test identities, at `f769bfb`; the session's handoff records the probe:

- The inner `body.sent_at` is checked only as a non-empty string (`services/ingest/src/schemas.ts`), and converted with JavaScript's `Date` (`services/ingest/src/routes/heartbeat.ts`, `toChDateTime`) for the `heartbeats` row's `DateTime64(3, 'UTC')`. One that `Date` cannot read (`"x"`, a month 13), or that it writes back with a six-digit year (`"+010000-01-01T00:00:00.000Z"`), fails that insert, and the POST is answered `503`. One that `Date` reads is answered `200` and stored converted: an offset, or a time without milliseconds, as the instant it names; but a 30 February as 2 March, `1899-12-31T23:59:59.999Z` as `1900-01-01 23:59:59.999` and `2300-01-01T00:00:00.000Z` as `2299-12-31 00:00:00.000`.
- The inner `sequence_number` and `uptime_seconds` are checked as non-negative integers. One of 1e21 or more, which JSON writes in exponent form, fails the heartbeat's insert: `503`. Below that a value is stored, but the server's reading of JSON rounds one above 2^53, and the `UInt64` columns wrap one of 2^64 or more (a `sequence_number` of 2^64 was stored as 384).
- An `uptime_seconds` that puts the process's start, `body.sent_at - body.uptime_seconds` (SPEC-025 §Operational §6), outside the dates JavaScript holds (2^53 seconds did) fails the update of the agent's row. The POST is answered `200` with the row not updated, `last_seen` included; under the agent's pending certificate, a row not updated is answered `503` (SPEC-025 §Operational §3, `heartbeat.ts:290-298`).
- A lone surrogate (a UTF-16 code unit from U+D800 to U+DFFF without its pair) in a string of an element fails the `cges_events` insert: `500`. In the agent block it is stored as U+FFFD.
- A U+0000 in a string of the agent block fails the update of the agent's row, since PostgreSQL's text holds no U+0000: `200` with the row not updated, and `503` under the pending certificate. In an element's string it is stored as sent.
- A POST whose elements' times fall on more than 100 days fails the `cges_events` insert, which ClickHouse refuses beyond 100 partitions (`max_partitions_per_insert_block`; the table is partitioned by `(org_id, toYYYYMMDD(time))`): `500`. Elements on 100 days are stored.

The agent resends a POST answered `5xx` (§Operational §3); one that carries events is resent until it is delivered, and later events wait behind it. An honest agent reaches two of these cases. Its `sent_at` is chrono's `to_rfc3339_opts(SecondsFormat::Millis, true)` (`agent/cg-agent/src/envelope.rs:66`); its `sequence_number` counts one process's POSTs and its `uptime_seconds` that process's life; and its strings are Rust's valid UTF-8, which holds no lone surrogate. But the agent block's hostname is `agent.hostname` of its configuration (`agent/cg-agent/src/config.rs:286`), a TOML string, which can hold U+0000; and its events' times can fall on more than 100 days: a ring that kept rare events through a long time offline (the first Amendment 2026-10-19, point 1), or a batch across a correction of the host's clock. That agent's row then stops being updated, or its delivery stops for good.

**Amendment.**

1. §Operational §7, the server: a POST is also refused, `400 { error: "invalid_request" }` as a whole, storing nothing, when
   1. its inner `body.sent_at` is not exactly `YYYY-MM-DDTHH:MM:SS.sssZ`, the form the agent writes of SPEC-001's "RFC 3339 / ISO 8601 UTC with milliseconds" (`docs/specs/SPEC-001-agent-heartbeat.md:97`), naming a real date and time from `1900-01-01T00:00:00.000Z` to `2299-12-31T23:59:59.999Z`, the range of the column that keeps it;
   2. its inner `body.sequence_number` is above 2^53 - 1, the largest integer the server reads exactly from JSON;
   3. its inner `body.uptime_seconds` puts its process's start before `1900-01-01T00:00:00.000Z`: that is, its seconds exceed the time from that instant to `body.sent_at`;
   4. a string value anywhere in the heartbeat's request holds a lone surrogate.

   These are structural checks, made with SPEC-004 FR-009's, before the agent's identity, the timestamp, the nonce and the signature: a refused POST spends no nonce and updates no row.
2. The agent's row is written with each U+0000 of the agent block's `agent_hostname`, `agent_platform` and `agent_version` as U+FFFD, the character a lone surrogate there was stored as before this amendment.
3. The `cges_events` insert of a POST whose elements' times fall on more than 100 days is made in blocks of at most 100 days, in the order of the days. A block that fails after an earlier one was stored is answered as a failed insert is now: `503` when the error reads like a lost connection, `500` otherwise. The agent's resend then stores the earlier blocks' rows again, as a resend after a lost answer already does, and the readers treat those rows as they treat a resend's (ADR-0009 §1, at-least-once; SPEC-018 late_ac_004).

**What it does not do.**

- The agent is unchanged.
- An insert failure the server cannot classify is still answered `500` and resent (ADR-0009 §1): debt #32 narrows to it.
- The outer envelope's `sent_at` keeps SPEC-004 FR-010 step 3's check against the server's clock, which refuses one it cannot read (`422 stale_timestamp`), and its `sequence_number` is stored nowhere. Neither gains a check here.

**Decision.** It breaks a public API contract and sets what the server accepts from an agent, both on Manuel's list (CLAUDE.md *Decision authority*). Manuel approved its shape on 2026-12-08, "Sí, #32/#114 (Recommended)", to a question that proposed "400 para los campos del heartbeat y los surrogates sueltos, el insert partido por partición para más de 100 días; el agente sin cambios". Inside that shape, Claude Code's:

- **SPEC-001's form, not what `Date` reads**, so that the value stored is the one sent, as the Amendment 2026-10-16 chose for an element's `time`. Alternative: any string `Date` reads within the range, which stores a 30 February as 2 March.
- **The process's start bounds `uptime_seconds`, not 2^53 - 1**: below 2^53 an uptime can still put the start beyond the dates the row's update can write. Alternative: keeping the row's process columns for such a start, which stores an uptime no process had.
- **U+0000 written as U+FFFD in the agent's row, not refused**: an agent whose configuration puts one in `agent.hostname` would otherwise lose every event after `max_retries`, where today its events are stored and its row alone is not updated. An element's U+0000 is left as it is, since ClickHouse stores it as sent. Alternative: refusing the POST, as for a lone surrogate, which no honest agent sends.
- **Blocks of 100 days, not the limit lifted for the insert** (`max_partitions_per_insert_block = 0`), which keeps ClickHouse's guard on each block and needs no setting the deployment's ClickHouse user might be refused. Alternative: refusing the POST, which would drop an honest agent's events after `max_retries` (§Operational §3).

**Acceptance criteria.** CI-able, against the real server, Postgres, Redis and ClickHouse, with a signed POST from an enrolled test identity.

- **capture_ac_016 (the heartbeat's fields).** Each of these makes its POST `400 invalid_request`, stores no heartbeat and no element, and leaves the agent's row as it was, `last_seen` included:
  - an inner `sent_at` of `"x"`, `"2026-13-01T00:00:00.000Z"`, `"2026-02-30T00:00:00.000Z"`, `"2026-12-08T24:00:00.000Z"`, `"2026-12-08T10:00:00Z"`, `"2026-12-08T10:00:00.000+02:00"`, `"1899-12-31T23:59:59.999Z"`, `"2300-01-01T00:00:00.000Z"` or `"+010000-01-01T00:00:00.000Z"`;
  - an inner `sequence_number` of 2^53, and one of 1e21;
  - an inner `uptime_seconds` one second beyond its bound, and one of 1e21.
- **capture_ac_017 (the edges pass).** POSTs whose inner `sent_at` is `"1900-01-01T00:00:00.000Z"` or `"2299-12-31T23:59:59.999Z"`, whose inner `sequence_number` is 2^53 - 1, or whose inner `uptime_seconds` is its bound, are answered `200`; each is stored as sent, and the agent's row is updated.
- **capture_ac_018 (text).** A lone surrogate in an element's `process.name`, and one in the agent block's `agent_hostname`, make the POST `400` and store nothing. A U+0000 in `agent_hostname`, in `agent_platform` and in `agent_version` is answered `200`, with the agent's row updated and each U+0000 written as U+FFFD; one in an element's `process.name` is answered `200` and stored as sent.
- **capture_ac_019 (the spread).** A POST of 101 elements, each on a day of its own, and one of 201 elements on 201 days, are answered `200`, and every element is stored.

**Effect.**

- §Operational §7 gains items 1, 2 and 3.
- SPEC-004 FR-009 by scope: "malformed" covers item 1's checks.
- SPEC-025 §Operational §2 by scope: the agent's row takes what the agent block carries with item 2's replacement.
- SPEC-001 (`:97`) and SPEC-003 by scope: the inner envelope's `sent_at`, which they state as RFC 3339 UTC with milliseconds, is narrowed to the one form the agent writes, `YYYY-MM-DDTHH:MM:SS.sssZ` (an offset such as `+00:00` is refused), and checked by the server; the outer's is not (*What it does not do*). The renewal route and its request are outside this amendment.
- SPEC-025 §Operational §6 by scope: the process's start it computes is never before 1900.
- SPEC-005, SPEC-019 and SPEC-020 by scope: their elements' strings gain item 1.4, and their elements are stored on however many days their times fall. The first Amendment 2026-10-19's exception, "unless its POST's times spread over more than 100 days, which still fails the insert", no longer holds once the code lands.
- Existing tests: `services/ingest/test/wire-formats.test.ts` changes. Its reference envelope's inner `sent_at`, `"2026-10-25T00:00:00Z"`, gains its milliseconds, and its table of numbers, which records what zod 3 accepted, expects an inner `sequence_number` or `uptime_seconds` of 2^53 or 2^60 to be refused; the outer `sequence_number` keeps its rows. The other tests' envelopes carry SPEC-001's form (`buildSignedEnvelope` writes `toISOString()`), numbers below 2^53 and well-formed strings.
- Not backward-compatible for a client that sends such a field: its POST is now `400` where it was stored, stored altered or answered `5xx`. The code runs in the capture path (`heartbeat.ts`, `schemas.ts`), so it lands after the elevated gate (CLAUDE.md, *Developer-local SPEC-005 marquee validation* §5).
- Debt #114 closes when the code lands. Debt #32 narrows to an insert failure the server cannot classify.
- Status stays **Accepted**.

## Amendment 2026-12-08 (second): an element ClickHouse refuses, kept apart

This amendment is a document change: until the code that implements it lands, the server behaves as *What surfaced it* says.

**What surfaced it.** Debt #32, as the Amendment 2026-12-08 above left it: a `cges_events` insert failure the server cannot classify is answered `500` (`services/ingest/src/routes/heartbeat.ts:278`), and the agent resends a POST so answered until it is delivered, later events and heartbeats waiting behind it (§Operational §2 and §3; `agent/cg-agent/src/delivery.rs:395-419`). An element whose content ClickHouse refuses thus stops its agent's delivery until the agent restarts, while the ring drops its oldest events (ADR-0009 §3). Session 115 measured against ClickHouse 24.8.14.39, the deployment's image:

- An insert of three rows on three days, one of which breaks a `CHECK` constraint, stores none of them (`469 VIOLATED_CONSTRAINT`); one whose second row's time cannot be read stores none either (`27 CANNOT_PARSE_INPUT_ASSERTION_FAILED`). ClickHouse reads an insert in blocks of up to `max_insert_block_size` rows (1 048 576 by default), more elements than a POST's 4 MiB body holds, and refused the whole block in each case.
- A lone surrogate's escape in a JSON string is `25 CANNOT_PARSE_ESCAPE_SEQUENCE`. A constraint built on `throwIf` refuses its block with `395 FUNCTION_THROW_IF_VALUE_IS_NON_ZERO`.
- An insert over more partitions than `max_partitions_per_insert_block`, and one into a table with more active parts than `parts_to_throw_insert`, both fail with `252 TOO_MANY_PARTS`. Since the Amendment 2026-12-08's item 3 no block spans more than 100 days, so a `252` names the table's parts.
- The error's message quotes the refused row (`Column values: name = 'poison'`); the route logs the error's code and name alone (SPEC-020 §Operational §7, auth_ac_005). `@clickhouse/client` raises a `ClickHouseError` whose `code` is the number, as a string of digits, and whose `type` is the name.

**Amendment.** §Operational §7, the server, for the insert of each block of a POST's elements (the Amendment 2026-12-08, item 3):

1. **ClickHouse's state.** An insert that fails as a lost connection (`isConnectivityError`), or with one of ClickHouse's errors about its own state, `159 TIMEOUT_EXCEEDED`, `202 TOO_MANY_SIMULTANEOUS_QUERIES`, `241 MEMORY_LIMIT_EXCEEDED`, `242 TABLE_IS_READ_ONLY`, `243 NOT_ENOUGH_SPACE` or `252 TOO_MANY_PARTS`, makes the POST `503` with `Retry-After: 5`, as a lost connection does now. Nothing is isolated, and the agent resends.
2. **The elements isolated.** An insert that fails otherwise is made again as two halves, the block's first ⌈n/2⌉ rows and then the rest, and a half that fails is split the same way, down to one row. A half that is stored stays stored. The isolation ends with the POST answered `500`, as now, when both halves of a split fail with errors that item 3's list does not name, or when the POST has made 128 inserts into `cges_events`; an insert that fails as item 1 says ends it with item 1's answer.
3. **An element kept apart.** A row whose insert alone failed is kept apart when its error is one of ClickHouse's errors about the data it was given, `6 CANNOT_PARSE_TEXT`, `25 CANNOT_PARSE_ESCAPE_SEQUENCE`, `26 CANNOT_PARSE_QUOTED_STRING`, `27 CANNOT_PARSE_INPUT_ASSERTION_FAILED`, `38 CANNOT_PARSE_DATE`, `41 CANNOT_PARSE_DATETIME`, `53 TYPE_MISMATCH`, `70 CANNOT_CONVERT_TYPE`, `72 CANNOT_PARSE_NUMBER`, `117 INCORRECT_DATA`, `131 TOO_LARGE_STRING_SIZE`, `321 VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE`, `376 CANNOT_PARSE_UUID` or `469 VIOLATED_CONSTRAINT`, or, with any other error, when an insert of the same POST has stored rows by the time the isolation ends. When a row whose insert alone failed is neither, the POST is answered `500` once the isolation has ended.
4. **The quarantine.** Once every block's isolation has ended, the elements kept apart are written in one insert into `cges_quarantine`, a ClickHouse table of the database `cyberguard`, one row each:
   - `org_id String` and `agent_id UUID`, as the POST's rows of `cges_events` carry them; `sequence_number UInt64`, the POST's inner one;
   - `event_id UUID` and `class_uid UInt32`, the element's, which FR-009's checks have passed;
   - `error_code String` and `error_type String`, the number and the name of the error its insert alone failed with;
   - `element String`, the element's JSON text in base64, so that what made ClickHouse refuse it cannot make this insert fail;
   - `arrived_at DateTime64(3, 'UTC') DEFAULT now64(3)`.

   It is a `MergeTree`, `PARTITION BY (org_id, toYYYYMMDD(arrived_at))` and `ORDER BY (org_id, arrived_at, event_id)` (ADR-0003 Rule 2, with the arrival for the time). Ingest's migration step creates it and gives it `cges_events`' time-to-live, per class from `arrived_at` (SPEC-023 §Operational §9). `cg_ingest` inserts and reads it by its grant on the database, and `cg_api`, which reads `cges_events` alone, has none on it; the backup holds it (`BACKUP DATABASE cyberguard`). An insert into it that fails ends the POST as a failed `cges_events` insert would: item 1's answer, or `500`. No element is kept apart from a POST that ends with `5xx`.
5. **The answer and the lines.** A POST each of whose elements is stored or kept apart goes on as a stored one: the agent's row is updated, and the answer is `200`. Each element kept apart writes one `error` line naming the agent, the org, the inner `sequence_number`, the element's `event_id` and `class_uid`, and the error's code and name, and nothing else of the element (SPEC-020 §Operational §7).

**What it does not do.**

- The agent is unchanged: it takes the `200` as a delivery.
- An element kept apart is not in `cges_events`: detection does not evaluate it, and the api's drill, export and report do not read it (SPEC-010, SPEC-012, SPEC-013). Its line and its row are the evidence. An element made so that ClickHouse refuses it thus hides itself from detection, where before this amendment it stopped its agent's delivery. No route or page reads the quarantine; the administrator reads it with `clickhouse-client` (`base64Decode(element)`), and nothing puts an element back into `cges_events`.
- A POST is still answered `500` and resent, its agent's delivery stopped behind it, when one of its elements fails alone with an error outside item 3's list and no other insert of the POST stored rows (an element alone in its POST included), when both halves of a split fail with errors outside that list, or when it has made 128 inserts into `cges_events` before its isolation ends. Debt #32 narrows to these.
- The quarantine is not deduplicated: a resend after a lost answer keeps its elements apart again.

**Decision.** Manuel chose the shape on 2026-12-08, "Ingest isolates the row (Recommended)", to a question whose option read: "On an unclassified failure, ingest retries the POST's rows in halves down to single rows: it stores what goes in, keeps each row that fails on its own in a quarantine table (the raw element, agent, org, error code, under the same retention), and answers 2xx. If no row goes in, it is the server's failure: 500 as today, and the agent resends. ADR-0009 and the agent are unchanged; a SPEC-017 amendment, a migration and ingest code, with the elevated gate (heartbeat.ts)." Two points of this text go beyond that option; put to him before the landing, he approved both on 2026-12-08, "Yes, both points (Recommended)":

- **A row refused for its data is kept apart even when no row of its POST goes in** (item 3), where the option answered such a POST `500`: an element alone in its POST, which an endpoint with few events sends, would otherwise stop its agent's delivery as before. ClickHouse's own name for the error is the evidence that the element, not the server, is refused.
- **ClickHouse's errors about its own state are not isolated** (item 1): under an overload, such as the parts debt #188 describes, isolating would multiply a POST's inserts and keep honest elements apart. They are answered `503`, as a lost connection is, where they were `500`.

Inside the shape, Claude Code's:

- **A row whose error is not ClickHouse's about its data is kept apart only when another row of its POST was stored.** Alternative: any row whose insert alone failed, which, under a failure of ClickHouse's that neither list names, would keep apart every element of a POST small enough for the bound.
- **The isolation ends when both halves of a split fail with errors outside item 3's list.** Under such a failure of the server's, a POST of 1024 elements then costs three inserts, not 128. Alternative: halving until the bound, which also isolates two such elements that fall in different halves, at that cost on every resend.
- **128 inserts.** A block of 1024 rows with one refused element takes 21, with two about 40, with three about 55. Alternative: no bound, up to 2n - 1 inserts and n parts for one POST.
- **The element in base64.** Alternative: its JSON text as a `String`, which ClickHouse's JSON reader parses again (a lone surrogate's escape failed so).
- **The table in ClickHouse, beside `cges_events` and under its retention.** Alternative: Postgres, outside ADR-0003's store of telemetry and SPEC-023's retention per class.
- **The elements written once the isolation has ended**, so that a POST answered `5xx` keeps nothing apart and its resend does not duplicate the quarantine. Alternative: each one as it is found.

**Acceptance criteria.** CI-able, against the real server, Postgres, Redis and ClickHouse, with a signed POST from an enrolled test identity. A test makes ClickHouse refuse the elements it chooses with a constraint it adds to `cges_events`: a `CHECK` on a value of the element (`469`, in item 3's list), or one built on `throwIf` (`395`, in neither list); and with `parts_to_throw_insert` (`252`). Each POST's elements fall on one day, so that it is one block, and the test counts the server's inserts into `cges_events`.

- **capture_ac_020 (kept apart).** A POST of 10 elements, two of which a `CHECK` refuses, is answered `200`; the other 8 are in `cges_events`, and the two in `cges_quarantine`, each with its org, agent, inner `sequence_number`, `event_id` and `class_uid`, `error_code` `"469"`, `error_type` `"VIOLATED_CONSTRAINT"`, and an `element` that decodes to the element sent; the agent's row is updated; the server's log has one `error` line for each, naming its `event_id`, and no text of its content. A POST of one element the `CHECK` refuses is answered `200`, and the element is kept apart the same way.
- **capture_ac_021 (an error outside the lists).** With a `throwIf` constraint refusing one named element: a POST of 10 elements holding it is answered `200`, with the 9 others stored and the one kept apart, `error_code` `"395"`; a POST of that element alone is answered `500`, and nothing is stored or kept apart. With one refusing two named elements, a POST of 10 elements holding one of them among its first 5 and the other among its last 5 is answered `500` after three inserts, and nothing is stored or kept apart. With one refusing every element, a POST of 1024 elements is answered `500` after three inserts, and nothing is stored or kept apart.
- **capture_ac_022 (ClickHouse's state).** With `parts_to_throw_insert` making the insert fail with `252`, a POST of 10 elements is answered `503` with `Retry-After: 5` after one insert, and nothing is stored or kept apart.
- **capture_ac_023 (the bound).** A POST of 100 elements, each of which the `CHECK` refuses, is answered `500` after 128 inserts, and nothing is kept apart.
- **capture_ac_024 (the retention).** After the migration step, `cges_quarantine`'s time-to-live is `cges_events`' for the same periods.

**Effect.**

- §Operational §7 gains items 1 to 5.
- SPEC-023 §Operational §9 by scope: the retention per class covers `cges_quarantine`. Its §Operational §4's grants are unchanged.
- SPEC-005, SPEC-019 and SPEC-020 by scope: an element ClickHouse refuses is kept apart, as items 3 and 4 say, and its POST answered `200`.
- `docs/operations/data-protection.md` and `docs/operations/backup-and-restore.md`, which name ClickHouse's tables, name `cges_quarantine` with the code, in its pull request. The data-protection document also says that the isolation's failed inserts each leave their error's message, which quotes a refused row, in ClickHouse's query log for its seven days (SPEC-023 §Operational §4), up to one per split on that row's path.
- The code runs in the capture path (`heartbeat.ts`), so it lands after the elevated gate (CLAUDE.md, *Developer-local SPEC-005 marquee validation* §5).
- Backward-compatible for the agent, which reads any `2xx` as delivered and any `5xx` as transient: a POST it resent without bound is answered `200`, and a state error `503` where it was `500`.
- Debt #32 narrows, when the code lands, to the POSTs *What it does not do* names.
- Status stays **Accepted**.

## Amendment 2026-12-24: the final request's outcome, and the rejected events counted apart

**Status.** Claude Code's, inside the accepted ADRs.

**What surfaced it.** The hardware lab of 2026-12-20:

- **The final request leaves no trace of its own.** A stop whose final POST fails logs at most the count of the events lost. In one shutdown of Windows with the server unreachable, the log has no line after the one that closes the ETW session: it does not show whether the request started. In another, the request failed in about 27 ms, and the log does not say why.
- **One total for two causes.** "captured events dropped" counts the events the ring dropped for want of room and those of the batches the server rejected (§Operational §3) as one number, so a load test cannot read the first alone.

**The amendment.**

1. **§Operational §4.** Before it sends the final POST, the agent logs one `info` line, `final request`, with `sequence_number`, `events_count` (the events it carries), `events_left` (those still in the ring) and `timeout_ms` (the time the attempt has). When the POST is not delivered, one `warn` line, `final request not delivered`, follows, with `sequence_number`, `elapsed_ms` and the cause: `error` for a failure of the connection, a timeout, a TLS or signing failure, or an answer taken as a transient failure (a 5xx, by §Operational §3, and the `403` that SPEC-025's Amendment 2026-12-09, point 1, takes back to the older pair), whose text then names the status; `response_status`, and `reason` when the server's answer names one, for any other answer outside 2xx. A delivered one keeps its `signed heartbeat sent` line. The line that counts the lost events, its text, its level and its order (after these, before `agent stopping`) do not change.
2. **§Operational §6, ring overflow** (and the line's fields in SPEC-005 §Observability). The line gains `events_rejected_total`: the part of `events_dropped_total` that comes from batches dropped after repeated rejections (§Operational §3). `events_dropped_total` stays the sum of both causes, so a reader of the line today reads the same number.

**Acceptance criteria.** CI-able: capture_ac_025 against a mock server over mTLS, capture_ac_026 on the ring and its warning, whose clock the test sets.

- **capture_ac_025.** A stop whose final POST gets no answer within its timeout logs `final request` with the events of the batch and of the ring, then `final request not delivered` with an `error` and an `elapsed_ms` of at least that timeout, then the count of the lost events. One answered `401` with a reason logs the status and the reason. One delivered logs `final request` and no `final request not delivered`.
- **capture_ac_026.** After a batch is dropped for its rejections and the ring then drops events for want of room, the overflow line's `events_rejected_total` is the batch's count and its `events_dropped_total` the sum of both.

**Effect.** Two log lines and a field, the field also of SPEC-005 §Observability's line. No wire format, exit code, setting or data about people changes; the lines hold counts, times, the server's status and the error's text, as the retry's lines do. The code is on the elevated gate's paths (`agent/cg-agent/src/delivery.rs`, `agent/cg-agent/src/etw/`), so it lands with a green elevated run. This amendment is a document change: until the code that implements it lands, the agent logs as before.

Status stays **Accepted**.

## Amendment 2026-12-24 (second): a Terminate whose name ETW cut carries the whole one

**Status.** Claude Code's, by scope, under ADR-0011's Amendment 2026-12-24, which Manuel accepted that day.

**What surfaced it.** The hardware lab of 2026-12-20: what the Amendment 2026-10-09 calls "ETW's base name" is that name cut to 14 characters. 6,384 of the 49,190 Terminates stored with a stored Launch's `process.uid` (13 %) carry a cut name.

**The amendment.** In §Data contracts, `process.image_file_name`, a Terminate carries ETW's name unchanged, as the Amendment 2026-10-09 says, except when all of these hold:

- the agent's cache holds the Launch of its PID (SPEC-005 §Operational §2 and its second Amendment 2026-12-24);
- ETW's name, as the agent decodes it, has 14 characters (Unicode scalar values);
- ETW's name is, compared exactly, the beginning of the base name of that Launch's image.

It then carries that base name, whole, and never the Launch's path. `process.name` is the same value. The dispatch callback decides it when it consults and purges the entry (§Operational §6), with no lock and no I/O beyond those that section states: a copy of the base name at a Launch and a comparison at a Terminate are all it adds to the callback, and NFR-005-001 stands as it is.

**Acceptance criteria.**

- **capture_ac_027.** Through the dispatch logic and the row's emission, without ETW: a Terminate whose name is the first 14 characters of its Launch's base name carries that base name in `process.image_file_name` and in `process.name`, also when another Launch takes the PID before the batch is formed; where a Launch replaced an earlier one of its PID, the base name is the later one's. ETW's name stays when it begins the Launch's name with fewer or more than 14 characters, when it has 14 characters and does not begin it, a difference of case and a name found further inside it included, and when the cache holds no Launch of its PID. With real ETW, in the elevated gate and in `rust-ci`'s Windows job: a process whose file name is longer than 14 characters has the same `process.name` on its Launch and on its Terminate, and its Terminate's `process.image_file_name` is that name.

**Effect.** No field, encoding or server code changes, and rows already stored keep their names. The code is on the elevated gate's paths (`agent/cg-agent/src/etw/`), so it lands with a green elevated run; until it lands, a Terminate carries ETW's name. Debt #29, to which the Amendment 2026-10-09 left the Launch's path, closes with the code: the name is carried, and the path is decided against.

Status stays **Accepted**.

## References

- [SPEC-005](SPEC-005-agent-process-telemetry-windows-etw.md) — the capture specification this SPEC realises and amends by scope.
- [SPEC-003](SPEC-003-mtls-signed-envelope.md) — the signed envelope; its Amendment 2026-05-23 part (a) is amended here by scope.
- [SPEC-001](SPEC-001-agent-heartbeat.md) — scheduling, retry and backoff; its Amendment 2026-05-23 on `sequence_number`.
- [SPEC-004](SPEC-004-server-ingest-minimal.md) — the ingest service and its heartbeat route.
- [SPEC-016](SPEC-016-detection-rule-set-v1.md) — the rules that read `image_file_name` in both forms.
- [ADR-0004](../adr/0004-agent-server-protocol.md), [ADR-0011](../adr/0011-cges-process-activity-v0-1.md) — amended in place on 2026-10-04.
- [ADR-0008](../adr/0008-etw-crate-selection.md), [ADR-0009](../adr/0009-event-delivery-and-buffer.md), [ADR-0010](../adr/0010-agent-privilege-model-mvp.md) — the ETW crate, delivery and buffer, and the privilege model.
- [roadmap](../product/roadmap.md) — §G (this SPEC), §H, §B2, §F.
- `agent/cg-agent/src/lib.rs`, `agent/cg-agent/src/etw/`, `agent/cg-agent/src/cges/emit.rs`, `services/ingest/src/routes/heartbeat.ts`, `services/ingest/src/schemas.ts` — the code this SPEC governs.
