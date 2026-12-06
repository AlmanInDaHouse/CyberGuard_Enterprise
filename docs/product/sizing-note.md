# Sizing note: the detection cycle's clients, the drain ceiling and the ETW buffering mode

Session 110 wrote this note for roadmap step 6 (`docs/product/roadmap.md`). For the debts
numbered 25, 35 and 61 in `docs/debts.md` it states what is measured, under which load, and
which threshold decides each change. It changes no code: each change follows its measurement,
under a contract of its own.

## The budget the thresholds come from

- **The product's promise.** The Blueprint's MVP statement: "the SOC sees the alert in the
  Alerts view within 30 seconds" (`docs/product/blueprint.md:740`).
- **What the pipeline already spends of it.** NFR-018-003, as SPEC-018's amendment restates
  it (`docs/specs/SPEC-018-detection-read-model-arrival-cursor.md:207`): the agent's 5000 ms
  batch, the driver's 5000 ms interval and the 5000 ms settle margin put an event's evaluation
  within about 15 s of its capture, plus processing.
- **So.** Processing, queueing included, has about 15 s. The thresholds below are stated
  against the time from an event's arrival in `cges_events` (`arrived_at`) to its alert's
  `created_at` in Postgres, the **arrival-to-alert lag**. Capture to arrival is the agent's
  batch, at most 5 s and a POST, so the lag's bound is 25 s.

## The load

- **The unit.** Rows per second into `cges_events` for one org, all classes; for the agent,
  events per second on one host, by provider. The detection cycle reads process rows alone
  (class 1007; `services/ingest/src/detect/read-model.ts:131`, `:216`, `:247`), so its cost
  and the drain follow the process rate, and the other classes load the store alone.
- **The target.** T, the per-org rate of the size the release states: N endpoints times the
  per-endpoint rate r; and Tp, its process rows, N times r's class 1007 part. N is 500
  (*The size the release states*). r is measured, not assumed: the mean and the highest
  1-second rate of each class on representative hosts.
- **A first reading.** On the development host, over Session 110's measurement of debt #42
  (3.9 minutes, elevated), the agent captured 1.07 process events a second (class 1007,
  Launch and Terminate) and 0.10 connection events a second (class 4001), not counting the
  events its own POSTs caused, and no logon. The highest 1-second rate was not read. It is
  the shape of r on one developer's host, not r.
- **The ladder.** Each measurement runs at T/2, T, 2T and 4T, so that a result reads as a
  margin and not as a single pass or fail.
- **The hosts.** The shape of each result is measured on the development host. The numbers
  the release states are measured again where the product runs: the server on a Linux x86-64
  host at SPEC-023's baseline, the agent on the isolated Windows machines of roadmap step 7.

## #25: the detection cycle opens its clients per call

### As it stands

- `getCursor` and `advanceCursor` each open a `pg.Pool` and end it
  (`services/ingest/src/detect/read-model.ts:282`, `:298`).
- `readNewEvents` opens a ClickHouse client per batch and closes it
  (`services/ingest/src/detect/read-model.ts:122`, `:167`).
- `upsertAlert` and `upsertIncident` each open a `pg.Pool` per call
  (`services/ingest/src/detect/alerts.ts:50`, `services/ingest/src/detect/incidents.ts:109`).
- A cycle (`services/ingest/src/detect/index.ts:54`, `:55`, `:112`) therefore opens two
  Postgres connections and one ClickHouse client, and each match one or two more Postgres
  connections: one when the alert collapses on its `dedup_key`, two when it is new.
- ADR-0012's Amendment 2026-06-07 says the driver shares the service's clients
  (`docs/adr/0012-normalize-before-correlate-pipeline.md:281`). Of its Postgres and
  ClickHouse work, only the listing of the orgs takes the service's pool
  (`services/ingest/src/detect/driver.ts:183`). The code contradicts the ADR's statement: the
  measurement orders the change, it does not decide whether the change is due.

### What is measured

- Each cycle's wall time, from the driver's own call of `runDetectionCycle`.
- The connections a cycle opens: Postgres's `pg_stat_database.sessions` before and after a
  run, and the distinct client ports of the run's queries in ClickHouse's `system.query_log`.
- The cost of one connection: a `pg.Pool` opened, queried with `SELECT 1` and ended, against
  the same query on the service's pool; the same for a ClickHouse client.
- The share of a cycle's time that its connections take: connections per cycle times the cost
  of one, over the cycle's time.

### The load

- One org, the driver at its default interval, rows inserted into `cges_events` at the
  ladder's rates for 15 minutes per step, in the class mix r measures.
- A fraction f of the Launch rows fires a rule with a `dedup_key` of its own, so that each is
  a new alert and a new incident: f = 0, 0.1 % and 1 %.

### The threshold

- **Before the release** when, at T and f = 1 %, #35's lag threshold fails and the
  connections take 20 % or more of a cycle's time, or a cycle's p95 time exceeds 2.5 s, half
  the driver's interval.
- **Otherwise** with the next change under `services/ingest/src/detect/`, which runs the
  elevated gate and carries debt #21 too.

### The change it decides

The four helpers and `readNewEvents` take the service's Postgres pool and ClickHouse client,
as the ADR's amendment states. Its contract: the debt's entry, or a SPEC-018 amendment if a
statement of SPEC-018 must change.

## #35: the driver's drain ceiling

### As it stands

- Per tick and per org, the driver runs cycles while each returns a full batch of 1000 rows,
  at most ten (`services/ingest/src/detect/driver.ts:17`, `:87` to `:103`;
  `services/ingest/src/detect/index.ts:19`). The next tick starts 5000 ms after the pass
  ends (`services/ingest/src/config.ts:266`).
- One org drains at most 10 000 process rows per pass. With c the time of a cycle of 1000
  rows, it drains at most 10 000 / (10c + 5) rows per second: about 1430 at c = 0.2 s, 670
  at c = 1 s. Above that rate of process rows, Tp's measure, the backlog and the lag grow
  without bound.

### What is measured

- The arrival-to-alert lag of canary rows: one Launch pair that fires a rule, inserted every
  10 s, each with a `dedup_key` of its own.
- c, from #25's measurement.
- Whether the driver logs `detect_driver_drain_cap_reached` on each pass.

### The load

The ladder, for 15 minutes per step, with f = 0.1 % besides the canaries.

### The threshold

- **The change is due** when, at T, the lag's p95 exceeds 25 s, or the lag's median over the
  last 5 minutes exceeds its median over the first 5 minutes by more than 5 s.
- **And the ceiling is the cause** when the driver logs `detect_driver_drain_cap_reached` on
  most passes. Without that line, the cycle itself is too slow, and #25 and the cycle's cost
  come first.

### The change it decides

A SPEC-018 amendment of the drain: the pass goes on while full batches return, bounded by a
time per org per pass instead of a count, and the interval waits only after a pass that
drained every org.

## #61: the ETW session's buffering mode

### As it stands

- The agent opens one real-time session, `CGAgent-KernelProcess`, with two providers,
  Kernel-Process and Kernel-Network (`agent/cg-agent/src/etw/session.rs:219` to `:222`).
- It sets none of the session's properties, so they are ferrisetw 1.2's defaults (ferrisetw
  1.2.0, `src/trace.rs:77` to `:85`): 32 KB buffers, the system's count of them, a flush
  every second, and `EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING`.
- That mode keeps the events of all processors in one order, which SPEC-019's attribution of
  a connection to its process's Launch relies on. Debt #61's entry
  (`docs/handoff-session-37.md:502`) records that Microsoft's *Logging Mode Constants*
  advises against it at high event rates.
- The agent polls the session's lost-events counter every 60 s and logs an increase at `warn`,
  "ETW reported lost events" (`agent/cg-agent/src/etw/hygiene.rs:13`, `:45` to `:50`). The
  ring holds 65 536 events and counts what it drops as `events_dropped_total`
  (`agent/cg-agent/src/lib.rs:537`, SPEC-005 NFR-005-002 and NFR-005-003).

### What is measured

- The session's lost events: the agent's line, and `logman query CGAgent-KernelProcess -ets`
  before and after each step.
- The ring's drops: `events_dropped_total`.
- What arrives: the generator's events in `cges_events`, against the count the generator
  made.

### The load

On a Windows host with four or more logical processors, the agent elevated, against a server:

- short-lived processes, two events each, at 25, 50, 100 and 200 per second;
- loopback TCP connections, two events each, at 250, 500, 1000, 2000 and 4000 per second;
- both together.

Each step runs 60 s, in rising order, over the host's own background.

### The threshold

- **A change is due** when the session loses events at any step whose event rate, two events
  for each process or connection, is at most twice P, the highest 1-second event rate
  measured on representative hosts.
- **The ring, not the session,** is the limit when the ring drops at a step where the session
  loses nothing. Delivery is then too slow: one POST in flight, at most 1024 events each, and
  today a TCP and TLS handshake per POST (#42).

### The change it decides

- **First,** more and larger buffers, in the same mode, measured again on the same ladder.
- **Only if those still lose,** per-processor buffering. It can reorder events across
  processors, so SPEC-019's attribution of a connection to its Launch is measured again under
  it: Session 37 closed debt #43, on that order, because the current mode keeps it
  (`docs/handoff-session-37.md:544`).
- **Either way,** a SPEC-017 amendment states the session's properties.

## Where each measurement runs

- **#25 and #35** run unelevated: a harness drives `startIngest`'s driver over the
  testcontainers backends, and Claude Code runs it. The release's numbers come from the
  same harness on the Linux baseline.
- **#61** needs real ETW: Manuel runs it elevated, from a script Claude Code writes, on the
  development host for the shape, then on step 7's isolated machine.
- **The results** go in the handoff of the session that runs them. Each debt then closes, or
  takes the change its threshold decided.

## The size the release states

**N is 500 endpoints per org,** the number one server is sized for, which sets T and Tp: a
product-scope decision, Manuel's on 2026-12-06 ("Te doy el ok y sigo tus recomendaciones", to
the recommendation of 500 against 250 or 1000). At the development host's first reading of r,
T would be about 585 rows a second and Tp about 535; the measurements of #25 and #35 run the
ladder on r measured on representative hosts, not on that reading.
