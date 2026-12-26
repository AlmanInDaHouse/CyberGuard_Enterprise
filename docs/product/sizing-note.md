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
  events per second on one host, by provider. The detection cycle reads the rows of classes
  1007, 4001 and 3002 with one cursor (SPEC-030 §Data contracts §1;
  `services/ingest/src/detect/read-model.ts:161`), and its parent queries process rows alone
  (`:331`, `:347`), so its cost and the drain follow the rate of the three classes, T rather
  than Tp (SPEC-030 §Operational §4), and the other classes load the store alone. The
  measurements below that read Tp were made when it read process rows alone.
- **The correlation rules' reads (SPEC-034 §Operational §3).** Since SPEC-034 the Launches query
  also resolves the batch's connections with a uid, so a batch of connections and no process
  child reads the look-back day, where it read nothing; and each correlation rule with an end in
  the batch reads its windows, the org's rows over the ends' 1 to 30 minutes, every class, before
  its filter: at T about 40 000 rows for N6, 180 000 for L1, 360 000 for L3 and 1.1 M for L2.
  Its measurement, corr_ac_012, is `bench/detect-sizing.ts` with the canaries of an L1 burst and
  an N6 sweep, against the same run without the eight wave-2 rules (`bench/README.md`).
- **The target.** T, the per-org rate of the size the release states: N endpoints times the
  per-endpoint rate r; and Tp, its process rows, N times r's class 1007 part. N is 500
  (*The size the release states*). r is measured, not assumed: the mean and the highest
  1-second rate of each class on representative hosts.
- **Two readings on the development host.** Neither counts the events the measurement's own
  connections caused.
  - Session 110, over its measurement of debt #42 (3.9 minutes, elevated): 1.07 process events
    a second (class 1007, Launch and Terminate) and 0.10 connection events a second (class
    4001), and no logon. The highest 1-second rate was not read.
  - Session 111, 30 minutes elevated, the agent alone on the host: 207 events in 1779 s, 0.116
    a second; 110 of them process events (53 Launch, 57 Terminate), 97 connection events, and
    no logon. The highest count in any 1 s was 10 events, and of process events alone 9; 99 %
    of the seconds held at most 3, and 1680 held none. Its Launches were the host's background
    tasks: no one worked on it.

  They differ tenfold, as the host's use did. They are the shape of r on one developer's host,
  not r.
- **The ladder.** Each measurement runs at T/2, T, 2T and 4T, so that a result reads as a
  margin and not as a single pass or fail.
- **The ladder on the development host.** Its T rests on Session 110's reading, the higher:
  about 585 rows a second and Tp about 535, Launch and Terminate taken as equal halves, as
  Session 111's were. The size must hold on a worked host, and that ladder's process rows,
  from about 270 to 1070 a second at T/2 to 2T, reach into the drain ceiling #35 computes
  (670 to 1430 a second), where a margin can be read. It stops at 2T (*Where each
  measurement runs*). At Session 111's reading T is about 58 rows a second, a tenth of it.
- **The hosts.** The shape of each result is measured on the development host. The numbers
  the release states are measured again where the product runs: the server on a Linux x86-64
  host at SPEC-023's baseline, the agent on the isolated Windows machines of roadmap step 7.

## #25: the detection cycle opens its clients per call

### As it stands

At `c11bf2d`, before Session 112's change (`4533ebe`, *The outcome* below):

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
- The read-model's queries in ClickHouse's `system.query_log`: the time, rows and bytes of the
  forward read and of the two parent-resolution queries, so that a cycle's time is attributed.

### The load

- One org of N endpoints, the driver at its default interval, 15 minutes per step, in the
  class mix r measures. The ladder scales r with N fixed: each endpoint sends more, not more
  endpoints send.
- The rows arrive as the heartbeat route inserts them
  (`services/ingest/src/routes/heartbeat.ts`): each endpoint POSTs every 5 s, the agent's batch
  latency, with its events of the 5 s before. Each POST is one row into `heartbeats` and, when
  it carries events, one insert into `cges_events`. An endpoint with nothing to send POSTs at
  its 30 s heartbeat interval alone.
- Before each step the store holds a day of history at the step's rate, and the org's cursor
  is after it, where a driver that kept up would have left it. The parent resolution reads a
  day back (`PARENT_LOOKBACK_SECONDS`, `services/ingest/src/detect/types.ts:11`), and its filter
  on the batch's pairs is on columns that no part of `cges_events`' order holds
  (`services/ingest/src/detect/read-model.ts:215`), so a cycle's cost depends on what the store
  holds over that day, not on the step's rate alone.
- A fraction f of the Launch rows fires a rule with a `dedup_key` of its own, so that each is
  a new alert: an Office parent and its script-host child, the child's process name its own.
  The rule reads the image and the `dedup_key` carries the process name
  (`services/ingest/src/detect/engine.ts:307`, `services/ingest/src/detect/alerts.ts:30`).
  The alert's incident may be new or one it joins; the cycle opens the same connections
  either way, and notification and SOAR are idle.
- f = 0 and 1 % at T, the threshold's point; f = 0.1 % on the whole ladder, in #35's runs.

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

### The outcome

Session 112 measured it on the development host, at T with f = 0, 0.1 and 1 %; its handoff
records the runs.

- At T and f = 1 %, the threshold's point, #35's lag threshold failed, but the connections took
  6 % of a cycle (11.7 Postgres sessions a cycle) and a cycle's p95 was 1.77 s: the change was
  not due before the release.
- It came with the next change under `services/ingest/src/detect/`, #35's (`4533ebe`): the
  production driver hands each cycle the service's Postgres pool and ClickHouse client
  (`services/ingest/src/detect/stores.ts`). Debt #25 closes with it.

## #35: the driver's drain ceiling

### As it stands

At `c11bf2d`, before Session 112's change (`4533ebe`, *The outcome* below):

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

\#25's load at f = 0.1 %, on the whole ladder, with the canaries besides.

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

### The outcome

Session 112 measured it on the development host; its handoff records the runs.

- At f = 0.1 %, #35's load, the lag's p95 was 11.2 s at T/2 and 12.4 s at T, it drifted by 0
  and 1.1 s, and the cap was logged on 0 of 142 and 15 of 55 passes: below the threshold, with
  the drain at T at 94 % of its ceiling.
- At T and f = 1 %, the lag's p95 was 32.9 s, its median rose from 9.5 to 26.5 s, and the cap
  was logged on 34 of 52 passes: past the threshold, with the ceiling as the cause.
- The change is SPEC-018's Amendment 2026-12-07 (`df56525`; code `4533ebe`): after a pass in
  which an org reached the cap, the next pass starts at once. It keeps the count of ten
  cycles, not the time per org this section names: with one org it drains as much, and it keeps
  ADR-0012's iteration cap (the amendment's *Decision record*). Debt #35 closes with it.
- 2T was not measured on the development host: the guard stopped its set-up on the disk.
- What remains of a cycle's cost is the parent queries: each reads the org's whole look-back
  day, 50.5 M rows at T, so c grows with the store's day (debt #187).

## #61: the ETW session's buffering mode

### As it stands

- The agent opens two real-time sessions. `CGAgent-KernelTrace`, since SPEC-021, has the kernel's
  process events and the same defaults. `CGAgent-KernelProcess` has two providers,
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
  (`agent/cg-agent/src/lib.rs:625`, SPEC-005 NFR-005-002 and NFR-005-003).

### What is measured

- Each session's lost events: the agent's line, and `logman query <name> -ets`, of
  `CGAgent-KernelProcess` and of `CGAgent-KernelTrace`, before and after each step.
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
- **On the development host** P was 10 events a second (Session 111, *The load*), so the
  ladder's first step, 50, is already above twice it: the run there finds where the losses
  begin, and a P read on a worked host matters only if they begin within its reach.
- **The ring, not the session,** is the limit when the ring drops at a step where the session
  loses nothing. Delivery is then too slow: one POST in flight, at most 1024 events each, over
  the connection the agent keeps since #42's close (SPEC-003 Amendment 2026-12-06).

### The change it decides

- **First,** more and larger buffers, in the same mode, measured again on the same ladder.
- **Only if those still lose,** per-processor buffering. It can reorder events across
  processors, so SPEC-019's attribution of a connection to its Launch is measured again under
  it: Session 37 closed debt #43, on that order, because the current mode keeps it
  (`docs/handoff-session-37.md:544`).
- **Either way,** a SPEC-017 amendment states the session's properties.

## Where each measurement runs

- **#25 and #35** run unelevated, and Claude Code runs them. The harness,
  `services/ingest/bench/detect-sizing.ts`, runs the production driver over the
  testcontainers backends, wired as `startProdDetectionDriver` wires it, with each cycle
  timed; `services/ingest/bench/detect-load.ts`, in a process of its own, inserts the load.
  On the development host it has three limits:
  - the listeners do not run, so the work of the POSTs (TLS, signatures, checks), which
    shares the driver's event loop in production, is not in the load: on that account the lag
    measured is a lower bound;
  - the history is the look-back's day, not the year the retention keeps (`RETENTION_DEFAULTS`,
    `services/ingest/src/db/clickhouse-bootstrap.ts:16`): the forward read's skip index over a
    year of parts is not measured here;
  - a step needs the disk for its day: about N times r times 86 400 rows, about 62 bytes a
    row in ClickHouse (Session 111), merges besides. A day at 4T is about 12.6 GB, more than
    the development host's disk spares, so its ladder stops at 2T.

  On Docker Desktop a step at T also takes the VM to its memory ceiling within two minutes, and
  the parts ClickHouse keeps after each merge grow the VM's disk file by several GB: in Session
  112 the development host held T, and 2T's set-up stopped on the disk (`bench/README.md`).

  The release's numbers come from the same harness on the Linux baseline, with the history's
  depth measured too.
- **#61** needs real ETW: Manuel runs it elevated, from a script Claude Code writes, on the
  development host for the shape, then on step 7's isolated machine.
- **The results** go in the handoff of the session that runs them. Each debt then closes, or
  takes the change its threshold decided.

## The size the release states

**N is 500 endpoints per org,** the number one server is sized for, which sets T and Tp: a
product-scope decision, Manuel's on 2026-12-06 ("Te doy el ok y sigo tus recomendaciones", to
the recommendation of 500 against 250 or 1000). On the development host the ladder of debts
25 and 35 rests on Session 110's reading of r, T about 585 rows a second and Tp about 535
(*The load*); the release's numbers rest on r measured on representative hosts.
