# Benchmarks

Measurements that the suite does not run. Each one states what it measures in the document
that asks for it; this directory holds the instruments.

## `detect-sizing.ts`: the detection cycle and its drain under load

The harness of the sizing note's measurements of debts #25 and #35
([docs/product/sizing-note.md](../../../docs/product/sizing-note.md)). It runs the
production detection driver, wired as `startProdDetectionDriver` wires it, over the
testcontainers backends of the suite, while `detect-load.ts`, in a process of its own,
inserts the POSTs of N agents into ClickHouse as the heartbeat route inserts them.

From `services/ingest`, with Docker up and the dependencies installed:

```sh
node --import tsx bench/detect-sizing.ts --launch <r> --terminate <r> --network <r> \
  --logon <r> --steps 0.5,1,2 --f 0.001 --out <results.jsonl>
```

- `--launch`, `--terminate`, `--network` and `--logon` are r, each class's mean events a
  second on one endpoint, as the note's *The load* measures it. They have no default.
- `--n` (500), `--steps` (multiples of T: `0.5,1,2,4`), `--f` (the fraction of Launch rows
  that fire a rule, `0.001`), `--step-minutes` (15), `--history-hours` (24),
  `--canary-every-s` (10; 0 for none), `--drain-wait-s` (180), `--insert` (`post`, one
  insert per simulated POST, or `second`), `--connection-bench` (200), `--seed` (111).
- Each step empties the stores, so a run needs the disk for one step's history: about
  N times r times 86 400 rows, about 62 bytes a row on disk in ClickHouse (Session 111),
  merges besides. On Docker Desktop the VM's disk file grows by a step's footprint and does
  not shrink when the step's containers go: the development host runs `--steps 0.5,1,2`.
- #25's point at f = 0 takes `--canary-every-s 0`: the canaries are alerts too. A canary's
  `dedup_key` is its own while N is at least the step's seconds over the canary interval (90
  at the defaults), since the canaries go round the agents.
- The history is shaped as the agent writes it: each endpoint's long-lived parents launch once,
  each Launch names one of them, and each Terminate carries its Launch's `process_uid`.
- The harness and the driver connect to `127.0.0.1`: on Docker Desktop for Windows a new
  connection to `localhost` that goes to `::1` now and then hangs.
- It prints one JSON line per step, `sizing_step`, after a `sizing_start` line with the
  connection costs, and appends them to `--out`.
- `--attach <file>` runs it on stores another harness started, which hold ingest's tables, named
  in a JSON file (`pgUrl`, with ingest's search path, `chUrl`, `chUser`, `chPassword`, `chDb`,
  `redisUrl`): it neither starts, migrates nor stops them. `--hold` prints `sizing_history`
  (the org, its agents and the history's end) once a step's history and cursor are in place,
  waits for a line on stdin, and prints `sizing_load_start` when the load starts. The api's
  `bench/events-sizing.ts` (SPEC-032's explore_ac_013) runs it so.
- A step places its history and reads `system.query_log` on ClickHouse's clock, the Docker VM's,
  and records the VM's offset from the host (`clock_offset_ms`).
- SPEC-034's corr_ac_012, the cost of the correlation rules, takes four options. `--network-logons`
  makes the logons network logons from each endpoint's own private address, 8 % of them wrong
  passwords, and `--private-share <s>` sends that share of the connections to private addresses
  on 445, so that the rules over logons and N6 have ends, and read their windows, in every batch,
  at rates none of them fires at. `--correlation-canary-every-s <s>` sends, that often, an L1
  burst (ten wrong passwords from one public address over 27 s) and an N6 sweep (one pid to 25
  private addresses over 24 s), each in a POST of its own from the next agent in turn; its line's
  `correlation_canaries` gives each kind's lags, the alert's `created_at` less its newest event's
  `arrived_at`, with #35's two thresholds. `--without-wave2` runs the rule set less SPEC-034's eight
  rules, the comparison of the cycle's p95. `query_log` names each correlation's window read
  `window:<rule id>`, by its query id.
- On Docker Desktop a step at T takes the VM to its memory ceiling within two minutes: the page
  cache of the history's parts, not ClickHouse's own memory. The host needs about 9.5 GB free
  plus the VM's working set before a run. The VM's disk file grows by the parts ClickHouse keeps
  for 8 minutes after each merge, several GB at T, and gives nothing back to Windows until it is
  compacted (Session 112's handoff).

Each step's line also gives the inactive parts of `cges_events`, which ClickHouse keeps for a
while after each merge, and their bytes (`store`, `store_after`, and the backlog's samples):
debt #188's parts and disk.

## `lab-sizing.sh`: E1's sizing on the lab's server

Step 7's plan runs the harness on its Linux server, S, before the bundle is installed: roadmap
step 6's release sizing (`docs/product/validation-plan.md`, E1 and *What Claude Code prepares*,
P1). As an account in the docker group, on the empty host:

```sh
lab-sizing.sh --sha <full commit SHA> --node-version <22.x.y> --evidence <dir>
```

It records the host, takes the commit's source from GitHub's public archive and Node.js from
nodejs.org (checked against its `SHASUMS256.txt`), runs `detect-sizing.ts` at `--n 500 --steps
1,2` with Session 110's r and f = 0.1 %, samples Docker's disk every 30 s, and removes what it
brought, listing each: its folder (Node.js, the source, pnpm's store and caches), and the
containers, volumes, networks and images that were not on S before it, compared by id. pnpm is the
version the repository pins, running the build scripts it allows, as CI does. It refuses (3) while
a Compose project or a container of the harness runs, or Docker cannot be reached. `--no-run`
records the host and checks the guards alone.

## The experiments

Each answered one question for a session's handoff; no suite runs them.

- `parent-lookup.ts`: what the parent queries cost on a day's store at T/2, under `FINAL`,
  without it, grouped by event, and with the alternatives (debt #184, Session 111).
- `chunk-memory.ts`: what one chunk of `detect-sizing.ts`'s history costs in ClickHouse's
  memory under its settings and three variants (Session 112).
- `parent-store.ts`: whether a copy of the process rows ordered by `(org_id, agent_id,
  process_pid, time)` can serve the parent queries under the store's own retention and
  deduplication, and what it costs: a projection of `cges_events`, and a table a
  materialized view fills (debt #187, Session 113).

## `measure/`: the elevated measurements

The sizing note's measurements that need the real agent, elevated: `measure-r.test.ts` (r, *The
load*) and `measure-61.test.ts` (#61). The suite does not run them; each runs alone, from
`services/ingest`, in an elevated terminal, with Docker up and a release agent built:

```sh
./node_modules/.bin/vitest run --config bench/vitest.measure.config.ts bench/measure/measure-r.test.ts
```

They use the suite's backends and helpers. Session 111 ran them copied into `test/`, before they
had a place here.

`measure-alerts.test.ts` is SPEC-040's measure of false alarms (its §Operational §4): the real agent
captures this computer for an hour of ordinary use (`CG_MEASURE_MINUTES`; or until the file that
`CG_MEASURE_STOP` names is deleted), and the rules run over it. It prints counts and rule ids alone
(`alerts-report.ts`, which `test/bench-measure-alerts.test.ts` checks), and the containers that held
the events are removed at its end. It needs the consent of whoever uses the computer.

`measure-suppressions.test.ts` is SPEC-031's cost of the suppressions (its §Operational §2, *Its
cost*): one detection cycle of 1000 events without active suppressions and with 500, each 3 times
(`CG_MEASURE_SUPPRESSIONS_RUNS`), and the matcher alone over the same 500. It runs the same way,
unelevated: it needs Docker and no agent. Their ladder is `measure/ladder.json`, their generators the scripts of
`measure/generators/`, and their counts `measure/analysis.ts`'s, which the lab's measurements
share.

## The lab's measurements

The same two measurements against the agent a setup installed on an endpoint of step 7's lab,
which reports to the lab's server (`docs/product/validation-plan.md`, E12 and *What Claude Code
prepares*, P2). Three parts, each where it runs:

1. **On the endpoint,** elevated, with Node.js alone and the folder `measure/` copied beside it
   (`lab-endpoint.mjs`, `ladder.json`, `generators/`): `node lab-endpoint.mjs 61 --out <dir>`
   runs the ladder, and `node lab-endpoint.mjs r --minutes 60 --out <dir>` marks an hour of
   ordinary work. It refuses to start unless it is elevated, the service runs and its two
   ETW sessions exist, and it changes nothing of the agent. `--dry` runs it unelevated, with no
   agent, over two short steps. Its folder holds `run.json` (the window, the host, Node.js's and the files'
   SHA-256), `steps.jsonl`, `logman`'s readings and the agent's log lines of the window. E12's
   script, written in the session that runs it (the plan's P1.4), removes Node.js and the folder
   from the endpoint afterwards.
2. **On the server,** from the bundle's directory: `measure/lab-export.sh --project-dir <dir>
   --agent-id <id> --from <startMs> --to <endMs> > rows.jsonl`, the agent's rows of
   `cges_events` in the window, every class, read as the bundle's ClickHouse administrator in a
   read-only session (`cg_api` reads the rows of classes 1007, 4001 and 3002 alone).
3. **On the development host,** from `services/ingest`: `node --import tsx
   bench/measure/lab-analyze.ts 61|r --run <dir> --rows <rows.jsonl> [--node-shasums
   <SHASUMS256.txt>]` prints the lines `measure-61.test.ts` and `measure-r.test.ts` print, with
   `venue: "lab"`, and names the file nodejs.org's list gives the endpoint's `node.exe`'s SHA-256.

`test/bench-measure.test.ts` checks the shared ladder and counts, the endpoint's dry mode and the
export's reading, in the suite.
