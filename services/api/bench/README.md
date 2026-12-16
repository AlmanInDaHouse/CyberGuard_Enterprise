# Benchmarks

Measurements that the suite does not run. Each one states what it measures in the document that
asks for it; this directory holds the instruments.

## `events-sizing.ts`: the event explorer on the sizing volume

SPEC-032's explore_ac_013: what the explorer's queries take on a day of store at T, and what its
searches take from detection under the harness's load. The api's routes run in this process,
over the suite's backends (`test/helpers/backends.ts`), on a store that
`services/ingest/bench/detect-sizing.ts` fills, run as a child with `--attach` and `--hold`: it
places one step's history as it places its own, holds while each query runs on the quiet store,
then runs the detection driver under the load of N agents with its canaries, while four searches
run here back to back, two users with two each.

From `services/api`, with Docker up and the dependencies installed:

```sh
node --import tsx bench/events-sizing.ts --out <results.jsonl>
```

- The defaults are the criterion's: `--n` 500, Session 110's r (`--launch` 0.535, `--terminate`
  0.535, `--network` 0.10), `--logon` 0.01, `--f` 0.001, `--history-hours` 24, `--runs` 30,
  `--load-minutes` 15, `--canary-every-s` 10. `--image` (`cmd.exe`) and `--parent-image`
  (`explorer.exe`) are the filters of the second and fourth queries, images of the history.
- Each run of the quiet queries is a user of its own, so that no run reaches the rate. Under
  load, a search refused for the rate waits a second.
- It prints `events_sizing_start`, then `events_sizing`: each query's wall time around the
  route, its statuses, ClickHouse's reading of it by the request's id (time, rows read,
  memory), and `within`, whether its p95 meets the criterion with every answer a `200`; under
  load, the canaries' lag p95 and the drift of their median, the driver's pass errors, and
  detection's failed queries in `query_log`. The child's `sizing_step` line, in `--out` too,
  holds the rest of the step.
- The host needs what `detect-sizing.ts` needs for one step at T
  (`services/ingest/bench/README.md`): about 9.5 GB free besides Docker's VM, and the disk of a
  day's history. The development host gives the shape; the release's numbers come from
  SPEC-023's Linux baseline. The results go in the session's handoff.
