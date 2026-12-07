# Handoff — Session 112

Session 112, 2026-12-07, worked roadmap step 6 in the order its prompt gave.

- **The sizing note's measurement of #25 and #35** (`docs/product/sizing-note.md`, N = 500), on
  the development host, after a harness fix and two host changes Manuel ran:
  - **T/2 and T at f = 0.1 %, T at f = 1 % and at f = 0** were measured. 2T was not: the disk
    guard stopped its set-up twice.
  - **#35's threshold was met at T with 1 % of the Launches firing.** Its contract, SPEC-018's
    Amendment 2026-12-07 (`df56525`), and its code (`4533ebe`, PR #221) took the interval's wait
    out after a pass that reached the cap.
  - **#25's threshold was not met.** Its change, the cycles on the service's clients, came with
    #35's, the next change under `services/ingest/src/detect/`, as the note says.
  - Manuel's elevated gate on that change's tree was green. #25 and #35 are closed.
- **The harness landed** (`f433976`, PR #222), with Session 111's elevated measurements of r
  and #61 under `services/ingest/bench/measure/` and the two experiments.
- **Two debts opened** from what the measurement showed: #187 (the parent queries read the
  org's whole look-back day on every cycle) and #188 (one ClickHouse part per POST).
- **#133 was not reached** (*How Session 113 resumes*).

The CI line had no live session at any push (`ListAgents` listed none), so there was nobody to
message; `main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `078f759`, Session 111's close. The tree was clean, with no
  stash.
  - **Branches:** `main`, `feat/s111-sizing-harness` at `dddb4a0` (its worktree
    `C:/Users/manul/cg-s111-bench`), and the CI line's worktree `C:/Users/manul/cg-ci-land`,
    detached at `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 078f759 --before
    c11bf2d`) gave `markdown-lint → PASS` (run 47729661651), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 40 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-111.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** (`dependency-audit`, `deploy-ci`) of 2026-12-07 had not fired at
    the start (01:51Z) nor at 16:30Z; other weeks they fired between 15:54Z and 19:43Z.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **The host was rebooted three times** for the measurement (*The measurements*), and Docker's
  data disk was compacted once.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `df56525` | docs only, straight to `main` | SPEC-018's Amendment 2026-12-07 (#35) |
| `4533ebe` | PR #221, by fast-forward, after Manuel's elevated gate on its tree | #35 and #25 |
| `f433976` | PR #222, by fast-forward | the sizing harness, its experiments and the elevated measurements |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main` alone in this repository's own work. The branches of PRs
  #221 and #222 are deleted, local and on origin, and GitHub records each PR as merged.
  - The harness's worktree `C:/Users/manul/cg-s111-bench` is removed.
  - The CI line keeps `cg-ci-land`, detached at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-018's catalog entry gains its Amendment 2026-12-07.

## The measurements

### The harness's first run, and its fix

- **The first launch** (`C:\tmp\s112-sizing-run.sh`, Session 111's `s111-sizing-run3.sh` with
  outputs of its own, the 1.5 GB memory guard and the 6 GB disk guard unchanged) started at
  02:01:50Z with 7.3 GB free.
  - **Run A failed at T/2 within a minute:** `Memory limit (for query) exceeded: would use 1.40
    GiB (attempt to allocate chunk of 16777216 bytes), maximum: 1.40 GiB.` That is the harness's
    own bound on a chunk of its history (`max_memory_usage` 1.5 GB).
  - **Run C** started on its own and the memory guard stopped it at 02:04:21Z (0.93 GB free).
    Run B did not start.
- **The memory was Docker's VM, not ClickHouse.** ClickHouse held 1.42 GiB; `vmmemWSL` grew from
  2.1 to about 7.5 GB, the VM's ceiling (7.65 GiB), with the page cache of the parts written.
- **The experiment** (`services/ingest/bench/chunk-memory.ts`, with Manuel's OK): one ClickHouse
  container, one chunk of a million numbers of each of the harness's two history queries at
  N = 500, each query's peak memory from `query_log`. Two passes gave the same figures:

  | Settings | Launches and Terminates | Connections | Parts |
  |---|---|---|---|
  | the harness's | 1098 MiB | 803 MiB | 3 |
  | its bound at 3 GB | 1098 MiB | 803 MiB | 3 |
  | `max_block_size` 8192 | 1044 MiB | 801 MiB | 4 |
  | insert blocks of 262 144 rows and 64 MiB | 521 MiB | 399 MiB | 10 |

  The insert block, not a materialised constant, sets the peak. The fix took the last row
  (`8c0681a` on the branch).
- **The clock.** The harness placed the history, and so the cursor's start, on the host's clock,
  while the load's rows take ClickHouse's `now64(3)`; and it read `query_log` from the host's
  clock. Both now start from ClickHouse's clock, and each step records the VM's offset
  (`ba7ddbc`). Measured: 6 to −694 ms over the runs.
- **The smoke** (N = 50, one minute) passed with the three changes.

### The runs (`docs/product/sizing-note.md`, *#25* and *#35*)

- **The second launch,** after Manuel rebooted with Docker alone, ran A from 02:48:26Z: T/2 and
  T measured; the disk guard stopped 2T's set-up at 03:25:24Z (C: at 5 GB). C and B were
  skipped.
- **Docker's disk file** (`docker_data.vhdx`) had grown to 148 GB. Manuel compacted it with
  Claude Code's script `C:\tmp\s112-compact.ps1` (`wsl --shutdown`, `diskpart` `compact
  vdisk`): C: went from 9.84 to 38.96 GB free and the file from 148.12 to 118.93 GB.
- **The third launch** (`C:\tmp\s112-sizing-run2.sh`: C, then B, then 2T alone; the memory guard
  at 1.25 GB by Manuel's decision) first stopped at 13:21:03Z, the host's own applications
  having grown. After a clean reboot it ran C and B, and the disk guard stopped 2T's set-up at
  15:37:11Z.
  - With no slack left in the compacted disk file, a step at T grew it by about 13 GB: ClickHouse
    kept about 35 000 merged-away parts of `cges_events` (6.1 GiB) and as many of `heartbeats`
    (1.1 GiB) for 8 minutes after their merges.
- **The results,** each step 15 minutes at N = 500 and Session 110's r:

| | A, T/2, f = 0.1 % | A, T, f = 0.1 % | C, T, f = 1 % | B, T, f = 0 |
|---|---|---|---|---|
| History rows, insert | 25 276 000, 43.9 s | 50 548 000, 102.6 s | 50 548 000, 87.8 s | 50 548 000, 89.3 s |
| Load, rows a second (p50) | 291.9 | 580.7 | 587.5 | 580.4 |
| Passes, cycles, full | 142, 283, 141 | 55, 475, 435 | 52, 483, 466 | 57, 471, 427 |
| Cycle p50 / p95 / max (ms) | 633 / 871 / 1507 | 1256 / 1744 / 4752 | 1324 / 1770 / 3415 | 1235 / 1862 / 4513 |
| c, a full cycle, p50 (ms) | 647 | 1259 | 1328 | 1239 |
| Cap logged on passes | 0 of 142 | 15 of 55 | 34 of 52 | 12 of 57 |
| Postgres sessions a cycle; share of a cycle | 3.39; 3.7 % | 3.35; 1.8 % | 11.69; 6.0 % | 2.07; 1.2 % |
| Launches query p50 / p95 (ms), data read | 467 / 611, 1.04 GB | 951 / 1204, 2.08 GB | 934 / 1250, 2.10 GB | 990 / 1297, 2.10 GB |
| Terminates query p50 / p95 (ms), data read | 541 / 657, 1.65 GB | 1120 / 1289, 3.30 GB | 1137 / 1369, 3.32 GB | 1171 / 1421, 3.32 GB |
| Canaries alerted | 89 of 89 | 89 of 89 | 89 of 89 | none sent |
| Lag p50 / p95 / max (s) | 8.3 / 11.2 / 11.5 | 9.6 / 12.4 / 14.5 | 12.2 / 32.9 / 36.2 | — |
| Lag median, first 5 / last 5 minutes (s) | 8.37 / 8.31 | 9.0 / 10.1 | 9.5 / 26.5 | — |
| Alerts written | 197 | 303 | 2321 | 0 |

- **Each parent query reads the org's whole look-back day,** 25.3 M rows at T/2 and 50.6 M at T,
  whatever the batch and the alerts. That is most of c, and c grows with the store's day.
- **The ceiling.** One org drained at most 10 000 / (10c + 5) process rows a second: about 568 at
  T with 0.1 %, where the rows arrived at 94 % of it, and about 546 with 1 %, where they arrived
  at its rate.
- **Against the thresholds:**
  - **#25** (before the release when, at T and f = 1 %, #35's lag threshold fails and the
    connections take 20 % or more of a cycle, or a cycle's p95 exceeds 2.5 s): the lag failed,
    but the connections took 6 % and the p95 was 1.77 s. Not before the release: with the next
    change under `services/ingest/src/detect/`.
  - **#35** (at T, the lag's p95 over 25 s or its median rising by more than 5 s; the ceiling the
    cause when the cap is logged on most passes): below at 0.1 %, #35's own load; past at 1 %,
    with the cap on 34 of 52 passes. Claude Code read the threshold on the 1 % run (*Decisions*).
- **2T was not measured** on the development host.
- The measurement files are `C:\tmp\s112-sizing.jsonl` (with the `sizing_start` line of the
  aborted C of the third launch's first try), the launchers' logs `C:\tmp\s112-sizing*-runs.log`
  and the runs' logs.

## What landed

### SPEC-018's Amendment 2026-12-07 (`df56525`)

- **The amendment.** After a pass in which an org's last cycle returned a full batch at the cap,
  the driver starts the next pass at once; one such org is enough. After a pass in which every
  org drained, or a pass that failed whatever it did before, it waits the interval. The cap of
  ten cycles, single flight, the interval's variable and its off-switch are unchanged.
- One org then drains at most 1000 / c rows a second: about 750 at T with 1 %, 1.38 times the
  ceiling it replaces.
- **New acceptance criteria:** late_ac_010 and late_ac_011, over the driver with stub cycles.

### #35 and #25 (`4533ebe`, PR #221)

- **#35.** `services/ingest/src/detect/driver.ts`: a pass resolves whether an org reached the
  cap, and the next pass is scheduled at 0 ms after such a pass, at the interval otherwise or
  after a failure. `services/ingest/test/late-ac-010-011-capped-pass.test.ts`, with vitest's fake
  timers: four cases.
- **#25.** `DetectConfig` gains `stores`, the service's Postgres pool and ClickHouse client. The
  production driver passes them; `getCursor`, `advanceCursor`, `readNewEvents`, `upsertAlert`
  and `upsertIncident` run on them through `services/ingest/src/detect/stores.ts` and leave them
  open. An explicit cycle without them, as the suites' and the marquee's, opens and ends its own.
  `services/ingest/test/detect-cycle-stores.test.ts` counts `pg_stat_database.sessions` over a
  cycle that writes an alert and its incident (0 with the stores, at least 4 without) and tells
  the ClickHouse client of each read-model query by its application name in
  `query_log.http_user_agent`.
- **Also:** `rules-ac-007`'s stub services gain the ClickHouse client the production driver now
  reads; `docs/operations/configuration.md` says when `CG_DETECT_INTERVAL_MS` is waited.
- **Red evidence,** against the tree without the implementation (`git stash` of `src/`):
  - #25's first case: `AssertionError: expected 4 to be +0`;
  - late_ac_010's two cases: `expected 1 to be 2` (the second pass);
  - late_ac_011's two cases guard unchanged behaviour and pass there. Two mutants of the driver
    show they tell: "never wait" fails the drained case, "a failed pass does not wait either"
    fails the failed case. `driver.ts` was restored byte for byte (`cmp`).

### The sizing harness (`f433976`, PR #222)

- **One commit for the branch's nine:** Session 111's `e4d4fc1` (the harness), `f1a270d` (no
  `FINAL`, chunks; was `cb1d0ee`) and `ee0375a` (#184's experiment; was `dddb4a0`), and Session
  112's `36df804` (the chunks' experiment), `a49241f` (insert blocks), `85eb95b` (the clock),
  `372e57f` (the elevated measurements), `1e5a197` (the cycles on the service's clients) and
  `7c6a8c5` (the note's outcomes). The squashed tree is `7c6a8c5`'s (`git diff --quiet`).
- **The elevated measurements** of r and #61 are Session 111's files
  (`C:\tmp\s111-measure-r.test.ts`, SHA-256 `5847ec3b…6492`; `C:\tmp\s111-measure-61.test.ts`,
  `cbbc0cef…910b`), placed at `services/ingest/bench/measure/`. Their diff against the originals
  is the four imports each and the header's sentence on how they run. They run alone, elevated,
  with `services/ingest/bench/vitest.measure.config.ts`, which uses the suite's backends.
- **The sizing note** gains *The outcome* under #25 and #35, marks their *As it stands* as the
  state at `c11bf2d`, moves its live citations of the read model to `4533ebe`'s lines, and names
  the VM's memory and disk under *Where each measurement runs*.

## Decisions

### Manuel's

- **2026-12-07, "en host sigo tu recomendacion, lanzalo ya":** the measurement on the
  development host, as it stood.
- **2026-12-07, "Reinicio, solo Docker (Recommended)"** to the host question, and **"Sí, con
  guard (Recommended)"** to the chunk experiment with a guard.
- **2026-12-07, "Compactar el VHDX (Recommended)":** Docker's data disk compacted by his
  elevated run of Claude Code's script.
- **2026-12-07, "Cerrar ventanas + Ubuntu (Recommended)":** his windows and tray applications
  closed, and `wsl --terminate Ubuntu` (Docker Desktop's integration started it again).
- **2026-12-07, "Guard a 1,25 GB (Recommended)":** the memory guard of the third launch at 1.25
  GB in place of 1.5.
- **2026-12-07, "Reinicio limpio y repetir (Recommended)":** a reboot with his start-up
  applications disabled, then C, B and 2T again.

### Anticipated (Claude Code)

1. **A launcher of the session's own** (`s112-sizing-run.sh`): Session 111's guard, runs and r
   unchanged, its outputs apart from the third try's leftover `sizing_start`.
2. **The third launch's order: C, B, then 2T.** C is #25's threshold point; 2T, a margin, went
   last so that a guard stop cost it alone.
3. **#35's threshold read on the 1 % run.** The note runs #35 at 0.1 %, where neither condition
   was past; at 1 %, #25's point, both were, with the cap on most passes. At 0.1 % the drain ran
   at 94 % of its ceiling. Discarded: closing #35 on the 0.1 % run alone. Recorded in the
   amendment's *What surfaced it*.
4. **The count kept, the wait skipped** (the amendment's *Decision record*). Discarded: the time
   per org the note named (with one org it drains no more, and it would replace ADR-0012's
   iteration cap), a larger cap, a shorter default interval.
5. **#25 in #35's commit,** as #21 rode #183's (`9847708`): the note sends #25's change to the
   next change under `services/ingest/src/detect/`. Discarded: a second pull request and a second
   elevated gate.
6. **`stores` optional:** the suites' and the marquee's explicit cycles keep their own clients,
   so no test of theirs changes. Discarded: a required parameter through every caller.
7. **The harness's cycles on the service's clients** (`1e5a197`), so its counts measure the
   production wiring.
8. **The harness in one commit.** Integration path §3 and Manuel's D4 land one commit per push,
   each green on `main` before the next: nine landings of instruments no suite runs. Discarded:
   nine landings.
9. **The elevated measurements under `bench/measure/`** with their own vitest config. Discarded:
   `test/`, where the suite would run them.
10. **`cargo clean --release`** during run C, 1.9 GiB freed so that the disk guard held.
11. **#133 to Session 113:** the dashboard image's build and run on a host with about 7 GB free
    on `C:`, after a long session.
12. **#187 and #188 opened** (*Debts*).

### Reactive corrections

- **The harness's memory bound** (*The harness's first run*): the insert blocks, measured first.
- **The clock** (`ba7ddbc`), from Claude Code's own pass over `cb1d0ee`.
- **The alias trap in the experiment.** `toString(type) AS type` stood for the column `type` the
  query filtered. The result was the same, but the alias was renamed and the experiment run again
  so that the committed file is the one that measured.
- **late_ac_010's wait.** A 0 ms timer set inside a tick fires 1 ms later under vitest's fake
  timers, as Node's does: the test advances 1 ms, not 0.
- **`rules-ac-007`'s stub services** lacked the ClickHouse client the production driver now reads:
  each cycle failed, and the first local gate showed it (5 failed).
- **#25's test** first read the session count after `getAlerts`, which opens a session of its
  own; it was reordered before its first run.
- **The reviews' fixes** (*The reviews*).
- **Slips of discipline:**
  - one local gate was started with `&` inside a Bash call, not as a background task; it ran
    to its end, and a poll waited for its summary;
  - expired monitors left their `tail` processes, which Claude Code killed by command line each
    time.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt, in an
isolated worktree, removed after; Claude Code checked the worktrees, the branches and the reflog
after each review.

- **SPEC-018's amendment (text).**
  - List A: none.
  - List B: the figures are in this handoff, not the repo (does not block: the handoff records the
    runs, as Session 111's amendment did); a pass that both capped and failed, and one that both
    capped and drained, now stated; the cap is logged per org; 547 corrected to 546; Postgres
    added to "without a pause"; NFR-018-003's original text predates the Amendment 2026-10-14
    (no change); `configuration.md`'s wording (fixed in the code change).
- **#35 and #25 (code).** Claude Code's matrix:

  | Criterion | Test | Verdict |
  |---|---|---|
  | A capped pass is followed at once | `late-ac-010-011-capped-pass.test.ts`, late_ac_010's first case | covered, red before |
  | One capped org is enough | late_ac_010's second case | covered, red before |
  | A drained pass waits | late_ac_011's first case | covered, mutant A red |
  | A failed pass waits, whatever it did | late_ac_011's second case | covered, mutant B red |
  | Cap, single flight, off-switch | late_ac_010; `detect-driver.test.ts` unchanged | covered |
  | #25: with the stores, no session and no client of its own | `detect-cycle-stores.test.ts`, first case | covered, red before |
  | #25: without them, as before | its second case; the suite | covered |
  | #25: the production driver passes them | `rules-ac-007` (failed without `ch`) | weak, indirect |

  - **The reviewer:** every criterion covered; list 2 none; list 3 the new type and parameter,
    `configuration.md`, the test file's name.
  - **Dispositions:**
    - a stopped driver after a capped pass: `scheduleNext` checks `stopped`;
    - the exact delta of 0 sessions: one file at a time (`fileParallelism: false`); CI passed it;
    - the shared clients' ownership: `services.close()` ends both
      (`services/ingest/src/services.ts:96`), after the driver stops
      (`services/ingest/src/server.ts:249-255`);
    - a hot loop: a full batch advances the cursor (`services/ingest/src/detect/index.ts`);
    - the pool's ten connections: a cycle uses one at a time.
- **The harness (code).**
  - The reviewer: the measurement criteria have no assertion by design; the parent queries'
    classification by substring is weak; the lag "mixes clocks".
  - **Dispositions:**
    - the lag does not mix clocks: it is the alert's `created_at` less the row's `arrived_at`,
      Postgres's and ClickHouse's, both on the VM's clock;
    - the note's *As it stands* sections, false after `4533ebe`: marked as the state at
      `c11bf2d`, with *The outcome* added;
    - a stale citation (`read-model.ts:227`): the live citations moved to `4533ebe`'s lines;
    - the note now names the VM's memory and disk;
    - the register's entries of #25 and #35: this close.

## Gates and CI

### Local gates

Each step's exit code was read on its own line before each commit.

- **#35 and #25 (`4533ebe`).**
  - `cargo build -p cg-agent` 0 (debug, `CARGO_PROFILE_DEV_DEBUG=0`); ingest typecheck 0, lint
    0, build 0, `entrypoints ok`.
  - `pnpm test`, first run: 5 failed, the four unelevated capture marquees and `rules-ac-007`
    (*Reactive corrections*). After its fix: `Test Files 4 failed | 109 passed | 2 skipped
    (115)`, `Tests 4 failed | 611 passed | 4 skipped (619)`. The four are the capture marquees,
    each failing as CLAUDE.md's *Environment facts* say (exit code 1; `identity.json`).
  - Deploy: 110 tests, 106 pass, 0 fail, 4 skipped; `licences admitted: 438 packages`.
  - `markdownlint-cli2` on `configuration.md`, SPEC-018 and the catalog: 0 issues, exit 0.
- **The harness (`1e5a197`'s tree; `7c6a8c5` changed the note alone).** The same ingest steps:
  `4 failed | 109 passed | 2 skipped (115)`, `4 failed | 611 passed | 4 skipped (619)`; the
  bench's `tsc` and Biome 0; deploy 110, 106, 0, 4; 438 packages; the note and the bench README
  0 issues.

### The elevated gate (Manuel's run of `C:\tmp\s112-gate1.ps1`)

- **Before:** `net session` answered "No hay entradas en la lista."; elevation `S-1-16-12288`;
  branch `feat/s112-drain-and-clients`, `4533ebed0fe6ccc03d40fa19d08eb774acf973a7`, tree
  `afa66b7b5791b0e54fd868c3fac47ce06e9439cf`; status empty; Docker 29.1.2; C: 9.76 GB; no
  `CGAgent` session.
- **The release build:** `Finished release profile [optimized] target(s) in 2m 47s`, exit 0;
  `cg-agent.exe` written 07/12/2026 17:04:21, SHA-256 `088F581A…3F0C`.
- **`--ignored`:** exit 0, 11 passed, 0 failed: auth_ac_012, capture_ac_006's elevated case,
  install_ac_009's four `real::` cases, net_ac_008, net_ac_009, process ac_004, ac_007, ac_009.
- **Vitest:** `Test Files 115 passed (115)`, `Tests 617 passed | 2 skipped (619)`, exit 0, 727.5 s.
  - detect_ac_001:
    - `detect_ac_001 captured image_file_name — probe:
      C:\Users\manul\AppData\Local\Temp\cg-detect-probe-Csaipv\winword.exe; child:
      C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
    - `detect_ac_001 drained 41 rows in 1 cycles; capture checked at 35.246 s, drained at
      35.362 s`;
    - `detect_ac_001 alerts from other rules (logged, not asserted): 0`;
    - `{"level":"info","detect_marquee_elapsed_seconds":35.372,"alerts_read":true}`.
  - spec_005: `launch: C:\Windows\System32\cmd.exe; terminate: cmd.exe`.
- **After:** status empty, no `CGAgent` session, C: 7.0 GB. `4533ebe` landed with this tree, the
  tree PR #221's run tested.

### CI (the session's ledger, `C:\tmp\s112-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| `078f759` | `main` | push (start) | `c11bf2d` | ALL GREEN (markdown-lint PASS 47729661651) |
| `df56525` | `main` | push | `078f759` | ALL GREEN (markdown-lint PASS 47855572164) |
| `4533ebe` | PR #221 | pull_request | — | ALL GREEN (deploy-ci 47861157227, markdown-lint 47861157354, ts-ci 47861157236) |
| `4533ebe` | `main` | push | `df56525` | ALL GREEN (markdown-lint 47866979611, ts-ci 47866979615) |
| `f433976` | PR #222 | pull_request | — | ALL GREEN (deploy-ci 47868808396, markdown-lint 47868808655, ts-ci 47868808748) |
| `f433976` | `main` | push | `4533ebe` | ALL GREEN (markdown-lint 47871158235, ts-ci 47871158377) |

- **The harness's branch** was pushed once before its pull request, with no run, and then
  force-pushed with lease (`dddb4a0` to `f433976`).
- **This close's commit** is in the ledger, `C:\tmp\s112-ci-ledger.md`; its verdict is reported
  in the chat that pushed it.

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | `4533ebe`'s | 115 | 619: 4 failed (the capture marquees), 611 passed, 4 skipped |
| `services/ingest`, elevated | `4533ebe`'s | 115 | 619: 617 passed, 2 skipped (the `skipIf(win32)` pair) |

- **The agent's `--ignored` tests,** elevated: 11 passed.
- **The deploy tests:** 110, 106 passed, 4 skipped. The licence check: 438 packages.
- **Not run:** `cargo test --all`, the api and the dashboard: no change touched them.

## Debts

- **Closed:**
  - **#35,** by `4533ebe` (PR #221), SPEC-018's Amendment 2026-12-07 (`df56525`);
  - **#25,** by `4533ebe` (PR #221), its change with #35's.
- **Opened:**
  - **#187, the parent queries read the org's whole look-back day on every cycle.** At T each of
    the two reads 50.6 M rows (2.1 and 3.3 GB) per cycle; they run together, and the longer took
    1.12 s of c's 1.26 s (p50). So c grows with the store's day, not the batch. SPEC-018's Amendment 2026-12-06 left a table ordered by
    `(org_id, agent_id, process_pid, time)` for when a measurement on the corrected cycle shows it
    is needed: a second copy of process data under retention and erasure, which is store design
    (ADR-0012) and Manuel's. Destination: his decision, then a contract; measured again on
    SPEC-023's Linux baseline before the release.
  - **#188, one ClickHouse part per POST.** The heartbeat route inserts each POST synchronously
    into `heartbeats` and, with events, into `cges_events` (`services/ingest/src/routes/heartbeat.ts:189`,
    `:225`; SPEC-004's FR-010 order). At N = 500 that is about 100 inserts a second per table:
    ClickHouse kept the active parts at 88, but held about 35 000 merged-away parts of each table,
    7.2 GiB, and merged at about two cores. Destination: the release's sizing on SPEC-023's Linux
    baseline measures the parts, merges and disk; a change (asynchronous inserts or batches) is a
    SPEC-004 amendment, its cross-store order read first.
- **Not reached:** #133. Its destination is unchanged.
- **Open at close: 40.**

## Waiting on Manuel

1. **#187:** whether the parent look-back gets a table of its own (*Debts*).
2. **Docker's data disk** grew again by the runs (C: at 7 GB at the elevated gate's end). Its
   compaction is `C:\tmp\s112-compact.ps1`, elevated, with Docker Desktop quit, whenever he
   chooses.
3. **Unchanged from Session 111:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 113 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-07 (`dependency-audit`, `deploy-ci`) had not fired at this
     close: read them, on whatever SHA they carry, with step 4.
2. **The detection driver changed** (SPEC-018 Amendment 2026-12-07): it no longer waits after a
   capped pass, and its cycles run on the service's clients (`services/ingest/src/detect/stores.ts`).
   An explicit cycle passes `stores` to share them.
3. **#133**, the dashboard image's traced TypeScript: it needs the image built and run, and the
   disk for it.
4. **#187** as Manuel decides; **#188** with the release's sizing on the Linux baseline, with
   2T and #61's step 7.
5. **Reminders kept from Session 109:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
