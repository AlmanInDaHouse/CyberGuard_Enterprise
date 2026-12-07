# Handoff — Session 111

Session 111, 2026-12-06 into 2026-12-07, worked roadmap step 6 in the order its prompt gave.

- **The sizing note's measurements** (`docs/product/sizing-note.md`, N = 500).
  - **r.** Read first, elevated, on the development host.
  - **#61.** Measured elevated from Claude Code's script. No step lost an event, up to about 4970
    events a second, so no change is due on this host; the debt now waits for step 7's isolated
    machine.
  - **#25 and #35.** The harness's first runs found two defects of the detection cycle, which
    were fixed with their contracts first:
    - **#183:** the parent queries' parameter outgrew ClickHouse's form limit at N = 500, and
      every cycle failed (SPEC-016 Amendment 2026-12-06, `3db979d`; code `9847708`);
    - **#184:** the parent queries read the org's whole look-back day under `FINAL` on every cycle
      (ADR-0012 and SPEC-018 Amendments 2026-12-06, `9375032`, the ADR's ratified by Manuel; code
      `e11633d`).
  - **No measurement on the corrected cycle.** The development host could not hold a step's set-up
    under the memory guard: it was stopped three times. #25 and #35 stay open, their decisions
    waiting for a host that holds it.
- **Two defects found by CI on the way, both fixed:**
  - **#185:** `sealed_ac_002`'s TOTP step boundary, which turned `main` red on `e11633d`; fixed by
    `b32685f`;
  - **#186:** the attestations API's 403 to deploy-ci's token; fixed by `ca848ca`.
- **The sweeps:**
  - **#148:** closed (`35205be`);
  - **#132:** closed (`c11bf2d`);
  - **#133:** not reached.
- **#21** closed with #183's change (`9847708`), the next change under `services/ingest/src/detect/`,
  under its elevated gate.

The CI line had no live session at any push (`ListAgents` listed none), so there was nobody to
message; `main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `3c3ad2f`, Session 110's close. The tree was clean, with no
  stash.
  - **Branches:** `main` alone, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 3c3ad2f --before
    3917900`) gave `markdown-lint → PASS` (run 47622142013), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 43 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-110.md` and `docs/handoff-ci-line-5.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Memory** was short all session. About 0.8 to 6.5 GB of 16 GB were free; Docker's VM grew to
  7.7 GB.
  - Claude Code stopped three background shells for it: the first #25/#35 run at step T, #132's
    local gate, and the second #25/#35 try. The memory guard stopped each of the three later
    tries of #25/#35, the second at the same moment as Claude Code.
  - The children of a stopped shell survive it. Claude Code killed its own by hand each time, read
    by command line, and testcontainers' ryuk reaped the containers.
- **Disk:** `C:` had between 4.6 and 21 GB free; `cargo clean --profile dev` freed 16.4 GiB once.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each but `e11633d` (*Gates and CI*):

| Commit | How | Change |
|---|---|---|
| `3db979d` | docs only, straight to `main` | SPEC-016's Amendment 2026-12-06 (#183) |
| `9847708` | PR #215, by fast-forward | #183 and #21 |
| `9375032` | docs only | ADR-0012's and SPEC-018's Amendments 2026-12-06 (#184) |
| `e11633d` | PR #216, by fast-forward, after Manuel's elevated gate on its tree | #184; its push turned ts-ci red (#185) |
| `ca848ca` | PR #218, by fast-forward | #186 |
| `b32685f` | PR #217, rebased onto `ca848ca`, by fast-forward | #185; `main` green again |
| `35205be` | PR #219, by fast-forward | #148 |
| `c11bf2d` | PR #220, by fast-forward | #132 |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`, and `feat/s111-sizing-harness` at `dddb4a0`, pushed to origin
  with no pull request open. It is the harness of #25 and #35, not landed: its measurement was not
  made (*How Session 112 resumes*).
  - Its worktree is `C:/Users/manul/cg-s111-bench`, clean.
  - The branches of PRs #215 to #220 are deleted, local and on origin, and GitHub records each PR as
    merged. The session's other worktrees and its reviewers' are removed.
  - The CI line keeps `cg-ci-land`, detached at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs.
  - ADR-0012's catalog entry gains its Amendment 2026-12-06.
  - SPEC-016's and SPEC-018's entries gain their Amendments 2026-12-06.

## The measurements

### r, on the development host (gate 1, Manuel's elevated run)

- The script `C:\tmp\s111-gate1.ps1` ran `C:\tmp\s111-measure-r.test.ts`, copied into
  `services/ingest/test/` and removed after (SHA-256 `5847ec3b…6492`). The measurement is not in the
  repository (*How Session 112 resumes*).
- **The run:** elevation `S-1-16-12288`, on `3c3ad2f`; the release build `Finished … in 48.63s`,
  exit 0; `1 passed (1)`.
  - The window was 1 800 000 ms (10:50:49.877Z to 11:20:50.890Z) and its event clock gave
    1779.617 s.
- **The counts:**
  - 300 posts; 1622 events logged and 1622 stored;
  - the harness's own 1415 connection events excluded.
- **The rates:**
  - all classes: 207 events, 0.1164 a second; the highest aligned 1-second count 10, the highest
    sliding 1-second count 10, sliding 10-second 1.1 a second; p50 0, p99 3, p99.9 8; 99 seconds
    with events of 1779;
  - class 1007: 110, 0.0618 a second (Launch 53, Terminate 57), highest sliding 1 s 9;
  - 4001: 97, 0.0545 a second; no 3002;
  - the agent's log: 311 INFO lines, no warning or error.
- **The ladder's T rests on Session 110's reading, the higher** (the note's *The ladder on the
  development host*). That is 0.535 Launch, 0.535 Terminate and 0.1 network a second per endpoint,
  so T = 585 rows a second at N = 500. This idle reading would give 58.

### #61 (gate 2, Manuel's elevated run)

- **The run.** `C:\tmp\s111-gate2.ps1` ran `C:\tmp\s111-measure-61.test.ts` (SHA-256
  `cbbc0cef…910b`) on `3db979d`. It started at 14:33:33 and ended at 14:54:18: `1 passed`, exit 0,
  1231.86 s. Afterwards no `cg-agent` was left and no `CGAgent` session.
- **Every step:** the session lost 0 events before, after and within the step (`logman`, "Búferes
  perdidos: 0").

  | Load | Steps | Events a second made | Missing |
  |---|---|---|---|
  | Processes | 25, 50, 100, 200 a second | 40.2, 80.4, 160.5, 321.0 | 0, 0, 1, 0 |
  | TCP connections | 250, 500, 1000, 2000, 4000 a second | 311.7, 623.7, 1246.7, 2489.9, 4970.0 | 0 each |
  | Both | 25+250, 50+500, 100+1000, 200+2000 | 350.6, 700.6, 1399.4, 2779.8 | 0 each |

  - The one missing Terminate is not a loss. The session lost nothing, the ring warned of nothing,
    and what was logged was stored. It is a process alive past the window, or a Terminate under
    another uid; the store was reaped before the cause was found.
- **The summary:** posts logged 1029; events logged 963 567 and stored 963 567; `warn_lines []`
  (no "ETW reported lost events", no "captured events dropped").
- **The threshold** (a change is due if the session loses events at steps up to 2P; 2P is 20 on
  this host): no change is due on the development host. #61 stays open for step 7's isolated
  machine.

### #25 and #35 (unelevated, the harness)

- **The harness.** `services/ingest/bench/detect-sizing.ts` and `detect-load.ts`, on
  `feat/s111-sizing-harness`. They run the production driver over the testcontainers backends,
  under the load of N agents POSTing as the heartbeat route inserts. Each step:
  - inserts a day of history at the step's rate;
  - samples the cycles, the drain, the canaries' lag and the read model's queries in ClickHouse's
    `query_log`;
  - writes one JSON line.
- **Smoke runs 1 to 3 (N = 50)** fixed the harness:
  - **Smoke 1.** The reset between steps failed: `TRUNCATE … CASCADE` reached
    `playbook_executions`, whose trigger refuses it. Fixed: `DELETE` in foreign-key order.
  - **Smoke 2.** `query_log` holds the query formatted with its parameters substituted. Fixed: the
    harness attributes queries with `position()` on that text.
- **Run A, at T/2, on `3c3ad2f`'s code:** every cycle failed: `HTML Form Exception: Field value
  too long`. This is debt #183.
  - The batch's 1000 rows named 266 parent pids and 347 agents. The parameter of candidate uids
    was 701 061 bytes, against ClickHouse's `http_max_field_value_size` of 131 072.
  - By hand, on the same store, selecting by the batch's 422 (agent, pid) pairs found 147 rows,
    against 59 843 by sets.
- **Run A again, on `9847708`'s code (#183 fixed).** Step T/2 completed:
  - **The load.** The history was 25 276 000 rows (1.47 GB), inserted in 47.5 s; the load ran at
    282.5 rows a second with no failure.
  - **The driver.** 25 passes, 233 cycles, 232 of them full. Cycle p50 3443 ms, p95 3935, max 4931.
    The drain's ceiling was reached on 23 of 25 passes.
  - **`query_log` p50:**

    | Query | Time | Rows read | Data read | Memory |
    |---|---|---|---|---|
    | Launches | 3630 ms | 25 670 974 | 3.78 GB | 570 MB |
    | Terminates | 2398 ms | the same | 2.53 GB | — |
    | Children | 20 ms | — | — | — |

  - **Connections:** 28.9 ms a cycle, 0.8 % of it.
  - **The canaries:** 89 of 89 alerted. Lag p50 47 722 ms, p95 55 447. The median rose from 34 325
    ms in the first 5 minutes to 50 366 in the last 5.
  - **Against the thresholds:** #35's lag p95 is over 25 s, its drift is over 5 s, and the ceiling
    was reached on most passes; #25's cycle p95 is over 2.5 s, its connections are under 20 %.
  - **The cause** is debt #184. `cges_events` is ordered by `(org_id, time, event_id)`
    (`services/ingest/src/db/clickhouse-bootstrap.ts:92-94`), and the parents' `(agent_id,
    process_pid)` filter is a row filter. So under `FINAL` each parent query read every column it
    selects over the org's look-back day, twice a cycle.
  - Step T was stopped by Claude Code's memory reaper (815 MB free). Runs C and B did not start.
- **#184's experiment** (`services/ingest/bench/parent-lookup.ts`, on the branch): the store of a
  day at T/2 (25.3 M rows), and the parents of the last 500 Launches, with a guard at 1.5 GB free.

  | Form | Launches: time, read, memory | Terminates: time, read, memory |
  |---|---|---|
  | `FINAL` | 1.7–2.0 s, 3.0 GB, 440–450 MB | 0.8–0.9 s, 2.5 GB, 280 MB |
  | No `FINAL` | 0.19–0.22 s, 1.0 GB, 21 MB | 0.37–0.39 s, 1.6 GB, 24 MB |
  | `GROUP BY event_id` + `argMax` (ingest's form) | 0.17–0.22 s, 1.0 GB, 9–17 MB | 0.28–0.33 s, 1.7 GB, 9 MB |

  - **The rows.** Each form found the same rows (680 Launches, 179 Terminates).
  - **A bloom filter skip index** on `(agent_id, process_pid)` pruned nothing (3088 of 3088
    granules).
  - **A derived parent table** tripped the guard twice while being filled, and was dropped.
- **The corrected cycle was never measured.** After `e11633d` the harness tried three times.
  - **The first and second tries** started with 4.9 and 5.3 GB free; the third with 5.2, after
    Manuel closed Chrome and Edge, and with the history inserted by chunks.
  - **Each try** fell to the guard within its first minutes, in the step's set-up (the three
    backends and the day of history, before any measured cycle). The third reached 2.38 GB free
    after one minute, 1.70 after two, and 0.94 at 2 min 17 s. ClickHouse's container then held
    2.33 GiB, page cache included.
  - **The reading.** The set-up of a step at T/2 takes about 4.3 GB of this host within two
    minutes. #25 and #35 wait for a host that holds it.

## What landed

### SPEC-016's Amendment 2026-12-06 (`3db979d`) and #183's code (`9847708`, PR #215)

- **The amendment.** The parent queries select their candidates by the batch's (agent, pid)
  pairs. The Terminates use the same pairs, and the two queries run together.
- **The code.** `services/ingest/src/detect/read-model.ts`, with `rules_ac_008`
  (`services/ingest/test/rules-ac-008-parent-pairs.test.ts`).
  - Red against `3db979d`'s code: `HTML Form Exception: Field value too long`.
  - The first green attempt failed 6 tests, each parent null. The alias `toString(agent_id) AS
    agent_id` stood for the column in the tuple filter, and was dropped.
- **#21 in the same change.** `NotImplementedError` was removed from `errors.ts`, with the
  red-phase comments of the SPEC-005 and AC-001 marquees.

### ADR-0012's and SPEC-018's Amendments 2026-12-06 (`9375032`) and #184's code (`e11633d`, PR #216)

- **The amendments.** Each parent query reads without `FINAL`, applies its filter, and collapses
  a resend's byte-identical copies with ADR-0012 §2's other form: `GROUP BY event_id`, each
  selected column taken by `argMax(_, arrived_at)`. That supersedes the ADR's Amendment
  2026-10-09, "the parent look-back keeps FINAL". Manuel ratified the ADR's amendment.
- **The code.** `read-model.ts` and `late_ac_009`
  (`services/ingest/test/late-ac-009-parent-collapse.test.ts`).
  - **The names.** Each aggregate takes a name of its own (`launch_*`, `terminate_*`): an alias
    that names a column stands for that column in `WHERE`. "Aggregate function
    argMax(process_uid, arrived_at) AS process_uid is found in WHERE" surfaced it in the
    experiment.
  - **The test** stores two parents with each row twice. It reads `system.query_log`: neither
    parent query has `FINAL`, and each groups by `event_id`.
  - **Red against `9375032`'s code** on the `FINAL` check.

### #185's fix (`b32685f`, PR #217)

- **The test's three codes.** `sealed_ac_002` (`services/api/test/sealed-ac-002-no-secret-to-postgres.test.ts`)
  spends three codes of one user: the confirmation takes the current step's, the login the next
  step's, the password change the step before's.
- **The failure.** The api's replay check keeps one key per user and code
  (`services/api/src/auth/service.ts:962`). A step boundary between the first code and the third
  made the third the first's code, and the change was refused with 401. It failed `main`'s ts-ci
  on `e11633d`, a tree whose pull request run had passed.
- **The fix.** Before the first code, the test waits for the next step when less than 10 s of the
  current one is left.
- **The probe.** A copy of the test continued 150 ms before a boundary. Against the test as it
  was: `AssertionError: {"error":"unauthorized"}: expected 401 to be 200` at the change. Against
  the fix: passed.

### #186's fix (`ca848ca`, PR #218)

- **The failure.** `deploy_ac_021` runs `install.md`'s real attestation verifier with deploy-ci's
  images job's token. On PR #217 it failed at 17:00Z, and again on a re-run at 17:11Z:
  `HTTP 403: Resource not accessible by integration` from the attestations API. The same job had
  passed at 15:25Z on PR #216 with the same `contents: read` token.
- **The change.** The images job alone holds `attestations: read` beside `contents: read`. The
  dry run keeps `contents: read` alone, as SPEC-023 §Operational §12 says of it.
- **Its test.** A test of `deploy/docker/test/release.test.mjs` holds the workflow's permission
  blocks to exactly these. It is red against the workflow before the change and green after.
- **The proof.** PR #218's own deploy-ci run, which used the changed workflow:
  `ok 47 - deploy_ac_021 …`.

### #148 (`35205be`, PR #219) and #132 (`c11bf2d`, PR #220)

- **#148.**
  - **The wait.** The capture_ac_006 next-batch case and install_ac_007's delivered-final case
    stop the agent once its log holds `signed heartbeat sent` for sequence 1. The agent writes that
    line in `src/delivery.rs` once it has accepted the answer.
  - **The binaries.** The log needs a global subscriber, so each case moved to a binary of its own.
  - **The helpers.** They live in `agent/cg-agent/tests/agent_log/`, not `tests/common/`:
    `cg-setup`'s host tests include `tests/common/`, and their dev-dependencies hold no `tracing`.
  - **The probe.** The mock delayed its first answer by 1500 ms. The old cases failed (`left: []`;
    `left: Completed { undelivered: 4 }`), and the new ones passed.
- **#132.**
  - **The label.** Each of the four Dockerfiles declares `CG_REVISION` with no default. A build
    that names no revision labels it `unknown` and points `documentation` at main's
    `docs/operations`. The release's and deploy-ci's builds are unchanged.
  - **The tests.** `deploy/docker/test/labels.test.mjs` failed 12 checks before the change and
    passes all 14 after. `images.test.mjs` expects `main` for an unknown revision.

## Decisions

### Manuel's

- **2026-12-06, "Sí, léelo como verde (Recommended)",** to the question whether to read gate 3 as
  the green elevated run of #183's tree.
  - The gate's release build had failed with `cl.exe` exit 2 on `ring`, transient. The same build
    passed alone afterwards.
  - The suites ran the release binary already on disk. It is byte-identical to gate 1's
    (SHA-256 `6dadc293…`), and no agent input changed from `3c3ad2f` to `9847708`.
- **2026-12-06, "Sí, con guardia (Recommended)",** to the question how to go on after the memory
  stop at step T: #184's experiments with a guard at 1.5 GB free and a per-query memory bound in
  ClickHouse, his `aura_*` containers untouched.
- **2026-12-06, "Sí, ratifico (Recommended)":** ADR-0012's Amendment 2026-12-06.
- **2026-12-06, "Libero memoria y sigue (Recommended)",** after the second reaper stop. He would
  free memory; Claude Code would rerun #132's gate, then #25/#35's measurement with the 1.5 GB
  guard.
- **2026-12-07, "Cierro todo y reintenta hoy",** after the guard's second stop. He would close
  Chrome, Edge and his other session, for one more try with the history in chunks. If it stopped
  again, the session would close without measuring, which it did.

### Anticipated (Claude Code)

1. **The harness inserts as the heartbeat route does, one row per POST and one insert of its
   events**, rather than driving real listeners at N = 500. It scales r with N fixed, and runs f =
   0 and 1 % at T and 0.1 % on the ladder, as the note says.
2. **#183 by the batch's pairs**, over raising ClickHouse's form limit (the bundle sets none, and
   the parameter grows with N), a Terminates subquery, a pid lookup table, or a parent stamped by
   the agent (a change to the agent and to CGES).
3. **#184 opened before #25's and #35's decisions.** Their thresholds read a cycle #184 dominated:
   connections were 0.8 % of it. Each candidate form was measured on a T/2 store before the
   contract.
4. **#184's form, §2's `GROUP BY event_id` + `argMax`.** The alternatives were dropped:
   - keeping `FINAL`: the cost;
   - no collapse: a resend's copy would be a second candidate;
   - the bloom index: it pruned nothing;
   - a derived parent table: a new store, with retention and erasure of its own.
5. **#185: wait for a fresh step.** Picking each code at use time leaves a residual: a boundary
   between the code's choice and the server's check, after about 100 ms of Argon2. Faking `Date`
   reaches the api's own clocks.
6. **#186: the permission on the images job alone, with no SPEC amendment.** Workflow-level would
   reach the dry run, which SPEC-023 keeps at `contents: read` alone. Accepting a 403 in the test
   would weaken deploy_ac_021. SPEC-023 states `release.yml`'s per-job permissions and the dry
   run's, not this job's, and the grant is the means of the requirement of its Amendment
   2026-10-26, point 7.
7. **The order of the landings**, so that no pull request run went STALE: #186, then #185 rebased
   onto it, then #148, then #132.

### Reactive corrections

- **The ladder:**
  - its T rests on Session 110's reading, the higher, not this session's idle reading (58);
  - it stops at 2T on this host, for the disk;
  - run A stopped at once, with every cycle failing.
- **The alias trap, twice.** `toString(agent_id) AS agent_id` in #183's first green attempt.
  `argMax(process_uid, arrived_at) AS process_uid` in the experiment's pass 2.
- **#184's first code form** grouped by `event_id, agent_id, process_pid, time`. It was rewritten
  to group by `event_id` alone, every column by `argMax`, as the amendment's text says.
- **`late_ac_009`** filtered `query_log` by the host's clock. The reviewer found that the VM's
  clock can differ, and the filter is now the run's own org alone (`7e7b2ae` amended to
  `e11633d`).
- **#148's helpers** first sat in `tests/common/`. `cargo clippy --all-targets --all-features`
  failed (E0433): `cg-setup`'s host tests include that module without `tracing`.
- **#186's permissions test** was added after the reviewer's weak verdict (`3473605` amended to
  `ca848ca`).
- **The harness:**
  - it classified the parent queries in `query_log` by `FINAL`; it now does so by the pairs'
    filter;
  - the sizing note's method said the parent resolution reads "with `FINAL`", corrected;
  - its history goes in by chunks of a million numbers, each `INSERT` on one thread under a
    1.5 GB bound (smoke 5: 5 054 800 rows as computed, in 9.1 s). The guard still stopped the
    third try.
- **`incident_ac_006`** failed once in #132's first local gate:
  - **The order.** `getIncidents` orders by `created_at`, which Postgres sets from the Docker
    VM's clock. The ids are UUIDv7 from the host's clock, and they put the first incident first.
  - **The cause.** The VM's clock stepped back under the memory pressure.
  - **The rerun** passed.
- **A slip of discipline:** one edit script for `read-model.ts` went through a quoted heredoc with
  a backslash-n inside JavaScript strings. It applied correctly; the rule says Write and
  `String.fromCharCode(10)`.

## The reviews (CLAUDE.md compensating control 5)

Each code change had Claude Code's own matrix and a fresh Sonnet reviewer with the fixed prompt,
in an isolated worktree. Claude Code checked and removed each worktree, and checked `main`'s
status and reflog after each review.

- **The harness (`ca591b3`, before its rebases).**
  - The reviewer's points were fixed in the branch: 127.0.0.1 in place of `localhost`; history
    parents and Terminate uids; firing takes two Launches; the README's notes.
  - The `query_log` port count is kept as weak: there is one ClickHouse client per
    `readNewEvents` call, by the code.
  - The branch's later commits (`cb1d0ee`, `dddb4a0`) have had no review; they land with the
    harness.
- **SPEC-016's amendment (text).**
  - List A: none.
  - List B 1 to 7: the handoff records 1, the register 2; 3, 4, 6 and 7 were fixed; 5 was left
    to the implementation.
- **#183 (code).**
  - No contradiction.
  - Weak: the other-pid Terminate (covered by `rules_ac_004`); one pair per child, by
    construction.
  - An orphan comment, folded into the class doc (`faeeec1` amended to `9847708`).
- **ADR-0012's and SPEC-018's amendments (text).**
  - List A 1: the sizing note does not hold the figures. Fixed: the handoff records the runs.
  - List A 2: #184 was not in the register. It does not block: the close opens its row.
  - List B: the loaded and isolated figures were told apart; the premise that the filter runs
    before the grouping is stated.
- **#184 (code).**
  - Weak: the parents' resolution, since a plain read resolves byte-identical copies alike;
    `argMax` itself is unobservable on byte-identical copies, the amendment's own premise.
  - Covered: the `query_log` check, red before and green after.
  - List 2: none.
  - List 3: renamed internal fields; `ORDER BY launch_time`; `GROUP BY event_id` against
    `FINAL`'s key, which differ only for one event id with two times, none under SPEC-017's
    byte-identical resends. No change to authentication, cryptography, privileges or what the
    agent collects.
  - The clock filter: fixed.
- **#185 (code).**
  - (1) Weak: the 10 s margin is not asserted, and the boundary is exercised only by the probe.
    It does not block: the margin is about 20 times CI's body (513 ms), and a slower body fails as
    before, never green by mistake.
  - (2) and (3): covered.
- **#148 (code).**
  - Both cases covered.
  - Out of scope: `capture_ac_006_elevated_shutdown` asserts only that no ETW session is left; the
    1024 case waits for a batch in flight on purpose.
  - List 3: the new helper module (one test per binary with a global subscriber); coupling to
    the log line's text, which fails loud at 10 s; the install case's refactor, checked as the same
    spawn with the anchor kept alive.
  - None blocks.
- **#186 (code).** Criteria 1 to 3 were weak or held by inspection alone. Fixed by the
  permissions test; criterion 1's effect is PR #218's deploy-ci run.
- **#132 (code).**
  - No contradiction.
  - Weak: the published builds' arguments are read as text, not from a built image. Accepted with
    the probe, a `FROM scratch` image and its labels with and without the argument.

## Gates and CI

### Local gates

Each step's exit code was read on its own line before each commit.

- **#183 (`9847708`).**
  - Ingest typecheck 0, lint 0, build 0, the entrypoint check ok.
  - `pnpm test`: `Test Files 4 failed | 106 passed | 2 skipped (112)`, `Tests 4 failed | 604
    passed | 4 skipped (612)`. The four are the unelevated capture marquees.
- **#184 (`7e7b2ae`).**
  - The same steps 0.
  - `4 failed | 107 passed | 2 skipped (113)`, `4 failed | 605 passed | 4 skipped (613)`.
  - Deploy: 95 tests, 91 pass, 4 skipped; `licences admitted: 438 packages`.
- **#185.**
  - Api typecheck, lint, build and the entrypoint check 0.
  - `Test Files 79 passed (79)`, `Tests 747 passed (747)`.
  - Deploy: 95, 91, 0 failed, 4 skipped.
- **#186.**
  - The verdict tool's tests 116/116, `test-shards` 28/28, `release-workflow.test.mjs` 13/13.
  - Deploy: 96 tests, 92 pass, 4 skipped.
- **#148 (on `e11633d`'s base; no Rust input changed after).**
  - `cargo fmt --all -- --check` 0, `cargo clippy --all-targets --all-features -- -D warnings`
    0.
  - `cargo test --all` 0: 781 passed, 0 failed, 11 ignored.
  - `agent-version-matrix.mjs` 0.
  - Deploy: 96, 92, 4 skipped.
- **#132 (`dc465b6`, before its rebase over #185's api test and #148's agent tests).**
  - Ingest: 4 failed (the marquees), 107 passed, 2 skipped (113); 605 passed, 4 skipped (613).
  - Api: 79/747.
  - Dashboard build, typecheck, lint and test 0: `26 passed (26)`, `668 passed (668)`.
  - Deploy: 110 tests, 106 pass, 4 skipped.

### The elevated gates (Manuel's runs)

- **Gate 1, r.** Above.
- **Gate 2, #61.** Above.
- **Gate 3, #183's tree** (`9847708`, tree `c6f1738`).
  - Elevation `S-1-16-12288`; status empty; no `CGAgent` session before.
  - The release build: exit 101, `cl.exe` exit 2 on `ring`'s `gfp_p384.c`. Read green by Manuel's
    decision above.
  - `--ignored`: 11 passed, exit 0.
  - Vitest: `Test Files 112 passed (112)`, `Tests 610 passed | 2 skipped (612)`, exit 0.
    detect_ac_001: probe `…\winword.exe`, child `…\powershell.exe`, `drained 5 rows in 1 cycles`,
    `detect_marquee_elapsed_seconds` 35.372.
  - No session after.
- **Gate 4, #184's tree** (`e11633d`, tree `59e876d`; `C:\tmp\s111-gate4.ps1`, 17:04 to 17:24
  +01:00).
  - **Before the run.** `net session` answered "No hay entradas en la lista."; elevation
    `S-1-16-12288`; `git status --porcelain` empty; Docker 29.1.2; no `CGAgent` session.
  - **The release build:** `Finished release profile [optimized] target(s) in 2m 54s`, exit 0;
    `cg-agent.exe` written 06/12/2026 17:07:06, SHA-256 `D6D15EE5…8F54CB`. It was built in the
    worktree's own `target/`.
  - **`--ignored`:** exit 0, 11 passed: auth_ac_012, capture_ac_006's elevated case, the four
    `real::` cases of install_ac_009, net_ac_008, net_ac_009, process ac_004, ac_007 and ac_009.
  - **Vitest:** `Test Files 113 passed (113)`, `Tests 611 passed | 2 skipped (613)`, exit 0.
    - The marquees, each passed:

      | File | Time |
      |---|---|
      | `auth-ac-013` | 26041 ms |
      | `detect-ac-001` | 40822 ms |
      | `net-ac-010` | 25712 ms |
      | `spec-005` | 40710 ms |
      | `ac-001-marquee` | 4735 ms |
      | `late-ac-009` | 246 ms |

    - detect_ac_001's lines:
      - `detect_ac_001 captured image_file_name — probe:
        C:\Users\manul\AppData\Local\Temp\cg-detect-probe-wHXjjL\winword.exe; child:
        C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
      - `detect_ac_001 drained 28 rows in 1 cycles; capture checked at 35.269 s, drained at
        35.405 s`;
      - `detect_ac_001 alerts from other rules (logged, not asserted): 0`;
      - `{"level":"info","detect_marquee_elapsed_seconds":35.417,"alerts_read":true}`.
    - spec_005: `launch: C:\Windows\System32\cmd.exe; terminate: cmd.exe`.
  - **After the run.** Status empty and no `CGAgent` session. `e11633d` landed with this tree.

### CI (the session's ledger)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| `3c3ad2f` | `main` | push (start) | `3917900` | ALL GREEN (markdown-lint PASS 47622142013) |
| `3db979d` | `main` | push | `3c3ad2f` | ALL GREEN (markdown-lint PASS 47646355398) |
| `faeeec1` | PR #215 | pull_request | — | superseded by `9847708` (a comment, after review) |
| `9847708` | PR #215 | pull_request | — | ALL GREEN (ts-ci 47648381664, deploy-ci 47648381724) |
| `9847708` | `main` | push | `3db979d` | ALL GREEN (ts-ci 47658517008) |
| `9375032` | `main` | push | `9847708` | ALL GREEN (markdown-lint PASS 47664027988) |
| `7e7b2ae` | PR #216 | pull_request | — | superseded by `e11633d` (the clock filter, after review) |
| `e11633d` | PR #216 | pull_request | — | ALL GREEN (deploy-ci 47666425783, ts-ci 47666425809) |
| `e11633d` | `main` | push | `9375032` | FAILURES: ts-ci FAIL, job api, `sealed_ac_002` (#185), run 47674300194 |
| `91a5524` | PR #217 | pull_request | — | FAILURES: ts-ci PASS 47675955569; deploy-ci FAIL 47675955541, `deploy_ac_021`'s 403 (#186), its re-run the same |
| `3473605` | PR #218 | pull_request | — | superseded by `ca848ca` (the permissions test, after review) |
| `ca848ca` | PR #218 | pull_request | — | ALL GREEN (ci-tools 47678731901, deploy-ci 47678731932) |
| `ca848ca` | `main` | push | `e11633d` | ALL GREEN (ci-tools 47679978259) |
| `b32685f` | PR #217 | pull_request | — | ALL GREEN (deploy-ci 47680045672, ts-ci 47680045378) |
| `b32685f` | `main` | push | `ca848ca` | ALL GREEN (ts-ci 47681098964) |
| `35205be` | PR #219 | pull_request | — | ALL GREEN (deploy-ci 47682248330, package-ci 47682248339, rust-ci 47682248359, ts-ci 47682248367) |
| `35205be` | `main` | push | `b32685f` | ALL GREEN (package-ci 47684086220, rust-ci 47684086224, ts-ci 47684086256) |
| `c11bf2d` | PR #220 | pull_request | — | ALL GREEN (deploy-ci 47686010855, ts-ci 47686010680) |
| `c11bf2d` | `main` | push | `35205be` | ALL GREEN (ts-ci 47687164384) |

- **`main`'s red on `e11633d`** was fixed by `b32685f` (hard rule, option 1). The workflow fix
  `ca848ca` landed on the red `main` first, since #185's pull request could not pass deploy-ci
  without it. No red was accepted as debt.
- **`feat/s111-sizing-harness`'s push** (`dddb4a0`) had no pull request open and ran no workflow.
- **This close's commit** is in the ledger, `C:\tmp\s111-ci-ledger.md`; its verdict is reported in
  the chat that pushed it.

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | #132's | 113 | 613: 4 failed (the capture marquees), 605 passed, 4 skipped |
| `services/ingest`, elevated (gate 4) | #184's | 113 | 613: 611 passed, 2 skipped (the `skipIf(win32)` pair) |
| `services/api` | — | 79 | 747 passed |
| `dashboard` | — | 26 | 668 passed |

- **`cargo test --all`, unelevated:** 781 passed, 11 ignored. The agent's `--ignored` tests,
  elevated: 11 passed.
- **The deploy tests:** 110, 106 passed, 4 skipped. The licence check: 438 packages.

## Debts

- **Closed:**
  - **#21,** by `9847708` (PR #215): `NotImplementedError` and the marquees' red-phase comments
    removed;
  - **#132,** by `c11bf2d` (PR #220);
  - **#148,** by `35205be` (PR #219).
- **Opened and closed in the session:**
  - **#183,** the parent queries' parameter outgrew ClickHouse's form limit at N = 500, so that
    every cycle failed: SPEC-016 Amendment 2026-12-06 (`3db979d`), closed by `9847708`;
  - **#184,** the parent queries read the org's whole look-back day under `FINAL` on every cycle:
    ADR-0012 and SPEC-018 Amendments 2026-12-06 (`9375032`), closed by `e11633d`;
  - **#185,** `sealed_ac_002`'s TOTP step boundary, closed by `b32685f`;
  - **#186,** deploy-ci's token and the attestations API, closed by `ca848ca`.
- **Destinations changed:**
  - **#25 and #35** keep the sizing note's measurement, on a host that holds a step's set-up.
    Their harness is on `feat/s111-sizing-harness`;
  - **#61** goes to step 7's isolated machine, the development host having lost nothing.
- **Not reached:** #133, the dashboard image's traced TypeScript, which needs the image built and
  run. Its destination is unchanged.
- **Open at close: 40.**

## Waiting on Manuel

1. **Unchanged from Session 110:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.
2. **The host for #25's and #35's measurement.**
   - Three tries on the development host stopped in a step's set-up. The third came after Manuel
     closed his browsers.
   - The next try needs a host with about 5 GB to spare for two minutes, then for the step: the
     development host freshly started, with Docker alone and nothing else open, or another
     machine. He chooses.
3. **The Session 109 watcher** that Session 110 left running no longer runs (checked at this
   close).

## How Session 112 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs (`dependency-audit` at 06:17 UTC and `deploy-ci` at 06:41 UTC on
     2026-12-07) carry `main`'s tip: read them with step 4.
2. **The detection read model changed twice.**
   - The parent queries select by the batch's pairs (SPEC-016 Amendment 2026-12-06), and collapse
     by event with `GROUP BY event_id` + `argMax(_, arrived_at)`, not `FINAL` (ADR-0012 and SPEC-018
     Amendments 2026-12-06).
   - A change there reads both. No alias may name a column the query filters on.
3. **#25 and #35.**
   - **The measurement.** It runs on the host Manuel names (*Waiting on Manuel*, 2), with
     `feat/s111-sizing-harness` (`dddb4a0`): `C:\tmp\s111-sizing-run3.sh` is its launcher, with
     the guard.
   - **Then the decisions.** #25 and #35 are decided against the note's thresholds, each change
     under a contract of its own, and the harness lands.
   - **Before it lands** it needs:
     - a local gate;
     - a fresh review of `cb1d0ee` and `dddb4a0`;
     - a pull request;
     - and, beside it, the measurement files of r and #61 (`C:\tmp\s111-measure-r.test.ts`,
       SHA-256 `5847ec3b…6492`; `C:\tmp\s111-measure-61.test.ts`, `cbbc0cef…910b`). They import
       `./helpers/…` from `test/`, so they need a place and paths of their own.
4. **#61's release numbers** are step 7's, on the isolated machine, with the same measurement.
5. **The remaining sweep:** #133.
6. **Reminders kept from Session 109:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again.
