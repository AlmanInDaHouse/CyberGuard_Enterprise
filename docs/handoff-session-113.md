# Handoff — Session 113

Session 113, 2026-12-07 to 2026-12-08, worked roadmap step 6 in the order its prompt gave, after
fixing a red weekly run on `main`.

- **The weekly `dependency-audit` of 2026-12-07 turned `main`'s tip red:** two advisories of
  2026-12-06 against `serde_json` 1.0.149. `serde_json` moved to 1.0.157 (`716728b`, PR #223),
  after Manuel's elevated gate on its tree.
- **#133 closed:** SPEC-023's Amendment 2026-12-08 (`a79d68c`), then the dashboard image without
  the TypeScript compiler (`f44e246`, PR #224).
- **#187 measured, not decided:** a projection of `cges_events` (option A, Manuel's first choice)
  keeps, through merges, the rows the table drops, and is out. A table a materialized view fills
  (option B) was measured and does not follow the batch as the queries are written. #187 stays
  open for SPEC-023's Linux baseline, with #188. The experiment landed (`9afcf84`, PR #225).
- **Two debts opened:** #189 (the tests' exclusive holds of a fresh file race another process;
  its fix is on `fix/s113-test-holds`) and #190 (`install_ac_013_interrupted` fails on this host
  since about 02:30Z on 2026-12-08, environmental; Manuel accepted it as this debt).

The CI line had no live session at any push (`ListAgents`), so there was nobody to message;
`main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `246b37b`, Session 112's close. The tree was clean, with no
  stash.
  - **Branches:** `main`, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 246b37b --before
    f433976`) gave `markdown-lint → PASS` (run 47873706187), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 40 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-112.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-07 had not fired at 17:45Z. They fired on `246b37b`:
    `dependency-audit` **failed** (run 47902829376, 19:44Z) and `deploy-ci` passed (run
    47908675060). Read at 01:57Z on 2026-12-08. The run of 2026-12-14 does not exist yet.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **The host's disk.** C: had 7.2 GB free and Docker's `docker_data.vhdx` 149.9 GB (139.6 GiB)
  with 115 GiB used inside the VM. By Manuel's choice, Claude Code removed two of CyberGuard's
  own caches, `docker buildx rm cg-release` (2.9 GB) and the volume `cg-linux-target` (20.4 GB),
  and stopped Docker Desktop. On stopping, the disk file shrank to 117.1 GiB and C: rose to 31.8
  GB free. The compaction (`C:\tmp\s112-compact.ps1`) was not logged: its log is Session 112's.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `716728b` | PR #223, by fast-forward, after Manuel's elevated gate on its tree | `serde_json` 1.0.149 → 1.0.157 |
| `a79d68c` | docs only, straight to `main` | SPEC-023's Amendment 2026-12-08 (#133) |
| `f44e246` | PR #224, by fast-forward | #133 |
| `9afcf84` | PR #225, by fast-forward | the parent store experiment (#187) |
| this close's commit | docs only | the session's close |

- **Branches at the close:**
  - `main`;
  - `fix/s113-test-holds` at `bcc5209`, on origin with no pull request (no workflow runs): #189's
    fix, cut from `716728b`, to rebase onto `main` and land once #190 is resolved;
  - the CI line's `cg-ci-land`, detached at `a0214a5`.
  - The branches of PRs #223, #224 and #225 are deleted, local and on origin, and GitHub records
    each PR as merged.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-023's catalog entry gains its Amendment 2026-12-08.

## The weekly red: `serde_json` (`716728b`, PR #223)

- **The run.** `dependency-audit`'s `cargo audit` job (job 146919998732) found:
  - RUSTSEC-2026-0649, "Deserializing RawValue from Map skips JSON validation";
  - RUSTSEC-2026-0650, "Parsing Value from untrusted input can overflow stack";
  - both of 2026-12-06, on `serde_json` 1.0.149, which `cg-agent` and `cg-setup` link, each
    "Upgrade to >=1.0.157". The other four jobs passed.
- **The fix,** `docs/security/dependency-review.md`'s first: `cargo update -p serde_json`, within
  both manifests' `"1.0"`. Only `serde_json` moved (1.0.149 → 1.0.157, its dependencies
  unchanged); no crate was added.
- **Red evidence:** `cargo audit -f` on `main`'s lock: exit 1, both ids. On the branch: exit 0,
  the four allowed warnings CI prints (astral-tokio-tar, chrono, pin-project-lite, sha2).
- **No debt number:** the move is recorded here, as Session 72 recorded its moves of `rustix`
  and `tokio` inside #159's row.

## #133: the dashboard image without TypeScript

### The measurement

- **The image built from `716728b`** shipped `typescript` 5.9.3 at
  `/app/node_modules/.pnpm/typescript@5.9.3/node_modules/typescript`, 8.7 MB of the 47.5 MB under
  `/app`, with pnpm's link at `/app/node_modules/.pnpm/node_modules/typescript`. Its notices named
  it (`THIRD-PARTY-NOTICES:2846`).
- **The cause, in Next 15.5.28's source:**
  - with `output: "standalone"`, the server's trace adds `next/dist/server/next.js` and
    `start-server` and drops `TRACE_IGNORES` (`dist/build/collect-build-traces.js:136-141`,
    `:185`);
  - `next.js` requires the configuration loader (`dist/server/next.js:28`), which imports
    `dist/build/next-config-ts/transpile-config.js`, whose `require(require.resolve('typescript'))`
    (`:41-63`) runs for a `next.config.ts` alone (`dist/server/config.js:1087`);
  - the standalone server reads `__NEXT_PRIVATE_STANDALONE_CONFIG`, which `server.js` writes, and
    returns before reading a file (`dist/server/config.js:1032-1043`).
  - A Windows build, without standalone, traces no `typescript`: the local `.next`'s traces held
    none.
- **The experiment,** an image built from a `git archive` of `716728b` with the exclusion added
  in that copy alone: no `node_modules/typescript` path in the image, 12 packages in place of 13,
  `/app` at 38.8 MB, the notices naming no `typescript`.

### What landed

- **`a79d68c`, SPEC-023's Amendment 2026-12-08:** the image carries no TypeScript compiler; the
  build leaves it out of what Next traces, not by deleting files after; the build's install keeps
  it; deploy_ac_019's image test asserts it, and its read-only run of the image is the proof.
- **`f44e246`:**
  - `dashboard/next.config.mjs`: `outputFileTracingExcludes` with the key `"**"` (which names the
    server's trace, `next-server`, and every route's): `**/node_modules/typescript` and
    `**/node_modules/typescript/**`;
  - `deploy/docker/test/images.test.mjs`, *carries no TypeScript compiler*: no `typescript`
    package below `/app/node_modules`, and `find / -xdev -path '*/node_modules/typescript'` as
    root prints nothing.
- **Red evidence:** the test against the image of `716728b`: `actual: [ 'typescript 5.9.3' ]`.
  Against the branch's image: the dashboard image's 15 tests passed, the read-only run among them.
  deploy-ci's run of PR #224 logged `ok 4 - runs Next's standalone server read-only` and `ok 6 -
  carries no TypeScript compiler`.
- **The notices of the new image** name no `typescript`; their Apache License texts went from 39
  to 38 occurrences, other packages under Apache-2.0 remaining.

## #187: the parent queries' own store, measured

The experiment is `services/ingest/bench/parent-store.ts` (`9afcf84`), on ClickHouse 24.8.14.39
in a container of its own; its lines are `C:\tmp\s113-187-checks.jsonl`,
`C:\tmp\s113-187-checks2.jsonl`, `C:\tmp\s113-187-table.jsonl` and
`C:\tmp\s113-187-index.jsonl`.

### Option A, a projection of `cges_events` (Manuel's choice, with the experiment first)

- **`ADD PROJECTION`** on the table as the bootstrap makes it is refused: "Projection is fully
  supported in ReplacingMergeTree with deduplicate_merge_projection_mode = throw. Use 'drop' or
  'rebuild' option of deduplicate_merge_projection_mode." With `rebuild` set, it is accepted.
- **The checks, twice, with the same counts:**

  | Check | Table rows, before → after | Projection rows, before → after |
  |---|---|---|
  | A resend's copies, `OPTIMIZE FINAL` | 2000 → 1000 | 2000 → 2000 |
  | Rows past a 7-day process period, at a merge | 1000 → 1000 | 1500 → 1500 |
  | The same, at the bootstrap's change of period (`MATERIALIZE TTL`) | 1000 → 500 | 1000 → 500 |

  - In the second row the table had dropped the 500 expired process rows at the insert already;
    the projection kept them from the insert and through the merge.
  - The optimizer used the projection for both queries (`query_log.projections` =
    `cyberguard.cges_events.p_parent_lookup`), with the same results, reading 73 728 rows in place
    of 200 000.
- **A is out,** as the condition of Manuel's choice said: process rows past
  `CG_RETENTION_PROCESS_DAYS` would stay on disk inside the table, and no count of the table would
  show them. The experiment's *cost* phase was not run.

### Option B, a table a materialized view fills (Manuel's choice after A, measured only)

- **Its own deduplication and retention,** on a table of its form fed directly: 2500 rows, 1000
  after `OPTIMIZE FINAL`, none past its period.
- **At T/2,** 23 hours of history at N = 500 inserted with the view in place:

  | | `cges_events` | the copy, `process_parents` |
  |---|---|---|
  | Rows, bytes | 24.2 M, 1.36 GB | 22.2 M, 0.85 GB (62 % more for the process data) |
  | Launches query, the production form (p50) | 186 ms, 24.2 M rows | 212 ms, 17.2 M rows |
  | Terminates query (p50) | 303 ms | 230 ms |

  - An hour of process rows took 1.78 s to insert without the view, and 2.75 s with it (twice the
    rows written).
  - Filling the copy from `cges_events` an hour at a time took 29.5 s for 25 hours, with a peak
    of 179 MB.
- **The `index` phase, the cause.** With the pairs as the production array and as a subquery's
  set, on both tables, the results were the same, but `EXPLAIN indexes = 1` on the copy shows
  `process_pid in 500-element set` alone from the pair filter: `agent_id` is not used, and the
  copy reads 2086 of its 2707 granules. Launches: 147 / 148 ms on `cges_events`, 152 / 184 ms on
  the copy; Terminates: 247 ms against 159 / 173 ms.
- **So B as measured does not follow the batch.** It costs 62 % more disk for the process data
  and 55 % more time on the process rows' insert, and saves a third of the Terminates query alone.

### What the record leaves for the decision

- **#187 stays open** for SPEC-023's Linux baseline: T and 2T with the 2026-12-07 driver. If the
  cycle does not hold there, B, designed with #188's batching, so that the view does not add a
  part per POST.
- **Before B is chosen:**
  - a form of the pair filter whose key analysis uses `(agent_id, process_pid)`, measured;
  - the copy's retention in `applyRetention` (`services/ingest/src/db/clickhouse-bootstrap.ts`),
    which rewrites the two tables it knows and would leave the copy's period behind (the code
    reviewer's item 9);
  - its grants (ingest alone) and its place in `docs/operations/data-protection.md`.

## Debts #189 and #190: the host's file races

- **#189.** `cargo test --all` on the fix's branch (02:01Z) failed one test:
  `package_preflight_a_migration_variable_is_28_before_any_other_input`, `held: Os { code: 32 }`
  at `agent/cg-setup/tests/package_preflight.rs:427`. That is the test's own exclusive open of a
  fixture it had just written, before any product code runs.
  - It failed in 1 of 5 runs on the branch and 1 of 8 on `246b37b`'s tree; Defender's real-time
    protection is on.
  - Four tests hold a fresh file with `share_mode(0)`: `package_preflight.rs`'s two and
    `install_ac_013_interrupted.rs`'s two. The fixtures' `hold` shares reading and is not at risk.
  - **The fix, `bcc5209`:** a `hold_exclusive` helper in each file retries error 32 alone, every
    50 ms for up to 5 s; any other failure, or the last one, fails the test. `package_preflight`
    then passed 30 runs of 30.
  - **Not landed:** its other file, `install_ac_013_interrupted.rs`, fails on this host for #190.
- **#190.** From about 02:30Z on 2026-12-08, `install_ac_013_interrupted` fails on this host on
  `716728b`'s tree and later, with and without #189's change:
  - in parallel, `install_ac_013_a_completion_an_oplock_makes_wait_is_cancelled`, a rename an
    oplock makes wait taking 10.24 s against `assert_waited`'s bound of 10 s (`main`'s
    `install_ac_013_interrupted.rs:2322`), in 9 runs of 9, 4 of them on `main`'s tree;
  - serially, with #189's change, three others: a rename that waited 27.8 ms (the oplock did not
    hold it), `Restrict("server-ca.pem")` at `:993`, and
    `a_second_interruption_keeps_the_record` at `:1029`;
  - alone, the first passes (1.1 s).
  - **The same binary on the same tree passed 73 of 73 at 02:0xZ** (this session's gate), and
    rust-ci passed it on PR #223 and on `716728b`'s push.
  - Ruled out: a Defender scan (none since 2026-12-07 14:26), a process Manuel's elevated gate
    left (none), the CPU (3 %). The pattern, oplocks that do not hold or hold too long, points at
    another process opening files under `%TEMP%`; not proved.
  - **Manuel accepted it as debt #190** on 2026-12-08, with his choice to rerun it after a reboot.

## Decisions

### Manuel's

- **2026-12-08, "Borrar cachés CG + compactar (Recommended)":** the two CyberGuard caches
  removed, Docker Desktop stopped, and the compaction left to him.
- **2026-12-08, "A con experimento (Recommended)":** #187's projection, after the experiment.
- **2026-12-08, "Ya la he ejecutado"** to the compaction: Claude Code found no log of a run of
  this session (the log is Session 112's), and C: unchanged at 31.8 GB, and said so; it went on
  without the compaction.
- **2026-12-08, "Reiniciar luego, repetir (Recommended)":** #189 waits for the rerun of
  `install_ac_013_interrupted` after a reboot.
- **2026-12-08, "C, y medir B ahora (Recommended)":** after A failed, #187 stays open for the Linux
  baseline, and B measured as an experiment.
- **2026-12-08, "Aceptarla como deuda #190 (Recommended)":** the host's failure of
  `install_ac_013_interrupted` accepted as debt #190.

### Anticipated (Claude Code)

1. **The weekly red before step 6's work,** as `docs/security/dependency-review.md` says, with no
   debt number (Session 72's precedent).
2. **#133's exclusion inside Next's tracing,** with the key `"**"`. Discarded: deleting the files
   after the build, which the notices would have to follow by hand. The SPEC amendment landed
   before the code.
3. **#133's test asserts the package and every `node_modules/typescript` path,** not Next's own
   modules named for TypeScript. Discarded: asserting those modules exist, which would make a
   clarifying sentence a requirement.
4. **#187's experiment shapes.** Small checks read through the parts' row counts. B measured with
   the production query forms, its view filling it during the history's insert. A's *cost* phase
   not run once its checks failed.
5. **#189's fix retries error 32 alone,** at the four exclusive holds. Discarded: retrying in the
   fixtures' `hold`, which shares reading.
6. **The experiment landed as its own pull request,** as Session 112 landed its experiments.

### Reactive corrections

- **The `package_preflight` failure** of the fix's gate: diagnosed as the test's own exclusive
  open, reproduced on `main`, opened as #189.
- **`install_ac_013_interrupted`'s failure:** reproduced without the change, compared with the
  02:0xZ pass, and put to Manuel as a stop (#190).
- **`hold` was already a name** in `install_ac_013`'s fixtures: the helper is `hold_exclusive`.
- **The forced reads through the projection** fail on a single granule ("No projection is used"):
  the checks' evidence is the parts' row counts.
- **B's copy read most of its rows:** the `index` phase and `EXPLAIN` were added to find why.
- **The experiment's three typing errors** (`tsc`), fixed before it ran.
- **The local deploy step** first named a list of test files that did not exist; it uses
  `ls ... | grep -v images.test.mjs`, CLAUDE.md's form.
- **`git commit -F -` could not read standard input** in this shell (`/proc/self/fd/0`), and the
  following `git switch` carried the staged change to `main`; it was taken back to its branch and
  committed from a message file. Nothing was lost.
- **A ledger line was lost** to a `git rev-parse` with two arguments that ended its chain; it was
  written again.
- **Slips of discipline:**
  - one edit script, and the first pull request's body, were written through heredocs holding
    backslashes;
  - one `node -e` edit of the experiment held backslashes;
  - each applied as meant, and the later edits went through Write and Edit.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt, in an
isolated worktree, removed after; Claude Code checked the worktrees, the branches and the reflog
after each review.

- **`serde_json` (code).**
  - Claude Code's matrix:
    - both advisories cleared: `cargo audit`, red on `main`'s lock, green on the branch;
    - within the declared range: both manifests' `"1.0"`;
    - only the intended crate moved, and none added: the lockfile diff;
    - no advisory ignored: no `audit.toml`;
    - the elevated gate: Manuel's run, below.
  - **The reviewer:** no defect; the checksum matched the crate's; the elevated gate and the
    upstream changelog named as open. Dispositions: the gate ran; the changelog not read, CI and
    the gate cover the behaviour.
- **SPEC-023's Amendment 2026-12-08 (text).**
  - List A: none.
  - List B, each disposed:
    - the handoff cited before it exists: it lands with this close;
    - the measurements not checkable in the worktree: Claude Code's measurement, here;
    - the mechanism unproven: the experimental image showed it;
    - the `.pnpm` link: the test searches the whole filesystem;
    - the notices: the new image names no `typescript`.
- **#133 (code).**
  - Claude Code's matrix:
    - item 1, no package: *carries no TypeScript compiler*, red on `716728b`'s image;
    - item 1, no path: the same test's `find`; `716728b`'s image held two paths;
    - item 2: `next.config.mjs`, no Dockerfile change;
    - item 3: the build passed with its type-check;
    - item 4: the read-only run passed on the new image, locally and in deploy-ci.
  - **The reviewer:** lists 2 and 3 empty. Weak:
    - Next's own modules not asserted (Anticipated 3);
    - item 2 shown indirectly (by construction; a failed exclusion turns the test red);
    - the notices' omission (measured: 0);
    - the Apache-2.0 standard text (the notices tests passed, 38 texts remain).
- **The experiment (code).** An instrument whose numbers are here; no assertions by design. The
  reviewer's points:
  - the copy's period outside `applyRetention`: kept for B's contract;
  - the projection's use not shown: it is, `query_log.projections`;
  - the checks' Terminates empty: that comparison is vacuous, and the T/2 runs compared 156;
  - B's own checks fed the table directly, not through the view: a limit, stated;
  - "step 3 passes trivially": it did not, the projection held 1500 rows against the table's
    1000;
  - erasure: the product has no per-person erasure (`docs/operations/data-protection.md`,
    *Erasure*), and a copy lives in the same volume.
- **#189's fix:** not reviewed yet; it is reviewed when it lands.

## Gates and CI

### Local gates

Each step's exit code was read on its own line before each commit.

- **`serde_json` (`716728b`).** `cargo fmt --check` 0; `cargo clippy --all-targets --all-features
  -D warnings` 0; `cargo test --all --no-fail-fast`: 780 passed, 1 failed (#189), 11 ignored; the
  agent version matrix 0; `cargo build --release --bin cg-agent` 0; `cargo audit` 0; deploy: 110
  tests, 106 pass, 0 fail, 4 skipped; `licences admitted: 438 packages`.
- **#133 (`f44e246`).** `pnpm install --frozen-lockfile` 0; the dashboard's build 0, typecheck 0,
  lint 0, `Test Files 26 passed (26)`, `Tests 668 passed (668)`; licences 438; deploy 110, 106, 0,
  4; the dashboard image's 15 tests against the branch's image; `markdownlint-cli2` on the SPEC and
  the catalog 0 issues, exit 0.
- **The experiment (`9afcf84`).** Ingest typecheck 0, lint 0, build 0, `entrypoints ok`; `Test
  Files 4 failed | 109 passed | 2 skipped (115)`, `Tests 4 failed | 611 passed | 4 skipped (619)`,
  the four capture marquees as CLAUDE.md's *Environment facts* say (exit code 1;
  `identity.json`); the bench README 0 issues.

### The elevated gate (Manuel's run of `C:\tmp\s113-gate1.ps1`)

- **Before:** `net session` answered "No hay entradas en la lista."; elevation `S-1-16-12288`;
  branch `fix/s113-serde-json-advisories`, `716728b4c2dd2b8d33181d4afbb9f25cb77ae00e`, tree
  `e4e72bf5bdba5c54c8900eb8461367edaa0b813a`; status empty; Docker 29.1.2; C: 29.0 GB.
- **The release build:** `Finished release profile [optimized] target(s) in 38.87s`, exit 0;
  `cg-agent.exe` written 08/12/2026 3:13:12, SHA-256 `377C32E7…0CDE7B`.
- **`--ignored`:** exit 0, 11 passed, 0 failed.
- **Vitest:** `Test Files 115 passed (115)`, `Tests 617 passed | 2 skipped (619)`, exit 0.
  - detect_ac_001: `captured image_file_name — probe: ...\cg-detect-probe-41Zyqm\winword.exe;
    child: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`; `drained 56 rows in 1
    cycles; capture checked at 35.251 s, drained at 35.38 s`; `alerts from other rules (logged,
    not asserted): 0`; `detect_marquee_elapsed_seconds: 35.392`.
  - spec_005: `launch: C:\Windows\System32\cmd.exe; terminate: cmd.exe`, 35.231 s of 45.
- **After:** status empty, no `CGAgent` session, C: 27.5 GB. `716728b` landed with this tree, the
  tree PR #223's run tested.

### CI (the session's ledger, `C:\tmp\s113-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| `246b37b` | `main` | push (start) | `f433976` | ALL GREEN (markdown-lint 47873706187) |
| `246b37b` | `main` | schedule | — | dependency-audit FAILURE 47902829376; deploy-ci success 47908675060 |
| `716728b` | PR #223 | pull_request | — | ALL GREEN (dependency-audit 47968742969, deploy-ci 47968742837, package-ci 47968742874, rust-ci 47968743366, ts-ci 47968742810) |
| `716728b` | `main` | push | `246b37b` | ALL GREEN (dependency-audit 47971229409, package-ci 47971229437, rust-ci 47971229510, ts-ci 47971229411) |
| `a79d68c` | `main` | push | `716728b` | ALL GREEN (markdown-lint 47974498101) |
| `f44e246` | PR #224 | pull_request | — | ALL GREEN (deploy-ci 47975242040, ts-ci 47975242126) |
| `f44e246` | `main` | push | `a79d68c` | ALL GREEN (ts-ci 47976717875) |
| `9afcf84` | PR #225 | pull_request | — | ALL GREEN (deploy-ci 47977797273, markdown-lint 47977797143, ts-ci 47977797168) |
| `9afcf84` | `main` | push | `f44e246` | ALL GREEN (markdown-lint 47979172513, ts-ci 47979172488) |

- `fix/s113-test-holds` (`bcc5209`) was pushed with no pull request open: no workflow ran.
- **This close's commit** is in the ledger; its verdict is reported in the chat that pushed it.

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | `9afcf84`'s | 115 | 619: 4 failed (the capture marquees), 611 passed, 4 skipped |
| `services/ingest`, elevated | `716728b`'s | 115 | 619: 617 passed, 2 skipped |
| `dashboard` | `f44e246`'s | 26 | 668 passed |
| `cargo test --all`, unelevated | `716728b`'s | — | 780 passed, 1 failed (#189), 11 ignored, at 02:0xZ |

- **The agent's `--ignored` tests,** elevated: 11 passed.
- **The deploy tests:** 110, 106 passed, 4 skipped. The licence check: 438 packages.
- **`install_ac_013_interrupted`** on this host since about 02:30Z: 72 passed, 1 failed (#190).

## Debts

- **Closed:** **#133,** by `f44e246` (PR #224), its contract `a79d68c`.
- **Opened:**
  - **#189, the tests' exclusive holds of a fresh file race another process's open.** Its fix is
    `bcc5209` on `fix/s113-test-holds`. Destination: rebased onto `main` and landed, with its
    reviewer, once #190's rerun is green.
  - **#190, `install_ac_013_interrupted` fails on this host since about 02:30Z on 2026-12-08,
    environmental, its cause not diagnosed.** Accepted by Manuel on 2026-12-08. Destination: the
    rerun after his reboot. Green: it closes, and #189 lands. Red: the next session diagnoses it.
- **Destination changed:** **#187.** Option A measured and discarded (it keeps expired rows and
  duplicates through merges); option B measured, and not following the batch as the queries are
  written. It waits for SPEC-023's Linux baseline at T and 2T, with #188; B's contract first needs
  the pair's key analysis, the copy's period in `applyRetention`, its grants and its place in
  `data-protection.md`.
- **Open at close: 41.**

## Waiting on Manuel

1. **A reboot of the host,** then the rerun of `install_ac_013_interrupted` (#190), which
   decides the landing of #189.
2. **Docker's data disk:** the compaction is still available, `C:\tmp\s112-compact.ps1`, elevated,
   with Docker Desktop quit (about 25 GB more).
3. **Unchanged from Session 112:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 114 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **#190, then #189.**
   - After Manuel's reboot, run `cargo test -p cg-agent --test install_ac_013_interrupted` on
     `main`, twice.
   - If it passes, close #190, rebase `fix/s113-test-holds` onto `main`, run its gate and its
     reviewer, and land #189 through a pull request.
   - If it fails, diagnose it before anything under `agent/` lands.
3. **#187 and #188** wait for SPEC-023's Linux baseline (with 2T and #61's step 7); the record
   above lists what B's contract needs first.
4. **Reminders kept from Session 109:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
5. **New:** a bump of `next` also reruns the dashboard image's *carries no TypeScript compiler*,
   since its exclusion follows Next's tracing.
