# Handoff — Session 118

Session 118, 2026-12-09, ran Session 117's *How Session 118 resumes*. Manuel had not ratified #180's
amendments, so the session took roadmap step 6's items whose destination it could meet.

- **#138:** detect_ac_001's residuals, under SPEC-006's Amendment 2026-12-09 (`dcf203f`), then the
  marquee (`f42db8b`, PR #233), after Manuel's elevated gate on its tree.
- **The dependency sweep.** `pnpm audit` over every dependency listed advisories that CI's audit,
  high or critical in production and critical elsewhere, lets pass:
  - **the development half** (`dcb5524`, PR #234): vite, vitest, ws and markdown-it moved past
    theirs; #110 narrowed;
  - **the production half, #195,** opened and closed: nodemailer, fast-uri and next (`cdfd947`,
    PR #235), after Manuel's elevated gate on its tree.
- **#196,** opened and closed (`0a26eec`, PR #235's first commit): detect-cycle-stores failed in
  the full local suite, on a step back of ClickHouse's clock. This host's Docker VM clock steps back
  0.6 to 2.5 s about every 27 s (*The measurements*).
- **#180:** on owner review at the close; Manuel ratified it after the close, and its amendments landed (`1b5867e`, *After the close*).

The CI line had no live session at any push to `main` (`ListAgents` before each), so there was
nobody to message; `main` was read again before each landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `a7311be`, Session 117's close. The tree was clean, with no
  stash.
  - **Branches:**
    - `main`;
    - the owner-review branch `docs/s116-180-superseded-fallback` (`86eeea1`), which
      `docs/handoff-session-117.md` names;
    - the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at `a0214a5`, which
      `docs/handoff-ci-line-5.md` names.

    No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha a7311be --before
    df4c86d`) gave `markdown-lint → PASS` (run 48218816361), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 38 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-117.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-09).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 15.5 GB free at the start. Docker Desktop was started by the
  session.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `dcf203f` | docs only | SPEC-006 Amendment 2026-12-09 (#138) |
| `f42db8b` | PR #233, by fast-forward | #138: detect_ac_001's residuals |
| `dcb5524` | PR #234, by fast-forward | the development dependencies past their advisories (#110) |
| `0a26eec` | PR #235's first commit, by fast-forward | #196: detect-cycle-stores' stamps |
| `cdfd947` | PR #235, by fast-forward | #195: the production dependencies past their advisories |
| this close's commit | docs only | the session's close |

- **Branches at the close:**
  - `main`;
  - the owner-review branch `docs/s116-180-superseded-fallback` (`86eeea1`), unchanged at the close, deleted after it (*After the close*);
  - the CI line's `cg-ci-land`, detached at `a0214a5`.

  The branches of PR #233, #234 and #235 are deleted, local and on origin, and GitHub records the
  three PRs as merged. The reviewers' worktree `C:/Users/manul/cg-s118-review` is removed.
- **Catalogs:** 22 ADRs / 28 SPECs. SPEC-006's catalog list gains its Amendment 2026-12-09.

## The measurements

- **vitest's hook on a timeout.** A throwaway test outside the suite's `include`, never committed,
  on vitest 4.1.11 and again on 4.1.12:
  - an `onTestFinished` hook ran when the test's timeout abandoned its body (`1.011` s, then
    `1.005` s, on a 1000 ms timeout);
  - it ran on a failure before the probe, with `null`;
  - the abandoned body went on running after the test ended.
  - The runner's source agrees (`@vitest/runner` 4.1.11, `runTest`: the callback's rejection is
    caught, then `test.onFinished` runs).
- **The marquee's cursor query** (`cursorPassed`), copied into a throwaway test against the suite's
  real ClickHouse: on three rows of a fresh org with the cursor after the second, it answered
  `false` for each row against the start cursor, `true` for the two read and `false` for the third.
- **The advisories,** `pnpm audit --json` at `f42db8b`: 31, of which 4 high, 20 moderate and 7 low,
  none critical, so `dependency-audit` passes.
  - Production: nodemailer 10.1.1, fast-uri 3.1.8 and 4.2.2, next 15.5.28, all moderate or low.
  - Development: vite 7.3.6, ws 8.21.0 and markdown-it 14.3.1 high; @vitest/mocker 4.1.11, glob,
    minimatch and postcss-selector-parser moderate; katex low.
  - Each fixed release was published between 2026-10-06 and 2026-11-27.
- **nodemailer 10.1.4 against 10.1.1:** the two tarballs from the registry, their integrity checked.
  - `dist/cjs/smtp-connection/index.js` reads `_supportedAuth`, `_ehloLines` and `this.secure` on
    the same lines in both; its one change masks a custom handler's AUTH command in the log.
  - The exports map is identical, and `package.json` changes only its version.
- **next 15.5.29 against 15.5.28:**
  - `packages/next/package.json` at the two tags differs only in Next.js's own version and its
    `@next` packages'. `taskfile.js` and `src/bundles/babel/packages-bundle.js` are identical, and
    v15.5.29 still pins constants-browserify 1.0.0 and querystring-es3 0.2.1.
  - The published `dist/compiled` holds the same files. 18 differ, all under `next-server/`,
    Next.js's own runtime bundles.
- **The Docker VM's clock** (#196). A container read the VM's clock every 200 ms (busybox
  `adjtimex`, nanoseconds):
  - it stepped back 6 times in 90 s, by 616 to 2515 ms, about every 27 s;
  - `adjtimex` gives `tick: 11000 us`, where the default is 10000: the VM's clock runs about 10 %
    fast, and is stepped back.
  - The VM's journal logged `Time jumped backwards` at 13:57 and from 14:40 to 14:42 (UTC).

## Debt #138: detect_ac_001's residuals (`dcf203f`, `f42db8b`)

- **The contract,** SPEC-006's Amendment 2026-12-09:
  - the probe is the Launch with its PID and its own image, the directory the run created named
    by its own name;
  - after the drain, the cursor of the org `default` must have passed a row of the child's
    `event_id`, before the alert criteria;
  - the elapsed line is written once on every run vitest ends, a timeout included, `null` before
    the probe's spawn.
- **The code,** `services/ingest/test/detect-ac-001-marquee.test.ts`:
  - an `onTestFinished` hook writes the line;
  - `probeImageEnd` matches the probe's Launch;
  - `cursorPassed` asks ClickHouse whether a copy of the child's row is not after the cursor.
  - The header comment no longer says the other marquees wrote earlier.
- **The elevated gate** on its tree (*Gates and CI*). The marquee captured the probe with its own
  path, drained 29 rows in 1 cycle, passed the cursor check and wrote
  `{"level":"info","detect_marquee_elapsed_seconds":35.95,"alerts_read":true}`.
- **What was left:** `heartbeat.ts`'s move to `agentRowText` (*Decisions*).

## The development dependencies (`dcb5524`)

- vite ^7.3.8 in the dashboard; vitest ^4.1.12 in the three workspaces, which brings @vitest/mocker
  4.1.12; ws 8.23.1 through jsdom's ^8.18.0, by `pnpm update`; the root override of markdownlint-cli2's
  markdown-it to 14.3.3.
- Nothing else moved in the lock.
- `docs/security/dependency-review.md` and #110's register row list what the development audit
  still prints: katex, postcss-selector-parser, and glob and minimatch through testcontainers'
  archiver (archiver-utils 5.0.2, its latest, requires glob 10; fixed in glob 14.0.6 and minimatch
  11.0.8). braces is no longer listed.
- No elevated gate: the ingest server does not load vitest.

## Debt #195: the production dependencies (`cdfd947`)

- **The debt:** `pnpm audit --prod` listed moderate and low advisories against nodemailer 10.1.1,
  fast-uri 3.1.8 and 4.2.2, and next 15.5.28. CI's production audit fails on high and critical
  only, so they passed.
- **The change:**
  - nodemailer pinned exactly at 10.1.4 (debt #75's rule). soar_ac_006's pinned release,
    `bounded-send.ts`'s comments and SPEC-022's version mention follow.
  - fast-uri 3.1.9 and 4.2.4, by `pnpm update` inside ajv's and fastify's ajv-compiler's ranges.
  - next ^15.5.29. `.github/scripts/vendored-licences.json` names 15.5.29 and records the
    comparison with 15.5.28.
  - SPEC-023's `Next 15.5.28's dist/build/next-config-ts/transpile-config.js` is its Amendment
    2026-12-08's record of the cause and is not edited. deploy-ci's images test checks the image
    again (*carries no TypeScript compiler*).
- **After it,** `pnpm audit --prod` lists no advisory.
- **The elevated gate,** because nodemailer runs in the detection cycle's notification
  (`docs/security/dependency-review.md`).

## Debt #196: detect-cycle-stores' stamps (`0a26eec`)

- **The failure:** its second case failed in two of the session's five full local runs, both on
  the production change's tree, with `alertsWritten` 0. It passed in three runs alone, in one
  after the four marquees, and on that tree's third full run, an instrumented one whose own
  query then failed the file's query count. The changes under test did not reach it: a cycle with no carriers
  loads neither nodemailer nor ajv.
- **The cause:** each case stamped its rows at ClickHouse's present (`clickHousePresent`), waited
  1.5 s for the session statistics, and ran a cycle with no settle margin. A step back of
  ClickHouse's clock past the stamp leaves the rows in its future, unread. The VM's clock steps
  back by up to 2.5 s (*The measurements*).
- **The fix:** the rows go in one insert that the helpers stamp 30 s before ClickHouse's present,
  as the other detection tests' inserts are (debt #41). Nothing the file asserts changes.
- **Red before green:** none on demand. A clock step shows no red on demand; the two failed runs and
  the measured steps are the evidence.

## Decisions

### Manuel's

- **#180:** ratified after the close ("ratifico", *After the close*).
- **The production change's ingest suite** (2026-12-09). Its local gate had one failure more than
  the four capture marquees, and the full rerun was stopped by the host's memory. Asked how to go
  on, Manuel chose "Repetir suite y seguir (Recomendado)": rerun the full suite, then push, CI and
  the second elevated gate. The rerun reproduced the failure, which became #196.
- **The two elevated gates:** Manuel ran `C:\tmp\s118-gate1.ps1` and `C:\tmp\s118-gate2.ps1`.

### Anticipated (Claude Code)

1. **#138 as the step 6 item due without #180.** Its destination is the next change to the marquee,
   and nothing else came due. Discarded: a session with no change.
2. **`heartbeat.ts`'s move to `agentRowText` left out.** The gate evidence rule binds a tree, and
   the move in a commit of its own would have needed a second gated tree for an output-identical
   refactor. Discarded: the move in #138's commit, which mixes two concerns. It waits for the next
   change to `heartbeat.ts`.
3. **The probe matched by its directory's own name, not its full path.** Discarded: equality with
   the path the test built, which a short-name form of `TEMP` would break.
4. **The cursor check asked of ClickHouse** (`cursorPassed`), which orders the pair (SPEC-018).
   Discarded: comparing the pair in TypeScript, which the read model never does.
5. **The elapsed line from an `onTestFinished` hook**, measured first on vitest. Discarded: a
   timeout of the test's own racing the body.
6. **The dependency sweep, both halves.**
   - The fixes are moves inside each package's major, in `dependency-review.md`'s order: development
     first, then production.
   - The fixed releases were published 12 to 55 days before.
   - Discarded: leaving the moderates, which a buyer's own scanner lists, or a major upgrade.
7. **The production half under the elevated gate.** nodemailer runs in the detection cycle's
   notification, read conservatively against `dependency-review.md`. fast-uri does not reach the
   capture path: ingest's routes declare no fastify schema, and ajv is built only by the SOAR
   loader.
8. **nodemailer at 10.1.4, the first fixed release, pinned exactly** (debt #75). Discarded: 10.6.5,
   whose private fields would need a wider reading.
9. **next's vendored table carried by comparison** with 15.5.28, at the source tags and in the
   published files. Discarded: a fresh review from nothing.
10. **SPEC-022's "nodemailer 10.1.1 reports" edited in place:** a live claim, as the anchor sweep
    `5ddec66` treated it. **SPEC-023's `Next 15.5.28` left:** a record, inside an amendment's
    *What surfaced it*.
11. **#196 fixed with the helpers' lead** (debt #41), not with a new offset parameter of
    `clickHousePresent`: the first draft added one, and was reverted once the lead was found.
12. **PR #235's two commits pushed one per push.** The second was pushed after the first's PR
    verdict and before its landing, so that no pushed commit had a pending ancestor. The second
    elevated gate ran meanwhile.

### Reactive corrections

- **The amendment's text review:** the probe's directory named by its own name, any copy of the
  child's row, and the cursor of the org `default` (List B 1 to 3).
- **Biome's `useConst`:** the hook's state became one `const` object.
- **The development change's review:**
  - glob and minimatch are fixed in 14.0.6 and 11.0.8, not 13 and 11;
  - #110's register row was updated in the same commit, with no cite of this handoff before it
    existed.
  - The commit was amended twice, its tree unchanged by the second, and force-pushed with lease
    before landing.
- **#196's first diagnosis.** After one failure the session judged it a flake, on a clock-step
  hypothesis it had not measured. The rerun Manuel chose reproduced it, and the measurement then
  confirmed the mechanism.
- **The instrumentation's own query** failed the file's query count in the diagnostic run. It was
  reverted, never committed.
- **Two `node -e` one-liners carried backslash escapes,** against the session's rule. Both ran as
  meant, and the scripts after them were written with Write.

## The reviews (CLAUDE.md compensating control 5)

Each change had Claude Code's own pass and a fresh Sonnet reviewer with the fixed prompt. Each
reviewer ran in the isolated worktree `C:/Users/manul/cg-s118-review`, detached at the change's
commit. The worktree was checked (status, HEAD) after each review and removed at the end.

### SPEC-006's Amendment 2026-12-09 (text)

- **Claude Code's pass:** each cite checked against the repo:
  - `handoff-session-50.md#debts`;
  - SPEC-018 §Data contracts and §Operational §2;
  - `BATCH_LIMIT` (`index.ts:19`);
  - the read's margin (`read-model.ts:134`);
  - the marquee's `finally` and 90 s timeout;
  - CLAUDE.md's section.
- **The reviewer, List A:** empty.
- **The reviewer, List B:**
  - fixed: the short-name path form, now named in item 1;
  - fixed: any copy of the child's row;
  - fixed: the org `default`;
  - recorded: the hook's mechanism (implementation, measured), the unproduced clock step, and the
    gate's run.

### #138 (code)

| Criterion | Test | Verdict |
|---|---|---|
| Item 1, the probe by PID and its own image | the marquee's `probeImageEnd` and find | covered by the gate run (green path); the other image's path not run |
| Item 1, a mismatch fails as a capture failure | `expect(probeLaunch)` with `CAPTURE_CAUSES` | covered |
| Item 2, the cursor past the child's row, before item 4 | `cursorPassed` after `getCursor`, before `getAlerts` | covered; both answers shown on a real ClickHouse (*The measurements*) |
| Item 3, the line once on every run, a timeout included | the `onTestFinished` hook | covered: the mechanism measured; the unelevated run wrote it once, at `0.823` |
| Item 3, `null` before the spawn | the hook | covered by the measurement |
| Unchanged criteria and timeouts | the diff | covered |

The reviewer found no contradiction. Dispositions:

- **The cursor check's false path in the marquee:** recorded. The throwaway test showed it on a real
  ClickHouse.
- **vitest's hook on a timeout:** recorded. Measured on 4.1.11 and 4.1.12, and read in the runner.
- **The 60 s budget** now includes one more round trip: recorded (39.1 s in the second gate).

### The development dependencies (code)

| Claim | Evidence | Verdict |
|---|---|---|
| Each advisory of the defect gone | `pnpm audit` after: no vite, ws, markdown-it or @vitest/mocker | covered |
| Nothing else moved | the lock's package list | covered |
| What still prints, stated | `dependency-review.md` against the audit | covered, after the fix below |

The reviewer:

- **(weak) braces dropped:** recorded. braces 3.0.3 is in the lock and no advisory lists it.
- **(weak) the glob and minimatch claims:** fixed: 14.0.6 and 11.0.8. archiver-utils 5.0.2 is its
  latest release and requires glob ^10, read from the registry.
- **(missing) #110's row:** fixed in the same commit.
- **vitest and the elevated gate:** recorded. The server does not load vitest.

### #195 and #196 (code)

| Claim | Evidence | Verdict |
|---|---|---|
| #195: each advisory gone | `pnpm audit --prod` after: none | covered |
| #195: nodemailer's private fields read again | the tarballs' diff | covered by reading; soar_ac_006 (24 tests) green in the gate and CI |
| #195: the vendored table true for 15.5.29 | `notices.test.mjs` in the local gate; deploy-ci | covered |
| #195: nothing else moved | the lock: next's `@next` platform packages only | covered |
| #196: stamped as the other inserts | `stampArrival`, `TEST_ARRIVAL_LEAD_MS` | covered |
| #196: nothing asserted changes | the diff | covered |

The reviewer found no contradiction. Its two weak points are the private fields and the vendored
table, each with the evidence above. Its other points:

- **SPEC-023:735:** recorded (*Decisions* 10).
- **SPEC-022's sentence on soar_ac_006:** recorded. The test passed on 10.1.4.

**Its limit.** The reviewers share Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

### Local gates

- **#138, `services/ingest`, on `f42db8b`'s tree:** `ingest typecheck exit=0`, `ingest lint
  exit=0`, `ingest build exit=0`, `ingest entrypoint exit=0`, `ingest test exit=1` with `Test
  Files  4 failed | 114 passed | 2 skipped (120)` and `Tests  4 failed | 678 passed | 4 skipped
  (686)`: the four capture marquees, the expected unelevated result.
- **The development change,** on `dcb5524`'s tree:
  - every workspace: ingest as above; `api test exit=0`, `Tests  753 passed (753)`; `dashboard
    test exit=0`, `Tests  668 passed (668)`; every typecheck, lint, build and entrypoint `exit=0`;
  - the deploy bullet: `licences admitted: 438 packages`, `deploy tests exit=0` (`tests 110`, `pass
    106`, `fail 0`, `skipped 4`);
  - `audit prod high exit=0`, `audit critical exit=0`;
  - `markdownlint all exit=0`, 242 files, `0 issues`.
- **#196 and #195,** on `cdfd947`'s tree: the same list, with ingest `4 failed | 678 passed | 4
  skipped (686)`. On `0a26eec`'s tree: ingest's typecheck, lint, build and entrypoint `exit=0`,
  and the file `2 passed (2)` in three runs.
- **The amendment:** `markdownlint-cli2` on its two documents, `0 issues`, `lint exit=0`.

### The elevated gates (Manuel, elevated PowerShell)

| Gate | Head, tree | Result |
|---|---|---|
| 1, #138 | `f42db8b`, `785ba90` | `net session exit=0`, `S-1-16-12288`, `build exit=0`, `ignored exit=0`, `Test Files  120 passed (120)`, `Tests  684 passed \| 2 skipped (686)`, `sessions left: []`, `status after []` |
| 2, #196 and #195 | `cdfd947`, `96a879f` | the same lines; detect_ac_001 at 39.131 s, soar_ac_006 (24 tests) and detect-cycle-stores passed |

Each tree is the one CI tested and landed. The binary is from 2026-12-08 02:13Z, after `agent/`'s
last change (`716728b`), and cargo found it fresh.

### CI (the session's ledger, `C:\tmp\s118-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| a7311be | main (start) | push | df4c86d | ALL GREEN (markdown-lint 48218816361; tool blob f8cd4e1) |
| dcf203f | main (SPEC-006 Amendment 2026-12-09) | push | a7311be | ALL GREEN (markdown-lint 48298688076) |
| f42db8b | fix/s118-138-marquee (PR #233) | pull_request | - | ALL GREEN (deploy-ci 48300468002, ts-ci 48300468035; merge fa53b60, tree 785ba90) |
| f42db8b | main (PR #233 by fast-forward) | push | dcf203f | ALL GREEN (ts-ci 48310665067) |
| dcb5524 | chore/s118-dev-deps (PR #234; 9036d6b and f940c8a superseded by amends) | pull_request | - | ALL GREEN (dependency-audit 48314716245, deploy-ci 48314716314, markdown-lint 48314716229, ts-ci 48314716302; merge 10c65b8, tree 98910bf) |
| dcb5524 | main (PR #234 by fast-forward) | push | f42db8b | ALL GREEN (dependency-audit 48316384682, markdown-lint 48316384882, ts-ci 48316384638) |
| 0a26eec | fix/s118-prod-deps (PR #235, first commit) | pull_request | - | ALL GREEN (deploy-ci 48332216830, ts-ci 48332216901; merge ac9123d, tree fa5963d) |
| 0a26eec | main (PR #235 first commit, by fast-forward) | push | dcb5524 | ALL GREEN (ts-ci 48334388427) |
| cdfd947 | fix/s118-prod-deps (PR #235, second commit) | pull_request | - | ALL GREEN (dependency-audit 48334384842, deploy-ci 48334384927, markdown-lint 48334384862, package-ci 48334384877, ts-ci 48334384953; merge 8fc5f6e, tree 96a879f) |
| cdfd947 | main (PR #235, by fast-forward) | push | 0a26eec | ALL GREEN (dependency-audit 48338684312, markdown-lint 48338684448, package-ci 48338684316, ts-ci 48338684777) |

## Test baselines

| Suite | Tree | Files | Tests |
|---|---|---|---|
| `services/ingest`, unelevated | `cdfd947`'s | 120 | 686: 4 failed (the capture marquees), 678 passed, 4 skipped |
| `services/ingest`, elevated | `cdfd947`'s | 120 | 686: 684 passed, 2 skipped |
| `services/api` | `cdfd947`'s | 80 | 753 passed |
| `dashboard` | `cdfd947`'s | 26 | 668 passed |
| the deploy tests | `cdfd947`'s | — | 110: 106 passed, 4 skipped |

## Debts

- **Closed:** **#138,** by `f42db8b` (PR #233), under SPEC-006's Amendment 2026-12-09 (`dcf203f`).
- **Opened and closed:**
  - **#195,** the production dependencies' advisories, by `cdfd947` (PR #235);
  - **#196,** detect-cycle-stores' stamps, by `0a26eec` (PR #235).
- **Narrowed:** **#110,** by `dcb5524` (PR #234): what remains is katex, postcss-selector-parser,
  and glob and minimatch through testcontainers' archiver.
- **Open at close: 37** (38 at the start; #138 closed; #195 and #196 opened and closed).

## Waiting on Manuel

1. **The threat model's R12** (`:327`): its text predates #113's close, `dcb5524` and the
   production audit's moderate threshold (*After the close*). A threat-model amendment restating it
   is Manuel's to read and ratify.
2. **The Docker VM's clock.** It runs fast (`tick` 10833 to 11000 us) and is stepped back up to
   2.5 s about every 27 s, after a WSL shutdown too (*After the close*). The Windows Time service
   is stopped. Starting it, updating WSL or changing its configuration is a system change, which
   Manuel confirms first; the tests no longer depend on the clock (#196).
3. **Docker's data disk:** C: had 15.5 GB free at the start. The compaction is
   `C:\tmp\s112-compact.ps1`, elevated, with Docker Desktop quit.
4. **Unchanged from Session 117:**
   - notices_ac_003's "`OSMFEULA.txt` byte-identical" against §1's LF;
   - the engine header fields point 5 does not list;
   - the CI line's #181 and its other items;
   - the Authenticode purchase, the commercial licence, a penetration test, the isolated machine
     (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## After the close

On 2026-12-09, after the close's push (`a3331a7`), Manuel answered its three points in chat, each
on a line of its own: "1- ratifico 2- arreglalo tu 3-decide tu lo mas beneficioso para el futuro".
Claude Code stated its reading back before acting on each.

- **#180, "ratifico":** his explicit ratification of the two amendments on
  `docs/s116-180-superseded-fallback` (`86eeea1`).
  - They landed squashed in `1b5867e`, the marker stripped. The change of each of the four files
    is the branch's, line for line.
  - His word is recorded in ADR-0004's amendment, SPEC-025's, both catalogs' rows and #180's
    register row, whose destination is now the agent's code.
  - The owner-review branch is deleted, local and on origin, its change landed.
- **The Docker VM's clock, "arreglalo tu":**
  - `adjtimex -t 10000` from a privileged container set the tick back. Something outside the
    container's view raised it again within 90 s, and the steps went on (up to −2493 ms).
  - Asked about `wsl --shutdown`, which also stops his Ubuntu distribution and the `aura_*`
    containers, Manuel chose "Hazlo ya (Recomendado)". Both containers carry `restart=always`.
  - WSL was shut down and Docker Desktop restarted. Its backend of 12:11 did not raise the VM
    again, and was stopped and started. The `aura_*` containers came back.
  - The tick read 10000 just after, then 10833 two minutes later, with 3 steps back in 120 s (to
    −1766 ms). The clock is not fixed.
  - The Windows Time service is stopped (manual start), and WSL is 2.6.3 with kernel 6.6.87.2.
  - The next steps touch a system service or WSL's configuration, which Manuel confirms first.
    The tests no longer depend on the clock (#196).
- **The production audit's threshold, "decide tu lo mas beneficioso para el futuro":**
  - Claude Code's decision: `pnpm audit --prod` fails from a moderate advisory (PR #236,
    `9001899`). A low one is counted and passes, and the development audit stays at critical.
  - The workflow, its README row, `dependency-review.md` and CLAUDE.md's local gate (*Dependencies*)
    say so.
  - Against `dcb5524`'s lockfile, before #195's fix, the new audit fails (10 moderate, 4 low)
    where the old one passed. Against `9001899`'s it finds none.
  - Discarded: a report that does not block, which no session reads; and failing on a low
    advisory, which is mostly noise.
  - The threat model's R12 (`:327`) has drifted. It names #113 as open and a high development
    advisory that `dcb5524` removed, and it predates this threshold. It is Manuel's text, and
    waits for a threat-model amendment he reads (*Waiting on Manuel*).
- **#180's code** is Session 119's. Discarded: starting it at the end of this session, under an
  elevated gate and rust-ci's and package-ci's cycles.

### The review of the threshold (code)

- **Claude Code's matrix:**

  | Claim | Evidence | Verdict |
  |---|---|---|
  | Production fails from a moderate advisory | `dependency-audit.yml:79-80`; red on `dcb5524`'s lockfile | covered |
  | A low one passes | pnpm's `--audit-level` semantics | covered by its documentation, not a test |
  | The development audit unchanged | `:99-100` untouched | covered |
  | Every statement of the threshold says the new one | `git grep audit-level` | covered |

- **The reviewer** found no contradiction. Dispositions:
  - no test asserts the threshold: recorded, the local runs and PR #236's run are the evidence;
  - the reason's sentence in `dependency-review.md` ("for a product its buyer scans") read badly:
    fixed in the close's commit;
  - a moderate with no fixed release turns `main` red: recorded, since `dependency-review.md` has
    Manuel accept it as debt before any ignore.

### CI after the close

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| a3331a7 | main (close, docs) | push | cdfd947 | ALL GREEN (markdown-lint 48341499534) |
| 1b5867e | main (#180 amendments, docs) | push | a3331a7 | ALL GREEN (markdown-lint 48342520046) |
| 9001899 | ci/s118-prod-audit-moderate (PR #236) | pull_request | - | ALL GREEN (ci-tools 48345994718, dependency-audit 48345993985, markdown-lint 48345994045; merge ad817d1, tree 15210f4) |
| 9001899 | main (PR #236 by fast-forward) | push | 1b5867e | ALL GREEN (ci-tools 48346321096, dependency-audit 48346321389, markdown-lint 48346321397) |

## How Session 119 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before
     any push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit`, `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **#180's code.** Its amendments landed ratified (`1b5867e`).
   - The agent's code, on a branch:
     - `agent/cg-agent/src/delivery.rs`: `attempt_within`'s `403` with `agent_superseded` while
       an older pair is kept goes through `fall_back`, and the start's choice between two pairs
       goes back on that refusal too;
     - renew_ac_103 and 104's new cases;
     - ingest's renew_ac_014 test;
     - the two runbooks' restore lines.
   - The gates: the Rust, TypeScript and deploy bullets; the elevated gate (`delivery.rs` is on
     its list); rust-ci, package-ci, ts-ci and deploy-ci.
   - `heartbeat.ts`'s move to `agentRowText` can ride that gate only inside a commit whose tree it
     runs on.
3. **Then** roadmap step 6's remaining items, none of which this session found due:
   - #172, when the bundle's tests change or the race recurs;
   - #66's remainder, at the next change to `etw_reclaim.rs`.
4. **#187 and #188** wait for the Linux baseline; #32's remainder stays as narrowed; #154 waits for
   a run that fails it.
5. **Reminders kept from Session 113:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*; Session 118's comparison is the
     pattern (*The measurements*);
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters.
6. **New:** a detection test that reads with no settle margin stamps its rows through the insert
   helpers' lead (debt #41), never at ClickHouse's present: this host's Docker VM clock steps back.
