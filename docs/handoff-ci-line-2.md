# Handoff — CI line 2

The CI line's second turn, 2026-12-04, worked beside custody, whose Session 103 had closed and whose
Session 104 had not started. The session that ran Session 103 said it would make no more changes.
The turn's work order was step 2 of `docs/handoff-ci-line-1.md`'s *How the CI line resumes*: the `REG_BINARY`
gap that probe #182 found, which Manuel left to Claude Code ("2 - decidelo tu"). The turn closed the
gap: SPEC-024's Amendment 2026-12-04 (second), its test seen red on a probe pull request, then the
change. No tag was pushed, and the release freeze stays.

## Start and resulting state

- **Start:** `main` = `origin/main` = `e590668` (the line's record completed), clean, no stash.
  - The only branch was `main`, and no pull request was open.
  - The tip's CI: `markdown-lint (push) -> success` (run 47343285047).
  - Counts: 22 ADRs / 26 SPECs, 52 open debts, no *Known CI debt*.
  - The repo agreed with both series' latest records.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Worktree:** the line worked in `C:/Users/manul/cg-ci-land` alone, on a detached HEAD. It never
  touched the main directory, whose local `main` lags `origin/main` until custody's next session
  fast-forwards it.
- **Landed on `main`,** one commit per push, CI green on each (`event=push`):
  - `dd8675f`, docs only, straight to `main`: SPEC-024's Amendment 2026-12-04 (second) and its
    catalog entry;
  - `8203c9a` (PR #187, closed as merged by fast-forward): the change;
  - this record's commit.
- **The probe:** PR #186 (`8c2f711`) closed without landing.
  - Its branch is deleted, and its commit stays at `refs/pull/186/head`.
  - Its evidence is in its comments and run 47347357740.
- **Branches:** none of the line's is left. The branch of PR #187 is deleted, local and on origin.
  The line's one worktree is `C:/Users/manul/cg-ci-land`, a detached HEAD at `main`.
- **Catalogs:** 22 ADRs / 26 SPECs, unchanged.
- **Open debts:** 52, unchanged.
- **The line's CI ledger:** `C:\tmp\ci-line-1-ci-ledger.md`, section *CI line, turn 2*.

## What landed

### SPEC-024 Amendment 2026-12-04 (second), `dd8675f`

The amendment's title is "the canary's registry scan reads every value's data as stored".

- **What surfaced it:** probe #182 (run 47251173285) planted a `REG_BINARY` value in two of the keys
  `canary_hits` reads, and `reg query /f` found neither.
  - UTF-16LE bytes, in a subkey of the probe's own under `CurrentVersion\Installer`.
  - UTF-8 bytes, in a value of the probe's own in `Session Manager\Environment`.
- **What it states:** `canary_hits`, and the sampler that reads the uninstallation and `RunOnce`
  keys while the setup applies, read each key and every subkey under it by the registry's own
  interface, in the 64-bit view.
  - What they read: each subkey's name, each value's name and each value's data as stored, of
    every type, matched by `holds()`.
  - A hit names its own path.
  - `reg query /f` stays.
  - What exists and cannot be read holds no hit and is listed for the record.
- **Its test:** it plants the canary of its own servers under each key and is seen red first on a
  probe pull request.
- **What it supersedes:** the Amendment 2026-12-04's point 2, where that point kept `canary_hits`
  as it was. That point's build stays.
- **Its catalog entry:** SPEC-024's row in `docs/specs/README.md`.

### The change, `8203c9a` (PR #187)

`agent/cg-setup/tests/package_bundle_host.rs`, test code alone; no product code, manifest or
workflow changed.

- **The reading.** `registry_hits` and `read_key` read each key by the registry's own interface.
  - The calls: `RegQueryInfoKeyW`, `RegEnumValueW` with the value's type not asked for,
    `RegEnumKeyExW`, then `RegOpenKeyExW` on each subkey, relative to its parent, with
    `KEY_WOW64_64KEY`.
  - A value that outgrows the buffers between the key's information and its reading is read again,
    up to four times.
  - A key is read to the registry's depth of 512 levels.
  - `canary_hits` and the sampler call it beside their `reg query /f`.
  - The seven keys are now one constant, `CANARY_KEYS`, which the test shares.
- **The test.** `package_bundle_the_canary_s_registry_scan_reads_every_value_s_data` plants, under
  each of the seven keys, a subkey `CgRegistryScan<uuid>` of its own.
  - Under it: `utf8` and `utf16`, a `REG_BINARY` value each; `value-name`, a value named the
    canary; `key-name\<canary>`; and `near`, `REG_BINARY` values of the canary with its last
    character changed.
  - It plants through the registry's interface, so no command line carries the canary.
  - It asserts the exact sorted set of `canary_hits`' lines: 35, one `registry <key>` per key from
    `reg query /f`, which finds the names, and the 28 subkey lines of the raw reading.
  - `Planted` removes each plant on drop. A key absent before the test is removed whole: on the
    runner, the service's key without the product. The test checks after the drop that each is
    gone.

## Measurements (Manuel's condition 12)

- **The critical path, measured.** These are the first changes since D5 to run rust-ci and
  package-ci both.
  - The probe `8c2f711`: 26.9 minutes from its first run's creation to its last job's completion.
    rust-ci's Windows job took 26.9 and package-ci's bundle job 18.3.
  - PR #187, `8203c9a`: 28.1 minutes. rust-ci's Windows job took 28.1 and the bundle job 17.6.
  - Its push to `main`: 25.7 minutes. rust-ci's Windows job took 25.7 and the bundle job 21.0.
  - Against the baseline's package-ci median of 42.1 minutes, that is 33 to 39 % less. The first
    record's estimate was 25 to 29 minutes.
  - rust-ci's Windows job is now the critical path, as that record expected.
- **The bundle target with the new test:** 19 tests in 823.98 s on PR #187 and 958.75 s on the
  push. The probe's 19 took 836.54 s, with the test failing at its first assertion.
  - The push's bundle job, 21.0 minutes, is above D5's 17.6 to 19.6. PR #187's was 17.6 with the
    same tree, so the spread is between runners, not the raw reading.
- **The scan, locally, outside the repo.** The reading was run as a scratch program against `HKCU`
  and the seven keys, unelevated.
  - At opt-level 0: `CurrentVersion\Installer` 2.6 s and `HKCU` 1.9 s.
  - At opt-level 3: 1.0 s and 0.6 s.
  - Neither run found a key it could not read.

## Decisions

### Manuel's

None this turn. The decision to close the gap is Claude Code's, under Manuel's delegation of
2026-12-04 ("2 - decidelo tu"), recorded in `docs/handoff-ci-line-1.md`.

### Anticipated (Claude Code)

- **A hit names the subkey that holds the canary, not only the key read.** This lets one call of
  `canary_hits` tell every plant apart. Discarded: the key read alone, as `reg query`'s lines name
  it, which would need one 55-second scan per plant shape.
- **The test asserts the exact set of hits,** `reg query`'s line per key included. This also shows
  that `reg query /f` stays, and fails on any stray hit. Discarded: asserting only that the planted
  lines are present.
- **The plants go through the registry's interface,** not `reg.exe`. No process's command line
  carries the canary into a place the scan reads. Discarded: `reg add`, which probe #182 used.
- **Each plant is a subkey of the test's own,** none a value in the key itself. A value in
  `RunOnce` or in the system environment's key has effects of its own. The values of each key go
  through the same `read_key` as its subkeys'. Discarded: the probe's values in `RunOnce` and
  `Environment`.
- **A key absent before the test is removed whole, and only then.** The service's key does not
  exist without the product. A key that exists, or cannot be opened, keeps everything but the
  test's subkey.
- **The sampler reads the same way.** Its keys are two of the seven, and a transient binary write
  would otherwise go unseen. Discarded: `canary_hits` alone, which the first draft of the amendment
  named.
- **Text types are not planted.** The reading does not branch on the type, and `reg query /f`
  covers them (probe #182).
- **The reading was checked outside the repo first,** at opt-level 0 and 3, before a CI cycle of 18
  minutes. The unsafe calls are the only place where the two builds could differ. Both builds gave
  the same result, and the cleanup returned 0 and then 2: `RegDeleteTreeW` removes the key itself.
- **The change's pull request was opened while the probe ran** (*Work while CI runs*). It landed
  only after the probe's red was read.

### Reactive corrections

- **The draft amendment, from the first turn,** said the `REG_BINARY` value "sat under the keys"
  the *Tests* name. Probe #182's log showed one of the two in `Session Manager\Environment`, a key
  the *Tests* do not name. The text was rewritten from the log before review.
- **The change's first commit message** said the test was "seen red ... on probe PR #186" before
  that run had been read. The claim was removed before the push (memory: read CI before writing it
  down). The evidence went into the pull requests' comments once read.
- **The review's B1 and B4** were applied before the landing (*The review*).

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompt verbatim.

### SPEC-024 Amendment 2026-12-04 (second)

**Claude Code's own pass:**

- Each fact the amendment states matches probe #182's log or the code at `e590668`: the run ID,
  the two keys and their encodings, the quote of the residual, the sampler at
  `package_bundle_host.rs:895-926` and `holds()` at `:780`.
- The catalog entry names the same amendment.

**The reviewer, round 1 (`2853c79`):** list A was empty. Dispositions of list B:

- **B1, applied:** "whatever a value's type" read as a quotation of the *Tests*. It now says they
  name no value type.
- **B2, does not block:** the code reads two keys the *Tests* do not name. The amendment speaks of
  the keys `canary_hits` reads.
- **B3, does not block:** that `REG_BINARY` went into two trees cannot be checked from the repo.
  Probe #182's job 144766973169 prints the round-2 lines, which this record quotes.
- **B4, applied:** a hit names its own path, so a hit in a subkey names that subkey.
- **B5, does not block:** a stray key under the service's. Removed on every exit path and checked.
- **B6, does not block:** `HKCU`'s size, values that vanish mid-walk, access-denied keys. Handled
  by the code (*What landed*).
- **B7, does not block:** `Win32_System_Registry` reaches the test target by feature unification,
  as for `package_host`'s registry helpers. No manifest changed.
- **B8, does not block:** the case-sensitive match is stated, and `reg query /f` stays for the
  rest.

### The change (`8203c9a`)

**Claude Code's own pass,** written before the landing. Lines are
`agent/cg-setup/tests/package_bundle_host.rs` at `8203c9a`.

| Criterion | Code | Test | Verdict |
|---|---|---|---|
| 1: under each key `canary_hits` reads, and every subkey, the subkeys' names, the values' names and the values' data of every type, read by the registry's interface | `read_key` `:976`: the values `:1023-1045` (the type is not asked for, `:1029`), the subkeys' names `:1078`, the recursion `:1082-1093`; `registry_hits` `:963`, called by `canary_hits` at `:877` | `:3048`: `REG_BINARY` in UTF-8 and UTF-16LE `:3083-3084`, a value's name `:3089`, a subkey's name `:3092`; asserted at `:3104` | covered. The text types are not planted; `reg query /f` and probe #182 cover them |
| 1: the 64-bit view | `KEY_READ \| KEY_WOW64_64KEY` `:923` | none | covered by the code, untested |
| 1: `holds()` | `:1036`, `:1078` | the UTF-8 and UTF-16LE plants | covered |
| 1: a hit names its own path | `:1080` | the subkey paths in `expected` `:3093-3095`, `:3104` | covered |
| 1: the sampler reads the same way | `:1133` | none of its own | weak: it calls `registry_hits`, which `:3104` asserts on both of the sampler's keys |
| 2: `reg query /f` stays | `canary_hits` `:871`; the sampler `:1122` | `registry <key>` in `expected` `:3093` | covered for `canary_hits`; the sampler by the code |
| 2: the keys, roots, logs, `holds()` and the other tests' assertions unchanged | `CANARY_KEYS` `:821`, the same seven keys | the other 18 tests pass (PR #187) | covered |
| 2: a key that does not exist holds nothing | `:929` | the other tests' scans, run with the service's key absent, pass | covered |
| 2: what cannot be read holds no hit and is listed | `:1008` and the other `unread` pushes; printed at `:885` and `:1139` | none | covered by the code, untested; libtest shows the list only when a test fails |
| 3: the plants and the near miss | `:3083-3094` | itself | covered |
| 3: each planted subkey reported, the near miss not | `:3104`, an exact equality | itself | covered, stricter than the text |
| 3: removed on every exit path, a key absent before removed whole | `Planted` `:3018-3035`; `existed` `:3062`; the check after the drop `:3117` | the logs of probe #186 and PR #187: `removed (Win32 0, then 2)`, `Services\CyberGuardAgent` removed whole | covered |
| 3: `package-ci` alone, red first on a probe pull request | the `host-tests` feature; `Host::take` | probe PR #186, run 47347357740 | covered |

**The reviewer** gave no criterion *missing* or *contradicted* in the code, found nothing in list 2,
and found no change to authentication, authorization, cryptography, privileges or the data
`cg-agent` collects. Dispositions:

- **The sampler, weak.** Does not block. It calls the function the planted test asserts on both of
  its keys, and the only line not exercised is the call. Without it, the sampler would read as it
  did before.
- **"Every type" planted only as `REG_BINARY` and `REG_DWORD`.** Does not block. The reading never
  asks for the type, and `reg query /f` covers the text types.
- **The red evidence is not in the diff.** A process condition: probe PR #186, read before the
  landing.
- **From its list 3, not asked for:**
  - `CANARY_KEYS`;
  - the unread lines printed;
  - the module's header;
  - the sampler's walk every 100 ms;
  - the retries and the depth limit.

  Each serves the amendment's points 1 to 3, and none changes another test's assertion.
- **A stray key if the process aborts past `Drop`.** Does not block: the runner is discarded after
  the job.

## Gates and CI

- **The amendment, before its push:** `markdownlint-cli2` on SPEC-024 and the catalog: "Summary: 0
  issues in 0 files", exit 0; `git diff --check` clean.
- **The change, before its pull request,** in the unelevated terminal:
  - `cargo fmt --all -- --check`: exit 0.
  - `cargo clippy --all-targets --all-features -- -D warnings`: exit 0.
  - `cargo test --all`: exit 0, 110 test binaries, 756 passed, 0 failed, 11 ignored.
  - `node .github/scripts/agent-version-matrix.mjs`: "agent version matrix: all steps passed".
  - The deploy bullet: `pnpm install --frozen-lockfile --ignore-scripts`, then "licences admitted:
    438 packages", then `node --test` "tests 64 / pass 60 / fail 0 / cancelled 0 / skipped 4".
- **The landing guard:** `git diff --quiet pr187/merge 8203c9a` returned 0 against the merge
  commit `a8d5ba3` that CI tested. `main` was still `dd8675f`, the change's parent, so the change
  landed by fast-forward.
- **No elevated gate:** no change touched the capture or detection path.
- **CI.** Every job of every run was read over REST, by the bootstrap: SPEC-027's tool is not on
  `main` yet.

```text
SHA dd8675f (push; before e590668)
  markdown-lint → PASS     run 47346464206
  every other workflow → NOT_APPLICABLE (docs/specs/*.md alone)
Verdict: ALL GREEN
SHA 8c2f711 (probe PR #186, closed)
  ts-ci → PASS             run 47347357762
  deploy-ci → PASS         run 47347357977
  rust-ci → PASS           run 47347357768
  package-ci → FAIL        run 47347357740 (job 145090428086: the new test, by design)
Verdict: FAILURES (the probe's red, by design)
SHA 8203c9a (pull_request PR #187; head 8203c9a, base dd8675f, merge a8d5ba3)
  ts-ci → PASS             run 47348959436
  deploy-ci → PASS         run 47348959350
  package-ci → PASS        run 47348959813
  rust-ci → PASS           run 47348959260
  markdown-lint, dependency-audit, schema-validation, infra-ci → NOT_APPLICABLE
Verdict: ALL GREEN
SHA 8203c9a (push; before dd8675f)
  rust-ci → PASS           run 47354144802
  package-ci → PASS        run 47354144934 (bundle 19 passed)
  ts-ci → PASS             run 47354144912
  deploy-ci → NOT_APPLICABLE (no push trigger)
  markdown-lint, dependency-audit, schema-validation, infra-ci → NOT_APPLICABLE
Verdict: ALL GREEN
```

## Test baselines

- `cargo test --all`, unelevated: 756 passed, 0 failed, 11 ignored.
- `package_bundle_host`, in package-ci's bundle job: 19 tests, all passed on PR #187 and on its
  push.
- `deploy/docker/test`, but `images.test.mjs`: 64 tests, 60 passed, 4 skipped.

## Debts

- **Closed:** none. **Opened:** none. **Destinations changed:** none.
- **The `REG_BINARY` residual** of the Amendment 2026-12-04 is closed by `8203c9a`. It was never a
  debt row (`docs/handoff-ci-line-1.md`, *Debts*).
- **Open on `main` at this record:** 52.

## Waiting on Manuel

1. **R1's contract,** when it is drafted: a SPEC-024 amendment and CLAUDE.md's wording of
   compensating control 1 and *Environment facts*, by owner review. Unchanged.

## How the CI line resumes

1. **Start.**
   - Run the start protocol, and read custody's latest handoff (Session 104's, once it has closed)
     and this record.
   - Check `main`'s SHA.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Work in `C:/Users/manul/cg-ci-land` or another worktree of the line's own, never in the main
     directory.
   - Message custody's running session, if any, before any push to `main`.
2. **P2,** SPEC-027's verdict tool:
   - `.github/ci/ci-verdict.mjs`, its tests and fixtures, and `ci-tools.yml`;
   - the backtest over at least 100 candidates;
   - its pull request judged by the REST bootstrap.
3. **R1.**
   - Put the contract above on owner review.
   - Then split rust-ci's Windows job: `cg-setup`'s SCM tests go to a job of their own, after an
     A/B run of both layouts, before the old step goes. rust-ci's Windows job is now the measured
     critical path (*Measurements*).
   - Shards come after that, within the 20-job cap.
4. **Measure.** The bundle job has five green runs of the whole target under D5: the three of the
   first record, PR #187 and its push. The probe's failed run is not counted.
   - After about ten, the bundle job's `timeout-minutes: 90` and the package-ci budget of 90 can
     come down to at least twice the measured p95, in a change of their own.

- **This record's push:** CI on its SHA (`event=push`), recorded in the ledger.
