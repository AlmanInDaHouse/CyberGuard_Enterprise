# Handoff — Session 107

Session 107, 2026-12-05, landed the three contracts Manuel ratified after Session 106's close
("Ratificó todo"): SPEC-028 with ADR-0022's and ADR-0016's amendments (#125), SPEC-024's Amendment
2026-12-05 (third) (#162) and SPEC-029 (#130). It then implemented #125, SPEC-028: the CA's key, the
forensic key and the TOTP secrets sealed in the services' processes, no passphrase reaching
Postgres. #162's and #130's code is the next session's. No tag was pushed, and the release freeze
stays.

The CI line ran its fifth turn beside this session, in its own worktrees: it landed `3e69ab6`
(PR #205, `etw_reclaim`'s list asked again on 0x80071068, the fix this session agreed to), `3197deb`
(PR #204, `cg-setup`'s SCM tests in two shards) and its record. The two messaged before every push
to `main`.

## Start and resulting state

- **Start:** `main` = `origin/main` = `b0f76b8`, the CI line's SPEC-024 Amendment 2026-12-05 (second)
  after Session 106's close (`fce9448`). The tree was clean, no stash.
  - The branches: `main`; the three owner-review branches `docs/spec-028-sealed-secrets` (`1ed98a0`),
    `docs/spec-024-release-checks` (`9a135f1`) and `docs/spec-029-third-party-notices` (`cc973a9`);
    the CI line's `ci/scm-shards` with PR #204 open and its worktrees, its turn still running (its
    record `docs/handoff-ci-line-5.md` landed later, `a0214a5`).
  - The tip's CI, by SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha b0f76b8 --before
    fce9448`): `markdown-lint → PASS` (run 47471636421), the rest NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - Counts: 22 ADRs / 26 SPECs, 49 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-106.md`; #113 waited for the CI line's record.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Landed on `main`,** one commit per push, each by fast-forward, CI ALL GREEN on each:
  - `56052ce`, `bd953bf`, `b6395fe`: the three contracts, docs only;
  - `d02879b` and `e8f2cbb` (PR #206): #125's code;
  - this close's commit.
- **The CI line** landed `3e69ab6` (PR #205), `3197deb` (PR #204) and its record `a0214a5`
  between them, each announced; this session agreed to #205's fix and read its diff.
- **Branches:** `main` alone. PR #206's branch is deleted, local and on origin; the three
  owner-review branches and this session's `land/*` branches are deleted; the worktree
  `C:/Users/manul/cg-s106-docs` is removed. The CI line keeps its worktree `cg-ci-land`, detached
  at `a0214a5`.
- **Catalogs:** 22 ADRs / 28 SPECs: SPEC-028 and SPEC-029 are `Accepted`.

## What landed

### The three contracts, docs only, straight to `main`

Each was the owner-review branch rebased onto `main` and squashed into one commit, its marker
`NOT YET RATIFIED` stripped; outside the rebase, the title and the statuses, the text is the one
Manuel ratified. Their `+`/`-` lines equal the ratified diffs (`git diff c69af78 1ed98a0`,
`c69af78 9a135f1`, `9a135f1 cc973a9`) but for the catalog rows the rebase met.

- **`56052ce`: SPEC-028** (#125), with ADR-0022's and ADR-0016's Amendments 2026-12-05 (SPEC-028)
  and the amendments of SPEC-004, SPEC-008, SPEC-012, SPEC-023 and SPEC-026. Mechanical changes:
  - SPEC-028's status `Accepted (Manuel ratified it on 2026-12-05, in chat: "Ratificó todo"; the
    cryptography and the security posture are his)`;
  - the two ADR amendments' status lines `Proposed by Claude Code on 2026-12-05, and ratified by
    Manuel on 2026-12-05, in chat: "Ratificó todo"; it lands with SPEC-028.`; their `Last updated`
    was already 2026-12-05;
  - the catalog row `Proposed` → `Accepted`.
- **`bd953bf`: SPEC-024's Amendment 2026-12-05 (third)** (#162). Mechanical changes:
  - the title gains "(third)", after the CI line's "Amendment 2026-12-05" and "(second)";
  - its approval sentence reads "…this lands with his approval of the text, which he gave on
    2026-12-05, in chat: "Ratificó todo"." (the amendment has no status line of its own);
  - the catalog's row "third amendment 2026-12-05 (ratified by Manuel)" and its *Dependencies*
    bullet "SPEC-024 amendment 2026-12-05 (third) (packaging; ratified by Manuel on 2026-12-05)".
- **`b6395fe`: SPEC-029** (#130), with SPEC-023's and SPEC-024's Amendments 2026-12-05 (SPEC-029).
  Mechanical changes:
  - SPEC-029's status `Accepted (Manuel ratified it on 2026-12-05, in chat: "Ratificó todo";
    packaging and the licences' readings are his)`;
  - seven citations of #162's amendment name it "(third)", six in SPEC-029 and one in its SPEC-024
    amendment; its *Depends on* "…on owner review on the branch this one is stacked on; this SPEC
    lands after it." reads "…(#162), which landed before this SPEC.";
  - the two amendments' status lines `Proposed by Claude Code on 2026-12-05, with SPEC-029:
    packaging and the licences' readings are Manuel's. Ratified by Manuel on 2026-12-05, in chat:
    "Ratificó todo".`;
  - the catalog's "(SPEC-029, proposed for Manuel's approval)" → "(SPEC-029, ratified by Manuel)"
    in two rows, and SPEC-029's row `Proposed` → `Accepted`.
- The three branches are deleted, local and on origin, and the worktree `C:/Users/manul/cg-s106-docs`
  removed after it was found clean, with no stash.

### #125: SPEC-028, the secrets sealed in the services (`d02879b` and `e8f2cbb`, PR #206)

- **The sealing module, one copy per service** (`services/ingest/src/sealed.ts`,
  `services/api/src/sealed.ts`; Decision record 10).
  - AES-256-GCM under keys derived by scrypt (N 32768, r 8, p 1, a 64 MiB bound) from the three
    passphrases, salted with each class's context; derived once a process, cached by context and a
    SHA-256 of the passphrase.
  - `0x01 ‖ nonce ‖ ciphertext ‖ tag`; a TOTP secret bound to its user by the additional data. The
    SPEC's known answer is reproduced, and was first checked in Node before any code.
  - The api's copy counts its openings for the constant work's test (`sealedOpenings()`).
- **The legacy reader**, in each copy: pgcrypto's default output opened in the process, in the one
  shape §Data contracts §4 states, its detection code compared in constant time. Before the tests,
  a probe on the bundle's image by digest (`7b822b0aac60`, PostgreSQL 16.15, pgcrypto 1.3) opened 100
  of 100 default values of 1 to 3000 bytes and refused the seven other options, 20 000 bytes, the
  wrong passphrase and every single-bit change.
- **At the start** (`services/ingest/src/ca.ts`, `services/api/src/forensic/key.ts`,
  `services/api/src/auth/totp-at-rest.ts`, the two `services.ts`):
  - a missing key is made and sealed; a key pgcrypto wrote is converted, `UPDATE … WHERE` the value
    read, and read again;
  - the opened key signs a fixed message its public half verifies; a key that does not open, does
    not import or does not match stops the start, its error naming the table and the reason, never
    the value;
  - the api then converts every TOTP secret pgcrypto wrote; one the reader refuses is left as
    stored, with a line naming the table and the user;
  - one line per table counts the conversions; a failure closes what the start opened.
- **The migrations**, `services/ingest/src/db/migrations/0012_sealed_ca_key.ts` and
  `services/api/src/db/migrations/0009_sealed_forensic_key.ts`: `UPDATE (private_key)` for the
  runtime role when it exists, and a `BEFORE UPDATE` trigger created in every database, its function
  held by the owner role with `search_path = pg_catalog, pg_temp`, that allows only `0xc3` → `0x01`
  with every other column unchanged (`to_jsonb(NEW) - 'private_key'`). Both idempotent.
- **The api's requests** (`services/api/src/auth/service.ts`): the login and the TOTP confirmation
  open the row's secret, or the constant work's value sealed at start for the nil user id, before
  the password's or the code's check; a secret that does not open is a wrong code on its route,
  after the password's check where there is one, logged with the user's id and the reason. The
  invitation's TOTP request seals the new secret for the invitation's user; its completion opens it
  alone. `create-user` seals. No file under `services/*/src/` names `pgp_sym_`.
- **The documents** of §9: `docs/operations/configuration.md` (the three rows and the secrets'
  sentences), `data-protection.md` (at rest), `forensic-verification.md` (where the key is kept),
  `deploy/docker/postgres/30-logging.sql`'s reason, `infra/dev/.env.example`'s and
  `docker-compose.dev.yml`'s comments, and the code comments that named pgcrypto for the secrets,
  those of applied migrations among them. `agent-identity.md`, `backup-and-restore.md` and
  `install.md` were read again and stand: "encrypted" stays true.
- **The threat model's Amendment 2026-12-05 (SPEC-028)**, its four entries copied from SPEC-028's
  *The threat model's entries* by a script, with *Status*, *Context* and *Effect*: R10 is closed.
- **The tests** (§Test scenarios): sealed_ac_001 to 008 in both suites (sealed_ac_006 and 007 in the
  api's); the seeds seal (`insertUserDirect`, renew_ac_009's CA, the users' lists, the migrations'
  tests); auth_ac_008, hashchain_ac_005 and 006 open; apiauth_ac_015 and the credentialless user's
  test count openings, their other assertions unchanged.

## Decisions

### Manuel's

- **2026-12-05, after Session 106's close, in chat:** "Ratificó todo", for the three owner-review
  branches at `1ed98a0` (SPEC-028 with its ADR and SPEC amendments, #125), `9a135f1` (SPEC-024's
  amendment on the release's checks, #162) and `cc973a9` (SPEC-029 with its amendments, #130).
- **2026-12-05, the session's work order** (his prompt): land the three contracts as one squashed
  commit each, in that order, with "(third)" for #162's amendment; then the code of #125,
  then of #162 and of #130; time allowing, #42, the sizing note and the sweeps. Not this
  session's: #181, Authenticode, the Windows assets' SBOM, the licence and the penetration test.

### Anticipated (Claude Code)

- **#162's amendment has no status line;** its ratification is recorded in its own approval
  sentence and in the catalog. Discarded: adding a status line, a change of the ratified text
  beyond the states.
- **The catalog's "(proposed for Manuel's approval)"** became "(ratified by Manuel)" rather than
  nothing, as the rows before them name their approvals.
- **SPEC-029's "on owner review on the branch this one is stacked on"** became "which landed before
  this SPEC": the only clause the landing made false. Discarded: leaving it, false at its SHA.
- **SPEC-028's code:**
  - the derivation cached by context and a SHA-256 of the passphrase, so a process derives each key
    once whatever calls it first; discarded: a key passed through every caller's signature;
  - the conversion's and the key check's errors as `<table>: … is refused: <reason>` with the
    SPEC's four reasons;
  - the triggers compare the rest of the row as `to_jsonb(NEW) - 'private_key'`, so a later column
    is covered without changing the trigger; discarded: naming each column;
  - the TOTP conversion in a module of its own (`auth/totp-at-rest.ts`), run by `buildServices`
    after the forensic key, as §Operational §2 orders them;
  - `buildServices(config, log?)` in both services, so the tests read the start's lines;
    `createAuthService(…, log)` with pino by default;
  - a failure of the start closes the pools it opened, in both services.
- **The tests' own Postgres** for sealed_ac_002 and 003, whose server log they read
  (`container.logs()`, as deploy_ac_005 does), the logging set per database as the superuser;
  sealed_ac_005's start cases in throwaway databases of the suites' Postgres.
- **The red evidence in two runs:** without the sealing modules (sealed_ac_001 and 004 fail for the
  missing module), and with the modules but none of the wiring (every other criterion fails for
  its behaviour: sealed_ac_002 found the passphrase in Postgres's log, which is R10).
- **The elevated gate is not run:** no path of CLAUDE.md's *Developer-local SPEC-005 marquee
  validation* §5 or SPEC-006's §6 changed (`ca.ts`, `services.ts`, `server.ts` and a migration of
  `ca` are not among them); the capture marquees fail unelevated as expected, after ingest started.

### Reactive corrections

- **sealed_ac_002's password change used a code two steps ahead,** outside the ±1 window; it uses
  the step before. A defect of the test, seen in the red run.
- **sealed_ac_007's rows were not cleaned up when an assertion failed,** which cascaded into the next
  test in the red run; both tests clean up in `finally`.
- **Two tests run the latest migrations again** (deploy_ac_004's re-run of `0008_dashboard`, and
  `migrate-lock-wait`'s pending list): with `0009` applied after them, Kysely refused the ledger's
  order. `0009` and `0012` were made idempotent (`CREATE OR REPLACE FUNCTION`, the trigger dropped
  and made again), and both tests take the new migration among the last.
- **apiauth_ac_021 found the login's read by its SQL text,** whose parameters were renumbered when
  the passphrase left it; its matcher reads the new text, its assertions unchanged.
- **The review found that a value that opens but is no key failed the start without naming its
  table;** `e8f2cbb` refuses it as a key that does not match its public half, its test seen failing
  on `d02879b`'s code first ("Invalid keyData").
- **Process:** two edit scripts held escaped newlines in their strings, against the session's
  discipline; they were rewritten with `String.fromCharCode(10)`, and a third, a bash `node -e`, held
  escaped quotes. No file was mangled (each diff was read).

## The reviews (CLAUDE.md compensating control 5)

### The three contracts' landing

No new text: the ratified texts, with the mechanical changes listed above, each reported to Manuel
as a diff. `markdownlint-cli2` 0 issues on every file each commit touched.

### #125, SPEC-028 (code)

Claude Code's own pass, the diff against each criterion:

| Criterion | Test | Verdict |
|---|---|---|
| sealed_ac_001 | `services/api/test/sealed-ac-001-format.test.ts:25-125`; `services/ingest/test/sealed-ac-001-format.test.ts:16-75` | covered |
| sealed_ac_002 | `services/api/test/sealed-ac-002-no-secret-to-postgres.test.ts:68`; `services/ingest/test/sealed-ac-002-no-secret-to-postgres.test.ts:43` | covered |
| sealed_ac_003 | `services/api/test/sealed-ac-003-conversion.test.ts:114`; `services/ingest/test/sealed-ac-003-conversion.test.ts:91` | covered |
| sealed_ac_004 | `services/*/test/sealed-ac-004-legacy-reader.test.ts:30-87` | covered |
| sealed_ac_005 | `services/api/test/sealed-ac-005-not-open.test.ts:94-190`; `services/ingest/test/sealed-ac-005-not-open.test.ts:87-120` | covered |
| sealed_ac_006 | `services/api/test/sealed-ac-006-constant-work.test.ts:40-68`; apiauth_ac_015, the credentialless user's test | covered |
| sealed_ac_007 | `services/api/test/deploy-ac-004-005-postgres.test.ts:352-404` | covered |
| sealed_ac_008 | `services/*/test/sealed-ac-008-no-pgcrypto-call.test.ts:17` | covered |

- §Operational §3's refusal on the other routes (TOTP confirmation, password change, invitation
  completion) is in the code, untested; the criterion names the login. Recorded.

**The reviewer, round 1** (Sonnet, the fixed code prompt, `b6395fe..fe07990`): every criterion
covered; nothing in list 2 but three nuances; list 3, nothing on authentication, authorization,
cryptography, privileges or collected data beyond the SPEC. Dispositions:

- **A value that opens but is no PKCS#8 fails without naming the table.** Fixed by `e8f2cbb`.
- **sealed_ac_002 never read a pending secret's first byte.** Fixed by `e8f2cbb`: read between the
  invitation's request and its completion.
- **The password change opens after the password's check,** so its work depends on the password's
  result. Does not block: §Operational §3 orders it so, and §4 names the login and the confirmation.
- **The constant work's value is sealed when the auth service is made,** not as a step of its own.
  Does not block: `buildServices` makes it before any listener.
- **The test of a value over 8192 bytes pads with zeros,** reaching the length check alone. Does
  not block: the criterion asks that such a value be refused.
- **The start closes its pools on a failure,** and `buildServices` and `createAuthService` take a
  log. Not asked; recorded in *Anticipated*.

**The reviewer, round 2** (Sonnet, the fixed code prompt, `fe07990..071dba6`, before the rebase):
nothing contradicted. Dispositions:

- **The new tests do not assert that the message omits the value.** Does not block: the message is a
  fixed string.
- **A corrupt `public_key` or `cert_pem` fails the start without naming the table.** Does not block:
  §3 is about the sealed key; a writer of those rows can already stop the start (§Security
  considerations).
- **The import's own error is dropped,** and the reason reuses "does not match its public half".
  Does not block: deliberate, nothing derived from the value reaches the error, and the SPEC's
  list has no closer reason.

Each reviewer ran in an isolated worktree, which the Agent tool removed; `git worktree list` and the
branches were checked after each.

## Gates and CI

- **Red evidence (CLAUDE.md compensating control 1),** both suites, unelevated:
  - without the sealing modules, `sealed-ac-001` and `sealed-ac-004` of each service fail with
    "Cannot find module '../src/sealed.js'" (`C:\tmp\s107-red1-api.log`, `s107-red1-ingest.log`);
  - with the modules and none of the wiring (`C:\tmp\s107-red2-api.log`, `s107-red2b-api.log`,
    `s107-red2c-api.log`, `s107-red2-ingest.log`), every other criterion fails for its behaviour,
    among them sealed_ac_002 in both services ("expected true to be false": the passphrase is in
    Postgres's log), sealed_ac_003 (no conversion line), sealed_ac_005 ("Wrong key or corrupt data"
    names no table; a copied secret answered 503), sealed_ac_006 (0 openings), sealed_ac_007
    ("permission denied for table ca"), sealed_ac_008 (the files that name `pgp_sym_`);
  - `e8f2cbb`'s case, on `d02879b`'s code: "expected 'Invalid keyData' to match /forensic_key/" and
    "… /\bca\b/" (`C:\tmp\s107-red3-*.log`).
- **Gate 1, on `fe07990`'s tree `5a226b8`** (`C:\tmp\s107-gate1.status` and its logs), each exit read
  alone:
  - ingest and api: typecheck 0, lint 0, build 0, the entrypoint check 0;
  - the bundle and runbooks bullet: `pnpm install --frozen-lockfile --ignore-scripts` 0,
    "licences admitted: 438 packages", the deploy tests "tests 65, pass 61, fail 0, skipped 4";
  - api: "Test Files 79 passed (79)", "Tests 746 passed (746)";
  - ingest, the same tree (`C:\tmp\s107-suite-ingest.log`): "Test Files 4 failed | 103 passed | 1
    skipped (108)", "Tests 4 failed | 595 passed | 3 skipped (602)", the four the unelevated capture
    marquees (`auth-ac-013`, `detect-ac-001`, `net-ac-010`, `spec-005`), CLAUDE.md's expected result;
  - the dev compose: `node --test infra/dev/check-compose.test.mjs` 9 of 9, the render and its check
    "compose ok: 5 services, 7 published ports on 127.0.0.1 …".
- **Gate 2, on `071dba6`'s tree `60b25e7`** (`C:\tmp\s107-gate2.status`): every step 0 but ingest's
  test; api "Tests 747 passed (747)"; ingest "Tests 4 failed | 596 passed | 3 skipped (603)", the same
  four marquees; the bundle bullet as in gate 1.
- **The rebase onto `a0214a5`** kept both patches (`git patch-id --stable` equal before and after);
  `main` had moved by the CI line's files alone (`.github/`, `CLAUDE.md`, `docs/`,
  `agent/cg-agent/tests/etw_reclaim.rs`), none of which the TypeScript gate reads.
- **`markdownlint-cli2`** 0 issues on every changed document at each commit.
- **No elevated gate:** see *Anticipated*.
- **CI,** by SPEC-027's tool from `main` (blob `f8cd4e1`; `MSYS_NO_PATHCONV=1` for its `git show`);
  the ledger is `C:\tmp\s107-ci-ledger.md`:

```text
SHA b0f76b8 (push; start; before fce9448)      markdown-lint → PASS 47471636421; ALL GREEN
SHA 56052ce (push; before b0f76b8)             markdown-lint → PASS 47472587974; ALL GREEN
SHA bd953bf (push; before 56052ce)             markdown-lint → PASS 47472637445; ALL GREEN
SHA b6395fe (push; before bd953bf)             markdown-lint → PASS 47472806033; ALL GREEN
SHA fe07990 (pull_request #206; base 3e69ab6)  deploy-ci, infra-ci, markdown-lint, ts-ci →
  MERGE_DIFFERS (main had moved; each run's conclusion success); FAILURES, rebased
SHA d02879b (pull_request #206; base a0214a5; merge 0803525; tree 94fcf45)
  deploy-ci → PASS 47479774678; infra-ci → PASS 47479774611;
  markdown-lint → PASS 47479774655; ts-ci → PASS 47479774616; ALL GREEN
SHA e8f2cbb (pull_request #206; base a0214a5; merge c09e562; tree d0e7ba7)
  deploy-ci → PASS 47480589816; infra-ci → PASS 47480589846;
  markdown-lint → PASS 47480589879; ts-ci → PASS 47480589887; ALL GREEN
SHA d02879b (push; before a0214a5; tree 94fcf45)
  infra-ci → PASS 47481305412; markdown-lint → PASS 47481305419; ts-ci → PASS 47481305469; ALL GREEN
SHA e8f2cbb (push; before d02879b)
  ts-ci → PASS 47481750114; the rest NOT_APPLICABLE; ALL GREEN
```

## Test baselines

- `services/ingest`, unelevated: 603 tests, 596 passed, 4 failed (the capture marquees), 3 skipped.
- `services/api` 747, all passed.
- `dashboard`, `cargo test --all` and the Windows package's tests: not run, no change under their
  paths; Session 106's and the CI line's stands.
- The deploy tests (all but `images.test.mjs`): 65, 61 passed, 0 failed, 4 skipped.

## Debts

- **Closed: #125,** by `d02879b` and `e8f2cbb`: SPEC-028 implemented; the threat model's R10 closed.
- **Contracts landed:** #162's (`bd953bf`) and #130's (`b6395fe`); their code is next.
- **The CI line's record** closed #113 (`a0214a5`), 48 open before this close.
- **Opened:** none. Recorded, not a debt: §Operational §3's refusal on the TOTP confirmation, the
  password change and the invitation's completion is in the code and untested, the criterion naming
  the login alone.
- **Open at close: 47.**

## Waiting on Manuel

- Nothing of this session's: the three contracts are ratified and landed.
- The CI line's record names #181's four decisions, `schema-validation.yml`'s unpinned `ajv-cli`
  and `ajv-formats`, and, later, CLAUDE.md's monitoring budgets (`docs/handoff-ci-line-5.md`).
- Unchanged: the Authenticode purchase, the commercial licence, a penetration test, the isolated
  machine (M3), the Windows assets' SBOM, and the lawyer's reading before the first sale.

## How Session 108 resumes

1. **Start.**
   - Run the start protocol; read the CI line's latest record, `docs/handoff-ci-line-5.md` (or a
     later one).
   - `main` is this close's commit, or a later one of the CI line's.
   - Message the CI line before any push to `main`; after a landing with `git push origin <sha>:main`,
     fast-forward the local `main` before cutting a branch.
2. **#162's code,** SPEC-024's Amendment 2026-12-05 (third), by a branch and a pull request:
   - in `.github/scripts/release-windows.mjs`: the version resources' one string table; the MSI's
     `MsiEmbeddedUI` and `MsiEmbeddedChainer` tables through `readMsi`; the manifest's one attached
     container, every package payload embedded and none with a `DownloadUrl`; the `UX` closed to its
     six payloads, `wixstdba.exe` and `logo.png` compared with the pinned extension's embedded
     library (a zip reader with Node's `zlib`) and the theme with the repository's; the engine's
     section table and headers against the pinned `wix` package's x64 `burn.exe` (the PE reader
     extended to the section table); the pinned packages read from the default nuget folder, the
     folder an option for a run of the check alone;
   - the readers' tests in `deploy/windows/test/release-windows.test.mjs` and the three built cases
     of `deploy/windows/test/release-check-matrix.mjs`, its count of checks moved;
   - each check seen refusing its case first; the *Windows package* bullet's gate, with the
     release's build and the matrix.
3. **#130's code,** SPEC-029, after #162 (it reads the same release script): the Windows notices file
   and the MSI's second file, the source archive's CyberGuard tree, the images' notices, a final
   stage `FROM scratch` from a pruned root filesystem, the image-sources asset; with SPEC-029's round
   7 list B at hand (`docs/handoff-session-106.md`, *The reviews*); deploy-ci's gate with its images,
   and the release's dry run. Measure the images and packages before writing code that depends on
   them.
4. **Time allowing:** #42 (measure first, Manuel's elevated run on a co-located host), the sizing
   note of #25, #35 and #61, and the sweeps (#39). Ingest's `NotImplementedError` (#21) goes with
   the next change under `services/ingest/src/detect/` and its elevated gate.
