# Handoff — Session 105

Session 105, 2026-12-04, finished roadmap step 5 against SPEC-024's Amendment 2026-12-03. It landed
the release's `cg-setup` asset (the Amendment 2026-11-19, point 11) and the runbook of J with the
threat model's entries, and closed debt #166 and the threat model's R17. Between the two, `main`
turned red on a flake of `etw_reclaim`'s probe, which a fix of the test turned green. No tag was
pushed, and the release freeze stays.

The CI line ran its fourth turn (R1) beside this session, in its own worktree; the two messaged
before every push to `main`, and the CI line held its pushes while this session landed.

## Start and resulting state

- **Start:** `main` = `origin/main` = `c5adc4c`, Session 104's close. The tree was clean, no stash.
  - The branches: `main`, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `aabb18c`, named by `docs/handoff-ci-line-3.md`. No PR was open.
  - The tip's CI, by SPEC-027's tool from `main` (`push --sha c5adc4c --before 200aba6`):
    `markdown-lint → PASS` (run 47397077323), every other workflow NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - Counts: 22 ADRs / 26 SPECs, 51 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-104.md` and `docs/handoff-ci-line-3.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`.
- **Landed on `main`,** one commit per push, each by fast-forward:
  - `cb77d3b` (PR #194): point 11's asset;
  - `b6dfc87` (PR #195): `etw_reclaim`'s probe, the fix of the red at `cb77d3b`;
  - `347425f` (PR #196): the runbook of J and the threat model's Amendment 2026-12-03;
  - this close's commit.
- **The CI line** ran an A/B probe of rust-ci's layout (PR #193, closed without landing), put R1's
  contract on owner review (branch `docs/r1-setup-scm-job`, no PR), and landed nothing on `main`
  during the session.
- **Branches:** `main` alone of this session's; each PR's branch is deleted, local and on origin.
  The four reviewers' worktrees are gone: one removed after its reparse points were checked (none),
  three by the Agent tool, unchanged.
- **Catalogs:** 22 ADRs / 26 SPECs, unchanged.

## What landed

### The release's `cg-setup` asset, `cb77d3b` (PR #194)

- **`.github/scripts/release-windows.mjs`:**
  - The build copies the `cg-setup.exe` it built twice, at once: into `work`, the one the setup
    carries, and into the output directory as `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe`. The agent
    job attests five Windows assets.
  - `check` gains `--setup-asset` and two checks, sixteen in all:
    - `cg-setup.exe imports`: the asset's imports against `SETUP_SYSTEM_DLLS`, the agent's list
      with `user32.dll` and `version.dll`;
    - `cg-setup.exe asset`: the asset byte-identical to the `cg-setup.exe` built, which each payload
      the setup carries is compared with.
  - `cg-setup.exe version resource` reads the asset.
  - `importProblems` takes the list and the file it names.
- **`.github/workflows/release.yml`:** seven payload assets in `SHA256SUMS` and the publish step,
  and the notes name the asset.
- **`.github/workflows/package-ci.yml`:** the dry run's readers' tests read the asset, and its matrix
  gets a development `cg-setup.exe`.
- **`deploy/windows/test/`:**
  - the build's, the workflow's and the readers' tests;
  - the matrix's two new cases: an asset with one byte appended, refused by `cg-setup.exe asset`
    alone, and a development `cg-setup.exe` as the asset, refused by its version resource, for its
    pre-release flag, and by its identity.
- **Docs:** `deploy/windows/README.md`, `.github/workflows/README.md` and `install.md`'s download
  list (seven payload assets, the asset named).

### `etw_reclaim`'s probe, `b6dfc87` (PR #195)

`agent/cg-agent/tests/etw_reclaim.rs`: `session_running()` reads `logman query -ets`, the list of
running sessions, matches the first column against the session's name, and asserts that `logman`
succeeded. Before, it asked `logman query <name> -ets`, whose failure on `cb77d3b`'s push is in
*The red on `main`*. The reclaim's own assertions are unchanged.

### The runbook of J and the threat model's entries, `347425f` (PR #196)

- **`docs/operations/install.md`,** *Repair with the custody verb, and no removal by hand*, in place
  of *No repair*:
  - `in-place` and `aside`, what each repairs, what the verb keeps, and the warnings against a
    removal by hand, kept;
  - *The verb's executable and its directory*: the asset of the release that refused, verified as
    the setup is (`sha256sum --check`, `gh attestation verify`), with 29's route; the inputs'
    directory `C:\CyberGuardCustody`, created new and closed when the name does not exist, then
    printed; the asset copied in, owned by Administrators, with the directory's DACL inherited, then
    printed with its digest's check;
  - *The verb's run*: a restart, another administrator's session and no other, the product service
    stopped, `show` (its owners compared with the account's), the other sessions signed out and the
    volume's room checked before `aside`, the mode's dry run read (`not-repaired` stops and purges;
    `identity` and `may-hold-identity` lines mean a new enrollment and a revocation), the act on its
    plan, `in-place`'s second dry run, `aside`'s 49; the revocation on the agents page; then the setup
    with a new token (and, on its 30, the purge first) or what refused, and the purge's order after
    47;
  - *The verb's result*: 0, 20, 21, 29, 40, 48, 49.
  - The rows and lines that sent to "no repair" (the setup's 27, 28, 42, the service's 13, 14, the
    purge's 27, 28, 46, 47, and the purge's notes) cite the verb.
  - The purge removes the identity from `C:\ProgramData\CyberGuard`, not what the verb moved; the
    old agent stays accepted until an admin revokes it.
- **`docs/operations/data-protection.md`:** the purge's sentence, likewise.
- **`docs/operations/upgrade.md`,** **`docs/operations/README.md`:** the new anchor; the custody
  command no longer named among the release's gates (also in `install.md`).
- **`docs/security/threat-model.md`:** *Amendment 2026-12-03 (SPEC-024): the custody verb*, its
  entries SPEC-024's lines 4849 to 4938 verbatim (the SHA-256 of the 90 lines equal in both files,
  `413150c2d9485798…`), with *Status*, *Context* and *Effect*: §1's two entries, R17 closed with its
  residual accepted, the accepted threats, and the accepted threat *An object moved in by another
  account* read.
- **`deploy/docker/test/install.test.mjs`, `upgrade.test.mjs`:** the custody blocks, their order,
  their placeholders and the commands they may not hold; the verb's codes from `codes.rs`; J's
  sentences; the purge's revised sentences. Seen failing against the runbooks without J: 6 tests.

## The red on `main` at `cb77d3b`

- **What failed.** `cb77d3b`'s push: rust-ci's Windows job (run 47431535785, job 145385807461), at
  `cargo test`. `etw_reclaim`'s `logman start CGAgent-KernelProcess -ets -rt` printed "The command
  completed successfully.", then `logman query CGAgent-KernelProcess -ets` printed "Error: The GUID
  passed was not recognized as valid by a WMI data provider.", and the test failed at "the leftover
  session must be running before the open".
- **Evidence.** The same tree (`6970739`), runner image (`windows-2025-vs2026 20261129.326.1`) and
  test binary (`etw_reclaim-6140a7abde5f55c5.exe`) had passed on PR #194's run (job 145370608539),
  whose log shows that query printing the session `Running`. An absent session makes `logman` say
  "Data Collector Set was not found" (the same log, after the reclaim). The error, 4200, names a
  provider's GUID, and the session has none.
- **Reading.** The query by name also lists the session's providers, the likely cause; the list of
  sessions names none. It is a reading, not a reproduction: the fix cannot be shown against the
  original failure, which a runner showed once.
- **Fix and verdicts.** The fix (`b6dfc87`) passed PR #195 and its push to `main` (ALL GREEN), which
  ends the red. No *Known CI debt* was declared.

## Decisions

### Manuel's

- **2026-12-04, the session's work order** (his prompt): the start protocol; point 11's asset with
  its checks and tests under the *Windows package* bullet's gate; then the runbook of J by a branch
  and a PR, with the threat model's entries verbatim from SPEC-024, closing #166 and R17. Contract
  before code, the same discipline as Session 104, reviewers on Sonnet, one commit per push.

### Anticipated (Claude Code)

- **The asset is a second copy of the `cg-setup.exe` built,** into the output directory beside the
  one in `work` that the setup carries, and `cg-setup.exe asset` compares the two byte for byte.
  Discarded: the setup built from the asset itself, which leaves no check line of the asset against
  the build.
- **The asset's version resource and imports are read from the asset.** Discarded: a second version
  check beside the one on the `work` copy.
- **`SETUP_SYSTEM_DLLS` is the agent's list with `user32.dll` and `version.dll`,** in
  `release-windows.mjs` alone: `cg-setup`'s dialog imports the first, its reading of the installed
  agent's version the second. Discarded: a Rust test of `cg-setup`'s imports beside
  `package_executable.rs`, a second PE reader, when `package-ci`'s dry run runs on every change under
  `agent/`.
- **The matrix's two cases;** the development `cg-setup.exe` comes as an optional fifth argument,
  so CLAUDE.md's four-argument command stays valid.
- **`install.md`'s download list names the asset in point 11's change,** with seven payload assets,
  so that the list is true at that SHA (the Amendment 2026-11-14, point 9), its use coming with J.
- **J's inputs' directory** is created by .NET's `CreateDirectory` with its security, only when
  `Test-Path` finds no such name, then printed. A name that existed prints "exists", and one another
  account created in between prints its own owner; either stops the runbook. Discarded: a
  `CreateDirectoryW` helper compiled by `Add-Type`, against Manuel's choice of 2026-11-19 that no
  repair lives in a helper PowerShell compiles.
- **J's copy of the asset** is created with owner Administrators and no DACL of its own, which
  inherits the directory's; read unelevated with the account's own SID as owner, the file's DACL is
  the directory's entries marked inherited. Discarded: `Copy-Item`, whose copy takes the creator's
  default owner, an account the verb refuses (48) on an endpoint whose policy makes the creator the
  owner (round 1).
- **J's room check** is 1 GiB free on the inputs' directory's volume, before `aside`.
- **J's verification of the asset** is inline in the repair's section, not a new server block,
  which `deploy_ac_021` would have to execute.
- **J's revocation** follows E: an `identity` or a `may-hold-identity` line means a new enrollment
  and the revocation of the endpoint's agent (H). Where the act kept the service's identity, the
  setup with a new token ends 30, and the runbook purges first.
- **J revises `install.md`'s "which has no command that removes it yet"** to the revocation, as H
  reads the old agent.
- **The fix of the red changes the test's probe,** not the agent: the reclaim's assertions stand.
  Discarded: a retry of the query by name, which keeps the provider enumeration.

### Reactive corrections

- **A gate script by heredoc:** the first `release.yml` edit script, written as a heredoc with
  backslashes against the session's rule, stopped at a string that matched nothing before it wrote
  anything. It was deleted, and `release.yml` was edited with the Edit tool; later scripts were
  written with Write. J's commit message, by heredoc, held `C:\ProgramData\CyberGuard`, read back
  intact.
- **`install.md`'s line on the asset** first said it "repairs the agent's directories", which the
  runbook did not give at that SHA; reworded before the commit.
- **J's dry-run paragraph** first gave the lines in another order than `dry_run.rs` prints them,
  and 29 for `in-place`'s act alone; corrected against the code.
- **J's restart paragraph** first said another administrator's session keeps other accounts'
  processes from changing what the verb reads; it now says what the restart and the session end.
- **J's copy block's placeholder** held an apostrophe inside single quotes, a parse error in
  Windows PowerShell 5.1; renamed `'<its SHA-256 in SHA256SUMS>'`. All seven custody blocks parse.
- **`upgrade.test.mjs`** asserted a sentence J extends; it asserts the new one.
- **The fix's branch** was first cut from the local `main`, still at `c5adc4c`; it was cut again from
  `cb77d3b` before any edit.
- **The verdict tool** answered TOOL ERROR once on PR #195, GitHub's API giving HTTP 502 for a run's
  jobs; it was run again, and read ALL GREEN. The CI was never read by hand in its place.

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompt verbatim.

### Point 11 (`cb77d3b`)

Contract: the Amendment 2026-11-19's point 11 and its *Effect* on the release's assets, with the
Amendment 2026-11-14's points 1, 2, 5, 6, 9 and *Tests*, the Amendment 2026-11-17's point 2 and the
Amendment 2026-12-03's I and *Tests*. Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| An asset of its own, `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe` | `release-build.test.mjs` (`assetNames`, the asset's copy) | covered |
| In `SHA256SUMS` and the notes | `release-workflow.test.mjs` (seven names, the notes) | covered |
| Attested with the agent job's assets | the output holds the five (`outputProblems`), `subject-path: assets/*` | covered |
| Its `ProductVersion`, no pre-release flag | `cg-setup.exe version resource` on the asset; the matrix's development asset | covered |
| Imports only DLLs every supported Windows ships | `release-windows.test.mjs` (the list, a built asset, a copy with a foreign import) | covered |
| Byte-identical to the one built, and so to each one the setup carries | `setupAssetProblems`; the matrix's appended byte; `setup cg-setup.exe payloads` | covered |
| The dry run checks point 11 | `package-ci`'s release job; `release-workflow.test.mjs` | covered |
| The runbook verifies, copies and runs it | J (`347425f`) | covered by J |

Reviewer: nothing contradicted; no change to authentication, privileges or collected data.
Dispositions: the attestation by the `assets/*` glob, weak: does not block, the five assets being
asserted in the output; the runbook's use, missing: J; `SETUP_SYSTEM_DLLS` unanchored elsewhere:
recorded above; the job's new name: no test or tool reads it.

### `etw_reclaim`'s probe (`b6dfc87`)

Contract: the defect statement above, and the test's header (ADR-0008 §Decision part 2, the state
asked of `logman`). Claude Code's matrix: the probe fails only when the session is absent or
`logman` fails (`session_running()`), covered; the reclaim's assertions unchanged, covered; evidence
against the original failure, weak (a flake). Reviewer: sound, no contradiction. Dispositions: the
comment stated the mechanism as fact, reworded to the log's facts and a likely cause; the fix
unproven against the failure, recorded here.

### The runbook of J (`347425f`)

Contract: the Amendment 2026-12-03's J, H, E and *The threat model's entries*, with the Amendment
2026-11-19's points 1, 2, 10 and 11, and the Amendment 2026-11-19 (second)'s *Effect* on the purge's
statements. Claude Code's matrix (`install.test.mjs` unless named):

| Criterion | Test | Verdict |
|---|---|---|
| The inputs' directory created new, owned by Administrators, security at creation, failing when the name exists | the `custody-directory` block, its `Test-Path` before `CreateDirectory`, its expected line | weak: the creation is not atomic; the printed owner stops on another account's directory |
| The asset verified as the setup, copied in | the verification sentences; the `custody-copy` block | covered |
| A restart, another administrator's session, the service stopped, show, dry run, act | the blocks' exact text and the steps' order | covered |
| `in-place`'s second dry run; `aside` after the sessions and the room | the sentences and the steps' order | covered |
| `not-repaired` stops; an identity is revoked; 29's release | the sentences | covered |
| Each repairing block a `cg-setup custody` command, no other command, no name placeholder | the blocks' equality, the forbidden commands, the placeholders | covered |
| "Do not remove … by hand"; the inputs' directory in the change record | the sentences | covered |
| The setup or the purge again; the purge's order after 47 | the sentences | covered |
| The purge's statements on the identity revised | `install.md`'s and `data-protection.md`'s sentences | covered |
| The dry run's keywords (E) | none | weak: matched against `dry_run.rs` by hand |
| The threat model's entries verbatim | none | covered by the SHA-256 of the 90 lines |

- **Round 1 (`61dbf5c`):** nothing contradicted.
  - The directory's creation: as the matrix; does not block.
  - The inputs' directory's reuse, its wording: fixed.
  - The revocation on `may-hold-identity`: kept, as E reads it. Its follow-on route was wrong (an
    identity kept, its agent revoked, the setup without a token): fixed, with the setup's 30 and the
    purge first.
  - The copied executable's owner: fixed (*Anticipated*).
  - E's keywords: does not block.
- **After round 1:** the copy block's placeholder (*Reactive corrections*).
- **Round 2 (`32b2f52`):** nothing contradicted and nothing new. The same residuals: the
  directory's creation, the revocation's trigger, the 1 GiB figure. Debt #166's row and the catalog
  are the close's.

## Gates and CI

- **Point 11, gate 1, at `cb77d3b`** (tree `6970739`), the *Windows package* bullet:
  - `node --test "deploy/windows/test/*.test.mjs"`: 91 tests, 81 passed, 10 skipped; first seen
    failing against stubs, 9 tests, and the imports reader red on a built `cg-setup.exe`;
  - the pins: "pins verified: 4 packages at 7.0.1", the tool's likewise;
  - the deploy bullet: "licences admitted: 438 packages", 64 tests, 60 passed, 4 skipped;
  - the release build: the sixteen checks PASS, "PASS the source archive is the pinned tree and the
    setup's sources", the five assets;
  - the asset and the `work` copy: the same SHA-256 (`bca08f4f…`);
  - the matrix, with the development agent and `cg-setup.exe`: "release check matrix: all cases
    passed", nine cases;
  - `release-windows.test.mjs` with the built files: 36 tests, 36 passed;
  - `cargo test -p cg-setup --test install_ac_002_setup_runbook`: 2 passed;
  - `node --test .github/ci/test/ci-verdict.test.mjs`: 113 passed; markdownlint 0; `git diff
    --check` 0.
- **The fix, gate 2, at `a827570`** (`b6dfc87` changes one doc comment of it): `cargo fmt --check`
  0, clippy 0, `cargo test --all` 111 binaries, 771 passed, 0 failed, 11 ignored, "agent version
  matrix: all steps passed", the deploy bullet 438 and 64/60/4; at `b6dfc87`, fmt 0, clippy of
  `cg-agent` 0, `etw_reclaim` 1 passed.
- **J, gate 3, at `61dbf5c`** and again after the review's fixes: the deploy bullet, "licences
  admitted: 438 packages", 65 tests, 61 passed, 4 skipped; `install_ac_002_setup_runbook` 2 passed;
  markdownlint 0 on the five documents; the seven custody blocks parsed by Windows PowerShell 5.1;
  the runbook tests seen failing against the runbooks without J (6 tests). J's rebase onto `b6dfc87`
  kept its patch-id.
- **The landing guards:** `main` was each change's parent, and each branch's pushed head equalled
  the local one.
- **No elevated gate:** no change touched the capture or detection path.
- **CI,** by SPEC-027's tool from `main` (`MSYS_NO_PATHCONV=1` for its `git show`); the ledger is
  `C:\tmp\s105-ci-ledger.md`.

```text
SHA c5adc4c (push; start; before 200aba6)
  markdown-lint → PASS            run 47397077323
Verdict: ALL GREEN
SHA cb77d3b (pull_request PR #194; merge 77aa5b7 on c5adc4c; tree 6970739; verifier f8cd4e1)
  ci-tools → PASS 47427168074; deploy-ci → PASS 47427168149; markdown-lint → PASS 47427168061
  package-ci → PASS 47427168151; rust-ci → PASS 47427168068
  release → NOT_APPLICABLE (no pull_request trigger); the rest NOT_APPLICABLE
Verdict: ALL GREEN
SHA cb77d3b (push; before c5adc4c)
  rust-ci → FAIL                  run 47431535785 (Windows job 145385807461, cargo test: etw_reclaim's logman query, 4200)
  ci-tools → PASS 47431535828; markdown-lint → PASS 47431535826; package-ci → PASS 47431535839
Verdict: FAILURES (the flake; fixed by b6dfc87)
SHA b6dfc87 (pull_request PR #195; merge b59f6dd on cb77d3b; tree 6c63a25)
  deploy-ci → PASS 47434234750; package-ci → PASS 47434234826
  rust-ci → PASS 47434234825; ts-ci → PASS 47434235059
Verdict: ALL GREEN (after one TOOL ERROR: GitHub's API answered HTTP 502; the tool run again)
SHA b6dfc87 (push; before cb77d3b; tree 6c63a25)
  package-ci → PASS 47438482152; rust-ci → PASS 47438482112; ts-ci → PASS 47438482114
Verdict: ALL GREEN
SHA 347425f (pull_request PR #196; merge 8fc1522 on b6dfc87; tree dcd465d)
  deploy-ci → PASS 47442369497; markdown-lint → PASS 47442369114; rust-ci → PASS 47442368919
Verdict: ALL GREEN
SHA 347425f (push; before b6dfc87)
  markdown-lint → PASS 47446224169; rust-ci → PASS 47446224154
Verdict: ALL GREEN
```

## Test baselines

- `cargo test --all`, unelevated: 771 passed, 0 failed, 11 ignored (111 binaries).
- `deploy/windows/test/*.test.mjs`: 91 tests, 81 passed, 10 skipped; `release-windows.test.mjs`
  with the built files, 36 passed.
- `deploy/docker/test`, but `images.test.mjs`: 65 tests, 61 passed, 4 skipped.
- `.github/ci/test/ci-verdict.test.mjs`: 113 passed.
- `services/ingest` 576, `services/api` 707, `dashboard` 668: unchanged, not run locally.

## Debts

- **Closed: #166**, by `347425f`: the runbook repairs `C:\ProgramData\CyberGuard` with `cg-setup
  custody`, its code landed in Sessions 102 to 104 and its asset by `cb77d3b`; the threat model's
  R17 closes with it, its residual accepted (the Amendment 2026-12-03 (SPEC-024)).
- **Opened:** none. **Destinations changed:** none.
- **Open at close: 50.**

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines (M3); a
  penetration test; #99, #124 and #125.
- The CI line's R1 contract, on owner review on `docs/r1-setup-scm-job`.

## After the close

On 2026-12-05, after the close's push, Manuel answered the owner items open since Session 87's
close (the roadmap's Part (b), §12), in chat, each to a question that gave the options and Claude
Code's recommendation:

- **#99 (R6), the CA's key in ingest's process:** "Aceptar para 1er release (Recomendado)". The
  residual is accepted for the first release: a compromised ingest can already write events with its
  ClickHouse credentials, and the key adds persistence, identities issued during the compromise
  staying valid after the fix, whose response is a new installation (#173). The CA's separation,
  an ADR and a component of its own, comes before general availability.
- **#124 (R7), evidence a compromised ingest rewrites before an export:** "Aceptar y documentar
  (Recomendado)". `docs/operations/forensic-verification.md`'s *What it does not prove* already
  states it: the key signs what the stores hold when the export is requested, and what ingest's
  credentials can write. Agent-signed evidence is after the MVP.
- **#125 (R10), a session that raises `log_parameter_max_length_on_error`:** first "Aceptar
  (Recomendado)", on Claude Code's premise that only a compromised service or the superuser can raise
  it, each already holding the passphrase. The threat model's review found the premise false for the
  superuser: one obtained without `.env`, by a Postgres-side compromise, can make the server log, or
  otherwise see, the passphrases the services send, and decrypt the CA's key, the forensic key and the
  TOTP secrets. Asked again with that premise, Manuel answered "Controlar antes del release": the
  encryption moves from Postgres (pgcrypto) into the services before the first release, so that no
  passphrase travels to Postgres, its contract first.
- **Authenticode (ADR-0022 Open question 1):** "Comprar antes del release (Recomendado)". Manuel
  buys the certificate before the first public release; Claude Code then proposes ADR-0022's
  amendment and the signing in the release, for his ratification.
- **The commercial licence and terms:** "Decidir más adelante". The repository stays Apache-2.0
  until he decides; it does not block step 6, and it blocks the sale.
- **#130's legal readings:** "Conservadora ya + abogado luego (Recomendado)". The most demanding
  reading of each, with the notices inside the package and in the release, is roadmap step 6's;
  a lawyer reads them before the first sale.
- **The isolated machines (M3):** "Otra máquina física". Manuel prepares a separate physical
  machine with Windows, to be installed anew as the validation needs.
- **`SECURITY.md`'s contact:** `contacto@cyberguard.es`, set by this addition.
- **The penetration test:** "Decidir más adelante".

The threat model's record of the two acceptances (R6, R7) and of R10's new destination is a text on
Manuel's list: Claude Code drafted it as an amendment on an owner-review branch, two fresh-context
reviews read it (the first found two blocking points, the false premise above among them; the
second none), and Manuel ratified it on 2026-12-05, in chat, for its text at `f1e74b3`: "si a la
emnienda , si". It landed as `c8c3181`. The acceptance closes debt #124, and the destinations of the
debts #99, #125 and #130 change; open debts: 49.

The CI line's fifth turn, beside, takes #113 (the actions of `markdown-lint.yml`,
`schema-validation.yml` and `infra-ci.yml` pinned by commit) in a change of its own, and prepares the
design of #181 for Manuel; *How Session 106 resumes* below leaves both to it.

## How Session 106 resumes

1. **Start.** Run the start protocol. `main` is this close's commit, unless the CI line has landed
   R1 after it; read its latest record. Check the counts (50 open debts, 22 ADRs / 26 SPECs) and
   whether the terminal is elevated. The CI is read by SPEC-027's tool from `main`; watch it
   with Monitor.
2. **Roadmap step 6, release preparation.** Its items, in the order this session reads them:
   - #181, the protection of `main`, is the CI line's (SPEC-027 Open question 1, Manuel's D8);
   - #162, the release's checks beyond the Amendment 2026-11-14's wording, in
     `release-windows.mjs`;
   - #113, the three workflows whose actions are still pinned by tag (`markdown-lint.yml`,
     `schema-validation.yml`, `infra-ci.yml`): the CI line's since 2026-12-05 (*After the close*);
   - #42's connection reuse (measure first, under its contract);
   - the pre-release sweeps, the sizing note from #25, #35 and #61, the agent's SBOM, and signing if
     Manuel buys it.
   Start with a reading of #162 and #42 against the code, then a contract where one is needed.
3. Message the CI line before any push to `main`.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
