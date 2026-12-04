# Handoff — Session 104

Session 104, 2026-12-04, went on with roadmap step 5's code against SPEC-024's Amendment
2026-12-03. It landed `in-place`'s act (F), and then the custody verb's tests in `package-ci`'s
`bundle` job and debt #182's tests, the first piece of J's cut. The release's asset (point 11),
the runbook of J and the threat model's entries are next; they close #166 and R17. No tag was
pushed, and the release freeze stays.

The session started as the CI line's third turn. On Manuel's answer in chat ("Pasar a ser la
Sesión 104"), it ran as custody's Session 104 instead, in the main directory. The CI line ran in a
session of its own, in its worktrees, and the two coordinated every push to `main` by message.

## Start and resulting state

- **Start:** `main` = `origin/main` = `dda242a`, the CI line's second record, fast-forwarded from
  `e590668`. The tree was clean, no stash. The only branch was `main`, and no PR was open.
  - The tip's CI: `markdown-lint (push) -> success` (run 47358908490, job "Lint Markdown" on
    `dda242a`); every other workflow NOT_APPLICABLE (docs alone). The REST bootstrap read it,
    since SPEC-027's tool was not on `main`.
  - Counts: 22 ADRs / 26 SPECs, 52 open debts, no *Known CI debt*.
  - Against `docs/handoff-session-103.md`, the 26th SPEC (SPEC-027) and the 52nd debt (#181) are
    the CI line's, and `main` was three of its commits past Session 103's close (`dd8675f`,
    `8203c9a`, `dda242a`). The repo agreed with both series' latest records.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. `cargo test --all` ran whole.
- **Landed on `main`,** one commit per push, CI green on each (`event=push`):
  - `2efc683` (PR #190, fast-forward): `in-place`'s act;
  - `200aba6` (PR #192, fast-forward): the custody verb in the bundle job and #182's tests;
  - this close's commit.
- **The CI line** landed between them, coordinated by message: `57cbbbb` (SPEC-027's Amendment
  2026-12-04), `730fc32` (PR #188, SPEC-027's verdict tool and `ci-tools.yml`) and `aabb18c`
  (its third record), each after `2efc683`'s push read ALL GREEN; J-1 was rebased onto `aabb18c`.
- **Probes,** closed without landing, their evidence in their comments: PR #189 (`in-place`'s host
  tests) and PR #191 (the bundle job's custody tests and #182's tests).
- **Branches:** `main` alone of this session's. Each PR's branch is deleted, local and on origin.
  The reviewers' worktrees were removed: one after its reparse points were checked (none), the
  other by the Agent tool, unchanged.
- **Catalogs:** 22 ADRs / 26 SPECs, unchanged.

## What landed

### `in-place`'s act, `2efc683` (PR #190)

`agent/cg-setup/src/custody/`:

- **`act.rs`.** `cg-setup custody --mode=in-place --plan=<plan>` checks the privileges, takes the
  instance lock and reads the product service as `aside` does (`act::Machine`). Then it reads the
  host with the dry run's code, reads the installed agent again under the lock
  (`dry_run::installed_agent`: 29, and 48 for an install directory that is a reparse point),
  and refuses (48) a plan that differs. It then makes the acts its plan names, in their order
  (`InPlace`):
  - `Close`: the directory opened again by its name in the directory above it for `WRITE_DAC`
    and `FILE_READ_ATTRIBUTES`, its file ID the one held and not a reparse point, then the closed
    DACL written alone through that handle (`nt::set_dacl`, `closed_dacl`: protected, SYSTEM and
    Administrators, `OICI`, full access). The line is `made close <role> path=`.
  - `CaseInsensitive`: the same open for `FILE_WRITE_ATTRIBUTES`, then `nt::case_insensitive`.
    The line is `made case-insensitive <role> path=`.
  - `Move`: the entry opened by its listed name relative to its held directory for `DELETE` and
    `FILE_READ_ATTRIBUTES` alone (`ACT`), its file ID checked, then moved into `custody-<n>`
    under the next number, never over a name. The verb's own directory is made at the first
    move, with aside's security. The line is `made move <role> id= name= to=`.
  - `DeleteName`: the same open, then `nt::dispose`, the name going when the handle closes.
    The line is `made delete-name <role> id= name=`.
  - `Delete`: a refused temporary's own name, as `DeleteName`. When the deletion fails it is
    moved instead, after a `not-deleted <role> id= name= failure=` line.
  - Then the plan's `not-repaired` lines, and the privileges.
  - No owner is written, and no DACL but the two directories'.
  - A failure before any act is 48 (`Report::fail`), and after one it is 49, naming what was made.
- **`dry_run.rs`.** `in_place_plan` gives the plan's lines and its acts (`Act`, `Role`) from one
  pass, so the act makes what its dry run printed and nothing else. `bound_lines` keeps its
  lines. `installed_agent` is shared by the dry run and the act.
- **`nt.rs`.** `case_insensitive`, through `within`.
- **Tests:**
  - `install_ac_017_in_place.rs`: 17 tests. 14 were seen red first against the tree without the
    act (each the 48 "in-place's act is not available in this build"), and 3 came from the
    review.
  - `package_custody/mod.rs`: two host tests, seen red on probe PR #189.
  - `custody_host/mod.rs`: the fixtures' helpers (case-sensitive lookup, read-only, link count,
    and `pe_with_version`, moved from the dry run's tests).
  - The two tests that asserted "in-place refused in this build" are gone.

### The custody verb in the bundle job and #182's tests, `200aba6` (PR #192)

- **`agent/cg-setup/tests/package_bundle_host.rs`**, the `bundle` job:
  - `package_bundle_custody_aside_after_a_refused_first_installation`: the test's standard
    account creates `<P>`; the setup exits 27 at preflight; the release build's `cg-setup.exe`
    (`CG_TEST_SETUP_EXE`), copied into an inputs' directory created closed at the system drive's
    root, runs `show` (`mode aside`), `aside`'s dry run (`service absent`) and its act (four
    lines, nothing on standard error); the setup then exits 0, operational.
  - `package_bundle_custody_aside_after_a_purge_and_a_re_created_product_root`: after an
    operational installation, `cg-setup purge --confirm=yes` exits 0, `<P>` gone, the service
    stopped; the account re-creates `<P>`; the service's start ends with (1066, 13); `aside`'s
    dry run reads the real product service, `service stopped`, and its act moves `<P>`; the
    setup then exits 0 with a second enrollment, the service operational.
- **`agent/cg-setup/tests/setup_service/mod.rs`**, rust-ci's `scm-tests` step:
  `package_scm_custody_reads_the_product_service_or_refuses_another` (a service of the test's
  own name: of the product's form, `Stopped`; another binary, 48 "is not the product's"; none,
  `Absent`).
- **`agent/cg-setup/src/custody/dry_run.rs`:** `service_of(host, name)`, which `product_service`
  calls with the product's name; no behaviour changed.

## Decisions

### Manuel's

- **2026-12-04, the session's work order** (his prompt): the start protocol, then `in-place`'s act
  (F) against the Amendment 2026-12-03 with points 3, 5 and 10, its host tests each seen red
  first on a probe pull request. Then the runbook of J with the release's asset, the bundle job's
  custody tests, #182's tests and the threat model's entries, which close #166 and R17. Contract
  before code, and Session 103's discipline.
- **2026-12-04, in chat:** "Pasar a ser la Sesión 104". The session, started as the CI line's
  third turn, ran as custody's Session 104.
- **2026-12-04, in chat:** "Ambos, cargo con -j 2 (Recomendado)". Claude Code had stopped the
  watch of `main`'s CI and J-1's `cargo test --all` for low memory; both were started again, cargo
  with `-j 2`.

### Anticipated (Claude Code)

- **The plan's acts come from the code that prints its lines** (`in_place_plan`), and the act
  compares the digest of those lines before making them. Discarded: a second derivation of the
  acts in `act.rs` from the readings, which could act on what the dry run did not print.
- **A directory is acted on through a handle opened again by its name in its parent**, with the
  act's access, its file ID the one held and not a reparse point (C). The hold has
  `FILE_LIST_DIRECTORY` and no `WRITE_DAC` or `FILE_WRITE_ATTRIBUTES`. Discarded: widening the
  hold's access for every directory a reading holds.
- **Case-sensitive lookup is turned off after the close,** so that the closed DACL grants
  Administrators `FILE_WRITE_ATTRIBUTES`. A directory closed already whose DACL withholds it is
  refused (48 before any act, 49 after one). Discarded: writing the closed DACL to a directory
  already closed, which C does not let the verb write.
- **The verb's own directory is made at the first move,** so a run that only closes or deletes
  makes none. Discarded: always making it.
- **A refused temporary whose deletion fails** gets a `not-deleted ... failure=` line before its
  move. The line is not a `made` one, and its failure is one token (`ntstatus-0x...`,
  `win32-<n>`). Discarded: the move's line alone, which would not say why it was moved.
- **The act prints the plan's not-repaired lines** after its acts, so that its output says what
  stays as the dry run said it (F: "whatever it printed as not repaired"). Discarded: the dry run
  alone.
- **A failure before any act is 48** (`Report::fail`), the run having changed nothing; after one
  it is 49. This is point 10, as `aside`'s act reads it.
- **in-place and J-1 each landed as one commit,** with the review's fixes amended in: one gate
  and one CI run each, as Session 103 did.
- **J-1: `dry_run::service_of(host, name)`**, which `product_service` calls with the product's
  name, so that #182's `scm-tests` test reads a service of its own name. The tests never name
  the product service. Discarded: a test that creates `CyberGuardAgent`, which every SCM test
  refuses to do beside a product service.
- **J-1: the bundle tests run the raw `cg-setup.exe` the setup carries** (`CG_TEST_SETUP_EXE`),
  which point 11's check makes byte-identical to the release's asset. Discarded: waiting for the
  asset's change.
- **No second worktree for J-1:** `C:` had 21 GB free against `target/`'s 26 GB. J-1 was cut in
  the main directory once `in-place` had landed.
- **The order inside step 5:** J's cut is split. The bundle job's custody tests and #182's tests
  come first (J-1). The release's asset (point 11) and the runbook with the threat model's
  entries come next, in Session 105. Each needs its own probe or CI cycle, and the host ran short
  of memory.

### Reactive corrections

- **The stale-plan fixture of the first plan** changed a file in the data root, which the first
  plan does not bind (point 5: the directories alone). It now changes the data root's DACL.
- **A name that ends with a dot:** the test's snapshot reads contents through a path that Windows
  trims. The moved file's security is compared, and its contents are read where it went.
- **Probe #189's first run:** the legacy test, failing at its act, left `agent.legacy` closed to
  Administrators, so `Host` could not remove `<P>` and five tests after it refused the host. A
  guard (`Reopened`) opens the directory again on every exit path. The probe was pushed again,
  and its second run failed on exactly the two new tests.
- **J-1's insertion** first split the wizard's section header from its module and `TESTS`' doc
  comment from its array. Both were moved back before the commit. The verb's `stderr`, never read,
  is now asserted empty after an act.
- **Memory:** Claude Code stopped two background tasks for low memory (*Manuel's*, above). A
  one-shot read showed the gate had died while compiling and `main`'s CI was still running. Both
  were started again on his answer.

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, in isolated worktrees, with the fixed prompt verbatim and the
contract and range filled in.

### `in-place`'s act (`2efc683`)

Contract: the Amendment 2026-12-03's B, C and F and its *Tests* for `in-place`, with the
Amendment 2026-11-19's points 2, 3, 5 and 10 and its (second)'s §1 and §3. Claude Code's matrix
(`install_ac_017_in_place.rs` unless named):

| Criterion | Test | Verdict |
|---|---|---|
| F: closes `<P>`, then the data root, each not closed, the DACL alone through its handle | `_closes_the_directories_first`, `_closes_only_what_is_not_closed` | covered |
| F: case-sensitive lookup turned off | `_turns_case_sensitive_lookup_off` | covered |
| F: each foreign entry moved under a number (staging, legacy, a purge's `identity\` with the next set, `migration.json`, a planted name, a foreign `logs`) | `_moves_what_is_foreign`, `_moves_a_foreign_logs` | covered |
| F: other names deleted, security unchanged | `_deletes_other_names` | covered |
| F: a refused temporary deleted, or moved when its deletion fails | `_deletes_a_refused_temporary`, `_moves_a_temporary_it_cannot_delete` | covered |
| F: not-repaired printed, the run ends 0 | `_prints_what_it_does_not_repair` | covered |
| C: no owner, no DACL but the two directories', read after each act | `watching`, in five tests | covered |
| B: lock, service, privilege, a service not the product's, an `aside` or absent `<P>` (48); 29 and a linked `Agent` under the lock | `_refusals_change_nothing`, `_refuses_a_service_not_the_products`, `_reads_the_installed_agent_under_the_lock` | covered |
| Point 5: a stale plan (48); a spent plan | `_refusals_change_nothing`, `_closes_the_directories_first` | covered |
| Point 10: 48 before any act, 49 after each act, an unwritable output | `_a_directory_act_refused_before_any_act`, `_stops_after_each_act`, `_an_unwritable_output_stops_no_act`, `_a_file_open_beneath` | covered |
| Host: an opened `<P>`, 27, then past 27; a legacy directory moved, 28, then past 28 | `package_custody/mod.rs`, red on probe #189 | covered |
| An `agent.toml` or `cert.pem` of a second account moved | none local | weak: the readings' tests give the verdict, and the move is the same `Act::Move` |

The reviewer found nothing contradicted and no change to authentication, privileges or the data
`cg-agent` collects. Dispositions:

- **A service of the product's name not the product's (B), missing at the act:** fixed, with
  `_refuses_a_service_not_the_products` (a machine whose reading refuses). The real SCM's reading
  is #182's, done in J-1.
- **A failed close or case change giving 48, weak:** fixed, with
  `_a_directory_act_refused_before_any_act` (a closed data root whose DACL grants reading alone).
- **A foreign `logs` moved, weak:** fixed, with `_moves_a_foreign_logs`.
- **A second account's `agent.toml` or `cert.pem`:** does not block. No unelevated fixture owns a
  file as a second account. The readings' tests give the verdict (`install_ac_017_readings.rs`),
  and the act moves it as any foreign entry.
- **The other reasons for not-repaired at the act:** does not block. The act prints the plan's
  lines whole, and the dry run's tests assert each reason.
- **A directory that cannot be closed, refused rather than printed as not repaired:** does not
  block. A directory the token cannot close is not in reach and is `aside`'s. A failure at the act
  is a change since the plan, and it fails closed (48 or 49).
- **`within` for the new call:** checked; `nt::case_insensitive` runs in it.

The three new tests changed no code, so no second round was run.

### The custody verb in the bundle job and #182's tests (J-1)

Contract: the Amendment 2026-12-03's *Tests* for the `bundle` job, with its B on the product
service, and debt #182's row. Claude Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| A first installation refused with 27 | `package_bundle_custody_aside_after_a_refused_first_installation` | covered |
| The release build's `cg-setup.exe` run from the inputs' directory with `aside` | the same, through `Inputs` and `custody_aside` | covered |
| Then the setup's 0 | the same, `install_operational` | covered |
| The product installed and its service stopped by a purge that exited 0, a `<P>` re-created | `package_bundle_custody_aside_after_a_purge_and_a_re_created_product_root` | covered |
| The service's 13 | the same, `service_exit()` = (1066, 13) | covered |
| `aside`, then the setup's 0 | the same: 0, a second enrollment, the service operational | covered |
| #182: the verb run with the product installed and its service stopped | the same, the dry run's `service stopped` | covered |
| #182: a service of that name that is not the product's (48) | `package_scm_custody_reads_the_product_service_or_refuses_another` | covered, through `service_of` with a service of the test's own name |
| Each `package-ci` test seen red first on a probe | probe PR #191: the bundle job's two tests at `aside`'s act, the SCM test reading `Absent` | covered |

The reviewer found nothing contradicted and no change to authentication, privileges or the data
`cg-agent` collects. Dispositions:

- **R1, `sc start` may itself fail** when the service stops with 13 before `RUNNING`: fixed. The
  test prints `sc start`'s status and asserts the service's state and codes after it.
- **R2, `C:\` fixed in the SCM test's host:** fixed, with `trust::system_drive()`.
- **R3, only the binary differs in the not-the-product's case:** does not block. Every difference
  is asserted against the same `not_the_products` by
  `package_scm_each_difference_from_the_products_configuration_is_26`.
- **The product service running (48) is not in this change:** does not block. The injected-state
  tests of `aside` and `in-place` assert it.
- **`service_of` public:** the test's seam, stated above. Production calls it with the product's
  name alone (`product_service`).
- **`CG_TEST_SETUP_EXE` is `bin-current\cg-setup.exe`:** the release-profile build at the fixture
  version, the one the setup carries, which point 11 makes byte-identical to the asset.

## Gates and CI

- **`in-place`, before its pull request,** in the unelevated terminal:
  - `cargo fmt --all -- --check` exit 0, and `cargo clippy --all-targets --all-features -- -D
    warnings` exit 0.
  - `cargo test --all` exit 0: 111 test binaries, "768 passed, 0 failed, 11 ignored".
  - `node .github/scripts/agent-version-matrix.mjs`: "agent version matrix: all steps passed".
  - The deploy bullet: "licences admitted: 438 packages", then `node --test` "tests 64, pass 60,
    fail 0, skipped 4".
  - After the review's three tests: `fmt` 0, clippy 0, and `cargo test -p cg-setup` "272 passed,
    0 failed".
- **J-1, before its pull request:**
  - `fmt` 0 and clippy 0.
  - `cargo test --all -j 2` exit 0: 111 binaries, "771 passed, 0 failed, 11 ignored". The first
    run was stopped for low memory while it compiled.
  - The matrix "all steps passed", and the deploy tests "tests 64, pass 60, fail 0, skipped 4".
  - After the review's fixes, to targets `cargo test --all` does not build: `fmt` 0, clippy 0.
  - Rebased onto `aabb18c`: its tree under `agent/` and Cargo equals the gated commit's (`git
    diff --quiet 26052b0 200aba6 -- agent/ Cargo.toml Cargo.lock` returned 0).
- **The landing guards:** `main` was each change's parent when it was pushed (`dda242a` for
  `2efc683`, `aabb18c` for `200aba6`), so each landed by fast-forward. Each branch's pushed head
  equaled the local one.
- **No elevated gate:** no change touched the capture or detection path.
- **markdownlint** exit 0 on this handoff and the documents the close touches.
- **CI.** Until `730fc32` put SPEC-027's tool on `main`, the REST bootstrap read every job; after
  that, the tool did (`MSYS_NO_PATHCONV=1` for its `git show`). The ledger is
  `C:\tmp\s104-ci-ledger.md`.

```text
SHA dda242a (push; start)
  markdown-lint → PASS            run 47358908490
Verdict: ALL GREEN
SHA 262ef92 (probe PR #189)
  package-ci → FAIL               run 47371682825 (host job 145175935586: the 2 new tests at the act, and 5 more refusing a <P> the first left)
  ts-ci, deploy-ci, rust-ci → PASS
Verdict: FAILURES (the probe's red, and its cleanup's fault)
SHA 2e6a88c (probe PR #189, cleanup fixed)
  package-ci → FAIL               host job 145180197225: exactly the 2 new tests, 48 at the act
  ts-ci → PASS 47372887713; deploy-ci → PASS 47372887610; rust-ci → PASS 47372887614
Verdict: FAILURES (the probe's red, by design)
SHA 3e5e995 (PR #190; superseded by 2efc683, the review's tests amended in)
  ts-ci, deploy-ci, rust-ci, package-ci → PASS
SHA 2efc683 (pull_request PR #190; merge be193c4 on dda242a)
  ts-ci → PASS 47374998729; deploy-ci → PASS 47374998723
  package-ci → PASS 47374998670; rust-ci → PASS 47374998684
  markdown-lint, dependency-audit, schema-validation, infra-ci → NOT_APPLICABLE
Verdict: ALL GREEN
SHA 2efc683 (push; before dda242a)
  rust-ci → PASS 47380673775; package-ci → PASS 47380673707; ts-ci → PASS 47380673659
  deploy-ci → NOT_APPLICABLE (no push trigger); the rest NOT_APPLICABLE (agent/ alone)
Verdict: ALL GREEN
SHA 3484395 (probe PR #191)
  package-ci → FAIL               run 47385673135 (bundle job 145225237307: the 2 new tests at the act; host job 145225237601: Session 103's aside host tests, the probe's withheld act)
  rust-ci → FAIL                  run 47385673132 (Windows job 145225236153, scm-tests step: the #182 test, a service not the product's read Absent)
  ts-ci, deploy-ci → PASS
Verdict: FAILURES (the probe's red, by design)
SHA 200aba6 (pull_request PR #192; merge 4466298 on aabb18c; verifier f8cd4e1)
  deploy-ci → PASS 47386760439; package-ci → PASS 47386759319
  rust-ci → PASS 47386759242; ts-ci → PASS 47386759391
  release → NOT_APPLICABLE (no pull_request trigger); the rest NOT_APPLICABLE
Verdict: ALL GREEN
SHA 200aba6 (push; before aabb18c; tree 85bf6ec; verifier f8cd4e1)
  package-ci → PASS 47391560611; rust-ci → PASS 47391560874; ts-ci → PASS 47391560588
  deploy-ci → NOT_APPLICABLE (no push trigger); release → NOT_APPLICABLE (tags alone); the rest NOT_APPLICABLE
Verdict: ALL GREEN
```

## Test baselines

- `cargo test --all`, unelevated: 771 passed, 0 failed, 11 ignored (111 binaries).
- `package_setup_host` in the `host` job: 8 tests. `package_bundle_host` in the `bundle` job: 21
  tests. `package_setup_service` in rust-ci's Windows job: 42 tests.
- `deploy/docker/test`, but `images.test.mjs`: 64 tests, 60 passed, 4 skipped.
- `services/ingest` 576, `services/api` 707, `dashboard` 668: unchanged, not run locally (no
  change touched them).

## Debts

- **Closed: #182**, by `200aba6`.
  - The bundle job runs the verb with the product installed and its service stopped, and its
    dry run reads the real service, `service stopped`.
  - The `scm-tests` test reads a service of the product's form with its state and refuses (48)
  one that is not the product's.
  - Each was seen red on probe PR #191.
- **Opened:** none. **Destinations changed:** none.
- #166 stays the runbook of J (next), and R17 closes with it.
- **Open at close: 51.**

## Waiting on Manuel

- Unchanged since Session 87's close:
  - the Authenticode decision and its purchase;
  - #130's legal readings;
  - the commercial licence and terms;
  - `SECURITY.md`'s contact;
  - the isolated machines (M3);
  - a penetration test;
  - #99, #124 and #125.
- The CI line's R1 contract (SPEC-024 and CLAUDE.md by owner review) is that line's
  (`docs/handoff-ci-line-3.md`).

## How Session 105 resumes

1. **Start.**
   - Run the start protocol. `main` is this close's commit, unless the CI line has landed after
     it; read its latest record, `docs/handoff-ci-line-<N>.md`.
   - Check the counts: the branch `main` alone, 51 open debts, 22 ADRs / 26 SPECs, and whether
     the terminal is elevated.
   - The CI is read by SPEC-027's tool on `main`: `MSYS_NO_PATHCONV=1 git show
     origin/main:.github/ci/ci-verdict.mjs > C:/tmp/ci-verdict-main.mjs`, then `push --sha
     --before` or `pr --number`, from the repository root.
   - Watch CI with Monitor, not background Bash: background tasks were stopped for low memory
     again this session.
2. **Point 11, the release's asset** (J): `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe`.
   - In `.github/workflows/release.yml` and `.github/scripts/release-windows.mjs`: the asset
     itself, its line in `SHA256SUMS`, its attestation with the agent job's assets, and the
     release's notes.
   - Its checks before it attests:
     - its `ProductVersion` and no pre-release flag (`setupExeVersionProblems` exists);
     - its imports, which name only DLLs every supported Windows ships (`importProblems`,
       applied today to the agent alone);
     - its byte-identity with the `cg-setup.exe` built and each one the setup carries
       (`payloadProblems` compares the payloads).
   - Its tests (`deploy/windows/test/release-*.test.mjs`).
   - The *Windows package* bullet's release build, which fetches WiX's source from GitHub.
3. **The runbook of J and the threat model's entries,** in `docs/operations/install.md`, through
   a branch and a PR, since `deploy-ci` and `install_ac_002_setup_runbook` read it.
   - Per state, in place of "no repair": the inputs' directory created new, owned by
     Administrators, with its security given at creation and failing when the name exists.
   - The asset verified as the setup is, and copied into that directory.
   - After a restart, from another administrator's session:
     - stop the product service where it is installed;
     - run `show`, the dry run, and the act on the plan;
     - for `in-place`'s first plan, run the dry run again;
     - for `aside`, first sign the host's other sessions out and check the volume has room.
   - A not-repaired line stops the runbook, which then purges or installs the endpoint anew.
   - An identity the dry run names has the admin revoke that agent after the act.
   - Then the setup or the purge again. With a newer agent (29), that version's release.
   - Keep "do not remove by hand", and name the inputs' directory in the change record.
   - Revise the statements that the purge removes the local identity (`install.md`,
     `data-protection.md`; the Amendment 2026-11-19 (second)'s *Effect*).
   - The threat model's Amendment 2026-12-03 entries, verbatim from SPEC-024's text.
   - This closes #166 and R17.
4. Then roadmap step 6.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
