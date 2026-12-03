# Handoff — Session 102

Session 102, 2026-12-03, began roadmap step 5's code, the custody verb against SPEC-024's
Amendment 2026-12-03: its paragraph C (debt #171, closed) and the verb's first cut, *show*, which
reads a host and changes nothing. The dry run, `aside`, `in-place` and the runbook of J are next.
No tag was pushed; the release freeze stays.

## Start and resulting state

- Start: `main` = `origin/main` = `edd5f26` (Session 101's close), clean, no stash; the only branch
  `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 51 open debts, no Known CI debt. The tip's CI:
  `markdown-lint (push) -> success`. The repo agreed with Session 101's handoff.
- Claude Code's terminal was **unelevated** this session (`whoami /groups` from PowerShell: medium
  mandatory level, `S-1-16-8192`), so `cargo test --all` ran whole and the eight Rust tests that
  expect Windows to refuse an access passed.
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - PR #176 by fast-forward: `981e7d7`, the identification-level opens and the verb's owner
    primitives removed (paragraph C);
  - PR #178 by fast-forward: `b0eaff9`, cross-spawn 7.1.2, past a critical advisory that turned
    `dependency-audit` red on PR #177;
  - PR #177 by fast-forward: `3d727f2`, `cg-setup custody` alone, *show*;
  - this close's commit.
- Branches: `main` alone. PRs #176, #177 and #178 closed (merged by fast-forward), their branches
  deleted, local and on origin. The reviewers' worktrees were removed after their junctions were
  checked.
- Catalogs: 22 ADRs / 25 SPECs, unchanged.

## What landed

- **Paragraph C** (`981e7d7`, PR #176):
  - `agent/cg-agent/src/custody.rs` and `agent/cg-agent/src/service/log_file.rs`: every
    `CreateFileW` asks for `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (four calls changed,
    `read_local_checked` already did).
  - `agent/cg-setup/src/custody/nt.rs`: the one `NtCreateFile` passes a
    `SECURITY_QUALITY_OF_SERVICE` at identification, static tracking; `set_owner` removed;
    `set_security` became `set_dacl`, which writes the protected DACL alone and refuses a text that
    names an owner (Win32 1336).
  - The residual, stated in `custody.rs`'s module text: the deletions, renames and directory
    creations by path (`DeleteFileW`, `MoveFileExW`, `CreateDirectoryW`), whose Win32 calls take
    no quality of service, reach a pipe's server through such a junction too, but write nothing to
    it, and Windows lets no server impersonate a client before it has read from it; a listing
    (`read_dir`) does not reach it. Read on this host (below).
- **cross-spawn 7.1.2** (`b0eaff9`, PR #178): `pnpm audit --audit-level=critical` turned
  `dependency-audit` red on PR #177 with GHSA-ghv9-86vm-4v8m (cross-spawn 7.0.6, command injection
  on Windows when spawning batch files, patched in 7.1.0), which `services/api` and
  `services/ingest` reach only as development dependencies through testcontainers; moved within
  foreground-child's range by `pnpm update -r cross-spawn`, `docs/security/dependency-review.md`'s
  first fix, the lockfile alone.
- **Show** (`3d727f2`, PR #177), `agent/cg-setup/src/custody/`:
  - `cli.rs`: `custody`, `--mode=` (`in-place`, `aside`), `--plan=` (32 lowercase hexadecimal
    digits, only with a mode); `legacy`, `executable` and any other command line 40.
    `codes.rs`: 48 and 49.
  - `escape.rs`: point 10's escaping, unit by unit, a name and a DACL between brackets.
  - `model.rs`: the readings of D and §1 as D leaves it, and the mode by F and G, a pure function
    over a model of what the verb read (`Tree`, `Directory`, `Entry`, `Owner`, `Dacl`), the
    accounts injected (`Accounts`).
  - `read.rs`: from the drive's root one name at a time (`ProgramData`, then `<P>` opened as the
    link it may be, then the data root), each directory held and listed through its handle, each
    entry opened by its listed name relative to the held parent, its file ID checked; owner and DACL
    read through `READ_CONTROL`; an `identity` of the data root whose owner cannot be read opened
    no further when the readings take it for the service's, every other link count read through
    the parent's grant (`link_counts`).
  - `security.rs`: the owner and DACL as stored, through `GetKernelObjectSecurity` on the handle,
    and a SID's and a DACL's text.
  - `trust.rs`: the token's four privileges (48 when one is enabled; the last line), the system
    drive from the kernel's Windows directory and the known folders on it (48 otherwise), and the
    inputs' directory (held, its final path checked against its long form, local, on ProgramData's
    NTFS volume, closed, the verb's own file with one name and a DACL no other account can write).
  - `show.rs`: one line per directory (`directory ...`) and entry (`<verdict> ...`, and `file ...`
    for a regular file of the agent's), `layout ...`, `mode in-place|aside|none`, and
    `privileges ...` last. Show changes nothing and takes no lock.
  - `mod.rs`: `run`; a `--mode=` is refused (48) until the dry run lands.
  - `deploy/docker/test/install.test.mjs` and `upgrade.test.mjs` leave out `CUSTODY_*`, which the
    setup never exits with (the Amendment 2026-11-19, *Effect*): install.md's and upgrade.md's
    tables of the setup's result do not list them.

## Decisions

### Manuel's

- 2026-12-03, the session's work order (his prompt): the start protocol, then the custody verb's
  code against SPEC-024's Amendment 2026-12-03 by branch and PR in cuts, each green: C (#171) first,
  then `show`, then `aside`, then `in-place`, each `package-ci` test seen red first on a probe pull
  request, then the runbook of J; contract before code; the discipline of Session 101.

### Anticipated (Claude Code)

- **C reads the flags the contract names.** Every `CreateFileW` of the two files and every
  `NtCreateFile` of the verb carry an identification-level quality of service; the deletions,
  renames and directory creations by path stay, the residual stated in the code with the probe
  below. Discarded: rewriting `replace_keeping_security`'s and `replace_checked`'s deletions and
  write-through renames by handle, a change to the identity's writes (the Amendment 2026-11-30)
  that C does not ask for.
- **C's tests are behavioural as well as static:** a named pipe of the test's own, whose server
  reads the client's impersonation level (`install_ac_017_identification_pipe`,
  `install_ac_017_prim_identification`). Discarded: the static reading alone, which the contract's
  *Tests* names.
- **`set_security` became `set_dacl`**, refusing an owner, rather than keeping its name with an
  owner silently dropped. Discarded: keeping the name.
- **The readings are a pure function over a model**, separate from the reading by handles: an
  unelevated test can own an object only as its own account, so a second account owning an
  `agent.toml` in a `<P>` in reach exists only in memory (`install_ac_017_readings`); the moves
  are tested, in the next cuts, on entries foreign for another reason. Discarded: fixtures on disk
  alone, which cannot express the second account.
- **The stand-ins**: the current user for SYSTEM, the token's default owner for Administrators
  (the same account here, Administrators on CI's runner), in a shared fixture
  (`agent/cg-setup/tests/custody_host/mod.rs`); an owner Administrators cannot read is an
  `OWNER RIGHTS` entry granting `WRITE_DAC` alone, so the test can reset it.
- **Show's line format** (`directory`, the verdict words `agent`, `service`, `foreign`, `twice`,
  `file`, `layout`, `mode`, `privileges`), within point 10.
- **A mode is refused (48) in this build** rather than half-built. Discarded: a dry run without
  its plan.
- **Show landed as one commit**, its three steps (the command line, the readings, show) squashed
  with the review's fixes: one gate and one CI run. Discarded: three pushes, three gates.
- **`Win32_Security_Authorization`** joined `cg-setup`'s Windows binding (advapi32), for the SID
  and DACL text; no crate added.
- **The 40's refusal text** keeps the bundle's wording for `custody` too (cosmetic, the review's
  list 3). Discarded: a new prefix and the CLI tests it would change.

### Reactive corrections

- **The pipe test**: the server's impersonation failed with Win32 1368 until it had read from the
  pipe; the tests' opens write one byte.
- **The probe** (an unelevated PowerShell script with a raw `FSCTL_SET_REPARSE_POINT`, which
  `mklink` refuses): an ordinary user can set a junction to `\??\pipe\`, `\Device\NamedPipe\` and
  `\??\GLOBALROOT\Device\NamedPipe\`; through it `CreateFileW`, `DeleteFileW`, `MoveFileExW` and a
  `CreateDirectoryW` beneath it connect to the pipe's server, and `read_dir` does not. With the
  1368 above, C's disposition of the deletions, renames and directory creations rests on it.
- **The static test** read the flags literally; a constant would have hidden them.
- **Show's fixtures**: `"` is no NTFS name (an apostrophe stands as the quote); a junction as the
  inputs' directory is refused as no directory, a junction above it by its final path.
- **The review, round 1** (show): `identity` and `logs` matched in any case of their ASCII
  letters whatever the lookup (point 3), which `model.rs` matched with the directory's; a `logs`
  whose owner cannot be read has its link count read (§4 exempts only the service's `identity`);
  the inputs' final path compared with the long form of a short (8.3) path, as CI's
  `C:\Users\RUNNER~1` would be; missing tests added (the mode's 48, the known folders, the SID, the
  readings' edges).
- **Round 2**: the deploy tests that read `codes.rs` would have turned `deploy-ci` red on 48 and 49
  (seen red locally, two failures); `closed()`'s inherit-only tightening of round 1 removed, a
  check stricter than the amendment's definition of *closed*; an `identity` in `<P>` has its link
  count read; an entry gone during the `WRITE_DAC` probe is refused, not read as not writable; an
  unpaired surrogate on disk and a conditional entry holding a control character tested.
- **PR #177's first run** (`fda4ea4`): `rust-ci`'s Windows job failed two show tests, where the
  runner's Administrator creates what the test makes as Administrators', which the fixture had in
  Administrators' place, not SYSTEM's, so no SYSTEM mark was built; the fixture now puts the
  token's default owner in SYSTEM's place and the current user in Administrators' (the same
  account on this terminal, which is why the local gate did not see it). `dependency-audit`
  failed on a new critical advisory (PR #178 above). The branch was rebased onto `main` past
  `b0eaff9` and pushed again with `--force-with-lease`.
- **Discipline slips**: one test block written by a heredoc that held backslashes (`\\.` became
  `\.`, the pipe's creation failed with 123), against the session's rule, fixed by Edit; a `\u`
  sequence inside the Write tool's content was decoded to its character, which broke an escaping
  test (rewritten to build the backslash with `char::from(92)`); a commit made with clippy red,
  chained after a filter rather than on its exit code, amended before its push; the readings' and
  show's tests were written after their code, and seen red against stubs of `read` and `show`
  (11 of 12, 8 of 8) before the code was restored; two deploy test files were edited while the
  gate's deploy step was to run, and the gate was run again on the final tree.

## The review (CLAUDE.md compensating control 5)

Reviewers, verifiers and lenses on Sonnet, in isolated worktrees.

- **C**, contract: the Amendment 2026-12-03's C and its *Tests* items for C, and debt #171:

| Criterion | Test | Verdict |
|---|---|---|
| Every `CreateFileW` of `custody.rs` and `log_file.rs` at identification | `install_ac_017_identification_static`; `_pipe` for `open_existing` | covered |
| Every `NtCreateFile` of the verb at identification | `install_ac_017_static_01`; `install_ac_017_prim_identification` | covered |
| The owner-writing primitives removed | `install_ac_017_static_01`; `install_ac_017_prim_dacl_alone` | covered |

  The fixed-prompt reviewer: list 1 covered, lists 2 and 3 empty of defects. The security lens:
  list A one plausible item, `read_dir` through a raced junction, which the probe refuted (it does
  not connect); list B the deletions, renames and directory creations, disposed as above.

- **Show**, contract: the Amendment 2026-11-19's points 1 to 4 and 10, the (second)'s §1 and §4,
  and the Amendment 2026-12-03's A to D and F's and G's mode, with their *Tests* items. Claude
  Code's matrix:

| Criterion | Test | Verdict |
|---|---|---|
| A: the modes, the plan, 40s, no value quoted | `install_ac_017_cli_*` | covered |
| Codes 48 and 49 | `install_ac_017_cli_codes` | covered |
| Point 10's escaping, names and a DACL's control character | `install_ac_017_cli_escaping`, `install_ac_017_show_escapes_names` | covered |
| B: no `<P>`, no mode; the privileges; the known folders | `install_ac_017_show_no_product_root`, `_privileges`, `_known_folders` | covered |
| Point 2: the inputs' directory | `install_ac_017_show_refuses_an_untrusted_inputs_directory`, `_an_inputs_directory_that_admits_no_one` | covered but for not local and another volume, which no local fixture makes |
| Point 3: one name at a time, a reparse point above, `<P>` as a link, an `identity` not opened | `install_ac_017_show_refuses_a_reparse_point_above`, `_a_product_root_that_is_a_link`, `_reads_and_changes_nothing`, `_owners_and_link_counts` | covered |
| D and §1: every reading | `install_ac_017_readings_*` (14) | covered |
| F and G: the mode | `install_ac_017_readings_*`, `install_ac_017_show_a_product_root_out_of_reach` | covered |
| Show changes nothing | `install_ac_017_show_reads_and_changes_nothing` (a snapshot before and after) | covered |
| Show takes no lock | none: no lock code yet | by absence; tested with the lock's cut |

Round 1, the fixed prompt, a security lens and a contract-coverage lens; round 2, the fixed
prompt and a verifier of round 1's fixes. Their items not fixed, with the reason:

- a `logs` whose DACL holds an inherit-only grant to another account stays the service's: §1
  reads its DACL "as the service's file log requires of it", and that check ignores inherit-only
  entries;
- refusals that name no path (the privileges, the Windows directory, the executable's path, the
  mode's 48): none exists to name;
- the reading reads every regular file's names: `aside`'s plan, which reads none (E), narrows it
  in its cut;
- NTFS's case folding beyond ASCII (a dotless `ı`) against the contract's ASCII rule: a residual
  the contract fixes;
- a closed standard output panics (101): the next cut writes its lines through a checked writer;
- the process-level 20, 21 and 40 of `custody`, the inputs' directory off the volume or not
  local, and a short path: no local fixture; `package-ci`'s fixtures run the real executable;
- an option given twice, one of them empty, is 40: the reading `take` gives every verb;
- `<P>`'s and the data root's security read from the probe's handle, not the hold's: the plan,
  which binds them, reads them through the hold in its cut.

## Gates and CI

- C, on `46f6633` (the commit before a comment-only amend to `981e7d7`, whose diff is five lines
  of `custody.rs`'s module text, after which `fmt`, clippy for `cg-agent`, the identification
  tests and the deploy tests ran again, green): `cargo fmt --all -- --check` 0, clippy 0,
  `cargo test --all` "693 passed, 0 failed, 11 ignored", `agent-version-matrix` "all steps
  passed", "licences admitted: 438 packages", deploy tests "tests 64, pass 60, fail 0, skipped 4".
- Show, on `fda4ea4`: `fmt` 0, clippy 0, `cargo test --all` "724 passed, 0 failed, 11 ignored",
  the matrix "all steps passed", "licences admitted: 438 packages", deploy tests "tests 64, pass
  60, fail 0, skipped 4"; after the fixture's fix and the rebase (`3d727f2`, whose Rust tree
  differs from `fda4ea4`'s by the fixture alone): `fmt` 0, clippy 0, `cargo test -p cg-setup`
  "225 passed, 0 failed", deploy tests "tests 64, pass 60, fail 0, skipped 4".
- cross-spawn, on `b0eaff9`: `cargo build --release --bin cg-agent` 0 (the binary the ingest tests
  launch, after C), `pnpm install --frozen-lockfile` 0, `pnpm audit --prod --audit-level=high` 0,
  `pnpm audit --audit-level=critical` 0; `services/api` typecheck, lint, build, entrypoint 0,
  "Tests 707 passed (707)"; `services/ingest` typecheck, lint, build, entrypoint 0, "Tests 4
  failed | 569 passed | 3 skipped (576)", the four failures the SPEC-005 marquee, `detect_ac_001`,
  `net_ac_010` and `auth_ac_013`, the expected unelevated result; "licences admitted: 438
  packages"; deploy tests "tests 64, pass 60, fail 0, skipped 4". Its fresh-context reviewer: no
  item blocks (the lockfile alone, no 7.0.x left, the integrity the registry's, the elevated
  gate's clause not met by a development dependency).
- No elevated gate: no change touched the capture or detection path.
- markdownlint `0` on this handoff and the documents the close touches.
- CI, each push, the REST fallback:

```text
SHA 981e7d7 (PR #176)
  deploy-ci, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 981e7d7 (push, main)
  ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA fda4ea4 (PR #177)
  deploy-ci, ts-ci, package-ci -> success
  rust-ci -> failure     https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs/47192113223
  dependency-audit -> failure     https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs/47192113023
Verdict: FAILURES (diagnosed and fixed: the fixture's stand-ins, and PR #178)
SHA b0eaff9 (PR #178)
  dependency-audit, deploy-ci, ts-ci -> success
Verdict: ALL GREEN
SHA b0eaff9 (push, main)
  dependency-audit, ts-ci -> success
Verdict: ALL GREEN
SHA 3d727f2 (PR #177)
  dependency-audit, deploy-ci, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 3d727f2 (push, main)
  dependency-audit, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
```

## Test baselines

- Rust 724 passed, 11 ignored (unelevated); `services/ingest` 576, `services/api` 707,
  `dashboard` 668 (unchanged); the deploy tests 64 (60 pass, 4 skipped locally).

## Debts

- Closed: **#171**, by `981e7d7` (the code of C), its residual stated in the code and above.
- Opened: none.
- Destinations changed: none; #166 stays the custody verb's code and the runbook of J.
- Open at close: **50**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines (M3);
  a penetration test; #99, #124 and #125.

## How Session 103 resumes

1. Run the start protocol: `main` is this close's commit, the branch `main` alone, no PR; 50 open
   debts; 22 ADRs / 25 SPECs; whether the terminal is elevated.
2. **The dry run**, against the Amendment 2026-12-03's B and E (and points 5 and 10): the instance
   lock not taken by show or a dry run; the product service's state printed (`STOPPED`, absent, or
   a service of that name that is not the product's); `in-place`'s 29 for an installed agent newer
   than the verb and its 48 for a `%ProgramFiles%\CyberGuard` or `Agent` that is a reparse point;
   the plan (the SHA-256's first 128 bits over a prefix naming the verb's version and the mode and
   the lines before it), bound to the directories' file IDs, owners, DACLs as stored (read through
   the holds) and case-sensitive lookup, each listed entry, each file of the agent's with its
   owner, DACL and names, and each act; `aside`'s plan reading no file's names; `in-place`'s first
   plan the closes alone; the lines E names (each identity the act would move, each directory that
   may hold one) and F's not-repaired lines; lines written through a checked writer. Then
   `--plan=` acting stays 48 until `aside` (G) lands, each `package-ci` test seen red first on a
   probe pull request; then `in-place` (F); then the runbook of J with the release's asset
   (point 11) and the threat model's entries, which close #166 and R17.
3. Then roadmap step 6, release preparation.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
