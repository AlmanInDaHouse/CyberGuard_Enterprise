# Handoff — Session 103

Session 103, 2026-12-03 to 2026-12-04, went on with roadmap step 5's code, the custody verb against
SPEC-024's Amendment 2026-12-03: the dry run (B and E, with points 5 and 10) and `aside`'s act (B
and G). `in-place`'s act (F) and the runbook of J are next. No tag was pushed; the release freeze
stays. A second Claude Code session, the CI line, worked in parallel on the workflows under
Manuel's own decisions; its landing on `main` is recorded below as it bears on this one.

## Start and resulting state

- Start: `main` = `origin/main` = `f834a06` (Session 102's close), clean, no stash; the only branch
  `main`; no open PR. Counts: 22 ADRs / 25 SPECs, 50 open debts, no Known CI debt. The tip's CI:
  `markdown-lint (push) -> success`. The repo agreed with Session 102's handoff.
- Claude Code's terminal was **unelevated** (`whoami /groups` from PowerShell: medium mandatory
  level, `S-1-16-8192`), so `cargo test --all` ran whole.
- Landed on `main`, one commit per push, CI green on each (`event=push`):
  - PR #179 by fast-forward: `954c11e`, the dry run;
  - PR #181 by fast-forward, **the CI line's**, not this session's: `34531df`, the Rust and
    TypeScript workflows' actions pinned by commit, Rust caches saved from `main` alone, a timeout
    on every job, and debt #113's row narrowed;
  - PR #184 by fast-forward: `8c00ffc`, `aside`'s act, rebased onto `34531df` (its tree under
    `agent/` and Cargo, but for the test fix below, identical to the commit reviewed and gated
    before the rebase);
  - this close's commit.
- Branches: `main` alone of this session's. PRs #179 and #184 closed (merged by fast-forward), the
  probe PR #183 closed without landing; their branches deleted, local and on origin, and the
  reviewers' worktrees removed after their junctions were checked (one batch, round 2 of the dry
  run, was removed without that check: fresh checkouts with no `node_modules`). The CI line's
  branches, worktrees (`C:/Users/manul/cg-ci-wt`, `cg-ci-docs`) and PRs are its own.
- Catalogs: 22 ADRs / 25 SPECs, unchanged.

## What landed

- **The dry run** (`954c11e`, PR #179), `agent/cg-setup/src/custody/`:
  - `dry_run.rs`: `cg-setup custody --mode=<mode>` reads with show's code, changes nothing, takes
    no lock, and prints the lines its plan binds, `plan <hex>`, the product service's state
    (`service absent|stopped|not-stopped state=<n>`, after the plan, unbound), `in-place`'s
    `installed absent|version=a.b.c.d`, and the privileges last. A `<P>` that does not exist, or is
    the other mode's, is 48.
    - `in-place`: where `<P>` or the data root is not closed or looks names up with case, the
      close alone (`act close`, `act case-insensitive`), binding the directories and not what they
      hold; with both closed, the rest: `act move` for each foreign entry but another name of a
      file of the agent's, `act delete-name` for those other names where every name lies in `<P>`
      or the data root, `act delete` for a temporary item 2.2 refuses for its links alone (its own
      name alone), and `not-repaired ... reason=` for a name elsewhere, two product names, or what
      the service's own check refuses (owner, DACL, links; `agent.toml` and `server-ca.pem` as
      `Policy::configuration`, the staged files as the adoption's policy, inherit-only entries not
      skipped, as `custody::check_descriptor` does not skip them). E's lines: `identity` for each
      identity it would move, `may-hold-identity` for a staging or legacy directory.
    - `aside`: reads no file's names; each entry's line carries its owner and DACL; `identity`
      lines (`service=yes` where §1 takes it for the service's), `may-hold-identity` for a staging
      or legacy directory, an unread `agent` directory, and a `<P>` or data root not listed; then
      `act move product-root` and `act create product-root`.
  - `installed.rs`: the installed agent read from the drive's root one name at a time, through
    `Agent`, without following a reparse point (48 for `Program Files`, `CyberGuard`, `Agent` or
    `cg-agent.exe` as one), its version parsed from the image's own `VS_VERSION_INFO` through the
    handle (`nt::read_at`), and preflight's downgrade check (29).
  - `plan.rs`: the first 128 bits of the SHA-256 of `cg-setup custody <version> --mode=<mode>` and
    the lines before the plan, each ended by a line feed; `sha2` at `cg-agent`'s requirement.
  - `output.rs`: the lines through a checked writer (48).
  - `read.rs`: each held directory's owner and DACL read again through its hold; `names` off for
    `aside`. `show.rs`: the line builders shared. `scm.rs`: `product_state`, preflight's reading
    of the service, shared.
- **`aside`'s act** (`8c00ffc`, PR #184), `act.rs`:
  - With `--plan=`: the privileges, the per-host instance lock (`instance_lock::acquire`; held
    for the whole run, 48 when another process holds it or the token cannot take it), the product
    service stopped or absent (48 otherwise), the host read with the dry run's code
    (`dry_run::prepare`, `bound_lines`) and the plan compared (48, no plan printed).
  - Then the holds on `<P>` and its data root released (a held directory is not renamed), `<P>`
    opened by its name for `DELETE` and `FILE_READ_ATTRIBUTES` alone, as the link it may be, its
    file ID checked; `custody-<n>` created in the inputs' directory, the first free `n` up to 999,
    owned by Administrators with the closed DACL given at its creation; `<P>` moved into it whole
    as `CyberGuard`; `<P>` created new with the same security, failing when the name exists.
  - `made ...` lines for each act and the privileges last; 49 after an act, its line naming what
    was made; a standard output that cannot be written stops no act and ends 49, "every act was
    made". `in-place`'s act stays 48. The machine (`System`: the lock and the service) and a
    watch after each act are the test's seams.
  - `agent/cg-setup/tests/package_custody/mod.rs`, in `package_setup_host`'s target (the `host`
    job, no workflow change): the real `cg-setup.exe` copied into an inputs' directory created
    closed, as the runner's Administrator, with the test's standard local account.

## Decisions

### Manuel's

- 2026-12-03, the session's work order (his prompt): the start protocol, then the dry run against
  the Amendment 2026-12-03's B and E (points 5 and 10), then `aside` (G) with each `package-ci`
  test seen red first on a probe pull request, then `in-place` (F), then the runbook of J with the
  release's asset and the threat model's entries; contract before code; Session 102's discipline.
- 2026-12-04, in chat, on the session's close: "perfecto, seguimos segun lo planeado entonces", to
  the proposal to land `aside` and close, leaving `in-place` and J to Session 104.

### Anticipated (Claude Code)

- **The plan's lines are show's lines** for what point 5 binds (the directory and entry lines,
  the `file` lines for `in-place`), with each entry's owner and DACL on `aside`'s (E); the service's
  state and the installed version after the plan, unbound, so that a service stopped between the
  dry run and the act does not change the plan. Discarded: binding the service's state.
- **`in-place`'s close includes turning case-sensitive lookup off** (F: "and turns case-sensitive
  lookup off on each"), so a closed directory with case-sensitive lookup on plans that act alone
  first. Discarded: leaving it to the second dry run, whose product-name comparisons it changes.
- **A dry run of `in-place` refuses 29 and the 48 of a linked install directory** as its act does
  (B: "before any act"), so the runbook learns early it needs the newer release. Discarded: those
  refusals at the act alone.
- **The installed version is read from the image through the handle** (a PE parser over
  `NtReadFile`), not by `GetFileVersionInfoW` on a path, which would follow what C forbids;
  checked against `GetFileVersionInfoW` on `cg-setup.exe`. A `cg-agent.exe` that is a reparse
  point, or with no version resource, is 48: its version cannot be read. Discarded: a path-based
  read after the handle walk.
- **A temporary item 2.2 refuses for its links alone loses its own name alone** (F: "deletes …
  whatever its other names"); its other names are neither deleted nor moved. Discarded (the first
  cut, found by the review): deleting its other names too.
- **`aside`'s new directory is `custody-<n>`**, the first free name up to 999, under point 2's
  security. Discarded: a name from the plan, which repeats on a host re-planted the same way.
- **The lock and the service are a trait** (`act::Machine`) the tests replace: an unelevated test
  cannot take the lock, and no unelevated test can make the service. The real lock is tested in
  `rust-ci`'s Windows job, elevated (`install_ac_017_aside_the_instance_lock`).
- **The `package-ci` custody tests live in `package_setup_host`'s target**, as a module, so that
  the `host` job runs them with no workflow change while the CI line changed `package-ci.yml`.
  Discarded: a new `[[test]]` target and a workflow step.
- **The bundle job's custody tests move to the runbook of J's cut**: they run the release build's
  `cg-setup.exe` from the inputs' directory, which is point 11's asset, J's. Discarded: building
  them with `aside`.
- **The dry run and `aside` each landed as one commit**, the review's fixes amended in: one gate,
  one CI run each.

### Reactive corrections

- **A shadowed helper, a stray brace and a backslash** in edit scripts (a `node -e` held one
  against the session's rule, a heredoc ate one in a doc comment): each fixed by Edit before a
  commit; the rule held otherwise (scripts by Write, newlines by `String.fromCharCode(10)`).
- **The closed DACL as stored**: Windows keeps one entry where the two stand-ins are one account
  (this terminal), so the tests' expected text follows the stand-ins (`closed_text`).
- **PR #184's first run** (`d016baa`): `rust-ci`'s Windows job failed six `aside` tests, each the
  test's fault: the runner's SDDL writes a well-known SID by its alias (`BA`, `LA`) where the tests
  compared the stand-ins' full SIDs as text, now compared by entries with `trust::closed`; and, the
  token elevated, a second take of the instance lock in the process that holds it fails to open
  the namespace it made (Win32 52) rather than reading it held, which another process's take does,
  so the test asks a 48 that names the lock. Amended into `8c00ffc`; its run green, the five
  custody host tests passing on the runner.
- **The probe's `rust-ci` failed at clippy** (`overly_complex_bool_expr` on the probe's
  `if false &&`), a fault of the probe's construction, not a test's red; its `package-ci`, which
  runs no clippy, compiled and gave the red evidence below.

## The review (CLAUDE.md compensating control 5)

Reviewers and verifiers on Sonnet, in isolated worktrees, the fixed prompt verbatim with the
contract and the range filled in.

**The dry run**, contract: the Amendment 2026-12-03's B and E (and F's and G's planning), the
Amendment 2026-11-19's points 3, 5 and 10, §4. Claude Code's matrix:

| Criterion | Test (`install_ac_017_dry_run.rs`) | Verdict |
|---|---|---|
| B: the service's state printed after the plan, unbound | `_prints_the_service_state`, `_plan_is_the_digest_of_its_lines` | covered (the state injected) |
| B: a service of the product's name not the product's (48) | none | missing locally: #182 |
| B: in-place's 29, its 48 for a linked install directory; aside reads no version | `_in_place_refuses_a_newer_agent` (with the equal-version boundary), `_in_place_refuses_a_linked_install_directory` | covered |
| B: no `<P>`, the other mode's `<P>` (48) | `_refuses_the_other_modes_product_root`, `_aside_plans_the_whole_move` | covered |
| B: show and a dry run take no lock | `install_ac_017_aside_the_instance_lock` (the lock held, elevated, in rust-ci) | covered |
| C: the version through the handle | `_reads_a_version_resource` | covered |
| Point 5: the digest; the close alone first | `_plan_is_the_digest_of_its_lines`, `_in_place_plans_the_close_alone` | covered |
| E: aside's bindings, no names read; identity and may-hold lines | `_aside_*` (4) | covered |
| F: moves, other names, the temporary, not repaired | `_in_place_*` (7) | covered |
| Point 10: the checked writer, escaping | `_output_is_checked`, `_in_place_plans_the_moves` | covered |

Round 1 (the fixed prompt, a security lens, a contract-coverage lens) and round 2 (the fixed
prompt, a verifier of round 1's fixes). Fixed: the temporary's other names (fixed prompt and
coverage lens), `may-hold-identity` for a directory alone, the privileges refused before the
service control manager is read, and tests added (aside's foreign identity, its plan bound to an
entry's DACL, an unlisted data root, the service's `identity\` left, the four privileges, the
version boundary, a temporary beside `agent.toml`). Refuted: that the service's check skips
inherit-only entries (`check_descriptor` does not; `allow_entries`, the migration's, does). Not
fixed, with the reason:

- `product_service`'s 48 for a service not the product's, and the order of `run`'s reads: no
  unelevated test makes a service, and `run` reads the real host: #182;
- `act case-insensitive`: no local fixture turns a directory's case-sensitive lookup on (the
  model's readings test it);
- the 40 of an unreadable service status is 48: every reading the verb cannot make is its 48
  (point 10, "refused, nothing changed");
- the standard output's refusal names no path: it has none;
- the `owner` reason of a not-repaired line: no unelevated fixture owns a file as a second
  account;
- `sha2`: Manuel's approval of the Amendment 2026-12-03 covers it.

**`aside`'s act**, contract: the Amendment 2026-12-03's B, C and G and its *Tests* for `aside`,
with points 2, 3, 5 and 10. Claude Code's matrix:

| Criterion | Test (`install_ac_017_aside.rs`; host: `package_custody/mod.rs`) | Verdict |
|---|---|---|
| B: the lock held (48), the service not stopped (48), stopped or absent acts | `_refusals_change_nothing`, `_the_instance_lock`; host `_aside_moves_a_planted_product_root` | covered |
| Point 5: a plan that differs (48, no plan printed) | `_refuses_a_stale_plan`; host `_refuses_a_plan_the_account_changed` | covered |
| G: `<P>` moved whole, security and contents unchanged; a link as the link; a console installation unread | `_moves_the_product_root_whole`, `_moves_a_link_as_the_link`, `_moves_a_console_installation_unread` | covered |
| Point 2, G: the verb's own directory and the new `<P>` with their security at creation | `assert_own`, `assert_created` | covered |
| G: the name taken before the creation (49) | `_a_name_taken_before_the_creation` | covered |
| Point 10: 49 after each act naming what was made; an unwritable output stops no act | `_stops_after_each_act`, `_an_unwritable_output_stops_no_act`, `_a_file_open_beneath` | covered |
| G: in-place's `<P>` refused; none (48) | `_refusals_change_nothing` | covered |
| Host: the planted `<P>`, 27, aside, past 27 | `_aside_moves_a_planted_product_root` | covered |
| Host: held for deletion; inputs the account can change; the token's privileges | the three host tests | covered |
| A second account's `<P>` or data root; an entry twice in a case-sensitive directory | none: no unelevated fixture | the readings' tests (`install_ac_017_readings`) |

Round 1 (the fixed prompt, a security lens) found one blocking item: a standard output that
failed after the move returned before `<P>` was created, leaving it absent unsaid. Fixed (the
acts go on, 49 names them), with a move that does not finish saying it may have been moved,
every 49 naming what was made, and the tests strengthened (the new `<P>`'s whole DACL, the own
directory's security, the host test's planted content moved and the new `<P>` empty); the two
new local tests seen red against the act before the fix. Round 2, a verifier: each fix holds, no
path acts after a refusal, no 49 leaves `<P>` absent unsaid, the lock held to the last act; its
three test strengthenings applied. Not fixed, with the reason:

- a move or a directory creation that does not finish within 30 seconds: no seam injects it;
- the window between the holds' release and the move, in which `<P>`'s contents can change:
  `aside` moves `<P>` whole and unread (G), its file ID checked; the threat model's *Handles
  opened before the repair* and the runbook's restart bound the rest;
- the moved tree stays reachable to its owner after the move: H states it, and the runbook
  gives no removal of it;
- the opens share deletion (`SHARE_ALL`): point 3's "sharing no deletion" is the hold's, not
  an act's (S102's primitives).

**The probe** (PR #183, `046a8fe`, closed without landing): `main` without the act, the host
tests added, show's inputs and privilege checks switched off. `package-ci`'s `host` job (run
47252034376, job 144769962104), each test red for its missing behaviour:
`_aside_moves_a_planted_product_root` (48, "--plan= is not available", after preflight's 27,
show's `mode aside` and the dry run's `service absent` passed on the runner),
`_refuses_a_plan_the_account_changed` (no "differs"), `_refuses_a_product_root_held_for_deletion`
(the act's 48 not "in use"; the dry run's "in use" passed), `_refuses_inputs_the_account_can_change`
(no "is not closed"), `_the_tokens_privileges` (backup `enabled`, 0 not 48);
`package_setup_host_preflight_then_reverse_with_no_privilege` passed. The probe ran the host
tests before round 1 strengthened the first one's assertions after the act, which the act's 48
precedes.

## Gates and CI

- The dry run, on its final tree (`954c11e`): `cargo fmt --all -- --check` 0, clippy 0,
  `cargo test --all` "743 passed, 0 failed, 11 ignored" (before round 2's test; `cargo test -p
  cg-setup` after it "245 passed, 0 failed"), the matrix "agent version matrix: all steps passed",
  "licences admitted: 438 packages", deploy tests "tests 64, pass 60, fail 0, skipped 4",
  `cargo audit` 0.
- `aside`, on `e2ef8e0` (its tree under `agent/` and Cargo that of `d016baa`; `8c00ffc` changes its
  test file alone, after which `fmt` 0, clippy 0 and its 12 tests passed): `fmt` 0, clippy 0,
  `cargo test --all` "755 passed, 0 failed, 11 ignored" (on `86d474c`, before the review's fixes;
  after them `cargo test -p cg-setup --test install_ac_017_aside` "12 passed"), the matrix "all
  steps passed", deploy tests "tests 64, pass 60, fail 0, skipped 4", "licences admitted: 438
  packages".
- No elevated gate: no change touched the capture or detection path.
- markdownlint `0` on this handoff and the documents the close touches.
- CI, each push, the REST fallback:

```text
SHA d603623 (PR #179)
  dependency-audit, ts-ci, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 69386c1 (PR #179)
  dependency-audit, ts-ci, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 954c11e (PR #179)
  dependency-audit, ts-ci, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 954c11e (push, main)
  dependency-audit, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 046a8fe (probe PR #183, closed)
  ts-ci, deploy-ci -> success
  rust-ci -> failure     https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs/47252034373
  package-ci -> failure     https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs/47252034376
Verdict: FAILURES (the probe's red, by design)
SHA 34531df (push, main; the CI line's PR #181)
  dependency-audit, markdown-lint, ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA d016baa (PR #184)
  ts-ci, deploy-ci -> success
  rust-ci -> failure     https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs/47264037427
Verdict: FAILURES (diagnosed and fixed in the tests: the SDDL aliases and the lock)
SHA 8c00ffc (PR #184)
  ts-ci, deploy-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
SHA 8c00ffc (push, main)
  ts-ci, rust-ci, package-ci -> success
Verdict: ALL GREEN
```

## Test baselines

- Rust 755 passed, 11 ignored (unelevated); `cg-setup` 257 of them; `services/ingest` 576,
  `services/api` 707, `dashboard` 668 (unchanged); the deploy tests 64 (60 pass, 4 skipped
  locally).

## Debts

- Closed: none.
- Opened: **#182**, the custody verb's reading of the product service (`dry_run::product_service`:
  a service of the product's name that is not the product's, or whose configuration or state
  cannot be read, refused 48) has no test against a real service control manager; the local tests
  inject the state. Destination: the runbook of J's cut, whose bundle-job tests run the verb with
  the product installed and its service stopped, and an `scm-tests` test for a service of that
  name that is not the product's. (#181 is the CI line's, reserved for its owner-review branch.)
- Destinations changed: none; #166 stays the custody verb's code (`in-place`) and the runbook of J.
- Open at close: **51**.

## Waiting on Manuel

- Unchanged since Session 87's close: the Authenticode decision and its purchase; #130's legal
  readings; the commercial licence and terms; `SECURITY.md`'s contact; the isolated machines (M3);
  a penetration test; #99, #124 and #125.
- The CI line's own owner-review branch (`docs/ci-verdict-owner-review`: CLAUDE.md, SPEC-027 and
  debt #181) is that session's, for his "sí".

## How Session 104 resumes

1. Run the start protocol: `main` is this close's commit, unless the CI line landed after it
   (its next changes: a SPEC-024 amendment, "Amendment 2026-12-04", and the bundle job's
   `opt-level`; a session amending SPEC-024 the same day names its own "(second)"); the branch
   `main` alone of the custody line; 51 open debts; 22 ADRs / 25 SPECs; whether the terminal is
   elevated.
2. **`in-place`'s act** (F), against the Amendment 2026-12-03, with points 3, 5 and 10: the lock and
   the service as `aside` takes them (`act::Machine`); the first plan's close (`set_dacl` through
   `<P>`'s, then the data root's handle, the closed DACL, case-sensitive lookup off), after which
   the runbook runs the dry run again; the second plan's moves into `custody-<n>` under a number,
   `delete-name`, the temporary's deletion or move when it fails, and the not-repaired lines; the
   29 and 48 of `installed.rs` again under the lock; 49 naming what was made; no owner, and no DACL
   but the two directories', written. Its `package-ci` host tests (a `<P>` of Administrators' the
   runner's Administrator opened to the test account, preflight's 27, `in-place`, then past 27; a
   legacy directory moved), each seen red first on a probe pull request.
3. Then **the runbook of J**: the release's `cg-setup-X.Y.Z-x86_64-pc-windows-msvc.exe` (point 11),
   the installation runbook's blocks, the bundle job's custody tests (a first installation refused
   with 27, the release build's `cg-setup.exe` from the inputs' directory with `aside`, the setup's
   0; the product installed and stopped, a `<P>` re-created after a purge, the service's 13,
   `aside`, the setup's 0), #182's tests, and the threat model's Amendment 2026-12-03 entries,
   which close #166 and R17.
4. Then roadmap step 6.

- This close's push: CI on its SHA (`event=push`), reported in the turn.
