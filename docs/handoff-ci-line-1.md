# Handoff — CI line 1

The CI line, 2026-12-04, is a second Claude Code session that Manuel ran beside custody's Session
103, in worktrees of its own (his D1). It answered his request "CyberGuard Enterprise: CI/CD
Performance Optimization Without Security Regression". The work was an audit of CI's waiting time,
then the changes that his decisions D1 to D9 authorized under his conditions 1 to 15. It is not a
numbered session. Its records are the series `docs/handoff-ci-line-<N>.md`, Manuel's choice of
2026-12-04, which CLAUDE.md's *A parallel line* states since `5bd9a44`. No tag was pushed, and the
release freeze stays.

## Start and resulting state

- **Start:** the line's first branches, both probes and P1, were cut from `main` at `954c11e`,
  custody's dry run.
- **Landed on `main`**, one commit per push, by fast-forward, CI green on each (`event=push`):
  - `34531df` (PR #181): the actions pinned by commit, Rust caches saved from `main` alone, a
    timeout on every job of four workflows (P1);
  - `19e5e84` and `2a52e93` (PR #185), rebased onto custody's close `36481e2`: SPEC-024's
    Amendment 2026-12-04, then the bundle job's build (D5);
  - `19fe217`, docs only, straight to `main`: this record's first state, and #113's row pointing
    here;
  - `5bd9a44`, docs only: the owner-review branch as Manuel ratified it, in one commit.
    - Contents: SPEC-027 (Accepted); CLAUDE.md's *CI monitoring* through its verdict tool, *Work
      while CI runs*, the start's steps 2 and 4, the ci-tools gate bullet and *A parallel line*;
      debt #181 and roadmap step 6.
    - Its tree is the ratified `b3ea115`'s, but for four status lines (*Gates and CI*).
- **The probes:** PRs #180 (`1c3d7e4`, P0) and #182 (`6960226`, P0b) closed without landing.
  - Their branches are deleted, local and on origin.
  - Their commits stay at `refs/pull/180/head` and `refs/pull/182/head`.
  - Their evidence is in their PR comments and run logs.
- **Branches:** none of the line's is left.
  - `docs/ci-verdict-owner-review` landed as `5bd9a44`. It passed the tree guard and is deleted,
    local and on origin, with its worktree `C:/Users/manul/cg-ci-docs`.
  - PR #181 and PR #185 are closed (merged by fast-forward), and their branches are deleted.
  - The worktree `C:/Users/manul/cg-ci-wt` and the review rounds' worktrees are removed.
  - The line's one worktree is `C:/Users/manul/cg-ci-land`, a detached HEAD at `main`.
- **Catalogs:** 22 ADRs / 26 SPECs, SPEC-027 the new one.
- **Open debts:** 52 since `5bd9a44`, which opened #181; 51 before it, custody's count.
- **The line's CI ledger:** `C:\tmp\ci-line-1-ci-ledger.md`.

## What landed

### P1, `34531df` (PR #181)

`.github/workflows/rust-ci.yml`, `ts-ci.yml`, `dependency-audit.yml` and `package-ci.yml`.

- **Timeouts:** `timeout-minutes` on the jobs that had none.
  - rust-ci: `check` 20 and `check-windows` 60.
  - ts-ci: each of its three jobs 20.
  - dependency-audit: `pnpm-audit` 10, `pnpm-audit-all` 10 and `cargo-audit` 15.
- **Caches:** every Rust job's `setup-rust-toolchain` saves its cache only from a push to `main`
  whose job succeeded. It does this with `cache-on-failure: "false"` (the action's default is
  `"true"`) and `cache-save-if: ${{ github.event_name == 'push' && github.ref ==
  'refs/heads/main' }}`. It restores everywhere, and the cache keys do not change.
- **Pins:** `actions/checkout`, `actions/setup-node` and `actions-rust-lang/setup-rust-toolchain`
  are pinned by the commit their tags resolved to (v5.1.0, v5.0.0, v1.17.0). This is debt #113 in
  part, Manuel's D9.
- **Documents:** `.github/workflows/README.md`, `docs/security/dependency-review.md` and #113's
  row say so.

### D5, `19e5e84` and `2a52e93` (PR #185)

- **`19e5e84`:** SPEC-024's Amendment 2026-12-04, "the bundle test's harness built with optimized
  code", and its catalog row.
- **`2a52e93`:** package-ci's `bundle` job runs `package_bundle_host` with
  `--config 'profile.test.package.cg-setup.opt-level=3'`, and CLAUDE.md's *Environment facts*
  (line 41) name that command.
  - Only `cg-setup`'s own code (lib, bin and the test target) is built at `opt-level=3`.
  - Debug assertions and overflow checks stay on, and every dependency stays at the test profile.
  - The setups, MSIs and executables under test are the job's earlier release builds, unchanged.
  - No test, assertion or scanned place changed.

## Measurements (Manuel's condition 12)

The baseline is the audit's window: package-ci's 40 successful runs from 2026-11-16 to 2026-12-04
(`C:/tmp/ci-audit-20261204/ci-data`, `analyze-ci.mjs`).

**package-ci's bundle job ("The setup on the host")**, wall minutes:

| Runs | n | Median | p95 | Max |
|---|---|---|---|---|
| Baseline, 2026-11-16 to 2026-12-04 | 40 | 41.7 | 57.2 | 58.2 |
| P1 (`34531df`, PR and push) | 2 | 57.3 | — | 57.4 |
| D5 (`39275a2` PR, `2a52e93` PR and push) | 3 | 18.8 | — | 19.6 |

**package-ci as a whole:**

| Runs | n | Wall, median | Runner-minutes, median |
|---|---|---|---|
| Baseline | 40 | 42.1 (p95 57.2) | 56.2 (p95 73.3) |
| P1 | 2 | 57.4 | 70.1 |
| D5 | 3 | 18.9 | 33.0 |

- **The P1 runs:** both fall inside the baseline's spread. P1 did not change the bundle job's
  build.
- **D5's three runs:** 19.6, 18.8 and 17.6 minutes for the job; 33.0, 31.3 and 33.4 runner-minutes
  for package-ci. None failed and none was re-run. A p95 over n=3 means nothing, so none is
  stated.
- **rust-ci** is now the longest workflow. Baseline n=39: wall median 25.6, p95 28.6; its Windows
  job median 25.6. The line's runs: 29.6 (PR #181) and 24.8 (push `34531df`).
- **The critical path** of a change that runs both rust-ci and package-ci is an **estimate**, not
  a measurement: about 25 to 29 minutes, rust-ci's Windows job, against the baseline's 42.1 (−35
  to −40 %). No such change has run since D5. The first one, likely custody's next PR under
  `agent/`, gives the measurement, and this record's ledger takes it.

**The probes, evidence for D5.**

**P0** (PR #180, run 47248873060) ran the bundle target twice under the test profile as it is (A)
and twice under D5's override (B).

- **Canary scan:** each call of `canary_hits` reads 8.75 GB: `Windows\Installer` 6.64 GB, the
  Package Cache 1.78 GB, `%TEMP%` 0.31 GB.
  - Under A it ran at 16 to 19 MB/s, 473 to 552 s a call.
  - Under B it ran at about 209 MB/s, 55 to 56 s a call.
- **The target:** 47.9 and 48.9 minutes under A, 12.8 and 13.9 under B; 18 of 18 passed in all
  four passes.
- **Build checks:** debug assertions and overflow panics were on under both builds, and the 26
  built inputs' SHA-256 were unchanged by the tests.
- **Local build check:** a local `cargo test ... --no-run -v` under each build
  (`C:/tmp/ci-audit-20261204/flags-A.txt`, `flags-B.txt`) recompiles only `cg_setup` (lib, bin)
  and `package_bundle_host` under B, each with `-C opt-level=3 -C debug-assertions=on`. Every
  dependency stays Fresh.

**P0b** (PR #182, run 47251173285) planted canaries and compared the scan's result lines under A
and B: they were identical, 32 lines.

- **Found under both builds:** every root, UTF-8 and UTF-16LE, the edge cases, every registry
  tree and every log.
- **Not found under both builds,** as intended: near misses, a split canary, UTF-16BE, empty,
  locked and denied files, and a junction.
- **Found under neither build, which it should have been:** a canary in a `REG_BINARY` registry
  value. Claude Code decided to close the gap, by Manuel's delegation (*Decisions*).

## Decisions

### Manuel's

- **2026-12-04, his request:** the audit, a proposal before any workflow is rewritten, and twelve
  invariants. It closes: "Misma seguridad o superior. Misma cobertura efectiva o superior. Menor
  tiempo de espera. Ningún bypass de los controles existentes."
- **2026-12-04, D1 to D9, in his words:**
  - D1: "Sí. Autorizo esta línea de trabajo en paralelo a custody, en ramas y worktrees
    independientes, coordinando los aterrizajes en main."
  - D2: "Sí. Apruebo los nuevos presupuestos de monitorización, los estados explícitos y el diseño
    del script de veredicto, siguiendo el procedimiento de owner review."
  - D3: "Sí. Autorizo el trabajo independiente mientras se ejecuta CI, con las restricciones y el
    ledger propuestos."
  - D4: "No. No autorizo por ahora el aterrizaje en tubería. Main debe permanecer verde antes de
    integrar el siguiente cambio."
  - D5: "Sí. Autorizo investigar y aplicar el override de optimización del perfil de test si P0
    confirma la hipótesis y se demuestra equivalencia de seguridad."
  - D6: "Sí. Autorizo preparar la enmienda mínima de ADR-0010 para admitir los distintos jobs
    Windows aislados, sin alterar sus garantías."
  - D7: "Sí. Mantén el CI de la PR y el CI de main. No transfieras resultados entre eventos."
  - D8: "La protección efectiva de main y los checks obligatorios deberán incorporarse como
    requisito de la fase 6 antes de la primera release. Prepara la propuesta, pero no cambies
    todavía los ajustes de GitHub."
  - D9: "Sí. Fija por SHA las acciones de los workflows afectados, como avance parcial de la deuda
    #113."
- **2026-12-04, conditions 1 to 15,** among them:
  - (2) "No utilices directamente cargo test --release como sustituto."
  - (5) "No conviertas ausencia de evidencia en éxito."
  - (9) "Guarda cachés únicamente desde ejecuciones confiables de main."
  - (12) "No presentes estimaciones como resultados medidos."
- **2026-12-04, the same message, closing with:**
  - "Autorizo comenzar la ejecución incremental del plan, incluyendo P0, P1 y P2, bajo las
    condiciones anteriores. Prepara los cambios contractuales y las ramas de owner review
    correspondientes antes de implementar aquello que dependa de su ratificación definitiva."
  - "No interrumpas ni mezcles esta línea con custody. Coordina los aterrizajes y comprueba el SHA
    de main antes de cada integración."
  - "No aceptes deudas nuevas ni elimines controles para alcanzar ese objetivo. Si una
    optimización no demuestra equivalencia, se descarta o se revierte."
- **2026-12-04, in chat,** "Serie propia (Recomendado)": the CI line's records are a series of
  their own, after custody declined to interleave the numbers.
- **2026-12-04, in chat, "ratifico la rama , 2 - decidelo tu":**
  - he ratified the owner-review branch at `a538e2d`;
  - he left the `REG_BINARY` gap to Claude Code.
- **2026-12-04, in chat, "ok":** to review rounds 3 to 10, `a538e2d...b3ea115`. They fixed the
  clashes that fresh-context reviews found in the ratified text, after the ratification.

### Anticipated (Claude Code)

- **P0 as a probe that never lands.** Both builds ran in one job, in both orders, so the disk cache
  favoured neither. Discarded: A and B on separate runners, whose variance would swamp the
  difference.
- **D5's override names `cg-setup` alone** (`profile.test.package.cg-setup`). Discarded:
  `opt-level` for the whole test profile, which rebuilds every dependency and widens the build
  past what the probes covered. Discarded: `cargo test --release`, by condition 2.
- **D5 in two commits:** the amendment first (compensating control 1), then the code, each green
  before the next. Discarded: one commit, which would put the code at a SHA without its contract.
- **P1's pins at the commits today's tags resolve to,** so the code each step runs does not change.
  Discarded: newer versions in the same change, which would mix a behaviour change into a
  hygiene one.
- **The Rust caches saved from a successful push to `main` alone, restored everywhere** (condition
  9). Discarded: no restore on pull requests. Restoring `main`'s cache into a pull request is the
  trusted direction, so blocking it would slow the run for no security gain.
- **The `REG_BINARY` gap reported, not fixed inside D5.** D5 had to leave every scanned place as it
  was, and a fix is a detection change that needs its own red evidence. Discarded: fixing it in
  D5, which would break the equivalence D5 rests on.
- **SPEC-027 a new SPEC, not an ADR.** It fits the accepted ADRs, and its number is the next free
  one in the catalog. Its CLAUDE.md changes go by owner review, because they change *CI
  monitoring*. Discarded: an ADR, since no ADR decision changes.
- **No ADR amendment for the next lever, R1** (D6 asked for one only if needed). ADR-0010 and
  ADR-0008 cover the ETW and `cg-agent` service tests, not `cg-setup`'s SCM tests. R1 needs a
  SPEC-024 amendment and CLAUDE.md's wording by owner review.
- **Sharding deferred.** Under D5, splitting the bundle saves 2 to 4 minutes for 1 or 2 more jobs,
  inside the account's cap of 20 concurrent jobs (peak 20 measured). R1 goes first.
- **Debt #181 reserved for `main`'s protection** (D8), on the owner-review branch, and agreed with
  custody.
- **The `REG_BINARY` gap closed, under Manuel's delegation.** The bundle test's registry scan adds
  a reading of the keys by the registry's own interface. It reads each subkey's name, each value's
  name and each value's data as stored, whatever its type, and applies `holds()` to each.
  - `reg query /f` stays.
  - A test plants a `REG_BINARY` canary in each key, and is seen red first on a probe.
  - The contract: SPEC-024's *Tests* already require the token "found nowhere" in those keys,
    whatever a value's type. An amendment, SPEC-024's Amendment 2026-12-04 (second), records the
    decision and closes the Amendment 2026-12-04's residual.
  - Discarded: decoding `reg query`'s hexadecimal text, which depends on its output's layout.
  - Discarded: replacing `reg query /f`, which matches without case and so would narrow the scan
    (condition 3).
  - Discarded: a debt row, since Manuel asked for no new debts.
- **The ratified branch landed as one commit,** `5bd9a44`, with the ratified tree. Discarded:
  landing its twelve commits one by one. Each intermediate commit carries clashes that later
  rounds fixed, so none of them is true at its own SHA.

### Reactive corrections

- **P1's commit message** said each timeout was "two to five times its p95", which was not true of
  every job. It was amended before the pull request to "of 10 to 60 minutes and at least twice its
  measured p95".
- **P0's runner did not print the `rustc -v` lines,** because of how PowerShell handles stderr. The
  profile's flags were read from a local `cargo test ... --no-run -v` instead.
- **PR #180's evidence comment failed to post:** a heredoc mangled its JSON. It was re-posted from a
  file the Write tool wrote.
- **SPEC-027 round 1** found eight list-A items, all fixed (`5a415c6`). Round 2's list B was applied
  in part (`8471fdd`); see the review below.
- **The owner-review branch's rebase onto custody's close** conflicted in `docs/debts.md` and the
  roadmap. Both sides were kept: rows #181 and #182, Open 52 once the branch lands, and both texts
  of step 6.
- **Claude Code's own self-review pass** (compensating control 5, first half) was not written before
  P1, the amendment and D5 landed. It is done late, in this record, below. Discarded: leaving it
  out.
- **D5's review disposition said SPEC-027's hygiene tests would keep the override in the
  workflow.** They do not: SPEC-027's Scope item 3 names the timeouts, pins and caches. The
  corrected disposition is below.
- **Leftovers found when Manuel asked "falta algo por aqui?":** the worktree
  `C:/Users/manul/cg-ci-wt` and the probes' branches, both removed. The main directory's local
  `main` was also behind `origin/main`, and custody fast-forwarded it.
- **`19fe217` was committed in the repository's main directory,** where custody works. Custody
  checked the tree and the CI, and no harm was done. At custody's request, the line now commits
  only on a detached HEAD in a worktree of its own and pushes by SHA. *A parallel line* states
  this.
- **A false disposition in this record.** It said, of round 2's B9, that "the branch's texts name
  the debt alone". SPEC-027's Context said "PR #181". Round 3 found it, and it was fixed before
  landing.
- **Review rounds 3 to 10 on the ratified text.** They found clashes inside the text that Manuel
  had ratified. They were fixed on the branch, and he said "ok" to the fixes before the landing
  (*The review*).
  - Two rounds found a clash that one of Claude Code's own fixes had introduced:
    - round 6: ci_ac_008, left behind by round 4's change to a missing budget row;
    - round 8: Scope item 4, left behind by round 5's table.
  - Round 9 found that round 8's fix was wrong: the exception to `STALE` stated by descent fails
    after a cherry-pick landing.

## The review (CLAUDE.md compensating control 5)

The reviewers ran on Sonnet, with fresh context and the fixed prompt verbatim.

### P1 (`34531df`)

The contract is the defect statement in its commit message.

**Claude Code's own pass**, written after landing:

| Criterion | Where | Test | Verdict |
|---|---|---|---|
| Every job of the four workflows has a timeout | `rust-ci.yml:35,71`; `ts-ci.yml:59,126,177`; `dependency-audit.yml:62,84,104` (its other jobs had one before, as had package-ci's) | none | covered by the code, untested |
| A Rust cache is saved only by a successful push to `main` | the eight `setup-rust-toolchain` steps: `rust-ci.yml:45-46,81-82`; `ts-ci.yml:113-114`; `dependency-audit.yml:114-115,170-171`; `package-ci.yml:110-111,147-148,249-250` | none; the logs of `34531df`'s runs: saved on `main`'s push, none on the PR | covered by the code and the logs, untested |
| Pinned at the commits the tags resolved to | each `uses:` of the four files | none | covered, untested |
| The documents say so | `.github/workflows/README.md:21`; `docs/security/dependency-review.md:177-181`; `docs/debts.md:73` | none | covered |

**The reviewer, round 1:**

- List 1 found D1 to D4 covered by the code, with no test.
- List 2 found nothing.
- List 3 found no change to authentication, authorization, cryptography, privileges or collected
  data, and noted the weaknesses below.

Dispositions:

- **No test for D1 to D3.** Does not block: no setting of these four workflows was tested before.
  SPEC-027's Scope item 3 proposes the tests, by owner review.
- **"D9" cannot be checked from the repo.** Manuel's words are now in this record, and #113's row
  points here.
- **The pins' version comments differ from package-ci's earlier pins,** which carry none. Cosmetic,
  does not block.
- **"`cache-on-failure: "false"` changes nothing."** Contradicted: `setup-rust-toolchain`'s
  `action.yml` at `166cdcf` defaults it to `"true"`.
- **Scheduled and dispatched runs on `main` save no cache.** Intended (condition 9): they restore.

### SPEC-024 Amendment 2026-12-04 (`19e5e84`)

**Claude Code's own pass**, written after landing: the command the amendment names is the one at
`package-ci.yml:319` and `CLAUDE.md:41`. Its catalog row (`docs/specs/README.md:46`) names the
same probe pull requests. Its figures match the probes' comments.

**The reviewer:** list A was empty. B1 to B3 were applied before landing: "probe pull requests",
the *Effect* as the change after it, and "Status stays **Accepted**".

- **B4:** the *Tests*' list of keys is narrower than the code's seven. This does not block: the
  code scans more than the earlier amendment's text names, and that text is out of this
  amendment's scope.
- **B5:** what the repo cannot show. The run IDs are in this record.
- **B6:** who reverts. Claude Code does, as the decision's owner (*Communication contract*), after
  the diagnosis of compensating control 2.

### D5 (`39275a2`, landed as `2a52e93`)

The contract is SPEC-024's Amendment 2026-12-04.

**Claude Code's own pass**, written after landing:

| Criterion | Where | Test | Verdict |
|---|---|---|---|
| Point 1: the override in the bundle step | `package-ci.yml:319` | none; P0's runs and `flags-B.txt` | covered by the code |
| Point 1: debug assertions and overflow checks on | — | P0's run-time readout (probe only); the local `-v` build | weak: probe evidence |
| Point 2: nothing else changes | the diff, four files | — | covered |
| Point 3: a split result reverts it | — | none | weak: only B runs in CI |
| *Effect*: CLAUDE.md names the command | `CLAUDE.md:41` | — | covered |

**The reviewer** gave the same verdicts. List 2 found nothing; list 3 found no unrequested change.

- **The weak points.** Do not block. A test of the product cannot assert the build's profile.
  Probe #180 checked it at run time, and the local verbose build showed the flags. The earlier
  disposition, that SPEC-027's tests would keep the override in place, was wrong (*Reactive
  corrections*). Losing the override would only make the job slow again, under a build whose
  results equal B's (#182), so no test is needed to keep it.
- **Only B runs in CI,** so a test that passes under B and would fail under A goes unseen. Does not
  block: the two builds differ only in how `cg-setup`'s own code is optimized, and debug
  assertions and overflow checks are on in both. P0 and P0b found equal results. A later change to
  `canary_hits` or to the bundle test can repeat P0's A/B on a probe.
- **The flag is quoted in the workflow but not in the amendment's prose.** The step runs under
  PowerShell 7, the hosted Windows default (`$env:` at `package-ci.yml:312-316`), where the
  single quotes only group. The job's times show the override in effect.
- **`cg-agent`'s test servers stay at the test profile.** Unchanged from before D5, so not a
  regression.

### SPEC-027 and CLAUDE.md (the owner-review branch, landed as `5bd9a44`)

- **Round 1** (`cfb6e5f`): eight list-A items, fixed in `5a415c6`:
  - a tags-only trigger is NOT_APPLICABLE;
  - UNEXPECTED applies only to the candidate's own event;
  - UNDETERMINED is distinguished from MISSING;
  - PENDING comes before MISSING;
  - an early FAILURES;
  - `--before` is never the first parent;
  - the budgets are read from `main`'s CLAUDE.md;
  - #181 is recorded and named in roadmap step 6.
- **Round 1's list B:** applied in part.
- **Round 2:** list A was empty, and list B was applied in `8471fdd`.
  - B5, the dead ends of RERUN and of red scheduled runs: SPEC-027's Open question 2.
  - B9, "PR #181" versus "debt #181": this record first said the branch's texts named the debt
    alone. That was false: the Context said "PR #181". Fixed in round 3 (*Reactive corrections*).
  - B10, "Open 52 since SPEC-027's landing": true at the SHA where the branch lands, since
    `docs/debts.md` lands with it.
  - B11: what the repo cannot show.
- **Claude Code's own pass**, after Manuel's "ratifico la rama" and before the landing:
  - CLAUDE.md's budget table equals §6's figure for figure.
  - The thirteen states appear in both documents.
  - Every path the branch cites exists, but the tool's own files, which P2 adds.
- **Rounds 3 to 10,** each on the branch's tip at the time, fixed before the landing:
  - **Round 3, three list-A items (`1b27a53`):**
    - an unsupported construct makes a workflow expected, as §3 says, in ci_ac_004, ci_ac_005 and
      two rows;
    - "pull request #181, not debt #181" in the Context;
    - a final report may be `TOOL ERROR`, or `IN PROGRESS` past a budget, and neither is ever
      green.
  - **Round 4, four list-A items (`dd10ac4`):**
    - the ci-tools gate bullet applies once the tool is on `main`;
    - *Known CI debt* is named as the one exception to "only `ALL GREEN` lands";
    - a workflow without a budget row takes the largest budget;
    - the same merge commit is required only of the runs that count.
  - **Round 5, three list-A items (`c41b155`):**
    - a push's scheduled runs appear in CLAUDE.md's description of the tool;
    - SPEC-027 names the sections it amends;
    - the budget table's parsed form is stated.

    From its list B: `MISSING` only 2 minutes after the first run.
  - **Round 6, one list-A item (`88d10a1`):** ci_ac_008 on a missing row. From its list B:
    `RERUN` over a failed earlier run too, not only an earlier attempt.
  - **Round 7, two list-A items fixed (`97da661`):**
    - a series' next commit is not `STALE`;
    - "40 completed runs" now says its times are the successful runs'.

    Its third, "Open 52 since SPEC-027's landing", is true at the landing SHA. From its list B:
    the tool runs from the repository's root, and a branch push takes the `pr` form.
  - **Round 8, one list-A item (`bf57571`):** the budget table's one read copy.
  - **Round 9, two list-A items (`2255e9f`):**
    - the series exception is stated by tree, so it holds after a cherry-pick too;
    - the ledger records `--before`.

    From its list B: the catalog's Dependencies line.
  - **Round 10: list A empty.** From its list B, the start's step 2 fast-forwards a lagging `main`
    (`b3ea115`).
- **Residuals from rounds 7 to 10's lists B,** disclosed and not changed:
  - the budgets come from the measurements before D5;
  - ci-tools' 5 minutes is an estimate;
  - a change to the shape of CLAUDE.md's budget table would stop the tool, and no CI check would
    catch it;
  - a pull request with a conflict reads as `PENDING`;
  - a future job-level `if:` would need §4 amended;
  - `deploy-ci` is outside Scope item 3's hygiene tests.

## Gates and CI

- **P1, before the push:**
  - `markdownlint-cli2` on its three Markdown files: "Summary: 0 issues in 0 files".
  - `node --test "deploy/windows/test/*.test.mjs"`: "tests 86 / pass 77 / fail 0 / cancelled 0 /
    skipped 9".
  - `git diff --check`: clean.
- **The amendment and D5, before each push and after the rebase:**
  - `markdownlint-cli2` on CLAUDE.md, SPEC-024 and the catalog: "Summary: 0 issues in 0 files".
  - The same `node --test`: "tests 86 / pass 77 / fail 0".
- **The owner-review branch:** `markdownlint-cli2` gave "Summary: 0 issues in 0 files" on each
  commit's files, and on the five files of `5bd9a44` before its push.
- **`5bd9a44`'s guard:** `git diff --quiet HEAD b3ea115 -- CLAUDE.md docs/debts.md
  docs/product/roadmap.md` returned 0. `git diff --stat b3ea115` lists the four status lines
  alone, in `docs/specs/README.md` (1) and SPEC-027 (3): its status, its *Depends on* and its
  *Operational* 1.
- **No elevated gate:** no change touched the capture or detection path.
- **CI.** Each push was read with the REST fallback. The run IDs and minutes are in the ledger.

```text
SHA 1c3d7e4 (probe PR #180, closed)
  deploy-ci, package-ci, rust-ci, ts-ci -> success
Verdict: ALL GREEN
SHA 34531df (PR #181)
  dependency-audit, markdown-lint, package-ci, rust-ci, ts-ci -> success
Verdict: ALL GREEN
SHA 6960226 (probe PR #182, closed)
  deploy-ci, package-ci, rust-ci, ts-ci -> success
Verdict: ALL GREEN
SHA 34531df (push, main)
  dependency-audit, markdown-lint, package-ci, rust-ci, ts-ci -> success
Verdict: ALL GREEN
SHA d7deeae (PR #185)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 39275a2 (PR #185)
  markdown-lint, package-ci -> success
Verdict: ALL GREEN
SHA 19e5e84 (PR #185, rebased onto 36481e2)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 2a52e93 (PR #185)
  markdown-lint, package-ci -> success
Verdict: ALL GREEN
SHA 19e5e84 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 2a52e93 (push, main)
  markdown-lint, package-ci -> success
Verdict: ALL GREEN
```

- **Workflows that did not run:** they were not triggered by the push's paths or event, and are
  reported as `skipped` by *CI monitoring*. deploy-ci has no push trigger.
- **The owner-review branch:** its pushes ran no workflow, since the branch had no PR.
- **The pushes after the record's first state:**

```text
SHA 19fe217 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
SHA 5bd9a44 (push, main)
  markdown-lint -> success
Verdict: ALL GREEN
```

## Test baselines

The line changed no test or product code. The probes' tests never landed.

## Debts

- **Closed:** none. **Opened:** #181, by `5bd9a44`.
- **#113, narrowed by P1.** Only `markdown-lint.yml`, `schema-validation.yml` and `infra-ci.yml`
  still pin by tag. Its destination is unchanged, and its row now points here too.
- **#181, `main`'s protection (D8).** It points to SPEC-027's Open question 1 and to this record, and
  roadmap step 6 names it.
- **The `REG_BINARY` gap is not a debt row.** Manuel left it to Claude Code, who decided to close it
  (*Decisions*); it is the line's next change.
- **Open on `main` at this record:** 52.

## Waiting on Manuel

1. **R1's contract,** when it is drafted: a SPEC-024 amendment and CLAUDE.md's wording of
   compensating control 1 and *Environment facts*, by owner review.

## How the CI line resumes

1. **Start.**
   - Run the start protocol.
   - Read custody's latest handoff (Session 104's, once it has closed) and this record.
   - Check `main`'s SHA.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Work in `C:/Users/manul/cg-ci-land` or another worktree of the line's own, never in the main
     directory.
   - Message custody before any push to `main`.
2. **The `REG_BINARY` gap.**
   - SPEC-024's Amendment 2026-12-04 (second) lands first, after its review. It closes the
     Amendment 2026-12-04's residual and states the raw registry reading and its planted-canary
     test.
   - The bundle test's raw registry scan and that test, seen red first on a probe pull request
     against the scan as it is.
   - Its pull request, with its `package-ci` run green. Coordinate with custody: its runbook of J
     will also touch `package_bundle_host.rs`.
3. **P2:**
   - `.github/ci/ci-verdict.mjs`, its tests and fixtures, and `ci-tools.yml`;
   - the backtest over at least 100 candidates;
   - its pull request judged by the REST bootstrap.
4. **R1.**
   - Put the contract above on owner review.
   - Then split rust-ci's Windows job: `cg-setup`'s SCM tests go to a job of their own, after an
     A/B run of both layouts before the old step goes.
   - Shards come after that, within the 20-job cap.
5. **Measure.**
   - Take the first run since D5 of a change that runs rust-ci and package-ci both: the critical
     path, measured.
   - After about ten bundle runs under D5, the bundle job's `timeout-minutes: 90` and the
     package-ci budget of 90 can come down to at least twice the measured p95, in a change of their
     own.

- **The audit's published report** shows the plan, not these results. It is updated if Manuel asks.
- **This record's pushes:** CI on each SHA (`event=push`), recorded in the ledger.
