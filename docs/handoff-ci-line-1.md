# Handoff — CI line 1

The CI line, 2026-12-04, is a second Claude Code session that Manuel ran beside custody's Session
103, in worktrees of its own (his D1). It answered his request "CyberGuard Enterprise: CI/CD
Performance Optimization Without Security Regression". The work was an audit of CI's waiting time,
then the changes that his decisions D1 to D9 authorized under his conditions 1 to 15. It is not a
numbered session. Its records are the series `docs/handoff-ci-line-<N>.md`, Manuel's choice of
2026-12-04; the protocol text for that series waits on the owner-review branch below. No tag was
pushed, and the release freeze stays.

## Start and resulting state

- **Start:** the line's first branches, both probes and P1, were cut from `main` at `954c11e`,
  custody's dry run.
- **Landed on `main`**, one commit per push, by fast-forward, CI green on each (`event=push`):
  - `34531df` (PR #181): the actions pinned by commit, Rust caches saved from `main` alone, a
    timeout on every job of four workflows (P1);
  - `19e5e84` and `2a52e93` (PR #185), rebased onto custody's close `36481e2`: SPEC-024's
    Amendment 2026-12-04, then the bundle job's build (D5).
- **The probes:** PRs #180 (`1c3d7e4`, P0) and #182 (`6960226`, P0b) closed without landing.
  - Their branches are deleted, local and on origin.
  - Their commits stay at `refs/pull/180/head` and `refs/pull/182/head`.
  - Their evidence is in their PR comments and run logs.
- **Branches:** the line's only one is `docs/ci-verdict-owner-review`, in worktree
  `C:/Users/manul/cg-ci-docs`, at `c3df97f` with no PR, for Manuel's "sí" (*Waiting on Manuel*).
  The worktree `C:/Users/manul/cg-ci-wt` is removed. PR #181 and PR #185 are closed (merged by
  fast-forward) and their branches deleted.
- **Catalogs:** 22 ADRs / 25 SPECs, unchanged on `main`. SPEC-027 is on the owner-review branch.
- **Open debts:** 51 on `main`, custody's count. #181 is reserved on the owner-review branch, so
  the count becomes 52 when that branch lands.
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
  value (*Waiting on Manuel*).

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

### SPEC-027 and CLAUDE.md (the owner-review branch, not landed)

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
  - B9, "PR #181" versus "debt #181": the branch's texts name the debt alone.
  - B10, "Open 52 since SPEC-027's landing": true at the SHA where the branch lands, since
    `docs/debts.md` lands with it.
  - B11: what the repo cannot show.
- **Before it lands, after Manuel's "sí":** Claude Code's own pass on the branch's texts, including
  `c3df97f`, *A parallel line*.

## Gates and CI

- **P1, before the push:**
  - `markdownlint-cli2` on its three Markdown files: "Summary: 0 issues in 0 files".
  - `node --test "deploy/windows/test/*.test.mjs"`: "tests 86 / pass 77 / fail 0 / cancelled 0 /
    skipped 9".
  - `git diff --check`: clean.
- **The amendment and D5, before each push and after the rebase:**
  - `markdownlint-cli2` on CLAUDE.md, SPEC-024 and the catalog: "Summary: 0 issues in 0 files".
  - The same `node --test`: "tests 86 / pass 77 / fail 0".
- **The owner-review branch:** `markdownlint-cli2` on its five files after the rebase gave
  "Summary: 0 issues in 0 files". On CLAUDE.md at `c3df97f` it gave "Summary: 0 issues in 0
  files".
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
- **The owner-review branch:** its pushes (`8471fdd`, `c3df97f`) ran no workflow, since the branch
  has no PR.

## Test baselines

The line changed no test or product code. The probes' tests never landed.

## Debts

- **Closed:** none. **Opened on `main`:** none.
- **#113, narrowed by P1.** Only `markdown-lint.yml`, `schema-validation.yml` and `infra-ci.yml`
  still pin by tag. Its destination is unchanged, and its row now points here too.
- **#181, `main`'s protection (D8).** It is reserved on the owner-review branch and lands with
  SPEC-027. The open count is then 52.
- **The `REG_BINARY` gap is not a debt row.** Accepting a debt is Manuel's call, and he asked for no
  new ones. It is recorded as SPEC-024 Amendment 2026-12-04's residual and waits on him.
- **Open on `main` at this record:** 51, custody's count, unchanged.

## Waiting on Manuel

1. **The owner-review branch** `docs/ci-verdict-owner-review`, at `c3df97f`:
   <https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/compare/main...docs/ci-verdict-owner-review>.
   - It holds SPEC-027 and CLAUDE.md's *CI monitoring*, *Work while CI runs* and the start's step
     4 (D2, D3); its two review rounds; debt #181 and roadmap step 6 (D8); and *A parallel line*.
   - After his "sí" it lands as *Integration path* §3 and §4 say, with the marker stripped. P2
     follows.
2. **The `REG_BINARY` gap.** The recommendation is a scan that reads each registry value's raw
   bytes with the same `holds()`, as a change of its own, with red evidence on a probe first.
3. **R1's contract,** when it is drafted: a SPEC-024 amendment and CLAUDE.md's wording of
   compensating control 1 and *Environment facts*, by owner review.

## How the CI line resumes

1. **Start.**
   - Run the start protocol.
   - Read custody's latest handoff (Session 104's, once it has closed) and this record.
   - Check `main`'s SHA. If `main` has moved, rebase the owner-review branch onto it.
   - The ledger is `C:\tmp\ci-line-1-ci-ledger.md`.
   - Message custody before any push to `main`.
2. **Measure.**
   - Take the first run since D5 of a change that runs rust-ci and package-ci both: the critical
     path, measured. Record it in the ledger and the next record.
   - After about ten bundle runs under D5, the bundle job's `timeout-minutes: 90` and SPEC-027's
     package-ci budget of 90 can come down to at least twice the measured p95, in a change of
     their own.
3. **On Manuel's "sí".**
   - Land the branch, one commit per push, CI on each.
   - Then build P2:
     - `.github/ci/ci-verdict.mjs`, its tests and fixtures, and `ci-tools.yml`;
     - the backtest over at least 100 candidates;
     - its pull request judged by the REST bootstrap.
4. **R1.**
   - Put the contract above on owner review.
   - Then split rust-ci's Windows job: `cg-setup`'s SCM tests go to a job of their own, after an
     A/B run of both layouts before the old step goes. Shards come after that, within the 20-job
     cap.
5. **The `REG_BINARY` gap:** as Manuel decides.

- **The audit's published report** shows the plan, not these results. It is updated if Manuel asks.
- **This record's push:** CI on its SHA (`event=push`), recorded in the ledger.
