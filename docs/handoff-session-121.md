# Handoff — Session 121

Session 121, 2026-12-09 to 2026-12-10, ran Session 120's *How Session 121 resumes*.

- **Step 7's plan:** Manuel answered D1 to D7. The plan was rewritten where they differ (`6a29049`).
- **Its preparation, *What Claude Code prepares*:**
  - P2, #61's and r's instrument against a deployed server (`d429e49`, PR #238);
  - P3, E4's key observer (`bca7d07`, PR #239), with P3's contract amended first (`18169eb`);
  - P1, E1's sizing script on the lab's server (`0c71d99`, PR #240).
- **Step 6's items:** none came due.
  - #172: the bundle's tests did not change.
  - #66's remainder: `etw_reclaim.rs` did not change.
- **The Monday weekly runs of 2026-12-14** do not exist yet (2026-12-09).

No product code changed: the three instruments sit beside the code they serve and no release builds
them. The CI line had no session that answered; before each push to `main` the session messaged the
only live CyberGuard session (`cyberguard-enterprise-5f`), which did not reply, and read `main` again.

## Start and resulting state

- **Start:** `main` = `origin/main` = `3e83ad3`, Session 120's close. The tree was clean, with no
  stash.
  - **Branches:** `main`, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5`, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 3e83ad3 --before
    a5da56f`): `markdown-lint → PASS` (run 48381874261), the rest NOT_APPLICABLE, `Verdict: ALL
    GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 36 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-120.md` and `docs/handoff-ci-line-5.md`.
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 9.0 GB free; `cargo clean --profile dev` freed 18.8 GiB of
  `target/debug` before the Rust gate (28 GB free after).
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `6a29049` | docs only | the plan with D1 to D7, and P1 to P3's contracts |
| `a224e9a` | docs only | P2.4's contract: the export as the administrator, read-only |
| `d429e49` | PR #238, fast-forward | P2: #61's and r's lab instrument |
| `18169eb` | docs only | P3's contract: two controls, its raw input apart |
| `bca7d07` | PR #239, fast-forward | P3: E4's key observer |
| `0c71d99` | PR #240, fast-forward | P1: E1's sizing script, #188's parts |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`, and the CI line's `cg-ci-land`, detached at `a0214a5`. The
  session's worktrees (`cg-s121-p3`, `cg-s121-docs`, `cg-s121-review`, `cg-s121-review2`) are
  removed.
- **Catalogs:** 22 ADRs / 28 SPECs, unchanged.

## Step 7's plan (`6a29049`, `a224e9a`, `18169eb`)

`docs/product/validation-plan.md`, rewritten with Manuel's answers:

- **The hardware (D1).** H1 is the development host; Session 121 read it: AMD Ryzen 5 5500,
  15.8 GB, AMD Radeon RX 6600, one disk (WD Blue SN580, 1 TB) with 9.0 GB free, Windows 11 Home,
  build 26300. Session 120's recommendation, H1 as S with Ubuntu installed, would have erased it.
  M is the institution's (D2). The lab is two machines:
  - H3: Ubuntu Server 24.04, S on bare metal, and KVM/libvirt with DC, V-2019, V-10 and V-11;
  - H2: PE, the one physical endpoint.
- **The checkpoints:** powered-off qcow2 overlays with the UEFI variables and TPM state copied,
  which boot anew, as Hyper-V's production checkpoints did.
- **The network (D4):** the home network for the preparation, before the domain exists; the
  phone's hotspot for the campaign, with H3 routing the virtual machines' network and PE its only
  other client.
- **The licences (D5):** nothing bought; Microsoft's evaluations, and H2's own licence, with a rule
  for PE's edition and for a missing Windows 10 evaluation.
- **D6:** E13, the agent on DC, sleep and resume, WDAC, the pre-created directory (in E2).
- **D7:** Windows' default.
- **E1:** its T rests on Session 110's r; if E12's r on PE gives a T above E1's 2T, E1 runs again.
- **What Claude Code prepares:** P1 to P4, each with its criteria (the contracts of P1 to P3).

## The instruments

### P2: #61's and r's instrument against a deployed server (`d429e49`)

- `services/ingest/bench/measure/ladder.json` and `generators/`: the ladder and generators, defined
  once; `measure-61.test.ts` runs them.
- `analysis.ts`: every count both venues print; `measure-61.test.ts` and `measure-r.test.ts` call
  it.
- `lab-endpoint.mjs`: the endpoint's part, Node.js alone, elevated against the installed service,
  refusing otherwise (3); `--dry` for the development host.
- `lab-export.sh`: the server's part, as the bundle's ClickHouse administrator in a read-only
  session, its password read by `clickhouse-client` from the container's environment.
- `lab-analyze.ts`: measure_61's and measure_r's lines, `venue: "lab"`; S's own ports set apart,
  never 80 or 443; `node.exe` against `SHASUMS256.txt`.
- `test/bench-measure.test.ts`: 28 tests in the suite.

### P3: E4's key observer (`bca7d07`)

- `agent/cg-setup/examples/lab_key_observer.rs`, an example of cg-setup: compiled and unit-tested
  by the gates, built by no release.
- Medium or low integrity (a copy under its own token lowered to S-1-16-4096); refuses high or
  system integrity.
- Three ways to read: a low-level hook, a poll of `GetAsyncKeyState`, and raw input in a copy of
  itself at the same integrity.
- Two controls: its own window, and another process's window at its integrity (Notepad's at
  medium, a second observer's at low). It reports each window apart; it keeps no key, only a
  count and a Knuth-Morris-Pratt match state per window.
- `--self-test`, run on the development host, unelevated: medium and low, each way saw the marker
  (*Gates and CI*).

### P1: E1's sizing script (`0c71d99`)

- `services/ingest/bench/lab-sizing.sh`: on S, from the commit's public archive and a checked
  Node.js, the harness at N = 500, T and 2T, with Session 110's r and f = 0.1 %; Docker's disk
  sampled; what it brought removed by id; refusing (3) while a Compose project or the harness
  runs, or Docker cannot be reached.
- `detect-sizing.ts`: the inactive parts of `cges_events` and their bytes, for #188.

## Decisions

### Manuel's

On 2026-12-09 and 2026-12-10, answering Session 120's D1 to D7:

- **D1:** "no" to Session 120's allocation; then, of the allocations Session 121 put to him, "H3
  Ubuntu+KVM, H2 físico".
- **D2:** "es de la institucion, no puedo llevarmelo a casa para testearlo".
- **D3:** "de acuerdo".
- **D4:** "no tengo dinero de momento para un router propio, no se podria hacer con el de casa?";
  then "podria hacerlo con compartiendo wifi desde mi movil como punto de acceso?"; then, of the
  modes put to him, "Casa para preparar, móvil para la campaña".
- **D5:** "tengo que comprar las liecencias??? no tengo dinero para ello".
- **D6:** "sigo tu recomendacion".
- **D7:** "se deja por defecto".

### Anticipated (Claude Code)

1. **P2's contract in the plan, not a SPEC:** the instrument sets no product requirement (Session
   120's reasoning for the plan). Discarded: a SPEC.
2. **The instruments beside the code they serve** (ADR-0001 `:61`): P2 and P1 in
   `services/ingest/bench/`, P3 an example of cg-setup. Discarded: a top-level `lab/`, which ADR-0001
   would need amended, and a product crate.
3. **P2's endpoint part in plain JavaScript,** run with Node.js alone; the analysis in TypeScript
   on the development host. Discarded: the analysis on the endpoint.
4. **P3 in Rust,** with windows-sys's dev-dependency features alone. Discarded: C# compiled by
   PowerShell, which no gate lints or tests.
5. **One commit for P2,** not the session plan's two: the test file covers both halves.
6. **E1's sizing script committed; the other experiments' scripts per run** (P1.4).

### Reactive corrections

- **H1 is the development host:** Session 120's plan made it S (*Step 7's plan*).
- **E9 stopped DC,** whose DNS the copies need: DC now runs throughout (the plan's review, A1).
- **P2.4 named `cg_api`,** whose row policy admits process rows alone
  (`deploy/docker/clickhouse/initdb/10-users.sh:26`): P2's first code review found it. The export
  reads as `cg_admin` in a read-only session (`a224e9a`). Also found by running the export: a
  `readonly = 2` user cannot pass `--readonly 1` (Code 164).
- **P2's second review:** `net session` needs the Server service (the elevation read from `whoami
  /groups`); the agent's id from `agent identity ready` when the enrollment's line has rotated
  away; the log's copy kept to the run's window; a README sentence that stated the endpoint's
  cleanup as done.
- **P3's self-test found three defects of its own:** keys injected from the hook's own thread
  starve the hook; injected all at once, the poll loses their order; and a raw input sink in the
  process kept its low-level hook from ever being called, on the development host (measured: 0
  calls with the sink, 20 without; a minimal C# hook in the same shell had 8). The raw input moved
  to a copy of the observer; a copy started before the window took the foreground from it.
- **P3's reviews:** a "not observed" with nothing typed in the dialog (two controls now, each
  window apart); the keys kept in memory (a match state now); errors on standard error (JSON lines
  on standard output now).
- **P3's contract review:** the evaluations' calendar clashed with the preparation's
  installations (the window now runs from the preparation); at low integrity Notepad is no control
  (a second observer's window).
- **P1's review:** the host's record aborted before the guards when Docker was down; the cleanup
  could remove what was on S before; its trap stopped at a first failure.
- **A heredoc with backslashes,** against the session's rule, for the plan's first edit script: its
  replacements were checked by count and read back. Every later edit script was written with Write.

## The reviews (CLAUDE.md compensating control 5)

Every reviewer ran on Sonnet with fresh context and the fixed prompt, in a worktree of its own
created with `git worktree add --detach`, checked after the review (HEAD, status, reflog) and
removed.

### The plan's text

- **`6a29049`'s draft, round 1.** List A: E9 stopped DC, whose DNS the copies need (fixed: DC runs
  throughout). List B, fixed: SPEC-025's cite (`:167`), `upgrade.md`'s section end (`:307`), a used
  token moved out of the failures "before any enrollment", the removable drive for the assets, an
  evaluation's window that ends early, E12's order and V-11's allocation. List B, not changed:
  facts outside the repository (the evaluations, the hotspot, H2's hardware).
- **`a224e9a`, P2.4's fix:** list A empty. B: the public archive (the repository is public,
  `docs/handoff-ci-line-5.md`), the roadmap (updated at this close), P3 asked for by Manuel by name.
- **`18169eb`, P3's amendment:** list A, the evaluations' calendar (fixed); B, the second control
  at low integrity (fixed); the rest recorded (#59's Windows 10 without an evaluation, f = 1 % not
  in E1, the lab web server's details for the per-run scripts).

### P2 (`d429e49`)

**Claude Code's own pass** (lines are `services/ingest/test/bench-measure.test.ts`'s):

| Criterion | Evidence | Verdict |
|---|---|---|
| P2.1 one ladder, one set of generators | `:69`, `:93`, `:103` | covered (the wiring read from source) |
| P2.2 one analysis | `:126` to `:240`, `:580`, `:666` | covered |
| P2.3 refuses, reads logman, copies the log | `:381`, `:411`, `:420`, `:325`, `:346` | covered; the real probes run in E12 |
| P2.3 changes nothing of the agent | by construction | weak |
| P2.4 every class, read-only, no password in an argument | `:493`; the export run against a ClickHouse 24.8 with the bundle's row policies | covered |
| P2.5 r's mode | `:206`, `:369`, `:608`, `:627` | covered |
| P2.6 the record, Node.js checked | `:420`, `:644`; the removal is E12's script's | covered |
| P2.7 the dry mode | `:420`, `:475`, `:484` | covered |

**The reviewer, round 1:** `cg_api`'s row policy (fixed, the contract first); 443 set apart
(fixed); `SHASUMS256.txt` unchecked (fixed); the refusal's branches untested (fixed,
`refusalOf`). The four new tests were seen red against the code before the fix (4 failed, 23
passed).

**The reviewer, round 2:** the README's cleanup sentence, the agent's id after rotation, `net
session`, the log's window (each fixed); the ladder unchecked on the endpoint (not changed: the
suite checks the file the endpoint reads); the 8443/8444 collision (as the in-process harness).

### P3 (`bca7d07`)

**Claude Code's own pass:**

| Criterion | Evidence | Verdict |
|---|---|---|
| P3.1 medium, low, refusing high | the self-tests' `integrity_rid` 8192 and 4096 | covered at medium and low; the refusal at high not run (no elevated terminal) |
| P3.2 three ways | the self-tests: 10 of 10 keys each, the hook called 20 times | covered |
| P3.3 two controls | `own_control`, `windows_with_marker`; the tests `the_first_control`, `each_window_apart_and_no_key_in_the_report` | covered; the second control is the operator's step |
| P3.4 records, no key, stdout | `each_window_apart_and_no_key_in_the_report`, `eight_windows_by_name_and_the_rest_together`, the panic hook | covered |
| P3.5 the self-test | medium and low, exit 0 | covered |
| P3.6 an example no release builds | `[[example]] test = true`; `cargo build -p cg-agent -p cg-setup` builds no example | covered |

**The reviewer, round 1:** a false "not observed"; keys kept in memory; errors on standard error
(each fixed, the contract amended first). **Round 2:** the aggregate `reading` still said
"observed" for the control's window (fixed: `own_control` and `windows_with_marker`); the copies'
standard error (fixed); the low parent printed no line (fixed). Not changed: window titles are
printed (the lab's machines, the contract asks for them); a window whose title changes splits; the
race between the foreground check and `SendInput` (one key at most, into the lab's desktop).
The five first unit tests were seen red against stubs (5 failed).

### P1 (`0c71d99`)

**Claude Code's own pass:** P1.1 by the rehearsal (`--no-run`: the host recorded, the refusals
exit 3 with a Compose project and without Docker); P1.2 by a run of the harness at N = 5 against
the suite's ClickHouse (`store_after`: 6 inactive parts, 25 653 bytes; the series' fifth and
sixth columns); P1.3 by reading (no cleanup runs on the development host, where a project of
Manuel's runs); P1.4 by design.

**The reviewer:** the host's record aborted before the guards; the cleanup removed images, and
labelled containers and volumes, by more than what it brought, left networks, and stopped at a
first failure; the series lacked the bytes (each fixed). Recorded: pnpm and the backends' images
are fetched as CI fetches them, now said in the script's header and the README.

**Its limit.** The reviewers share Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

- **Contract before code (compensating control 1):** P1 to P3's contracts landed with the plan
  (`6a29049`) before their code; P2.4's fix (`a224e9a`) before P2's landing; P3's amendment
  (`18169eb`) before P3's.
- **Red evidence:** P2's 24 tests against stubs (24 failed: 16 "not implemented", the stub's exit
  99, `lab-export.sh` missing, the wiring); its 4 review tests against the code before the fix (4
  failed, 23 passed); P3's 5 first unit tests against stubs (5 failed). P1 adds no test: its
  evidence is the rehearsal and the harness's run.
- **No elevated gate:** no change touched the capture or detection path.
- **The local gates, literal:**
  - `services/ingest` on `d429e49`'s tree and on P1's: `typecheck exit=0`, `lint exit=0`, `build
    exit=0`, `entrypoints exit=0`, `test exit=1` with `Test Files  4 failed | 116 passed | 2
    skipped (122)` and `Tests  4 failed | 707 passed | 4 skipped (715)`: the four capture marquees,
    the expected unelevated result.
  - Rust on P3's tree: `fmt exit=0`, `clippy exit=0`, `test exit=0` (`cargo test: 791 passed, 0
    failed, 11 ignored`), `version matrix exit=0`; `cargo audit exit=0` (4 allowed warnings).
  - The bundle (P2's, P3's and P1's trees): `licences admitted: 438 packages`; `tests 110`, `pass
    106`, `fail 0`, `skipped 4`.
  - `markdownlint` exit 0 on each Markdown file changed.
- **The landing guards:** each landing was a fast-forward of the tested head, its parent `main`'s
  tip and its tree the tested merge's: `d429e49`'s `bc5d2b3`, P3's `dcbf78f`, P1's `c072f46`.

### CI (the session's ledger, `C:\tmp\s121-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| 3e83ad3 | main (start) | push | a5da56f | ALL GREEN (markdown-lint 48381874261; tool blob f8cd4e1) |
| 6a29049 | main (the plan) | push | 3e83ad3 | ALL GREEN (markdown-lint 48422004044) |
| a224e9a | main (P2.4's fix) | push | 6a29049 | ALL GREEN (markdown-lint 48425122790) |
| d429e49 | PR #238 | pull_request | — | ALL GREEN (deploy-ci 48429155742, markdown-lint 48429155746, ts-ci 48429155766) |
| d429e49 | main (P2) | push | a224e9a | ALL GREEN (markdown-lint 48431191458, ts-ci 48431191443) |
| 18169eb | main (P3's contract) | push | d429e49 | ALL GREEN (markdown-lint 48436537565) |
| eac69ec | PR #239 | pull_request | — | ALL GREEN (six workflows; superseded by the review's fixes) |
| bca7d07 | PR #239 | pull_request | — | ALL GREEN (dependency-audit 48439389530, deploy-ci 48439389462, markdown-lint 48439389597, package-ci 48439389695, rust-ci 48439389434, ts-ci 48439389440) |
| bca7d07 | main (P3) | push | 18169eb | ALL GREEN (dependency-audit 48441639806, markdown-lint 48441640026, package-ci 48441640021, rust-ci 48441640005, ts-ci 48441639924) |
| 0c71d99 | PR #240 | pull_request | — | ALL GREEN (deploy-ci 48443907370, markdown-lint 48443907389, ts-ci 48443907426) |
| 0c71d99 | main (P1) | push | bca7d07 | ALL GREEN (markdown-lint 48445274178, ts-ci 48445274051) |

PR #239's first head, `dbd6ab3`, was replaced before its verdict; its watch stopped with the tool's
exit 3 once the head had moved. This close's commit is judged by the tool from `main` after its
push, and recorded in the ledger.

## Test baselines

- `services/ingest`, unelevated: 122 files, 715 tests: 4 failed (the capture marquees), 707 passed,
  4 skipped (Session 119's 687, with P2's 28).
- `cargo test --all`, unelevated: 791 passed, 0 failed, 11 ignored (Session 119's 785, with P3's
  six).
- The deploy tests: 110, 106 passed, 4 skipped; the licence check: 438 packages.

## Debts

- **Closed:** none. **Opened:** none. **Destinations changed:** none.
- **Open at close: 36.**

## Waiting on Manuel

1. **The lab** (`docs/product/validation-plan.md`, *What waits on Manuel*):
   - the preparation checks of H3, before Ubuntu replaces its Windows, and of H2, its edition and
     its licence among them;
   - whether Microsoft's Evaluation Center offers a Windows 10 Enterprise evaluation, and each
     evaluation's window;
   - the phone's data allowance, and the hotspot's check between PE and H3;
   - the ISOs, downloaded on the home network.
2. **Step 6's, unchanged** (`docs/handoff-session-120.md`, *Step 6: what remains on Manuel's
   side*): #181; Authenticode; R12; notices_ac_003 and the engine's header fields; `ajv-cli`; the
   licence, the pentest and the lawyer; the Windows assets' SBOM; the Docker VM's clock and its
   disk.

## How Session 122 resumes

1. **Start.** The start protocol; the CI line's latest record; the Monday weekly runs of
   2026-12-14 (`dependency-audit` and `deploy-ci`), on whatever SHA they carry. Message the CI line
   before any push to `main`.
2. **The lab.** With Manuel's preparation checks: the plan's facts where they differ (H3's CPU,
   memory and disk; PE's edition, which sets *Licences*' rule), then E1's per-run line on S
   (`lab-sizing.sh`, the commit's SHA, a Node.js 22 release), at home, before the domain.
3. **P4, the build,** when the lab is ready: the Windows assets at `0.9.0` and `0.9.1`, with C:
   freed first.
4. **The per-run scripts** of E2 to E13 (P1.4), from the checks, as each experiment comes.
5. **Step 6's items,** when due: #172, #66's remainder. #187 and #188 wait for E1.
6. **Reminders kept from Sessions 113 and 118:** a bump of `next` needs
   `.github/scripts/vendored-licences.json` reviewed again; a base image's change needs the kept
   lists and `KEPT` measured again; no ClickHouse alias may name a column its query filters; a
   detection test that reads with no settle margin stamps its rows through the insert helpers'
   lead (debt #41).
