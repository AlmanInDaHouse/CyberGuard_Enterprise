# CLAUDE.md — CyberGuard Enterprise

Project-level instructions for any Claude (or Claude-like) agent working on this repository. Read this file before editing code, ADRs, schemas, or workflows. The global `~/.claude/CLAUDE.md`, the foundational [Blueprint](docs/product/blueprint.md), the ADR catalog under [docs/adr/](docs/adr/), and the threat model at [docs/security/threat-model.md](docs/security/threat-model.md) all remain authoritative; this file is project-local additions. Where this file and the global one differ on who decides and when to ask, this file wins (*Decision authority*).

Since 2026-10-10 the project is executor-led: Claude Code holds the context of the repo, decides the design inside the accepted ADRs and integrates the code; Manuel, owner and architect, keeps the general architecture and the decisions listed in *Decision authority*. There is no separate advisor. In *CI monitoring*, *Local pre-commit gate* and *Local environment operations*, *the agent* that acts is Claude Code; everywhere else *the agent* is the endpoint agent, `cg-agent`. After a `/clear`, the context is this file, the latest `docs/handoff-session-*.md` and the auto-memory index (*Session protocol*); where an auto-memory entry contradicts this file, this file wins and the session that notices updates the memory.

The remaining-work sequencing is the technical work-order document [docs/product/roadmap.md](docs/product/roadmap.md) — the remaining MVP phases ordered by dependency, plus the owner-STOP decisions gating them.

## Session protocol

What a session does at its start and at its close. It used to arrive in each prompt; it lives here now.

### At the start

1. Read this file and the latest handoff (the highest-numbered `docs/handoff-session-*.md`) in full. Its *How Session N resumes* is the work order, inside the roadmap.
2. `git fetch --prune --tags`; where `main` only lags `origin/main` (a parallel line pushed, *A parallel line*), `git merge --ff-only origin/main` first; then `git rev-parse main origin/main` prints the same SHA twice; `git status --porcelain` prints nothing; `git stash list` is empty or each entry is explained by the handoff.
3. Branches and PRs: `git branch -a`, and the open PRs (`GET /repos/AlmanInDaHouse/CyberGuard_Enterprise/pulls?state=open`, REST as in *CI monitoring*). Each one is named by the handoff.
4. CI of `main`'s tip: the verdict tool's push form for the tip reads `ALL GREEN`, with no scheduled or dispatched run of that SHA red (*CI monitoring*). Its `--before` is the one the previous session's ledger recorded, or the tool's own reading of the push event. Before the tool is on `main`, the REST bootstrap of *CI monitoring* reads every run of the tip.
5. Catalogs (`docs/adr/README.md`, `docs/specs/README.md`), the *Known CI debt* table and the open count of [docs/debts.md](docs/debts.md) match the handoff's counts.
6. Where the repo and the handoff disagree, the repo wins: diagnose it and report it before starting the work.

### At the close

1. Write `docs/handoff-session-<N>.md`: the state, the anchor commits, the decisions taken (*Decision reporting*), the self-reviews (*Compensating controls* §5), the gate outputs (literal lines), the test baselines, the debts (closed, open at the close with their number, new), what waits on Manuel, and *How Session N+1 resumes*.
2. Update [docs/debts.md](docs/debts.md), the live debt register, as its *How the register is kept* says: a row for each debt opened, pointing to the handoff's entry; each debt closed moved to *Closed* with the commit that closed it, or the reason when no commit did; each destination changed; and its open count equal to the one the handoff states. The handoffs are records; the register points to them.
3. Point `README.md` and `docs/product/roadmap.md` at the new handoff, and update the status of the roadmap phases the session moved.
4. Write the session-close auto-memory entry and its `MEMORY.md` line, and update or retire the entries the session made untrue (no Obsidian mirror for this project).
5. Close with `main` pushed, the tree clean and CI `ALL GREEN` on the close SHA. A branch left open is named in the handoff with its reason.

The handoff is the session's own until the next session starts: later commits of the same session may complete it. From then on it is a record (Class H) and is not edited.

### A parallel line

A line of work that Manuel runs beside the numbered sessions, in its own worktrees and branches, keeps its own series of records. The first is the CI line, his D1 of 2026-12-04, and its series is `docs/handoff-ci-line-<N>.md`. The series sits outside the numbered sessions' `docs/handoff-session-*.md` glob, so *At the start* step 1 still finds their work order.

- **The record.** It holds what *At the close* step 1 lists, with *How the line resumes* in place of *How Session N+1 resumes*. Like a handoff, it is the line's own until its next turn starts, and a record (Class H) after that.
- **The ledger.** The line's CI ledger is `C:\tmp\ci-line-<N>-ci-ledger.md`.
- **At the start of either series.** A session also reads the latest record of the other series. A branch, worktree, PR or debt that record names counts as named for steps 3 and 5.
- **Pointers.** `README.md` and the roadmap point at the numbered series alone. The line updates the roadmap's status only for a phase it moved.
- **Pushes to `main`.** Each series messages the other before it pushes to `main`, and reads `main`'s SHA again before each landing.
- **Separate working trees.** The line never commits in the repository's main directory, where the numbered sessions work.
  - It commits on a detached HEAD in a worktree of its own and pushes with `git push origin <sha>:main`.
  - The main directory's local `main` then lags `origin/main` until its session fast-forwards it, at *At the start* step 2.

### Environment facts

- The Bash tool is Git Bash (MSYS) on Windows 11. `gh` is not installed: CI runs are read with the verdict tool of *CI monitoring* (SPEC-027), or its REST bootstrap until the tool lands, and PRs are opened, listed and closed with the same token and API (`/pulls`). Query runs by the full SHA (`git rev-parse <ref>`); a short SHA matches nothing. MSYS rewrites a `<rev>:<path>` argument such as `origin/main:.github/ci/ci-verdict.mjs` as a Windows path list (`origin\main;.github\ci\ci-verdict.mjs`), so in Git Bash the tool's `git show` and any `git rev-parse <rev>:<path>` run with `MSYS_NO_PATHCONV=1`; the tool's own `git` calls, from Node, are not affected (`docs/handoff-ci-line-3.md`).
- The gate scripts run as *Local pre-commit gate* writes them (`pnpm run typecheck`, `pnpm run lint`, `pnpm run build`, `pnpm test`, plus the entrypoint check, a `node -e` step, for `services/ingest` and `services/api`), in each workspace a change touches: `services/ingest`, `services/api` and `dashboard` have the same four scripts. A tool called directly runs as `./node_modules/.bin/<tool>` from the package directory, not through `pnpm exec`: earlier sessions saw `pnpm exec` hang in this shell (not reproduced on 2026-10-10 with `pnpm exec tsc --version`).
- On Claude Code's unelevated terminal the `services/ingest` suite has four capture marquees that launch `cg-agent` — the SPEC-005 marquee, `detect_ac_001`, `net_ac_010` and `auth_ac_013` — and fail with the agent's exit code 9, and `ac-001-marquee` skips. On this host, whose unelevated token holds `SeSystemProfilePrivilege` (since S53, `docs/handoff-session-53.md`), they fail instead with exit code 1 before enrolling (`classify_token` ranks the token `ControlsEtw`): `detect_ac_001` names the code, the other three fail reading the `identity.json` the agent never wrote (S54: 4 failed, 498 passed, 3 skipped). That is the expected unelevated result, and the elevated gate covers those five; the local gate is green when nothing else fails.
- Markdown lint locally: `./node_modules/.bin/markdownlint-cli2 <files>` from the repository root, the root workspace's devDependency, at the version of CI's `markdownlint-cli2-action@v24` engine (markdownlint-cli2 0.23.2), three of whose pinned children the root workspace overrides (`docs/security/dependency-review.md`); after `pnpm install`. In a tree without `node_modules`, `npx markdownlint-cli2@0.23.2 <files>` runs the engine CI's action bundles.
- Claude Code's terminal is not elevated, and a session checks it with `whoami /groups` from PowerShell (medium mandatory level, `S-1-16-8192`; the output is localized). In Git Bash `whoami` is MSYS's, which takes no `/groups` and fails auth_ac_013 there: that test runs from PowerShell. In Sessions 94 and 95 the terminal was elevated (high mandatory level), and eight Rust tests that expect Windows to refuse an access failed there; unelevated they pass (S96: `cargo test --all` 649 passed, 0 failed, 11 ignored), as in rust-ci (#175, closed). The elevated gate (*Developer-local SPEC-005 marquee validation*) is run by Manuel in an elevated Windows PowerShell; Claude Code writes the commands as a script `C:\tmp\s<N>-gate<M>.ps1`, each command's output saved by `Tee-Object` to a log under `C:\tmp\` (written in UTF-16), gives him the one line that runs it (`powershell -NoProfile -ExecutionPolicy Bypass -File <script>`), then reads the logs. A pasted block of several lines ran in reverse order in S37 and S38. With Docker Desktop up, cargo runs with `-j 2`: a parallel build can exhaust the paging file (os error 1455, which cargo reports as "can't find crate for std"). In the gate, cargo runs with `--no-fail-fast`. Without it, cargo stops at the first failing test binary, and the elevated tests after it do not run. That happened twice in S35.
- Rust builds on this machine run with `CARGO_INCREMENTAL=0`. `target/debug` keeps every set of test binaries it has linked, and by S35 it held about 48 GB. On 2026-10-11 that filled `C:`, with 0 bytes free, and the Docker engine hung. `cargo clean --profile dev` frees it; the next test build relinks once. One `cargo test --all` with debug info writes about 11 GB of test binaries and PDBs; with `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` it writes about 1.8 GB and runs the same tests, which the build uses when `C:` is short (S44: `C:` filled twice, and a full disk shows as the linker's LNK1318, "Error de PDB no esperado"). Docker Desktop's data (`AppData\Local\Docker`) also holds Manuel's other projects, which are his to clean.
- rust-ci's Windows jobs run as the built-in Administrator under PowerShell 7: no `powershell.exe` in a test, SIDs read in full form (*Local pre-commit gate*). After `cargo test --all` its Windows job runs the `#[ignore]`d tests that need real ETW or the real Security log (SPEC-017, the second Amendment 2026-10-19); Claude Code's unelevated terminal cannot run them, so for a change to the agent outside the elevated gate's paths that job is their first run.
- The agent's service and SYSTEM tests (SPEC-024 Amendment 2026-11-01, point 4) build only with the test-only Cargo feature `scm-tests`, which only their test targets require (`[[test]]` with `required-features` in `agent/cg-agent/Cargo.toml`; the first is `tests/install_ac_007_service.rs`). rust-ci's Windows job runs them in a step of their own after the `--ignored` step, `cargo test -p cg-agent --features scm-tests --no-fail-fast --test <target> -- --test-threads=1`, naming each target; `cargo test --all` and the elevated gate neither build nor run them, and `cargo clippy --all-targets --all-features` compiles them (on Linux as empty files). They fail without acting outside a GitHub-hosted runner, so they are never run on this machine. `cg-setup`'s SCM tests (SPEC-024 Amendment 2026-11-10, *Tests*) follow the same terms with `cg-setup`'s own test-only `scm-tests` feature, which only its test target `tests/package_setup_service.rs` requires; that target has no libtest harness (`harness = false`), since the SCM starts the same test executable as the service the tests control, and a rust-ci job of its own on `windows-latest`, `cg-setup's SCM tests (windows)`, runs it beside the Windows job (SPEC-024 Amendment 2026-12-04 (third)), in two shards, each on a runner of its own: each shard runs `cargo test -p cg-setup --features scm-tests --no-fail-fast --test package_setup_service` through `.github/ci/test-shards.mjs`, once with `-- --list` and once per test the manifest `.github/ci/shards/package_setup_service.json` assigns it, with `-- --exact <name> --test-threads=1`, and the job `check-windows-setup-scm-gate`, their gate, fails unless each test passed exactly once (SPEC-024 Amendment 2026-12-05 (second)). `cg-setup`'s host test (the same amendment's *Tests*), the real `cg-setup` `preflight` then `reverse` against the runner's `%ProgramData%`, builds only with `cg-setup`'s test-only `host-tests` feature, which only its test target `tests/package_setup_host.rs` requires, and runs only in `package-ci`'s `host` job, `cargo test -p cg-setup --features host-tests --no-fail-fast --test package_setup_host -- --test-threads=1`; rust-ci, `cargo test --all` and the elevated gate do not run it, `cargo clippy --all-targets --all-features` compiles it, and it fails without acting outside a GitHub-hosted runner. The MSI's install test (SPEC-024 Amendment 2026-11-12, *Tests*) follows the same terms with the same feature, which its test target `tests/package_msi_host.rs` also requires, in `package-ci`'s `msi` job, `cargo test -p cg-setup --features host-tests --no-fail-fast --test package_msi_host -- --test-threads=1`. That job first builds the agent at the fixture release version `1.2.3`, runs `deploy/windows/test/msi-version-matrix.mjs`, and builds the MSI at `1.2.3` and `1.2.4` and its test build (`-p:CgInjectFailure=1`); the test creates a standard local account of its own, removed on every exit path. The setup's host test (SPEC-024 Amendment 2026-11-12 (second), *Tests*) follows the same terms with the same feature, which its test target `tests/package_bundle_host.rs` also requires, in `package-ci`'s `bundle` job, in three shards, each on a runner of its own, with `cg-setup`'s own code built at opt-level 3 and debug assertions and overflow checks kept (SPEC-024 Amendment 2026-12-04). Each shard runs `cargo test --config 'profile.test.package.cg-setup.opt-level=3' -p cg-setup --features host-tests --no-fail-fast --test package_bundle_host` through `.github/ci/test-shards.mjs`, once with `-- --list` and once per scenario the manifest `.github/ci/shards/package_bundle_host.json` assigns it, with `-- --exact <name> --test-threads=1`; the job `bundle-gate`, their gate, fails unless each test of the target passed exactly once across the shards, for the run's commit and attempt (SPEC-024 Amendment 2026-12-05). A test added to the target is assigned in that manifest, or every shard stops. That job builds the setup, each with the agent, the MSI and `cg-setup.exe` of its own version, at `1.2.4`, at `1.2.4` with the MSI's test build, and twice at `1.2.3`, runs `deploy/windows/test/bundle-version-matrix.mjs`, and runs the test against cg-agent's test enrollment and heartbeat servers (`agent/cg-agent/tests/common/`, whose crates are `cg-setup`'s dev-dependencies at cg-agent's requirements). The MSI's and the setup's tests share `tests/package_host/`. No test holds `cg-agent.exe` open from its own process: Windows Installer's Restart Manager closes such a process.
- The .NET SDK 10.0.403 is installed machine-wide by winget (S56, Manuel's confirmation of 2026-11-05), with `DOTNET_CLI_TELEMETRY_OPTOUT=1` in the user environment; WiX 7.0.1 was first restored from nuget.org in S58 (Manuel's confirmation of 2026-11-05, `docs/handoff-session-56.md:253-254`); its pins and hashes live under `deploy/windows/`, whose `dotnet` commands run from that directory. Microsoft Update may replace that SDK with a later patch, which a `rollForward: disable` pin then refuses until it is bumped.
- `dependency-audit.yml` audits the production pnpm dependencies, every pnpm dependency for a critical advisory, every crate of `Cargo.lock` and the Windows package's nuget pins on a change to them, and every Monday at 06:17 UTC on `main`. The weekly run carries `main`'s tip SHA, so an advisory published since a session closed turns that SHA red with no commit, and *At the start* step 4 finds it: it is fixed as `docs/security/dependency-review.md` says, or Manuel accepts it as *Known CI debt*.

## CI monitoring (mandatory after every push)

After every `git push` to any branch, the agent MUST verify the status of the GitHub Actions workflows the pushed SHA must run. The session is NOT closed, the task is NOT declared complete, and no work that depends on that SHA begins until the verdict for it is `ALL GREEN` — or until a red workflow has been explicitly downgraded to *Known CI debt* in chat by Manuel. Work that does not depend on it may go on meanwhile (*Work while CI runs*).

### Mechanism — the verdict tool (SPEC-027)

```sh
git fetch -q origin main && git show origin/main:.github/ci/ci-verdict.mjs > C:/tmp/ci-verdict-main.mjs
node C:/tmp/ci-verdict-main.mjs push --sha <full SHA> --before <main's previous tip, full SHA>
node C:/tmp/ci-verdict-main.mjs pr --number <n>
```

The tool runs from the repository's root, whose `origin/main` it reads. A push to `main` takes the `push` form; a push to a branch with a pull request open takes the `pr` form, for that pull request.

The tool is always `main`'s copy; it refuses to run as another (exit 3). It derives the workflows a change must run from their triggers and path filters, reads every run and job of the candidate for that event (for a push, also the scheduled and dispatched runs of that SHA, which can only block), and checks in each job's log the commit it checked out. It reports each workflow as one of these states (SPEC-027 §Data contracts §2 to §4):

- `PASS`, `PENDING`, `FAIL`, `CANCELLED` or `TIMED_OUT`;
- `NOT_APPLICABLE`, with the event, or with the changed files and the filters none of them meets;
- `MISSING`: expected, a workflow the tool cannot rule out included, and no run once every run of the candidate has completed and 2 minutes have passed since its first run was created (before then, or while the candidate has no run at all, `PENDING`);
- `UNDETERMINED`: a run exists, but the tool cannot derive the jobs it must hold;
- `STALE`: a pull request's run whose base is no longer `main`'s tip, unless the head's parent has that tip's tree (the next commit of a series once the one before it has landed: its landing lands the tree tested, *Integration path* §3);
- `MERGE_DIFFERS`: the tree tested is not the head's;
- `UNVERIFIED`: a log does not name the expected commit;
- `UNEXPECTED`: a run of a workflow the tool found not applicable;
- `RERUN`: a pass after a failed attempt or a failed earlier run of the same workflow and candidate.

Only `ALL GREEN` (exit 0) lets a change land or a task be declared complete, but for a red workflow Manuel has accepted as *Known CI debt* (*Hard rule on failures*, and *Compensating controls* §1's red phase): the verdict stays `FAILURES`, never green, and the report names the debt's row. `ALL GREEN` does so only for the candidate and the event it names: a pull request's verdict never stands for the push to `main`, nor the reverse.

Poll every 15 s for the first 2 minutes, then every 60 s, and report a job that concludes red in the turn it concludes. Each workflow has a budget:

| Workflow | Budget |
|---|---|
| markdown-lint, schema-validation, infra-ci, ci-tools | 5 min |
| dependency-audit | 10 min |
| ts-ci | 15 min |
| deploy-ci | 20 min |
| rust-ci | 45 min |
| package-ci | 90 min |

The tool reads this table from `main`'s CLAUDE.md at each call; an expected workflow without a row takes the table's largest budget, and the report says so; a table the tool cannot read is a tool error.

If a workflow is still pending past its budget, surface the run URL to Manuel and ask how to proceed — do not silently continue. Once the tool is on `main`, a tool error (exit 3) is a stop condition: report it, and never read the CI by hand as green in its place.

### Mechanism — before the tool (bootstrap)

Until SPEC-027's tool is on `main`, and for the pull request that first adds it, use the GitHub REST API directly, with the budgets above, a bearer token retrieved from the local git credential helper, and every job of every run read by hand (`gh` is not installed):

```sh
TOKEN=$(echo -e "protocol=https\nhost=github.com\n" | git credential fill \
  | grep '^password=' | sed 's/^password=//')
curl -s -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/AlmanInDaHouse/CyberGuard_Enterprise/actions/runs?head_sha=<SHA>"
unset TOKEN
```

Same poll cadence and budgets as the tool's. Never log the token value.

### Report format after every push

```text
SHA <short-sha> (<event>; head <sha>, base <sha>, merge <sha>, tree <sha>; verifier <blob>)
  <workflow-name-1> → <state>     [run URL, and the reason unless PASS]
  <workflow-name-2> → <state>     [run URL, and the reason unless PASS]
Verdict: ALL GREEN | FAILURES | IN PROGRESS | TOOL ERROR
```

A push to a branch with no pull request open runs no workflow, and the report says so (*Integration path* §4).

`IN PROGRESS` is acceptable only as an interim status during the poll loop. The final report after the poll must read either `ALL GREEN` or `FAILURES`, unless the poll stopped: a workflow past its budget leaves the report `IN PROGRESS` for Manuel to decide, and a tool error makes it `TOOL ERROR`, a stop (both above). Neither is ever read as green.

### Hard rule on failures

If the verdict is `FAILURES` (any workflow in a state other than `PASS`, `NOT_APPLICABLE` or `PENDING`), the agent does NOT close the session, declare the task complete, or proceed to the next task that depends on it until either:

1. The failure is diagnosed, fixed, and re-pushed until that workflow reports `success`, **or**
2. Manuel explicitly accepts the failure as known debt in chat, in which case the agent records it in the *Known CI debt* table below.

There is no third option. Assuming the failure is unrelated to the current change and ignoring it is not permitted.

A workflow that the pushed commit's path filters leave out counts toward `ALL GREEN` only as `NOT_APPLICABLE`, with the evidence the tool prints. A workflow the tool cannot rule out is expected, and with no run it is `MISSING`, which is red.

### Work while CI runs

While a SHA's CI runs, Claude Code may do work that does not depend on its result:

- reading and auditing;
- fresh-context reviews;
- drafting a SPEC, an amendment or a handoff;
- work on another branch or worktree cut from `main`.

It does not land, declare a task complete, close the session, or push a commit whose ancestor is a SHA still pending; a series of commits that each need CI keeps *One commit per push*, below. Landing on `main` stays one commit at a time: the next landing waits for `main`'s `ALL GREEN` on the previous one (*Integration path* §3; Manuel's D4, 2026-12-04).

Each pushed SHA is recorded in the session's CI ledger, `C:\tmp\s<N>-ci-ledger.md`, until its verdict is final: SHA, branch, event, for a push to `main` its `--before` (`main`'s tip before the push), the tool's verdict and each red state's run URL. The handoff lists the ledger's final state, and a verdict is reported in the turn it arrives.

### Harness-first red phases and debt co-locality

When a commit will turn a workflow RED **by design** — the harness-first red phase, where acceptance-criteria tests land before the implementation — the *Known CI debt* declaration MUST live in the **same SHA** that turns the workflow red, not in a separate prior or follow-up commit. The spirit of the rule is that the red workflow and its debt entry are visible together at one commit: anyone inspecting that SHA sees both the failing run and the recorded, accepted reason.

Splitting them across commits to exploit path filters (e.g. landing the debt row in a docs-only commit that does not trigger the workflow, then landing the red tests separately) satisfies the letter but violates the spirit, and is not permitted. The implementation commit that turns the workflow green removes the debt row in that same SHA (already required above).

This was the implicit lesson of Sessions 6–7; it is codified here so future sessions inherit it.

### One commit per push when each commit needs independent CI coverage

GitHub Actions runs only against the **head** SHA of a push, never the intermediate commits it carries. A push that batches several commits therefore gets exactly one CI run — covering the tip, not the commits beneath it.

- When each commit must be independently green — because it is a separate logical gate, or to keep the history bisectable under CI — push **one commit per push**, and run the post-push *CI monitoring* gate on each SHA before creating the next commit.
- When commits are deliberately batched into a single push, that is permitted, but the session report (and handoff) MUST state explicitly that **only the head SHA was covered by the CI run**; the intermediate commits were not independently validated.

## Local pre-commit gate

Before any `git push`, the agent runs the per-workspace gate locally and confirms it passes. This is the local mirror of the post-push *CI monitoring* gate above: running it first prevents avoidable red CI and the follow-up formatting commit that `cargo fmt` / Biome would otherwise force after the push. The commands below mirror the CI workflows' steps with six exceptions: the install, as the TypeScript bullet states; the Windows CI job's `#[ignore]`d tests, which run only elevated; the service and SYSTEM tests of the agent and of `cg-setup`, which run only in rust-ci's Windows jobs, those two as the *Windows CI jobs* bullet states; the tests of the Windows package that install the MSI or the service or run `cg-setup` against the host, which run only in `package-ci`; the builds of `deploy-ci` (the images, the Linux agent, the release dry run) and its tests that need them, a Docker engine or POSIX root, as its bullet states; and `dependency-audit`'s check of the nuget pins' advisories, which no bullet runs. Outside them, a green local gate is meant to predict a green CI run, with one limit: a workflow runs its jobs whole on any path its filter names, while a bullet runs, on a path, the commands it names for that path, and several filters are wider than that (`ts-ci` on `agent/` or `rules/`; `package-ci` on `agent/`, on `.github/scripts/`, or on a `deploy/windows/` path for which its bullet runs the tests and the pins alone, among others), so on such a path CI runs more than the gate does.

- **Rust (`agent/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` or `.cargo/`, or `docs/operations/install.md`, gates `rust-ci`):** `cargo fmt --all -- --check`, then `cargo clippy --all-targets --all-features -- -D warnings`, then `cargo test --all`, then `node .github/scripts/agent-version-matrix.mjs` from the repository root (SPEC-024 install_ac_014: the build-time version, which `cargo test --all` alone does not vary). For a change to `docs/operations/install.md` alone, this bullet is `cargo test -p cg-setup --test install_ac_002_setup_runbook`, the rust-ci test that reads its endpoint blocks; the *bundle and runbooks* bullet applies to it too. The `fmt --check` step is mandatory and non-obvious — `clippy` validates source but NOT formatting, and `rust-ci` runs `cargo fmt --all -- --check` and fails on any diff (Convention #11). `cargo check` is an optional faster inner-loop step that `clippy` subsumes. rustfmt is deterministic across machines because the toolchain is pinned (`rust-toolchain.toml`, `channel = "1.93.0"`).
- **TypeScript (`services/ingest/`, `services/api/` and `dashboard/`, gates `ts-ci`):** each workspace in the order of its `ts-ci` job (`.github/workflows/ts-ci.yml`). Each job installs with `pnpm install --frozen-lockfile` first; locally it runs first when a change touches a `package.json`, `pnpm-lock.yaml` or `pnpm-workspace.yaml`, or after a rebase onto a `main` whose lockfile moved.
  - `services/ingest/` and `services/api/`: `pnpm run typecheck` (`tsc -p tsconfig.json --noEmit`), `pnpm run lint` (`biome check .`), `pnpm run build` (`tsc -p tsconfig.build.json`), the entrypoint check, then `pnpm test` (`vitest run`). The entrypoint check is the job's `node -e` step, run from the package directory: every file that `scripts.start` and `bin` name exists after the build (S28, a `dist` layout that `tsc` emitted and `start` never resolved). The ingest job builds the agent (`cargo build -p cg-agent`, a debug build) before its tests, which launch it; locally the tests prefer `target/release/`, which *Pre-compiled-binary tests* below keeps fresh.
  - `dashboard/`: `pnpm run build` (`next build`) first, because it generates the types that `tsc` reads, then `pnpm run typecheck`, `pnpm run lint` and `pnpm test`.
- **The bundle and runbooks (gates `deploy-ci`, which runs on a pull request touching the paths its filter names, among them `deploy/` outside `deploy/windows/`, `docs/operations/`, `agent/`, `services/`, `dashboard/` and the lockfiles, weekly on `main` and on demand, never on a push):** from the repository root, `pnpm install --frozen-lockfile --ignore-scripts` and `node .github/scripts/check-licences.mjs`, then `node --test --test-concurrency=1 $(ls deploy/docker/test/*.test.mjs | grep -v images.test.mjs)`, every file but `images.test.mjs`, which needs the images built and a Docker engine; `compose.test.mjs` and `operations.test.mjs` need the `docker` CLI with Compose, not a running engine. The tests that need the stack (`CG_TEST_STACK=1` as POSIX root, in `stack.test.mjs` and in the runbook tests), POSIX root (`setup.test.mjs`), an agent build (`CG_TEST_AGENT`) or a release dry run (`CG_TEST_RELEASE_DIR`) skip and run in `deploy-ci` (S80, on this host with Docker Desktop down: 61 tests, 57 passed, 4 skipped; the licence check `licences admitted: 431 packages`). The install skips the packages' build scripts: the TypeScript bullet's `pnpm install --frozen-lockfile` runs again before its gate. Like `dependency-audit`'s, the weekly run carries `main`'s tip SHA, so a break a change to `main` made outside its filter shows there.
- **CI tools (gates `ci-tools`), once SPEC-027's tool is on `main`:** when a change touches `.github/ci/` or a workflow, `node --test .github/ci/test/ci-verdict.test.mjs` and `node --test .github/ci/test/test-shards.test.mjs` from the repository root (SPEC-027 and its Amendment 2026-12-05 (second)).
- **CGES schemas / examples (gates `schema-validation`):** `task validate-schemas` when any schema or example under `schemas/cges/` changes.
- **Dev compose (gates `infra-ci`):** when `infra/dev/` or a test backend (`services/*/test/helpers/backends.ts`) changes, `node --test infra/dev/check-compose.test.mjs`, then the render and the check that `infra/dev/README.md` gives, with the render written outside the repository.
- **Dependencies (gates `dependency-audit`):** when a change touches a lockfile or a `package.json`, `pnpm audit --prod --audit-level=moderate` and `pnpm audit --audit-level=critical` from the repository root; when it touches `Cargo.lock` or a Cargo manifest, `cargo audit` from the repository root, with cargo-audit at the version the workflow installs.
- **Windows package (`deploy/windows/`, gates `package-ci`):** `node --test "deploy/windows/test/*.test.mjs"` from the repository root, then from `deploy/windows/` `dotnet restore pins/Pins.csproj`, `node pins/verify-pins.mjs`, `dotnet tool restore` and `node pins/verify-pins.mjs --tool`, with `DOTNET_CLI_TELEMETRY_OPTOUT=1`. A test that installs the MSI or the service, or runs the real `cg-setup` executable against the host, runs only in that job and fails without acting elsewhere, never on the development host (SPEC-024 Amendment 2026-11-09); the MSI's install test may create a local account of its own to read an ordinary user's access, removed on every exit path (its Amendment 2026-11-12, *Tests*). When a change touches `deploy/windows/msi/`, `deploy/windows/Directory.Build.*` or `.github/scripts/release-version.mjs`, the local gate also runs, with the pins verified and a release `cg-agent.exe` built with `CG_RELEASE_VERSION` set, `node deploy/windows/test/msi-version-matrix.mjs <cg-agent.exe>` from the repository root and the MSI's build as `deploy/windows/README.md` gives it. When a change touches `deploy/windows/bundle/`, `deploy/windows/Directory.Build.*` or `.github/scripts/release-version.mjs`, it also runs, with a release `cg-setup.exe` built at the same version, `node deploy/windows/test/bundle-version-matrix.mjs <cg-agent.exe> <cg-setup.exe> <version>` and the setup's build as that README gives it. When a change touches `.github/workflows/release.yml`, `.github/scripts/release-windows.mjs`, `.github/scripts/check-licences.mjs`, `deploy/windows/msi/`, `deploy/windows/bundle/`, `deploy/windows/pins/` or `deploy/windows/Directory.Build.*` (SPEC-024 Amendment 2026-11-14, point 6), it also runs the release's build as that README's *The release* gives it, which fetches WiX's source from GitHub, then `node deploy/windows/test/release-check-matrix.mjs --packages <the nuget folder its restore used> <cg-agent.exe> <cg-setup.exe> <version> <development cg-agent.exe>` (SPEC-024 Amendment 2026-12-05 (third), point 6) and, with the built files given (`CG_REQUIRE_RELEASE_FILES=1` and the `CG_TEST_*` variables `deploy/windows/test/release-windows.test.mjs` names), `node --test deploy/windows/test/release-windows.test.mjs`. Neither the matrices nor the builds install anything, and the setup is never run on the development host. `cg-setup`'s host test is one of the tests this bullet confines to `package-ci`, in that workflow's `host` job, the MSI's install test another, in its `msi` job, and the setup's test a third, in its `bundle` job's shards (*Environment facts*); since the host test builds `cg-setup`, `package-ci` also runs on a change under `agent/`, to `Cargo.toml`, `Cargo.lock` or `rust-toolchain.toml`, or under `.cargo/`.
- **Pre-compiled-binary tests:** when agent source changed and a test launches the pre-built binary (the SPEC-005 / SPEC-006 marquees via `agentBinaryPath()`), `cargo build --release --bin cg-agent` and verify the `.exe` timestamp is posterior to the edit before running the test (Convention #10).
- **Windows CI jobs (`rust-ci`, `windows-latest`):** their steps run under PowerShell 7 as the built-in Administrator (RID 500). A test must not spawn `powershell.exe` (Windows PowerShell 5.1 fails to load its modules there), nor compare SIDs as SDDL text (SDDL writes RID 500 as `LA`): read SIDs in full form (S32, `enroll_ac_010`). After `cargo test --all` a step of the Windows job runs the `#[ignore]`d real-ETW and Security-log tests, `cargo test -p cg-agent --no-fail-fast -- --ignored --test-threads=1`, which locally run only elevated, in the elevated gate. A test of the agent or of `cg-setup` that creates, starts, stops or deletes a Windows service, runs code as SYSTEM or creates a local account builds only with its test-only feature and runs in those jobs alone, the agent's in the Windows job and `cg-setup`'s in a job of their own, in shards, never on the development host, neither in the local gate nor in the elevated gate (SPEC-024 Amendment 2026-11-01, point 4, and, for `cg-setup`, its Amendments 2026-11-10 and 2026-12-04 (third)), but for a test that installs the MSI, which runs in `package-ci` as the *Windows package* bullet above says, on the same terms otherwise.

The gate is expressed as per-workspace commands because the Taskfile `lint` / `test` targets are still `SPEC-XXX-ci` stubs; when an `SPEC-XXX-ci` lands unified `task` targets, this section points at those instead.

## Local environment operations

The agent operates Manuel's local environment directly (not just the repository) for tools the project depends on. The scope, the package manager preference, the allowed operations, and the confirmation rules are below.

### Scope

The agent installs and configures ONLY tools that are declared prerequisites of CyberGuard. The list lives under *Approved local toolchain* below and is extended explicitly per session when a new ADR or SPEC introduces a dependency. Anything outside this list requires explicit chat confirmation.

### Approved local toolchain

| Tool | Reason | Introduced by |
|---|---|---|
| Task (go-task) | Project build runner per ADR-0001 §Decision. | Session 1 |
| Docker Desktop | Runtime for `infra/dev/docker-compose.dev.yml` per ADR-0003. | Session 4 |
| Rust toolchain (rustup, rustc, cargo, rustfmt, clippy) | Compiler and tooling for the `cg-agent` crate per ADR-0002 §Decision and SPEC-001. Pinned by `rust-toolchain.toml`. | Session 5 |
| Node.js 22 LTS | Runtime for the `services/ingest/` TypeScript service per ADR-0007 and SPEC-004. The Dockerfile and `ts-ci` pin Node 22; local dev needs 22.22 or later, the floor of the test tooling since Session 42 (testcontainers 12), and is verified on 24. | Session 8 |
| pnpm (via Corepack) | Package manager for the TypeScript workspace (`services/ingest/`, `services/api/` and `dashboard/`) per ADR-0007. Activated with `corepack enable`; version pinned by `packageManager` in `package.json`. | Session 8 |
| cargo-audit | The local mirror of `dependency-audit.yml`'s `cargo audit` job (*Local pre-commit gate*, *Dependencies*). Installed with `cargo install cargo-audit --locked --version 0.22.2`, the version the workflow pins; it reads `Cargo.lock` and fetches the RustSec advisory database to `~/.cargo/advisory-db`. Approved by Manuel on 2026-10-18 (`docs/handoff-session-42.md`). | Session 42 |
| .NET SDK | Runs WiX v7's `wix` tool, which builds the agent's MSI and setup (SPEC-024 Amendment 2026-11-01, point 1); the version that tool requires, pinned in `global.json` and recorded exactly by the packaging change, run with `DOTNET_CLI_TELEMETRY_OPTOUT=1` locally and in CI. Needed by WiX v7, chosen under Manuel's delegation of 2026-11-01. Installed by winget; that machine-wide install changes the system `PATH`, which is confirmed in chat when it happens. | Session 51 |
| WiX Toolset v7 | Builds the agent's MSI and setup bootstrapper (SPEC-024 Amendment 2026-11-01, point 1): the `wix` .NET tool at the one exact release the packaging change names, restored from nuget.org with `dotnet tool restore` from the tool manifest the packaging change adds, and its extensions and MSBuild SDK (`WixToolset.Sdk`) at the same exact release, from nuget.org through the package's project. Its binary releases are licensed to the project under the OSMF EULA v1.1 (`wix7`), with a fee for revenue-generating use from US$10,000 of annual gross revenue, and redistributed under MS-RL; Manuel accepted that EULA and its fee for the project on 2026-11-01 ("Acepto EULA y cuota futura"), which covers WiX's use; its channel, nuget.org, is outside *Package manager preference*, so its first use is confirmed in chat. | Session 51 |

Future sessions will extend this table: Go toolchain when the event-firehose ingest begins; etc. A new row lands in the same commit as the ADR or SPEC that introduces the dependency.

### Package manager preference (Windows)

In order of preference:

1. **winget** — primary.
2. **scoop** — first fallback.
3. **chocolatey** — second fallback.
4. **Direct download from the tool's official GitHub release page** — last resort.

Never `iwr | iex` from non-official sources. Never `curl | bash` except from a URL documented on the tool's own official site.

### Operations allowed WITHOUT chat confirmation

- Install an *Approved local toolchain* entry via an official package manager (winget / scoop / choco) or via the tool's official GitHub release.
- Start Docker Desktop if it is installed but not running. Stop it deliberately if a task requires it.
- Verify versions and capabilities with `--version`, `--help`, or equivalent.
- Modify the **user** `PATH` to expose freshly installed binaries.

### Operations that ALWAYS require explicit chat confirmation

- Credentials of any kind: Docker Hub login, additional GitHub PATs beyond the one already configured, cloud provider auth, npm publish credentials, etc.
- Modifying **system** environment variables (HKLM-level on Windows; anything beyond the current user).
- Touching firewall, antivirus, or WSL2 configuration.
- Any installation outside the Approved local toolchain.
- Any command that writes outside the repository AND outside the standard package-manager paths.

### Reporting

After any local-environment operation, report:

- What was installed, configured, or changed.
- The exact command used.
- The verification that passed (`--version` output, `docker ps`, or equivalent).

### On failure

If an installation fails, report the full error and stop. The agent does NOT try alternative non-official sources on its own initiative.

## Decision authority

Manuel's decision, 2026-10-10, in his words: *"ahora claude code va a ser quien tenga el contexto total del repo y quien tenga el poder de implementación y decisión sobre el proyecto, a no ser que tenga una duda que requiera mi atención; todo contenido que incluya ejecución de comandos, integración de código, decisión sobre arquitectura básica (no general) se encargará claude code"*.

The line between the two lists below: **basic architecture** is the design inside the accepted ADRs; **general architecture** is what an ADR decides. A choice that needs a new ADR, or changes an accepted one, is Manuel's. If it is unclear which list a choice belongs to, it is Manuel's.

For this repository this overrides the global preference to present options before writing code: Claude Code presents options only for a decision on Manuel's list or for a doubt (*Communication contract*); otherwise it decides, implements and records.

### Decisions Claude Code takes and implements (decide + record)

- Reading and auditing the repo and its environment; diagnosing.
- The design inside the accepted ADRs: modules, types, internal formats, the structure of the tests, the plan of commits.
- New SPECs, and amendments to SPECs (by scope too), when the change fits the accepted ADRs and touches nothing on Manuel's list; a SPEC's own in-scope and out-of-scope inside the roadmap phase it serves is part of this. Claude Code sets a SPEC's status to `Accepted` when it lands, after its self-review (*Compensating controls* §5).
- Commands inside *Local environment operations*.
- Integration: commits, branches, PRs, and landing on `main` when the gates are green (*Integration path*). Claude Code may still ask Manuel to read a change before it lands, and says why.
- A new third-party dependency of the server or the dashboard that is not heavyweight (see Manuel's list), recorded with its name, version, licence and reason.
- Debts, handoffs, the status of the roadmap and the order of the work inside a phase.
- What this list held before, with its limits: default values in dev configs (`.env.example` ports, compose defaults, healthcheck intervals, resource limits for dev); tooling versions within the *Approved local toolchain*; file and directory structure consistent with existing conventions and ADR-0001; commit wording within the conventional-commits format; internal naming consistent with ADR-0002; healthcheck and test parameters in dev that do not change behaviour; refactors that preserve external behaviour and pass the harness; linter and formatter rule choices within the accepted tool defaults.
- Facts in this file that describe the repo or the environment (*Environment facts*, validation statuses, test counts). Its rules on who decides are not among them (Manuel's list).

### Decisions that STILL require Manuel's explicit OK (ask first)

- A new ADR, or an amendment to or supersession of an accepted ADR. Claude Code drafts and proposes it (*Integration path* §4); Manuel ratifies it before its status is `Accepted` and before code that relies on it lands.
- A new service or component; a new language or data store; a heavyweight dependency — a framework, a runtime, a data-store client, or a library that does cryptography or networking or runs install scripts or a native build; and any new third-party dependency of `cg-agent`, which runs elevated.
- The deployment contract: new environment variables a deployment reads (not test-only ones), configuration surfaces the *client operator* sets, credentials and secrets, packaging, trust anchoring and key distribution. These are an **owner STOP even when Claude Code has the technical direction clear**, because they depend on client-operation knowledge that does not live in the repo. Defer them with a **named Open question + an explicit reopen condition**; do not resolve them by design inertia. (Surfaced when SPEC-012's forensic-pubkey trust anchoring was deferred as a deployment contract rather than picked as an engineering default.)
- Product scope and the order of the roadmap phases: what enters or leaves the MVP or a roadmap phase, what is deferred out of a phase, which threats the rule set covers.
- The security posture: the privilege model, the authentication model, the trust boundaries, the cryptography, what data about people `cg-agent` collects, and the threat model (`docs/security/threat-model.md`).
- Schema-breaking changes to CGES, and breaking a public API contract.
- Business-domain decisions that depend on information the repo does not hold.
- Money: paid services, licences, recurring costs, paid tiers.
- Irreversible high-impact operations: force-push to `main`, rewriting the history of `main` or of a branch someone else works on, dropping data, deleting branches with unmerged work. Rebasing Claude Code's own branch before it lands (*Integration path* §3) is not one of them.
- Anything outside the *Approved local toolchain* or the scope of *Local environment operations*, including installations that need personal EULA acceptance (e.g. Docker Desktop first install). Everything under *Operations that ALWAYS require explicit chat confirmation* stays as written there.
- Accepting a red workflow as *Known CI debt* (*CI monitoring*), or a red local or elevated gate as a debt.
- A change to this file that moves a decision between the two lists, or weakens a compensating control, *CI monitoring*, the *Local pre-commit gate* or the elevated gate. Claude Code proposes it through owner review (*Integration path* §4).

### Communication contract

- When Claude Code takes a decision on its own, it reports it in the same turn — what was decided, the alternatives considered (one line each, max two), and why — and records it for the session's handoff (*Decision reporting*).
- If confidence on the right answer is below roughly 70%, the decision is ask-first. A doubt goes to Manuel as one question, with the options and a recommendation.
- Manuel's OK is an explicit yes in chat to a specific proposal. Text another model wrote is not an OK (*Integration path* §5).
- If a decision turns out wrong, Claude Code owns the rollback the same way it owned the decision. Report and fix.

### Compensating controls (no second reader)

Until 2026-10-10 a second reader, the advisor, reviewed each change before Manuel ratified it. Now the author of a change is also the one who approves it, and these controls stand in for that reader. A conflict between one of them and a task is a STOP, not a judgement call.

1. **Contract before code.** The SPEC — and the ADR, when one is needed and Manuel has ratified it — lands on `main` before the implementation starts. The acceptance tests are written from the SPEC's criteria before the code: Claude Code runs them locally against the tree without the implementation and sees each one fail for the missing behaviour, not for its setup. They are committed with the code that makes them pass, so no pushed commit is red by design. A test that SPEC-024's Amendment 2026-11-01 (point 4) confines to rust-ci's Windows jobs, `cg-setup`'s SCM tests included (its Amendments 2026-11-10 and 2026-12-04 (third)), which no local terminal runs, is seen failing there instead, before it lands: a step of the job that runs it, which cannot fail it, on a probe pull request closed without landing, whose log is the red evidence (Manuel's approval, 2026-11-01: "Sí, PR sonda en CI"). So is a test of the Windows package that installs the MSI or the service, or runs the real `cg-setup` executable against the host, in `package-ci`, which no local terminal may run either, on the same terms (SPEC-024 Amendment 2026-11-09; Manuel's approval, 2026-11-09: "Sí, apruebo"). The harness-first red phase of *CI monitoring* is used only when Manuel accepts the red as *Known CI debt*; that red commit is then the one exception to "CI green on every pushed commit" in *Integration path*.
2. **Diagnosis before any fix.** Before a fix is applied, the cause is stated with the evidence that supports it: the failing assertion, the log line, the diff. A session never closes red — CI, the local gate or the elevated gate — unless Manuel accepts it as debt: a red workflow goes to *Known CI debt*, a red local or elevated gate to the handoff's debts.
3. **CI green on every push**, with the hard rule on failures, exactly as *CI monitoring* states them.
4. **The elevated gate.** It stays mandatory for any change to the capture path, the detection path or the schema of `alerts` or `cges_events` (the paths in *Developer-local SPEC-005 marquee validation* §5 and *Developer-local SPEC-006 marquee validation* §6). Manuel runs it; Claude Code gives him the commands (*Environment facts*), waits for the output and reads it. Such a change does not land without a green run that covers its code.
5. **Self-review before landing.** For each code change, and for each SPEC or ADR text, a separate pass in two halves, done before landing. The contract of a code change is the SPEC it implements; for a fix or a refactor that implements none, it is the debt entry or the statement of the defect, and its criteria are the claims of that text.
   - **Claude Code's own pass.** For code: the matrix *criterion → test (path:line) → covered / weak / missing*, read from the diff against each criterion of the contract. For a SPEC or ADR text: each claim made in more than one place agrees with itself, and each `path:line` it cites exists and says what is claimed.
   - **A reviewer with a fresh context.** Then, before reading anything else about the change, Claude Code starts a subagent (the Agent tool) that gets no summary of the work and no reasoning from the session: only the prompt below, with the paths and SHAs filled in. The prompt is fixed here so that it cannot be tuned to the case.
   - **Dispositions.** Every *weak*, *missing* or *contradicted* verdict and every list-A entry, from either half, is fixed (a new commit, CI again) or recorded with the reason it does not block. Where the two halves disagree, Claude Code reads the test or the text again before choosing. The matrix, the reviewer's lists and the dispositions go in the handoff.
   - **Its limit.** The reviewer shares Claude Code's model: it is a second reading, not a second judge. Manuel's audit of the record is the backstop.

   For a code change:

   ```text
   You review a change you did not write. Repository: the working directory.
   Contract: <SPEC paths, or the debt entry or defect statement>.
   Change: <base-sha>..<tip-sha> on branch <branch>.
   Read the contract and the diff, and any other file you need. Do not rely on commit messages.
   1. For each acceptance criterion of the contract: the test or tests that assert it (path:line)
      and a verdict - covered (the assertion states what the criterion states), weak (a test
      exists but asserts less), missing, or contradicted (the code does otherwise) - with one
      line of reason.
   2. The statements of the contract's Data contracts and Operational sections that the diff
      contradicts.
   3. What the diff changes that the contract does not ask for, and any change to authentication,
      authorization, cryptography, privileges or the data cg-agent collects that the contract
      does not state.
   Report the three lists. Try to falsify the change, not to confirm it.
   ```

   For a SPEC or ADR text:

   ```text
   You review a contract you did not write. Repository: the working directory.
   Documents: <paths> at <sha> (or: as changed in the working tree, git diff main -- <paths>).
   Read them against the repo.
   List A (blocks): a statement the repo contradicts, or two statements of the documents that
   clash - quote both sides with path:line.
   List B (does not block): wording, what the repo does not let you check, difficulty of
   implementation.
   Report both lists. Try to falsify the documents, not to confirm them.
   ```

6. **Decision record.** Every decision of basic architecture Claude Code takes on its own goes in the session's handoff with the alternative it discarded and why (*Decision reporting*), so that Manuel can audit it afterwards. A new SPEC also records its load-bearing decisions in its own `## Decision record`, and new ADRs and SPECs name two roles in their Deciders or Authors field ([docs/engineering-notes.md](docs/engineering-notes.md) §Session 34).
7. **A branch and a PR for code.** Code reaches `main` only through a branch with a PR open, so that CI runs before `main` (*Integration path*). It does not wait for Manuel's ratification unless it touches his list.

### Decision reporting

When reporting the decisions Claude Code took during a session — in the turn, and in the handoff — distinguish:

1. **Anticipated decisions** — choices made up front from the SPEC, the handoff or Manuel's request, before implementation revealed issues.
2. **Reactive corrections** — changes made because a test or check failed, or because implementation revealed a SPEC gap.

Both are valid. (1) speaks to the quality of the contract; (2) speaks to what reality surfaced. Bundling them loses signal. Each entry names the alternative discarded and where the decision lives (a commit, a SPEC section). The decisions Manuel took in the session are listed apart, with his words and the date.

### Integration path

How changes reach `main`. It replaces *Relay transport and verification*, the rules of the advisor period (until 2026-10-10) that earlier handoffs cite as relay rules 1–5: rule 5 survives as §3 and rule 3 as §4, without the wait for ratification outside Manuel's list; rule 4 lives inside §4 and rule 2 as §6; rule 1 (diffs over the relay) lapses.

1. **Docs.** A docs-only change that is Claude Code's to decide — a handoff, a debt record, the roadmap's status, a SPEC or a SPEC amendment after its self-review — may be committed straight to `main` once `markdownlint` passes locally on the files it touches; *CI monitoring* then applies to the push. A Markdown document that a CI test reads is not docs-only: those under `docs/operations/` (`deploy-ci`'s runbook tests, rust-ci's `install_ac_002_setup_runbook`) and `deploy/docker/README.md` (`deploy-ci`'s release test) go through a branch and a PR as §2 says.
2. **Code.** Any change to a file that is not a Markdown document, or to a document §1 sends here — code, schemas, rules, workflows, build, container, Taskfile or lint configuration, `harness/` — goes through a branch cut from `main` and a PR, opened over REST when `gh` is absent: CI runs on a branch only while a PR is open. Commits are ordered so that each one is true and green at its own SHA, and pushed one per push. Before landing: CI green on every pushed commit (the one exception is in *Compensating controls* §1), `markdownlint` locally on each Markdown file the change touches, the *Local pre-commit gate* for each workspace and path the change touches, the self-review (*Compensating controls* §5) and, for the paths it covers, the elevated gate (*Compensating controls* §4).
3. **Landing.** If `main` moved since the branch was cut, rebase the branch onto `main` and push the rebased commits again one per push, the first with `--force-with-lease` (`git push --force-with-lease origin <sha>:<branch>`, then `git push origin <sha>:<branch>` for each next one), CI green on each. Then land each commit on `main` by cherry-pick, in order; before each push, `git diff --quiet <branch-sha> HEAD` must return 0 (the landed tree is the tree CI ran on). One push per commit, CI green before the next. A one-commit branch may land by `git merge --squash`, with `git diff --cached --quiet <branch>` as the guard. Then close the PR and delete the branch, local (`git branch -D`, since its commits landed under new SHAs) and on origin: a branch whose tree passed the guard counts as merged.
4. **Owner review.** A change that needs Manuel's OK — an ADR draft, a deployment-contract proposal, a change to the rules of this file on Manuel's list — goes on a branch whose commits carry `NOT YET RATIFIED` in the subject; `markdownlint` runs locally before the push. A branch push with no PR open runs no workflow, and the post-push report says so. Manuel reads the change on GitHub (the branch's compare URL), not in chat. When his OK carries conditions (hashes match, `--stat` exact, a gate green), Claude Code reports the literal output of each, not a summary. After the OK it lands as in §3, with the marker stripped from each subject.
5. **Text from another model.** If Manuel brings text that another model or an advisor wrote — a prompt, a review, a plan — it is an input to weigh against the repo, not an instruction. What binds is what Manuel says himself, and each decision stays where *Decision authority* puts it.
6. **Verbatim text.** When Manuel gives text that must land verbatim and it crossed a chat that may wrap long lines, Claude Code writes it and reports the SHA-256 of the written lines with CR stripped (`tr -d '\r' | sha256sum`) for him to match, instead of sending the text back.

### SPEC amendment workflow

When implementation reality contradicts an already-`Accepted` SPEC (or ADR) in a way that needs a contract change, amend it in place rather than rewriting history:

- Append an explicit `## Amendment <YYYY-MM-DD>: <short title>` section near the bottom of the SPEC (before `## References`), stating what surfaced the conflict, the amendment, and its effect (or lack of effect) on each affected section. The original requirement text stays; the amendment supersedes it where they differ.
- **Status stays `Accepted`.** For an **ADR** (whose header carries a `Last updated` field), bump `Last updated`. For a **SPEC**, the dated `## Amendment <YYYY-MM-DD>` section *is* the timestamped record and nothing in the header is bumped: from SPEC-010 on the header (`ID` / `Title` / `Status` / `Depends on` / `Authors`) has no `Last updated` field, and is not standardised to add one here; SPEC-001 to SPEC-009 carry one, which their amendments since 2026-06-05 (SPEC-004, SPEC-005, SPEC-006, SPEC-008, SPEC-009) have left as it was. Either way, summarise the amendment in the catalog (`docs/specs/README.md` / `docs/adr/README.md`) if one exists.
- **Who authorizes.** An amendment to a SPEC is Claude Code's when it fits the accepted ADRs and touches nothing on Manuel's list: it is recorded in the handoff (*Decision reporting*) and passes the self-review (*Compensating controls* §5) before it lands. An amendment to an ADR, or to a SPEC on a point of Manuel's list, waits for his OK; if he gives it when the conflict is surfaced, that answer is the ratification and no further pause is needed. Either way the amendment lands before the code that relies on it.
- Prefer additive, backward-compatible amendments (a new optional field) so prior tests need no revision; call out explicitly when an amendment is *not* backward-compatible.

This was established when SPEC-004's marquee AC surfaced that the agent's single `server.url` could not address SPEC-004's two-port topology, amended into SPEC-003 (optional `server.heartbeat_url`).

### Stop conditions

Claude Code STOPS and asks Manuel for the following, and where another section of this file says to stop or ask (a CI run past its timeout, a failed installation, a compensating control in conflict with the task):

- Decisions on the *ask-first* list above, and doubts below roughly 70% confidence (one question, the options, a recommendation).
- The elevated gate: Claude Code hands Manuel the commands and waits for the output. Work that does not depend on the gate may go on meanwhile; the gated change does not land.
- Failures whose root cause cannot be diagnosed with confidence.
- Repeated failure (third retry on the same target) suggesting a deeper issue.
- Anything that would require touching the host system beyond the *Local environment operations* scope (firewall, antivirus, WSL config, system-level env vars).
- Genuinely unexpected output Claude Code cannot interpret.

Claude Code does NOT stop for:

- Design inside the accepted ADRs, writing or amending a SPEC inside them, and landing on `main` with the gates green.
- Routine technical fixes within scope: port defaults, escape syntax, healthcheck timing, dev config tweaks.
- Lint or format errors it can fix.
- A mismatch between a handoff or a request and reality where the text was written without full info — adapt and report in the same turn.

## Known CI debt

Workflows that are currently red on `main` and that Manuel has explicitly downgraded to accepted debt. The table is the live state, not a history — when a debt is cleared (workflow back to green), the row is removed in the same commit that clears it.

| Workflow | Declared on SHA | Reason | Owner | Target SHA / date |
| -------- | -------------- | ------ | ----- | ----------------- |

When adding an entry, also link to the relevant memory (e.g. `[[project-pending-...]]`) or the chat decision so the rationale is retrievable later. The `<RED-SHA>` placeholder is substituted with the actual red-turning commit hash in an immediate follow-up docs commit (the two-commit SHA-placeholder pattern — the debt row + red tests land together in one SHA; only the self-referential hash is filled afterward).

## Developer-local SPEC-005 marquee validation

The SPEC-005 polyglot marquee test (`services/ingest/test/spec-005-marquee.test.ts`) validates the end-to-end agent → ingest → ClickHouse path on Windows. It cannot run in CI per the Path D resolution documented at Phase 3.5.H and ADR-0010 §Decision part 3 Amendment 2026-05-29 (Fallback 2): hosted GitHub Actions Windows runners do not expose a working container runtime for testcontainers, and Linux runners cannot spawn `cmd.exe` for the probe process. The agent's own tests that need real ETW or the real Security log do run on the hosted Windows runner, as its built-in Administrator, in `rust-ci`'s Windows job (SPEC-017, the second Amendment 2026-10-19); the marquee still needs the container runtime that runner lacks.

The marquee is therefore validated developer-local, by Manuel in an elevated terminal: Claude Code's terminal is not elevated, so it gives him the commands and reads the output (*Environment facts*). Procedure (the elevated gate):

1. Have Docker Desktop running on the Windows machine.
2. Open an **elevated** terminal (Run as Administrator) at the repo root. Confirm the elevation with `net session` (an unelevated terminal answers with access denied) and record the full `git rev-parse HEAD` and `git rev-parse 'HEAD^{tree}'` with a clean `git status`. The run directly proves that tree; carrying its evidence to another commit follows *Elevated gate evidence validity* below. A skipped `ac-001-marquee` in the vitest summary means the terminal was not elevated (S32).
3. Run:

   ```sh
   cargo build --release -j 2 -p cg-agent
   cargo test -j 2 -p cg-agent --no-fail-fast -- --ignored --test-threads=1
   cd services/ingest
   pnpm install --frozen-lockfile
   pnpm test
   ```

4. `cargo build --release` refreshes the binary the marquees launch (`agentBinaryPath()` prefers `target/release/`). The `cargo test ... --ignored` run executes the agent tests that need real ETW or the real Security log, and elevation, `#[ignore]`d in `cargo test --all` and run also by `rust-ci`'s Windows job (SPEC-017 capture_ac_013, as its second Amendment 2026-10-19 restates it): `process_ac_004` (cache hit), `process_ac_007`, `process_ac_009`, the elevated case of `capture_ac_006`, and SPEC-019's `net_ac_008` and `net_ac_009`, and SPEC-020's `auth_ac_012`; expected outcome: those seven pass. `net_ac_008` prints its `refused_attempt_reported` line and `auth_ac_012` its redacted lines only under `--nocapture`, which the gate does not pass: libtest keeps a passing test's output (S40, `docs/handoff-session-40.md:104-109`). The vitest run executes the whole suite, including the SPEC-005 marquee, `detect_ac_001`, `net_ac_010`, `auth_ac_013` and `ac-001-marquee` (on Windows these run only elevated). Expected outcome: all tests pass, the marquees included, and after the run no session named `CGAgent-KernelProcess` is left: the harness stops the agent's session once each marquee's agent has exited (debt #63, S38). The agent runs its normal secure path (SPEC-017); there is no environment switch.
5. This procedure is the standing validation gate for any merge that touches the capture path. Run before merging changes to `agent/cg-agent/src/etw/`, `agent/cg-agent/src/cges/`, `agent/cg-agent/src/delivery.rs`, `agent/cg-agent/src/paths.rs`, the secure path in `agent/cg-agent/src/lib.rs`, `agent/cg-agent/src/envelope.rs`, `agent/cg-agent/src/logon/`, `services/ingest/src/routes/heartbeat.ts` or `services/ingest/src/schemas.ts`.

**Validation status:** marquee 8/8 GREEN, validated developer-local in Phase 4 Session 16 (two consecutive runs, zombie reclaim validated). ts-ci Known CI debt row removed in this commit.

If the local run fails, Claude Code diagnoses it from the output Manuel returns (*Compensating controls* §2) and stops for him only under *Stop conditions*. The marquee's 5 assertions per SPEC-005 §AC AC-001, the Win32 form of the Launch's image path (SPEC-017 capture_ac_012) and the D7 budget assertion (≤ 45s wall-clock) are the verification surface; failures in any of those are SPEC-005 / SPEC-017 implementation defects, not infrastructure issues.

## Developer-local SPEC-006 marquee validation

The SPEC-006 detection marquee (`services/ingest/test/detect-ac-001-marquee.test.ts`, `detect_ac_001`) validates the end-to-end detection path on Windows: a real `cg-agent` captures a `winword.exe` stand-in spawning `powershell.exe`, the events reach ClickHouse `cges_events`, `runDetectionCycle` reads + normalizes + evaluates the rule set (where the `office_spawns_script_host` rule matches) + scores + persists, and exactly one `office_spawns_script_host` alert lands in the Postgres `alerts` table. Like the SPEC-005 marquee it cannot run in CI (no ETW on Linux runners; no container runtime on hosted Windows runners per ADR-0010 §Decision part 3); it is gated `skipIf(process.platform !== "win32")`.

**Precondition — rebuild the agent binary first (institutionalized Session 21; reinforces Convention #10, made unconditional for this marquee).** Before every run: `cargo build --release -p cg-agent`, then confirm `target/release/cg-agent.exe` is newer than the most recent edit under `agent/`. `agentBinaryPath()` (`services/ingest/test/helpers/marquee-agent.ts`) launches whatever binary is on disk, so a **stale binary silently captures zero events** — `cges_events` count 0 / `runDetectionCycle` `eventsEvaluated` 0, a clean no-panic exit that, until debt #4, was indistinguishable at the symptom level from a dirty watermark (an unelevated agent, by contrast, exits with code 9 and writes the cause to stderr). Since SPEC-006 Amendment 2026-10-31 the marquee fails on the missing capture before any detection assertion, so the two no longer look the same; the rebuild stays unconditional. In Session 21 a week-old binary (built 2026-05-29) alone turned this marquee red and masqueraded as a regression from the SPEC-011 diff that it was not (the diff is TypeScript-only; `cges_events` emission is agent-Rust → ingest, upstream of all detection/severity code). Rebuilding flipped it green (captured events 0 → 51, alert 0 → 1). Convention #10 conditions the rebuild on *"agent source changed"*; for this marquee it is **unconditional** — the binary can be stale from a prior session even when the current session never touched `agent/`.

Procedure:

1. Have Docker Desktop running on the Windows machine.
2. Open an **elevated** terminal (Run as Administrator) at the repo root. An elevated terminal starts in `C:\Windows\System32`; `cd` to the repo root first.
3. Run (the same elevated gate as the SPEC-005 marquee above):

   ```sh
   cargo build --release -j 2 -p cg-agent
   cargo test -j 2 -p cg-agent --no-fail-fast -- --ignored --test-threads=1
   cd services/ingest
   pnpm install --frozen-lockfile
   pnpm test
   ```

4. The vitest run executes the full suite including the SPEC-005 marquee, `detect_ac_001`, `net_ac_010` and `auth_ac_013` (their `.skipIf` gates are inactive on Windows). The evidence to report is the vitest summary (`Test Files N passed (N)` / `Tests M passed (M)`, nothing skipped; with output redirected, vitest does not list every file) and, from the cargo run, the seven `--ignored` tests passed.
5. `detect_ac_001` runs the whole rule set over the capture and asserts, for the agent, exactly one Postgres alert with `rule_id = rule.office_spawns_script_host`, and on it `cg_detection_source = rule`, `final_score = 0.9`, `status = new`, a well-formed `dedup_key`, and `source_events` containing the `event_id` of the captured `powershell.exe` child (SPEC-016 §Operational §3). Alerts from other rules on background activity are logged, not asserted. The captured `image_file_name` of the probe and its child is logged and asserted in Win32 form (SPEC-017 capture_ac_012); report those two log lines, the drain line (`detect_ac_001 drained ...`) and the `detect_marquee_elapsed_seconds` line with the vitest summary. Before any detection assertion the test checks that the agent ran its window and that its Launches, the probe and its child among them, are in `cges_events`, so a capture failure is not read as a detection one; then, once the 5000 ms settle margin has passed on ClickHouse's clock for the agent's last row, it drains the org with the production driver's stop condition, cycles on `buildDetectConfig` with no carrier until one returns fewer than 1000 rows (SPEC-018 §Operational §2; SPEC-006 Amendment 2026-10-31, debts #4 and #37). The probe spawns the `winword.exe` stand-in **after** the agent's ETW session opens, so the parent is captured — a green run does NOT imply production coverage of the already-running-Office case (SPEC-006 §Operational §2 production false-negative).
6. Standing gate before merging changes to the detection path: `services/ingest/src/detect/`, `rules/windows/`, or the `alerts` / `cges_events` schema.

**A green run stays valid over later commits** only under *Elevated gate evidence validity* below. This one rule applies to the capture and detection marquees and the agent's elevated tests.

### Elevated gate evidence validity

The evidence records the tested commit and tree, commands, binary freshness,
literal suite results and logs. Reuse always requires that the environment,
commands and binary remain applicable; otherwise Manuel runs a new gate.
A different commit with the **same complete
tree** may use that evidence after `git diff --quiet <tested-sha> <candidate-sha>` succeeds; any nonzero exit aborts landing.
For a different tree, all of these conditions are required:

1. Every intervening change is Markdown documentation only, outside
   `services/`, `agent/`, `dashboard/` and `rules/`. Comment-only source edits
   do not qualify. A changed document must not be a runtime or test input
   (for example, the executable operations runbooks do not qualify).
2. No dependency, build, workflow, harness, configuration, generated artifact
   or other input of the tested path changed. Inspect the complete diff,
   including renames and deletions; an unknown input invalidates reuse.
3. The full non-elevated ingest suite passes under its documented expected
   unelevated result both before and after, with identical pass/fail/skip
   counts. Record both outputs and the two SHAs. An unexplained difference
   invalidates reuse. These runs do not replace the elevated evidence.
4. The environment, commands and binary used by the gate remain applicable.
   Record the reviewed diff and why every condition holds in the handoff.
   If any condition cannot be proved, Manuel runs a new elevated gate.

This is the conservative reconciliation of debt #46 (Session 49), not a
retroactive validation of a historical run. The S27 comment-only exception
recorded below is history and does not authorize a new exception. No runtime
change may inherit an older gate merely because a suite has the same count.

**Validation status:** VALIDATED developer-local + elevated on 2026-05-31 (Phase 5, post-5e at `44fd345`). Full suite 19 files / 44 tests GREEN with `detect_ac_001` running (not skipped, 40171 ms wall-clock): a real `cg-agent` captured the `winword.exe` stand-in spawning `powershell.exe` via ETW, the events reached ClickHouse `cges_events`, `runDetectionCycle` evaluated the `office_spawns_script_host` rule and persisted exactly one alert to the Postgres `alerts` table. All 6 `detect_ac` green, the SPEC-005 marquee and every other suite without regression. The CI-able detection suite (`detect_ac_002`–`006` + migration / read-model / engine / scorer) is GREEN in `ts-ci`; this marquee is the end-to-end gate, validated here.

## Detection prod-driver branch merge gate

This subsection records the S27 integration gate. Its present-tense descriptions
of the unmerged driver (including "true today" below) refer to that historical
stage, not the current repository: the driver has landed. The Class A/B method
remains useful; all new elevated-evidence reuse follows the single current rule
in *Elevated gate evidence validity* above.

`feat/detection-prod-driver` (the ADR-0012 Amendment 2026-06-07 in-process TS scheduler that gives `runDetectionCycle` its first production caller) merges to `main` only when **both** are present:

1. **The elevated `detect_ac_001` marquee is GREEN** — run developer-local + elevated per *Developer-local SPEC-006 marquee validation* above, on the branch tip, by Manuel. Reuse at another tip follows *Elevated gate evidence validity* alone. Historical case (not a current exception): S27 carried the run over `e761610` to `6f9d5e3` across 9 `.md` clauses and 2 JSDoc comments, with non-elevated suite 57/57 identical. That record is retained; comment-only source changes require a new gate under the current rule.
2. **The Class B documentary-coherence edits are attached** — the *altitude* assertions that state `runDetectionCycle` has *no production caller / test-validated only* (true today, false once the driver lands) are corrected in their **own commit** on the branch, **after** the marquee is green and **before** the merge. When applying these Class B edits, review the **embedded citations** inside the B clauses too, not only the assertion text — a citation can go stale while the assertion stays true. Known case: `ADR-0017:64` cites ADR-0012 §1 as the authority for *"no production caller yet"*; post-Amendment 2026-06-07 that citation is obsolete even though the assertion holds until the driver merges. Classification is **per-clause, not per-site**: a Class A site can carry a Class B clause embedded in the same bullet. Known case: `ADR-0017:88` — the mechanism-A rewrite plus the *"Inherited gap"* Class B altitude clause in one sentence; the B clause must survive the Class A fix. `docs/specs/README.md:50` interleaves the B assertion and the A clause in the same parenthesis: applying the Class B edit there means redoing the whole sentence, not just the assertion, because the parenthesis naming the scheduler becomes redundant once *"has no production caller yet"* stops being true. It is the only one of the eleven sites with this interleaved shape. **Citation preservation (rule b) and its narrow exception:** a stale `path:line` anchor is preserved **verbatim** in the Class B commit — anchor drift is swept by pattern in a dedicated Class-A pass, never corrected piecemeal (a partial fix leaves the pattern sweep incomplete). **Exception:** when inverting a B assertion turns a preserved citation into a *false* claim — the citation now vouches for the opposite of what the sentence says — correct it in place, because leaving it introduces a false statement, not an anchor drift. Known case: `ADR-0017:64`, where `(ADR-0012 §1, :28)` — §1 being the deferred Go extraction the Amendment decoupled from the prod-caller role — is replaced by the Amendment 2026-06-07 reference (`:271`), the real authority. Anchor-only drift (a line that merely moved, e.g. `runDetectionCycle` from `index.ts:24` to `:36`) is NOT this case: a line number vouches for neither polarity, so it stays preserved as Class-A debt (debt #13, `docs/handoff-session-27.md`). **Statement form is preserved:** a Class B edit updates *what a clause asserts*, never its *form* — a `MUST` clause stays a `MUST`, only its object is updated; converting a normative requirement into a description is a structural change to the section, not coherence. Known case: `SPEC-014:96` (§Compliance), where the altitude `MUST` is kept and its object flips from *"not an email running in production"* to *"and firing in a deployed system."* **Scope of rule (a):** the term *"test-validated altitude"* is preserved and marked *resolved* only in **prose that asserts something about the system** (ADRs, SPECs, catalogs). It does NOT apply to a **scorecard status cell**, where the term is a value that expires and whose correct final state is to *remove* it. A scorecard is a status table, not documentary coherence, and is refreshed by whoever owns the scorecard — never by a Class B pass. Known case: `README.md:21` (the criterion-4 row), excluded from the Session 27 Class B commit and deferred to the post-merge scorecard refresh.

The merge gate is exactly `marquee GREEN + Class B edits present`. Class A edits are a separate track: *mechanism* assertions that wrongly say the deferred Go `services/pipeline/` firehose provides the prod caller are already broken on `main` today (superseded by the Amendment 2026-06-07), independent of this branch, and are fixed on their own without waiting for the marquee. Only the Class B altitude edits ride this gate.

## Class H-inline — historical records inside living documents

Alongside the Class A / Class B split above, a third category governs passages *inside* living, `Accepted` documents (ADRs, SPECs, catalogs): passages that **record what was verified or reasoned at a specific moment**, not standing claims about the current system — *landing checklists* (what was done at ratification), *alternatives-considered* rationale (why an option was rejected *at the time*), and *ratification records*. These are **Class H-inline** and are **never edited** — not now, not at a later merge — for the same reason `docs/handoff-session-*.md` (Class H) is never touched: a text that records what was checked or decided at a given moment is not corrected, because correcting it falsifies the record. A passage is Class A or B (a live coherence claim, in scope for correction) only if it asserts how the system *is* or *will be*; if it records what was checked or decided *then*, it is H-inline and immutable.
