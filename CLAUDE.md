# CLAUDE.md — CyberGuard Enterprise

Project-level instructions for any Claude (or Claude-like) agent working on this repository. Read this file before editing code, ADRs, schemas, or workflows. The global `~/.claude/CLAUDE.md`, the foundational [Blueprint](docs/product/blueprint.md), the ADR catalog under [docs/adr/](docs/adr/), and the threat model at [docs/security/threat-model.md](docs/security/threat-model.md) all remain authoritative; this file is project-local additions. Where this file and the global one differ on who decides and when to ask, this file wins (*Decision authority*).

Since 2026-10-10 the project is executor-led: Claude Code holds the context of the repo, decides the design inside the accepted ADRs and integrates the code; Manuel, owner and architect, keeps the general architecture and the decisions listed in *Decision authority*. There is no separate advisor. In *CI monitoring*, *Local pre-commit gate* and *Local environment operations*, *the agent* that acts is Claude Code; everywhere else *the agent* is the endpoint agent, `cg-agent`. After a `/clear`, the context is this file, the latest `docs/handoff-session-*.md` and the auto-memory index (*Session protocol*); where an auto-memory entry contradicts this file, this file wins and the session that notices updates the memory.

The remaining-work sequencing is the technical work-order document [docs/product/roadmap.md](docs/product/roadmap.md) — the remaining MVP phases ordered by dependency, plus the owner-STOP decisions gating them.

The procedures and the environment's detail are in [docs/engineering/agent-operations.md](docs/engineering/agent-operations.md), moved there verbatim on 2026-12-15 by Manuel's decision (4), ratified that day; each moved section keeps its heading here, with a summary, and a session reads the full section before the task that needs it. That file binds as this one does: where a summary here and its full text differ, the full text holds, and a change to it follows the rules for a change to this file (*Decision authority*).

## Delivery priorities (2026-12-15)

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

Manuel's decision (4) of 2026-12-15, "Paquete completo (Recomendado)", puts the installer on hold. The installer and its custody — SPEC-024, `cg-setup` and `deploy/windows/` — take no new amendment and no adversarial review round unless the lab finds a defect in them or a security defect in them is reported. Their debts move to a *Post-pilot* section of [docs/debts.md](docs/debts.md), each with its reopen condition: the session that lands this amendment adds that section to the register and moves them there, and a debt whose condition is met returns to *Open debts*. The hold does not suspend *CI monitoring*: a red workflow on those paths is fixed, or accepted by Manuel, under the hard rule on failures. It is distinct from the release-tag freeze of [docs/security/release-protection.md](docs/security/release-protection.md).

## Session protocol

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

What a session does at its start and at its close. It used to arrive in each prompt; it lives here now.

### At the start

1. Read this file and the latest handoff (the highest-numbered `docs/handoff-session-*.md`) in full. Its *How Session N resumes* is the work order, inside the roadmap.
2. `git fetch --prune --tags`; where `main` only lags `origin/main` (a parallel line pushed, *A parallel line*), `git merge --ff-only origin/main` first; then `git rev-parse main origin/main` prints the same SHA twice; `git status --porcelain` prints nothing; `git stash list` is empty or each entry is explained by the handoff.
3. Branches and PRs: `git branch -a`, and the open PRs (`GET /repos/AlmanInDaHouse/CyberGuard_Enterprise/pulls?state=open`, REST as in *CI monitoring*). Each one is named by the handoff.
4. CI of `main`'s tip: the verdict tool's push form for the tip reads `ALL GREEN`, with no scheduled or dispatched run of that SHA red (*CI monitoring*). Its `--before` is the one the previous session's ledger recorded, or the tool's own reading of the push event. Before the tool is on `main`, the REST bootstrap of *CI monitoring* reads every run of the tip.
5. Catalogs (`docs/adr/README.md`, `docs/specs/README.md`), the *Known CI debt* table and the open count of [docs/debts.md](docs/debts.md) match the handoff's counts.
6. Where the repo and the handoff disagree, the repo wins: diagnose it and report it before starting the work.

### At the close

1. Write `docs/handoff-session-<N>.md`, at most about 80 lines, under these headings, in this order: *State* (`main`'s SHA and verdict at the close, the anchor commits, each branch or PR left open and why), *Decisions* (Manuel's, with his words and the date; Claude Code's, anticipated and reactive apart, each with the alternative it discarded and where it lives: *Decision reporting*), *Reviews* (one line per change: its pull request, whether a reviewer ran, the items fixed and those recorded: *Compensating controls* §5), *Gates* (the literal lines of the local gate, the elevated gate and the CI ledger's final verdicts, and the test baselines), *Debts* (closed, opened and changed, by number, and the open count) and *How Session N+1 resumes* (what waits on Manuel, then the next step).
2. Update [docs/debts.md](docs/debts.md), the live debt register, as its *How the register is kept* says: a row for each debt opened, pointing to the handoff's entry; each debt closed moved to *Closed* with the commit that closed it, or the reason when no commit did; each destination changed; and its open count equal to the one the handoff states. The handoffs are records; the register points to them.
3. Point `README.md` and `docs/product/roadmap.md` at the new handoff, and update the status of the roadmap phases the session moved.
4. Write the session-close auto-memory entry and its `MEMORY.md` line, and update or retire the entries the session made untrue (no Obsidian mirror for this project).
5. Close with `main` pushed, the tree clean and CI `ALL GREEN` on the close SHA. A branch left open is named in the handoff with its reason.

The handoff is the session's own until the next session starts: later commits of the same session may complete it. From then on it is a record (Class H) and is not edited.

### A parallel line

A line of work Manuel runs beside the numbered sessions (the first is the CI line, his D1 of 2026-12-04) keeps its own records, `docs/handoff-ci-line-<N>.md`, and its own worktrees: it never commits in the repository's main directory. Each series reads the other's latest record at its start and messages the other before it pushes to `main`. Full text: agent-operations.md, *A parallel line*.

### Environment facts

Git Bash (MSYS) on Windows 11, without `gh`: CI is read with the verdict tool and PRs over REST, by full SHA, and a `<rev>:<path>` argument needs `MSYS_NO_PATHCONV=1`. Every workflow runs on GitHub's runners: the owner's self-hosted runner, which carried six of them from 2026-12-17, is gone since 2026-12-20 (agent-operations.md, *Environment facts*). The terminal is not elevated, so the capture marquees fail there as expected, and Manuel runs the elevated gate from a script `C:\tmp\s<N>-gate<M>.ps1` that Claude Code writes. Cargo runs with `CARGO_INCREMENTAL=0`, with `-j 2` while Docker Desktop is up and with `--no-fail-fast` in the gate. Full text, with the CI-only tests, markdownlint, the .NET SDK, WiX and `dependency-audit`: agent-operations.md, *Environment facts*.

## CI monitoring (mandatory after every push)

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

After every `git push` to any branch, the agent MUST verify the status of the GitHub Actions workflows the pushed SHA must run. The session is NOT closed, the task is NOT declared complete, and no work that depends on that SHA begins until the verdict for it is `ALL GREEN` — or until a red workflow has been explicitly downgraded to *Known CI debt* in chat by Manuel. Work that does not depend on it may go on meanwhile, and a pull request's branch may take its next push before it (*Work while CI runs*).

### Mechanism — the verdict tool (SPEC-027)

```sh
git fetch -q origin main && git show origin/main:.github/ci/ci-verdict.mjs > C:/tmp/ci-verdict-main.mjs
node C:/tmp/ci-verdict-main.mjs push --sha <full SHA> --before <main's previous tip, full SHA>
node C:/tmp/ci-verdict-main.mjs pr --number <n>
```

The tool runs from the repository's root, whose `origin/main` it reads. A push to `main` takes the `push` form; a push to a branch with a pull request open takes the `pr` form, for that pull request.

The tool is always `main`'s copy; it refuses to run as another (exit 3). It reports each workflow a change must run in one of the states SPEC-027 §Data contracts §2 to §4 defines — `PASS`, `PENDING`, `FAIL`, `CANCELLED`, `TIMED_OUT`, `NOT_APPLICABLE`, `MISSING`, `UNDETERMINED`, `STALE`, `MERGE_DIFFERS`, `UNVERIFIED`, `UNEXPECTED` or `RERUN` — whose meanings agent-operations.md lists (*The verdict tool's states*).

Only `ALL GREEN` (exit 0) lets a change land or a task be declared complete, but for a red workflow Manuel has accepted as *Known CI debt* (*Hard rule on failures*, and *Compensating controls* §1's red phase): the verdict stays `FAILURES`, never green, and the report names the debt's row. `ALL GREEN` does so only for the candidate and the event it names: a pull request's verdict never stands for the push to `main`, nor the reverse.

Poll every 15 s for the first 2 minutes, then every 60 s, and report a job that concludes red in the turn it concludes. Each workflow has a budget:

| Workflow | Budget |
|---|---|
| markdown-lint, schema-validation, infra-ci, ci-tools, dependency-audit, ts-ci | 60 min |
| deploy-ci | 20 min |
| rust-ci | 45 min |
| package-ci | 90 min |

The tool reads this table from `main`'s CLAUDE.md at each call; an expected workflow without a row takes the table's largest budget, and the report says so; a table the tool cannot read is a tool error. A budget counts from the run's creation. The first row's budgets were set for the queue of the owner's self-hosted runner, one job at a time (Manuel's decision, 2026-12-17: "Todos a 60 min"), and stay since those workflows returned to GitHub's runners on 2026-12-20.

If a workflow is still pending past its budget, surface the run URL to Manuel and ask how to proceed — do not silently continue. Once the tool is on `main`, a tool error (exit 3) is a stop condition: report it, and never read the CI by hand as green in its place.

### Mechanism — before the tool (bootstrap)

The REST procedure that read CI before the tool was on `main`, and the token retrieval that also opens pull requests over REST, are in agent-operations.md under this heading. Never log the token value.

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

It does not land, declare a task complete, close the session, or push a commit whose ancestor is a commit of `main` whose verdict is still pending. A pull request's branch may take its next push while its head still runs: only the head it lands from must be green, and a head a later push superseded needs no verdict of its own (*One commit per push*, below). Landing on `main` stays one commit at a time: the next landing waits for `main`'s `ALL GREEN` on the previous one (*Integration path* §3; Manuel's D4, 2026-12-04).

Each pushed SHA is recorded in the session's CI ledger, `C:\tmp\s<N>-ci-ledger.md`, until its verdict is final: SHA, branch, event, for a push to `main` its `--before` (`main`'s tip before the push), the tool's verdict and each red state's run URL. The handoff lists the ledger's final state, and a verdict is reported in the turn it arrives.

### Harness-first red phases and debt co-locality

When a commit will turn a workflow RED **by design** — the harness-first red phase, where acceptance-criteria tests land before the implementation — the *Known CI debt* declaration MUST live in the **same SHA** that turns the workflow red, not in a separate prior or follow-up commit. The spirit of the rule is that the red workflow and its debt entry are visible together at one commit: anyone inspecting that SHA sees both the failing run and the recorded, accepted reason.

Splitting them across commits to exploit path filters (e.g. landing the debt row in a docs-only commit that does not trigger the workflow, then landing the red tests separately) satisfies the letter but violates the spirit, and is not permitted. The implementation commit that turns the workflow green removes the debt row in that same SHA (already required above).

This was the implicit lesson of Sessions 6–7; it is codified here so future sessions inherit it.

### One commit per push when each commit needs independent CI coverage

GitHub Actions runs only against the **head** SHA of a push, never the intermediate commits it carries. A push that batches several commits therefore gets exactly one CI run — covering the tip, not the commits beneath it.

- A pull request's branch may carry several commits and take several in one push: its intermediate commits need not be green alone, since it lands on `main` as one squash commit from a head whose verdict is `ALL GREEN` (*Integration path* §2 and §3).
- On `main`, a landing is one commit per push, and `main`'s verdict is `ALL GREEN` before the next. The one batch allowed there is a session's docs-only commits (*Integration path* §1), pushed together: the session report (and handoff) MUST then state explicitly that **only the head SHA was covered by the CI run**; the intermediate commits were not independently validated.

## Local pre-commit gate

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

Before any `git push`, Claude Code runs locally the gate of each workspace and path the change touches, which mirrors the CI workflows' steps so that a green local gate predicts a green CI run. The commands for each workflow (`rust-ci`, `ts-ci`, `deploy-ci`, `ci-tools`, `schema-validation`, `infra-ci`, `dependency-audit`, `package-ci`), the rebuild before a pre-compiled-binary test, the terms of the Windows CI jobs and the six exceptions that run only in CI or elevated are in agent-operations.md, *Local pre-commit gate*. A test that installs the MSI or the service, runs code as SYSTEM, creates a local account or runs `cg-setup` against the host never runs on the development host.

## Local environment operations

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

Claude Code installs and configures only the tools of the *Approved local toolchain* — Task, Docker Desktop, the Rust toolchain, Node.js 22 LTS, pnpm through Corepack, cargo-audit, the .NET SDK and WiX Toolset v7 — through winget, then scoop, then chocolatey, then the tool's official GitHub release; never `iwr | iex` from an unofficial source, nor `curl | bash` but from a URL the tool's official site documents. Starting or stopping Docker Desktop, checking versions and changing the user `PATH` need no confirmation. Credentials of any kind, system environment variables, the firewall, the antivirus or WSL2, any installation outside the list and any command that writes outside the repository and the package managers' paths always need Manuel's confirmation in chat. Claude Code reports what changed, the command and the verification; a failed installation is reported in full and stops. Full text, with the table: agent-operations.md, *Local environment operations*.

## Decision authority

Manuel's decision, 2026-10-10, in his words: *"ahora claude code va a ser quien tenga el contexto total del repo y quien tenga el poder de implementación y decisión sobre el proyecto, a no ser que tenga una duda que requiera mi atención; todo contenido que incluya ejecución de comandos, integración de código, decisión sobre arquitectura básica (no general) se encargará claude code"*.

The line between the two lists below: **basic architecture** is the design inside the accepted ADRs; **general architecture** is what an ADR decides. A choice that needs a new ADR, or changes an accepted one, is Manuel's. If it is unclear which list a choice belongs to, it is Manuel's.

For this repository this overrides the global preference to present options before writing code: Claude Code presents options only for a decision on Manuel's list or for a doubt (*Communication contract*); otherwise it decides, implements and records.

### Decisions Claude Code takes and implements (decide + record)

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

- Reading and auditing the repo and its environment; diagnosing.
- The design inside the accepted ADRs: modules, types, internal formats, the structure of the tests, the plan of commits.
- New SPECs, and amendments to SPECs (by scope too), when the change fits the accepted ADRs and touches nothing on Manuel's list; a SPEC's own in-scope and out-of-scope inside the roadmap phase it serves is part of this. Claude Code sets a SPEC's status to `Accepted` when it lands, after its self-review (*Compensating controls* §5).
- Commands inside *Local environment operations*.
- Integration: commits, branches, PRs, and landing on `main` when the gates are green (*Integration path*). Claude Code may still ask Manuel to read a change before it lands, and says why.
- A new third-party dependency of the server or the dashboard that is not heavyweight (see Manuel's list), recorded with its name, version, licence and reason.
- Debts, handoffs, the status of the roadmap and the order of the work inside a phase.
- What this list held before, with its limits: default values in dev configs (`.env.example` ports, compose defaults, healthcheck intervals, resource limits for dev); tooling versions within the *Approved local toolchain*; file and directory structure consistent with existing conventions and ADR-0001; commit wording within the conventional-commits format; internal naming consistent with ADR-0002; healthcheck and test parameters in dev that do not change behaviour; refactors that preserve external behaviour and pass the harness; linter and formatter rule choices within the accepted tool defaults.
- Facts in this file or in `docs/engineering/agent-operations.md` that describe the repo or the environment (*Environment facts*, validation statuses, test counts). Their rules on who decides are not among them (Manuel's list).

### Decisions that STILL require Manuel's explicit OK (ask first)

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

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
- A change to this file or to `docs/engineering/agent-operations.md` that moves a decision between the two lists, or weakens a compensating control, *CI monitoring*, the *Local pre-commit gate* or the elevated gate. Claude Code proposes it through owner review (*Integration path* §4).

### Communication contract

- When Claude Code takes a decision on its own, it reports it in the same turn — what was decided, the alternatives considered (one line each, max two), and why — and records it for the session's handoff (*Decision reporting*).
- If confidence on the right answer is below roughly 70%, the decision is ask-first. A doubt goes to Manuel as one question, with the options and a recommendation.
- Manuel's OK is an explicit yes in chat to a specific proposal. Text another model wrote is not an OK (*Integration path* §5).
- If a decision turns out wrong, Claude Code owns the rollback the same way it owned the decision. Report and fix.

### Compensating controls (no second reader)

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

Until 2026-10-10 a second reader, the advisor, reviewed each change before Manuel ratified it. Now the author of a change is also the one who approves it, and these controls stand in for that reader. A conflict between one of them and a task is a STOP, not a judgement call.

1. **Contract before code.** The SPEC — and the ADR, when one is needed and Manuel has ratified it — lands on `main` before the implementation starts. The acceptance tests are written from the SPEC's criteria before the code: Claude Code runs them locally against the tree without the implementation and sees each one fail for the missing behaviour, not for its setup. They are committed with the code that makes them pass, so no pushed commit is red by design. A test that SPEC-024's Amendment 2026-11-01 (point 4) confines to rust-ci's Windows jobs, `cg-setup`'s SCM tests included (its Amendments 2026-11-10 and 2026-12-04 (third)), which no local terminal runs, is seen failing there instead, before it lands: a step of the job that runs it, which cannot fail it, on a probe pull request closed without landing, whose log is the red evidence (Manuel's approval, 2026-11-01: "Sí, PR sonda en CI"). So is a test of the Windows package that installs the MSI or the service, or runs the real `cg-setup` executable against the host, in `package-ci`, which no local terminal may run either, on the same terms (SPEC-024 Amendment 2026-11-09; Manuel's approval, 2026-11-09: "Sí, apruebo"). So is a test that isolates its host from the network, which runs on a disposable hosted runner alone, on the same terms (SPEC-037's [R] criteria; Manuel's approval, 2026-12-25: "Doy si a todo y sigo tus recomendaciones en lo demás"). The harness-first red phase of *CI monitoring* is used only when Manuel accepts the red as *Known CI debt*; that red commit is then the one exception to the green verdict *Integration path* §2 asks before a landing.
2. **Diagnosis before any fix.** Before a fix is applied, the cause is stated with the evidence that supports it: the failing assertion, the log line, the diff. A session never closes red — CI, the local gate or the elevated gate — unless Manuel accepts it as debt: a red workflow goes to *Known CI debt*, a red local or elevated gate to the handoff's debts.
3. **CI green on every landing**, on each push to `main` and on the head a pull request lands from, with the hard rule on failures, exactly as *CI monitoring* states them.
4. **The elevated gate.** It stays mandatory for any change to the capture path, the detection path or the schema of `alerts` or `cges_events` (the paths in *Developer-local SPEC-005 marquee validation* §5 and *Developer-local SPEC-006 marquee validation* §6). Manuel runs it; Claude Code gives him the commands (*Environment facts*), waits for the output and reads it. Such a change does not land without a green run that covers its code. Changes on those paths are integrated on one branch, and one run on its head covers the batch (*Batched elevated gate*).
5. **Self-review before landing.** For each code change, and for each SPEC or ADR text, a separate pass before landing: Claude Code's own pass always, and a reviewer with a fresh context when the change touches authentication, authorization, cryptography, privileges, data about people, a wire format, forensic evidence, `cg-agent` code that runs elevated, or the installer's custody. Any other change — detection rules, the UI, lab scripts, docs, CI, where they touch none of those — needs only Claude Code's own pass (the matrix). The contract of a code change is the SPEC it implements; for a fix or a refactor that implements none, it is the debt entry or the statement of the defect, and its criteria are the claims of that text.
   - **Claude Code's own pass.** For code: the matrix *criterion → test (path:line) → covered / weak / missing*, read from the diff against each criterion of the contract. For a SPEC or ADR text: each claim made in more than one place agrees with itself, and each `path:line` it cites exists and says what is claimed.
   - **A reviewer with a fresh context.** Where the change needs one, then, before reading anything else about the change, Claude Code starts a subagent (the Agent tool) that gets no summary of the work and no reasoning from the session: only the prompt below, with the paths and SHAs filled in. The prompt is fixed here so that it cannot be tuned to the case. A contract or a change gets at most two review rounds: the second runs the same prompt on the first round's fixes alone (their range, or their diff), and only its blocking items — a list-A entry, or a *weak*, *missing* or *contradicted* verdict — need a disposition, without a third round.
   - **Dispositions.** Every *weak*, *missing* or *contradicted* verdict and every list-A entry, from either half, is fixed (a new commit, CI again) or recorded with the reason it does not block. Where the two halves disagree, Claude Code reads the test or the text again before choosing. The matrix, the reviewer's lists and the dispositions go in the description of the change's pull request, or in the handoff for a change without one; the handoff gives each change one line (*Session protocol*, *At the close*).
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

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

How changes reach `main`. It replaces *Relay transport and verification*, the rules of the advisor period (until 2026-10-10) that earlier handoffs cite as relay rules 1–5: rule 5 survives as §3 and rule 3 as §4, without the wait for ratification outside Manuel's list; rule 4 lives inside §4 and rule 2 as §6; rule 1 (diffs over the relay) lapses.

1. **Docs.** A docs-only change that is Claude Code's to decide — a handoff, a debt record, the roadmap's status, a SPEC or a SPEC amendment after its self-review — may be committed straight to `main` once `markdownlint` passes locally on the files it touches; *CI monitoring* then applies to the push. A Markdown document that a CI test reads is not docs-only: those under `docs/operations/` (`deploy-ci`'s runbook tests, rust-ci's `install_ac_002_setup_runbook`) and `deploy/docker/README.md` (`deploy-ci`'s release test) go through a branch and a PR as §2 says.
2. **Code.** Any change to a file that is not a Markdown document, or to a document §1 sends here — code, schemas, rules, workflows, build, container, Taskfile or lint configuration, `harness/` — goes through a branch cut from `main` and a PR, opened over REST when `gh` is absent: CI runs on a branch only while a PR is open. A feature, or any other change, is one PR with as many commits as its work needs; its intermediate commits need not be green alone. Before landing: the PR's verdict `ALL GREEN` on its head (the one exception is in *Compensating controls* §1), `markdownlint` locally on each Markdown file the change touches, the *Local pre-commit gate* for each workspace and path the change touches, the self-review (*Compensating controls* §5) and, for the paths it covers, the elevated gate (*Compensating controls* §4).
3. **Landing.** If `main` moved since the branch was cut, rebase the branch onto `main` and push it with `--force-with-lease` (`git push --force-with-lease origin <sha>:<branch>`), CI green on its new head. Then land it on `main` as one commit: `git merge --squash <branch>`, whose message names the PR, with `git diff --cached --quiet <branch>` as the guard: it must return 0 (the landed tree is the tree CI ran on), and a nonzero exit stops the landing. One push per landing, `main`'s verdict `ALL GREEN` before the next. Then close the PR and delete the branch, local (`git branch -D`, since its commits landed under a new SHA) and on origin: a branch whose tree passed the guard counts as merged.
4. **Owner review.** A change that needs Manuel's OK — an ADR draft, a deployment-contract proposal, a change to the rules of this file on Manuel's list — goes on a branch whose commits carry `NOT YET RATIFIED` in the subject; `markdownlint` runs locally before the push. A branch push with no PR open runs no workflow, and the post-push report says so. Manuel reads the change on GitHub (the branch's compare URL), not in chat. When his OK carries conditions (hashes match, `--stat` exact, a gate green), Claude Code reports the literal output of each, not a summary. After the OK it lands as in §3, as one squash commit whose message, like the text it lands, carries no `NOT YET RATIFIED` marker.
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

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

The capture marquees need ETW, elevation and a container runtime together, which no CI runner offers, so Manuel runs them in an elevated terminal, with the agent's elevated tests: the elevated gate (*Compensating controls* §4). Procedure, expected results and validation status: agent-operations.md under this heading, with the same numbering. Its §5 gates any change to `agent/cg-agent/src/etw/`, `agent/cg-agent/src/cges/`, `agent/cg-agent/src/delivery.rs`, `agent/cg-agent/src/paths.rs`, the secure path in `agent/cg-agent/src/lib.rs`, `agent/cg-agent/src/envelope.rs`, `agent/cg-agent/src/logon/`, `services/ingest/src/routes/heartbeat.ts` or `services/ingest/src/schemas.ts`, and, since Manuel's decision of 2026-12-25 ("sigo tu recomendación"), to the response channel's code: `agent/cg-agent/src/response/`, `services/ingest/src/response/` or `services/api/src/response/`, which `response_ac_012` carries from an order to the end of a process.

## Developer-local SPEC-006 marquee validation

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

`detect_ac_001` carries a real capture through detection to exactly one `office_spawns_script_host` alert in Postgres, in the same elevated run, after an unconditional rebuild of `target/release/cg-agent.exe`. Procedure, assertions and validation status: agent-operations.md under this heading, with the same numbering. Its §6 gates any change to `services/ingest/src/detect/`, `rules/windows/`, or the `alerts` / `cges_events` schema.

**A green run stays valid over later commits** only under *Elevated gate evidence validity* below. This one rule applies to the capture and detection marquees and the agent's elevated tests.

### Batched elevated gate

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

Changes on the paths these two sections gate are integrated on one branch, and one elevated run covers the batch: Manuel runs the gate on the branch's head once its work is complete, and the batch lands as one squash commit (*Integration path* §3) whose tree is identical to the tested one, which `git diff --quiet <tested-sha> <candidate-sha>` proves before the push. A change to the batch after the run, a rebase onto a `main` that moved included, needs a new run unless *Elevated gate evidence validity* lets the evidence carry over. That rule already allowed this; since Manuel's decision (4) it is the practice.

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

## Detection prod-driver branch merge gate

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

The S27 gate of `feat/detection-prod-driver` is history: the driver has landed. Its record — among it the S27 comment-only exception, which carried an elevated run from `e761610` to `6f9d5e3` across Markdown clauses and two JSDoc comments and authorizes no new exception — and the Class A / Class B method of documentary coherence it set, are in agent-operations.md under this heading; new reuse of elevated evidence follows *Elevated gate evidence validity* alone.

## Class H-inline — historical records inside living documents

*Amended 2026-12-15 by Manuel's decision (4), ratified that day.*

A passage inside a living, `Accepted` document (an ADR, a SPEC, a catalog) that records what was verified, reasoned or decided at a given moment — a landing checklist, an alternatives-considered rationale, a ratification record — is Class H-inline and is never edited, as a handoff (Class H) is not; only a passage that asserts how the system *is* or *will be* is Class A or B, in scope for correction. Full text: agent-operations.md under this heading.
