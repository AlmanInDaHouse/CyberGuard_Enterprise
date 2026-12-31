# ADR-0010: Agent privilege model and installation posture for the MVP

- Status: Accepted
- Date: 2026-05-23
- Deciders: Manuel (project owner), Claude (architecture advisor), Claude Code (implementation)

## Context

ADR-0008 (ETW crate selection) committed the agent to consuming events from the `Microsoft-Windows-Kernel-Process` manifest provider via ferrisetw 1.2.0. Opening that provider's session requires elevated privileges (membership in the Performance Log Users group, `SeSystemProfilePrivilege`, or running as LocalSystem) — the Phase 0 spike validated empirically that an elevated user satisfies the privilege baseline (`IsInRole(Administrator) = True`, all three REQ-A/REQ-B gates GREEN, [docs/spikes/2026-05-23-etw-process-events.md](../spikes/2026-05-23-etw-process-events.md)).

ADR-0008's §Consequences > Neutral block forward-references this ADR as the home of two specific decisions deferred from Phase 0:

1. **How does `cg-agent` acquire the privilege baseline at runtime?** The two realistic shapes are a Windows Service registered as LocalSystem (production-standard for security agents) and an elevated user process launched by an operator (minimal subsystem, no installer needed). The choice affects installer scope, logging story, crash-recovery design, and the SPEC-005 acceptance criteria for "what does the agent do when started without sufficient privilege".
2. **Is the CI assumption valid that `windows-latest`'s `runneradmin` carries the same effective ETW-open privileges as a locally-elevated user?** The Phase 0 plan included a CI validation step; it was [explicitly skipped by chat decision](../spikes/2026-05-23-etw-process-events.md#ci-gate-skipped--accepted-risk) and carried forward to this ADR as accepted risk with two named fallback paths.

This ADR settles both questions for the MVP. It does **not** pre-decide the packaging story (installer technology, service framework, auto-update, log rotation, Event Log integration) — those belong to a future packaging SPEC that supersedes the installation-posture portion of this ADR when it lands. The privilege-model portion (the "elevated baseline" requirement) carries through unchanged regardless of how packaging evolves.

## Decision

For SPEC-005 and immediate successors, the agent's privilege and installation posture is the minimum required to satisfy ADR-0008's ETW elevation requirement, deferring all packaging machinery to a future SPEC.

### 1. Privilege model in MVP — elevated user process

`cg-agent` runs as an **elevated user process** (the user must be a local Administrator, with elevation accepted via UAC). This is the minimum privilege baseline that satisfies the Kernel-Process ETW open requirement empirically validated in the Phase 0 spike. The agent does **not** require LocalSystem in MVP; LocalSystem is a strict superset of "elevated user" privileges, so a future migration to Service-as-LocalSystem (in the packaging SPEC) preserves all paths that work today.

The agent MUST detect insufficient privilege at startup and exit cleanly with a clear stderr message ("cg-agent: insufficient privilege to open Microsoft-Windows-Kernel-Process ETW session; run as elevated user or LocalSystem"). It MUST NOT panic, MUST NOT crash, and MUST NOT silently degrade. SPEC-005 specifies the acceptance criterion that validates this clean-fail behaviour.

### 2. Installation posture in MVP — operator-launched, no Service

`cg-agent` is launched **manually by an operator from an elevated shell** (an Administrator PowerShell or Command Prompt). There is no Windows Service registration, no MSI / NSIS / WiX installer, no auto-start-at-boot mechanism, no scheduled task, no service crash-recovery policy. After a host reboot, the operator re-launches `cg-agent` manually.

This posture is explicitly **MVP-only**. It is **not production-deployable for end-customer use**: a production endpoint cannot require an operator to manually launch the agent after each host reboot or process crash. The forthcoming packaging SPEC will introduce the production posture (Windows Service registered as LocalSystem, MSI installer, service lifecycle with auto-restart, log rotation / Event Log integration) and supersede this section of the ADR. The decision to defer is a scope discipline call: SPEC-005 ships process telemetry, not packaging.

Logging in MVP is stdout/stderr (during interactive development) and a file (the path settled by SPEC-005). The MVP does **not** depend on the existence of an interactive session for correctness; file logging is the primary path.

### 3. CI privilege assumption and accepted risk

CI runs the SPEC-005 acceptance criteria on GitHub Actions `windows-latest` runners. Jobs execute as the `runneradmin` user with Administrator membership.

**Assumption.** `runneradmin` carries the same effective ETW-open privileges as a locally-elevated user. The Phase 0 spike validated the locally-elevated case empirically; the CI delta — "does `runneradmin` have the same privilege bits at the kernel level" — was **not** re-validated as part of Phase 0, by chat decision.

**Validation point.** The SPEC-005 AC-001 marquee (real `cg-agent` capturing real ETW events end-to-end against the real ingest stack) is the **first-use validation** of the CI assumption. If AC-001 passes in CI on its first run, the assumption holds and this accepted risk closes silently. If AC-001 fails specifically because `runneradmin` cannot open the Kernel-Process provider, the failure mode is unambiguous and triggers one of the two fallback paths below.

**Fallback path 1 — elevate the runner via a SYSTEM trampoline.** Use `psexec /s`, a pre-elevated scheduled task, or a similar mechanism to launch the AC-001 marquee child process as LocalSystem rather than `runneradmin`. Pro: preserves the marquee's residence in CI. Con: adds runner-side setup that has to be maintained.

**Fallback path 2 — move the marquee AC out of CI.** Document the limitation explicitly, run the unit and integration layers in CI, and require the marquee to be executed manually on a developer Windows machine before each merge that touches the ETW path. Pro: zero CI complexity. Con: loses an automated regression guard for the highest-value test in the SPEC.

The choice between fallback 1 and fallback 2 is deferred until / unless the assumption is contradicted by AC-001 in CI. We do not pre-pick a fallback; we name them so the decision is fast when (if) the time comes.

**Amendment 2026-05-29.** The CI assumption was resolved via **Fallback path 2** (marquee moved out of CI). Two independent constraints forced this resolution, neither of which is the privilege assumption itself:

1. **Docker runtime unavailability on `windows-latest` hosted runners.** Testcontainers (the marquee's infrastructure dependency) cannot detect a working container runtime on GitHub Actions `windows-latest` runners. The `ts-ci-windows.yml` workflow was empirically falsified at Phase 3.5.H (Session 15) and removed via Path D resolution. This constraint is infrastructure-level, not privilege-level.

2. **Elevated user process model (ADR-0010 §Decision part 1).** The MVP agent requires elevation to open the Kernel-Process ETW session. The GitHub Actions `runneradmin` user — even if it had Docker — may not carry the same effective ETW-open privileges as a locally-elevated user. This constraint remains untested in CI.

The SPEC-005 marquee (AC-001) is validated developer-local on Windows with Docker Desktop running and an elevated shell, per the procedure documented in CLAUDE.md §Developer-local SPEC-005 marquee validation. This is the standing validation gate for any merge that touches the ETW path. Marquee validated 8/8 GREEN in Phase 4 Session 16.

## Alternatives considered

### A1 — Ship as a Windows Service (LocalSystem) from MVP

Pros: production-correct posture from day one; LocalSystem is the strictest superset of "elevated user" privileges, so all future paths work; automatic restart on failure via service-control-manager policy; hidden from the interactive desktop; industry-standard for security agents. The packaging SPEC eventually has to land this anyway.

Cons: requires the full packaging machinery — installer (MSI / NSIS / WiX), service registration code in the agent (`sc create` or a Windows-service Rust framework like `windows-service-rs`), service lifecycle handlers (start / stop / pause / resume / shutdown), log rotation / Event Log integration (no stdout when running as a service), crash-recovery design (Windows service auto-restart policy + backoff), uninstaller. Each is a non-trivial subsystem; bundling all of them into SPEC-005 blocks the first event SPEC on packaging work that is not SPEC-005's actual scope. The "production-correct from day one" framing is real, but day one is MVP; production-deployability is the packaging SPEC's deliverable, not SPEC-005's.

Rejected as the MVP path; **retained as the packaging SPEC's path**. The decision is "defer packaging until packaging is the SPEC", not "never ship as a Service".

### A2 — Scheduled task with elevation, no Service

Pros: slightly less work than full Service registration — a scheduled task with `RunLevel=Highest` can launch `cg-agent` at boot as LocalSystem (or as a specific elevated user) without writing service-lifecycle code; the agent stays a simple process.

Cons: still requires installer machinery to register the task at install time and remove it at uninstall time. The logging story remains complicated (no console when launched by Task Scheduler). Crash recovery is weaker than a Service (Task Scheduler can re-trigger on failure, but the policy surface is poor compared to SCM's). And if we're going to do the work of an installer anyway, the marginal cost of a proper Service registration over a scheduled task is small; the halfway-house isn't justified.

Rejected. Either operator-launched (minimum work) or Service (production-correct) — scheduled task is the worst of both.

### A3 — Elevated process launched manually by operator (chosen)

Pros: minimum subsystem to ship SPEC-005. No installer required. Logging stays simple (stdout/stderr during development, file as primary). The operator has full visibility of the agent process (it's a process they launched, in a shell they own). CI can run `cg-agent` as a child of the test harness without any service plumbing. The Phase 0 spike's `IsInRole(Administrator) = True` shell is the exact deployment shape this assumes.

Cons: no automatic startup at boot — the operator must re-launch after every reboot. No automatic crash recovery — if the agent crashes, it stays down until the operator notices. Not production-deployable for end-customer use; explicitly MVP-only. Each of these is a real cost, all are accepted as the price of deferring packaging.

Chosen.

## Consequences

### Positive

- SPEC-005 unblocked on the privilege side: the elevation requirement is locked, the failure mode for insufficient privilege is named, and no installer/service work is on SPEC-005's critical path.
- The Phase 0 spike's empirical setup (elevated PowerShell, `IsInRole(Administrator) = True`) is exactly the MVP deployment shape, so the spike's validation transfers directly to SPEC-005's runtime.
- The future packaging SPEC has a clear supersession contract: it inherits the privilege baseline (elevated minimum, LocalSystem permitted), replaces the installation posture, and explicitly references this ADR's structure.
- Logging in MVP is straightforward (stdout / stderr / file), no Windows Event Log plumbing required yet. The Event Log path arrives with the packaging SPEC's service-mode story, where it is the correct sink.

### Negative

- The MVP is not production-deployable for end-customer use. Anyone running `cg-agent` outside a developer or CI context is doing it manually from an elevated shell, which is fine for SPEC-005's "process telemetry MVP" scope and explicitly not fine for shipping to customers. The packaging SPEC must close this gap before any external deployment.
- No automatic crash recovery in MVP. If the agent process exits (panic, OS kill, OOM), it stays down until the operator manually relaunches. Acceptable for MVP; resolved by the Service-mode auto-restart policy in the packaging SPEC.
- The CI assumption about `runneradmin` is unvalidated until SPEC-005 AC-001's first CI run. If the assumption is wrong, one of the two fallback paths fires — neither is free.

### Neutral

- DPAPI-protected identity loading (the SPEC-002 cert + private key path) is **privilege-orthogonal**. SPEC-002 uses `CRYPTPROTECT_LOCAL_MACHINE` scope (per [agent/cg-agent/Cargo.toml](../../agent/cg-agent/Cargo.toml) Windows target deps), so identity load works identically whether `cg-agent` runs as a standard user, an elevated user, or LocalSystem. This ADR's privilege choice does not perturb ADR-0004's / SPEC-002's identity-load contract. (This is the reason ADR-0010 has no dependency-graph edge to ADR-0004 — there is no constraint passing in either direction.)
- The mTLS heartbeat path is similarly privilege-orthogonal — `rustls` makes no privilege requirements. ADR-0004's transport contract continues to hold under any privilege posture this ADR or its successor declare.

## Compliance

- `cg-agent` MUST detect insufficient privilege at startup (via the first attempt to open the Kernel-Process ETW session, returning a recognisable Win32 error code) and exit cleanly with a clear stderr message identifying the cause. SPEC-005 specifies the corresponding acceptance criterion.
- `cg-agent` MUST NOT assume the existence of an interactive session. File logging is the primary output path; stdout / stderr is a development convenience that may be unavailable when the future packaging SPEC migrates to Service mode.
- `cg-agent` MUST NOT require privileges beyond "elevated user" in MVP. Specifically, the code path that opens ETW sessions MUST work identically when run as an elevated user and when run as LocalSystem; the future packaging SPEC's service mode is then a deployment swap, not a code change.
- The installation-posture portion of this ADR (§Decision part 2) is **superseded** by the forthcoming packaging SPEC when it lands. The privilege-model portion (§Decision part 1) and the CI-validation framing (§Decision part 3) carry through unchanged unless that future SPEC explicitly amends them.
- No code outside the privilege-detection path may attempt to elevate, request additional privileges, or change the process's security context at runtime. The agent runs at whatever privilege level it was launched with; changing posture is the responsibility of the launcher (operator shell in MVP, service-control-manager in the packaging SPEC).

## Amendment 2026-10-19: the CI assumption is validated

**What surfaced it.** Debt #115 (`docs/handoff-session-42.md:568`). §Consequences, *Negative*, says: "The CI assumption about `runneradmin` is unvalidated until SPEC-005 AC-001's first CI run." AC-001 left CI on 2026-05-27, when `72432e4` removed the Windows workflow that was to run it (Path D), as the Amendment 2026-05-29 (§Decision part 3) records; that amendment's second constraint says of the runner's ETW-open privilege: "This constraint remains untested in CI." Neither holds since Session 42. Since Session 32 (`4634e2a`, on `main` since 2026-10-09), tests of `rust-ci`'s Windows job had opened the agent's session on the runner, but each passes whether or not the open succeeds, its assertions on a failed start running only where the start fails (SPEC-017:306), so none asserted it. On 2026-10-18 a probe ran on `windows-latest` the agent's seven `#[ignore]`d tests that need real ETW or the real Security log, and elevation, and all seven passed (SPEC-017's second Amendment 2026-10-19, job 117804210704). Since `acb0654` (2026-10-19), `rust-ci`'s Windows job runs them after `cargo test --all` on every change to the agent, and a failing one fails the job. The job runs as the runner's built-in Administrator (CLAUDE.md, *Environment facts*), which is the account §Decision part 3 calls `runneradmin`: on the runner, the user's SID ends in RID 500 (`docs/handoff-session-32.md:93-94`).

**The amendment.**

1. **The CI assumption of §Decision part 3 is validated, by the agent's own tests rather than by AC-001.** Between them, the seven tests open on the hosted runner what the agent opens at its start, its ETW session with the Kernel-Process and Kernel-Network providers and its subscription to the Security log (`process_ac_004`'s cache-hit case, `process_ac_007`, the elevated case of `capture_ac_006` and `net_ac_008` open both, through the agent's own start; `net_ac_009` the session; `auth_ac_012` the subscription), and one test opens a ferrisetw session of its own with Kernel-Process (`process_ac_009`), as SPEC-017's second Amendment 2026-10-19 lists them. Each fails when it cannot open its session or its subscription, so none passes by skipping. This supersedes, where they differ, the *Validation point* of part 3, which named AC-001 as the first-use validation, the deferral of the choice between the fallbacks until AC-001 contradicted the assumption in CI, and §References' description of SPEC-005 as "the first-use validation of the CI privilege assumption".
2. **AC-001 stays out of CI on the hosted Windows runner by the first constraint of the Amendment 2026-05-29 alone:** that runner offered testcontainers no container runtime for the backends' Linux images when it was measured, on 2026-05-27 (`docs/handoff-session-15.md:52`). Fallback path 2 still holds the marquee, validated in the elevated gate (CLAUDE.md, *Developer-local SPEC-005 marquee validation*). That amendment's second constraint, the privilege, is superseded by item 1.
3. **The line of §Consequences, *Negative*, reads:** the runner's ETW-open privilege is validated in CI by the agent's real-ETW tests in `rust-ci`'s Windows job; the SPEC-005 marquee, which also needs a container runtime, is validated developer-local in an elevated shell.

**Effect.** §Decision parts 1 and 2, §Alternatives considered and §Compliance: none. Part 3: its *Assumption* is validated, and its *Validation point* and the deferral after the fallbacks are superseded by item 1, as is §References' line on SPEC-005. Fallback path 2 remains the marquee's; Fallback path 1, a SYSTEM trampoline for AC-001, has no trigger left. The privilege the tests show is the built-in Administrator's, which by Windows' default runs outside UAC's admin approval mode with its full token: the elevated-user baseline of part 1. LocalSystem, which part 1 permits, is not run in CI, nor is the second session of ADR-0020, which is not built. Part 3's opening line, that CI runs the SPEC-005 acceptance criteria on `windows-latest`, holds for its Rust criteria and not for AC-001. §Compliance's line that part 3's framing carries through unless the packaging SPEC amends it concerns that SPEC; this amendment changes part 3 itself. ADR-0008 carries the same assumption in its §Consequences, and SPEC-005's AC-001 its validation point; both are amended the same day. Proposed by Claude Code on 2026-10-19, at Manuel's request of that day (debt #115), and ratified by Manuel on 2026-10-23, in chat: "Sí, ratifico", his answer to the question that put this amendment to him. Status stays `Accepted`.

## Amendment 2026-11-02: tokens that control ETW outside this model, and an unlocked start refused by an existing session

**What surfaced it.** SPEC-024's instance lock (its second Amendment 2026-11-01, which lands after this one; ADR-0008's Amendment 2026-11-02). §Context names three ways to open the Kernel-Process provider: membership in Performance Log Users, `SeSystemProfilePrivilege`, or LocalSystem. The ETW controller rights of other principals, the service accounts LocalService and NetworkService among them, are Windows' and SPEC-024's to list; this ADR does not enumerate them. §Decision part 1 requires an elevated local administrator and §Compliance places the detection of insufficient privilege at the first ETW open. A token with the first or second, which cannot create the lock, can still stop or keep a live instance's session. And a start without the lock that finds a session of the agent's name already running is a code-1 failure today, although its cause is the privilege to reclaim it.

**The amendment.** Two changes to §Decision part 1 and §Compliance's first line, both for the agent's start on the secure path:

1. **Tokens that control trace sessions outside this model are refused at the start.** A token that cannot create the instance lock but can control trace sessions (a member of Performance Log Users, a holder of `SeSystemProfilePrivilege`, or another principal SPEC-024 lists, LocalService and NetworkService among them) ends the start before the identity step, with code 1 and `cg-agent: instance lock failed: this token controls ETW sessions but is not an elevated administrator's or SYSTEM's`. It is not refused at the ETW open, and the line is not part 1's clean-fail line. Manuel's decision, 2026-11-01: "Rechazarlos al arrancar". A principal that a host administrator grants trace-session control through ETW's own security descriptors is not detected, and is outside this model.
2. **An unlocked start refused by an existing session is insufficient privilege.** An ordinary user's or unelevated administrator's token that cannot control trace sessions goes on without the lock to an ETW start without the reclaim (ADR-0008's Amendment 2026-11-02). If that start fails because a session of the agent's name exists, which such a token may not reclaim, the failure is part 1's insufficient privilege: code 9 and the stderr line of part 1, as when the open fails for Win32 error 5 or 1314. It was code 1, and the agent's classification of start errors (`agent/cg-agent/src/etw/types.rs`, which maps only 5 and 1314 to privilege) gains this case. A start that holds the lock keeps code 1 for that refusal, since it is the one that reclaims.

Any other failure to take the lock ends the start with code 1 and `cg-agent: instance lock failed: <step>: Win32 error <code>`, since the agent cannot establish that no live instance holds it. Another live holder is code 10, which is SPEC-024's.

**Effect.** §Decision part 1: its principals (an elevated administrator, LocalSystem), its clean-fail line and its detection at the first ETW open are unchanged for ordinary and unelevated tokens that cannot control trace sessions. For the tokens of item 1 the detection no longer reaches the ETW open. Parts 2 (superseded by the packaging SPEC) and 3: none. §Compliance: the line that the open path works identically for an elevated user and LocalSystem holds, both taking the lock; the line on no elevation at runtime holds, the lock being a check and not a change of the security context. The lock is also an availability surface: any elevated administrator's process that holds it makes another start exit with code 10. That is within the administrator trust boundary, not an escalation, and the threat model entry for the installer's elevated code (debt #141) carries it. Item 1 narrows who may run the agent: a Performance Log Users member that opened the provider would have run it before, though part 1 asked for an administrator. Codes 10 to 13 are SPEC-024's and have no ADR-level meaning here. Proposed by Claude Code on 2026-11-02; item 1 is Manuel's decision quoted above, and Manuel ratified this text on 2026-11-02, in chat: "sí a las dos enmiendas, aterrízalas", his answer to the proposal that put both amendments to him. Status stays `Accepted`.

## Amendment 2026-11-03: LocalSystem runs in CI, in the agent's own service tests

**What surfaced it.** Debt #141 (`docs/debts.md:86`). The *Effect* of the Amendment 2026-10-19 says: "LocalSystem, which part 1 permits, is not run in CI" (`:122`). SPEC-024's Amendment 2026-11-01, point 4, places every Cargo test of `cg-agent` that creates, starts, stops or deletes a Windows service, or runs code as SYSTEM, in `rust-ci`'s Windows job, on a hosted runner discarded after the job (`docs/specs/SPEC-024-agent-installer-service.md:574-590`). The first of them, install_ac_007's, run the agent as a LocalSystem service there. That *Effect* is the record of the Amendment 2026-10-19 and is not edited; this amendment supersedes the one sentence.

**The amendment.**

1. **LocalSystem runs in CI from the commit that adds the first of those tests to `rust-ci`'s Windows job.** Each test creates its own uniquely named own-process service, whose account is LocalSystem, running the agent with `--service`; it deletes the service on every exit path, and fails without acting outside a GitHub-hosted runner or when a service named `CyberGuardAgent` exists (SPEC-024:578-582). Only the agent's own service tests run it so; the elevated gate runs no code as SYSTEM.
2. **What that run validates:** the agent's service lifecycle as SYSTEM under the real service control manager: the SCM states and their pending progress (SPEC-024:770-797), the 60-second stop deadline (SPEC-024:236-239), the Application-log entries (SPEC-024:798-818), and the custody of the service's file log under `%ProgramData%\CyberGuard\agent\logs\` (SPEC-024:99-107). The service runs the agent's secure path as LocalSystem, and its ETW session runs while the service does.
3. **What it does not validate.** The SPEC-005 marquee stays out of CI, for the reason of the Amendment 2026-10-19, item 2. The runner gives no OS shutdown and no reboot, so no real `SHUTDOWN` control, and the tests run against their own enrollment and heartbeat server, not a real ingest (SPEC-024:604-609). The package's fixed-name service is not these tests' (SPEC-024:622-623). Nor do they reach the service's other paths that no hosted runner exercises: the stop deadline expiring in the capture teardown or at its watchdog, a persistent log failure under the service control manager, a rotated production archive (debt #145, `docs/debts.md`).
4. **Scope.** This supersedes only the first clause of that sentence of the Amendment 2026-10-19's *Effect*, "LocalSystem, which part 1 permits, is not run in CI". Its second clause, that the second session of ADR-0020 is not run in CI either, stands.

**Effect.** The other statements of this ADR on LocalSystem or CI:

- §Decision part 1 (`:24`): unchanged. LocalSystem stays permitted, not required; the service runs as LocalSystem by SPEC-024 §Data contracts §3 (SPEC-024:144-145).
- §Decision part 3, Fallback path 1 (`:44`): unchanged. These services run the agent's own tests, not AC-001 as SYSTEM; that fallback still has no trigger (Amendment 2026-10-19, *Effect*).
- The Amendment 2026-05-29's "This constraint remains untested in CI" (`:54`) and §References' line on SPEC-005 (`:166`): already superseded by the Amendment 2026-10-19; not changed here.
- §Alternatives considered, A3 (`:78`), "CI can run `cg-agent` as a child of the test harness without any service plumbing": the reason for the choice at the time, a record; not changed.
- §Compliance (`:108`): the line that the ETW open path works identically as an elevated user and as LocalSystem holds; LocalSystem's half now runs in CI through the service. The line that changing posture is the launcher's, the service control manager's in the packaging SPEC (`:110`), holds.
- §Decision parts 1 and 2 otherwise, §Consequences and the Amendment 2026-11-02: none.

Proposed by Claude Code on 2026-11-03 (debt #141), and ratified by Manuel on 2026-11-04, in chat: "doy mi si a los textos 141". Status stays `Accepted`.

## Amendment 2026-12-31 (ADR-0025): on Linux, an account with no privilege, and the journal in place of the session

**What surfaced it.** ADR-0025, the agent for Linux. §Decision part 1 asks for an elevated user and permits LocalSystem, and §Compliance finds the lack of that privilege at the first ETW session. None of the three is Linux's.

**The amendment.**

1. **§Decision part 1.** On Linux the agent runs as an account that is only its own, which nobody signs in as, with no capability at all. The one thing it is given is the group that reads the journal (ADR-0025 §5). The elevated user and LocalSystem are Windows'.
2. **§Compliance, first line.** On Linux the agent finds that it lacks privilege when it cannot read the journal, in place of the first attempt to open the ETW session. It stops with a clear line, and never goes on with less without saying so (ADR-0025 §Compliance).
3. **§Compliance, third line.** On Linux, "privileges beyond 'elevated user'" reads: anything beyond that group. The agent runs there with an empty capability set.

**Effect.** §Decision part 1's rule, to detect the lack at the start and to stop cleanly, holds on both systems; its line of text names ETW and is Windows'. Part 2, which the packaging SPEC superseded, and part 3, on CI, are Windows' and do not change; the package and the unit of Linux are ADR-0025 §5 and §7. §Consequences, *Neutral*'s line on DPAPI is Windows'. The Amendments 2026-10-19, 2026-11-02 and 2026-11-03 speak of ETW, of Windows' tokens and of LocalSystem, and do not change. §Compliance's other lines stand. Proposed by Claude Code on 2026-12-31, with ADR-0025, and ratified by Manuel the same day ("Sí, a las 8", the eight being ADR-0025's Open questions). Status stays `Accepted`.

## References

- [ADR-0001](0001-monorepo-layout.md) — Monorepo layout. The agent lives at `agent/cg-agent/`; the privilege model attaches to its process.
- [ADR-0002](0002-language-per-component.md) — Language per component. The agent is Rust; this ADR specifies how the Rust agent process runs.
- [ADR-0008](0008-etw-crate-selection.md) — ETW crate selection. The elevation requirement originates here (Microsoft-Windows-Kernel-Process opens require elevated context); this ADR is the home of ADR-0008's forward-pointer about the CI-privilege-assumption-as-accepted-risk.
- [docs/spikes/2026-05-23-etw-process-events.md](../spikes/2026-05-23-etw-process-events.md) — Phase 0 spike. Empirical validation of the elevated-user privilege baseline; the source of the deferred CI validation that this ADR carries.
- [docs/engineering-notes.md](../engineering-notes.md) — Session 10 conventions used in this ADR's framing (three-role Deciders, "amends in part" edge notation).
- [SPEC-005](../specs/SPEC-005-agent-process-telemetry-windows-etw.md) — First consumer of this ADR. Specifies the acceptance criterion that validates clean-fail-on-insufficient-privilege, and is the first-use validation of the CI privilege assumption.
- Packaging SPEC (forthcoming, unnumbered until proposed) — Future supersession scope for §Decision part 2 (installation posture). Will introduce Windows Service registration, installer, service lifecycle, log rotation / Event Log integration, and auto-update.
