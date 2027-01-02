# CyberGuard — technical roadmap

Orders the remaining MVP work by technical dependency, and lists the
owner-STOP decisions that gate it. This is the work-order document; the
current delivery state is the MVP scorecard in the
[README](../../README.md) and the latest session handoff
([handoff-session-129.md](../handoff-session-129.md)).

Not a product roadmap — see the Blueprint §15 note below.

## Scope — the Go firehose is OUT of this plan

The high-throughput event firehose (Go, `services/pipeline/`) is not in
this roadmap. Nothing in Part (a) ports code to Go.
Its exit condition is unchanged: it lands only when the event-firehose /
NATS ADR materialises with throughput evidence (10–100k eps) and brings
the Go toolchain (`docs/adr/0007-ingest-language-typescript-mvp.md:36,60`).
The 2026-06-07 amendment left that gate intact
(`docs/adr/0012-normalize-before-correlate-pipeline.md:288`).

## Blueprint §15 is misaligned — superseded here for planning

The Blueprint §15 phase roadmap (`docs/product/blueprint.md:638-694`) no
longer describes delivery order: Forensics (its Phase 5) shipped before
SOAR (its Phase 4) and before detection/agent completion.
The per-session Phase 3.x–Phase 6 tracker (engineering-notes) is retired:
post-S19 work is tracked by MVP criterion, not phase number.
This dependency-ordered document supersedes both for planning.

## Part (a) — technical dependency order

### A — Detection prod-driver in production

- **Status: DONE** — merged as `63019bc` (S27, 2026-09-20); the
  non-elevated suite is at 57 as predicted.
- Does: merge `feat/detection-prod-driver` — the in-process TS scheduler
  that gives `runDetectionCycle` its first production caller
  (`services/ingest/src/detect/index.ts:46`).
- Unblocks: criteria 1 / 2 / 4 stop being test-validated and run in a
  standing stack.
- Blocked by: elevated `detect_ac_001` marquee green on the branch tip
  (S27 gate), then the Class B coherence edits.
- Needs: ADR-0012 Amendment 2026-06-07 (Accepted;
  `docs/adr/0012-normalize-before-correlate-pipeline.md:275,288`).
- Discharged: the "no production caller" assertions
  (`docs/specs/SPEC-014-incident-notification.md:17,96`).
- Verification invariant: the non-elevated ingest suite is at 52/52
  today (main, S27). The "57/57" in `docs/handoff-session-26.md:34` was
  inherited from the export and unverified; 52 + the 5 tests in
  `services/ingest/test/detect-driver.test.ts` = 57, so merging rama-b
  (this phase) must take the suite to 57. Any other number is something
  to investigate.

### A' — Land feat/ingest-container-packaging

- **Status: DONE** — landed as `48e3bd6` (bind) + `a67315c` (packaging) (S28,
  2026-09-21); the WIP's build-context fix (D1) plus two reactive corrections
  (D2, D3; see handoff-28); Class B residue closed in `e01c1f5`.
- Does: land the packaging branch (`feat/ingest-container-packaging`
  @03005f0) — already-written, pushed WIP that was falling out of the
  record.
- Work: apply the `services/ingest/Dockerfile:34` fix
  (`COPY --from=build /repo/rules` → `COPY rules`); reconcile the
  `docker-compose.dev.yml` + `.env.example` comments (branch @03005f0)
  that already describe the corrected line.
- Gate (own): first-hand `docker build` + verify the rules land at
  `/app/rules/windows` inside the image + exercise the fail-loud path
  positive AND negative.
- Blocked by: A (part of main-with-driver — needs the env vars + the
  driver contract).

### A'' — api container packaging

- **Status: DONE** — landed as `2cd0231` (bind) + `569f92d` (packaging) +
  `faac8b3` (ts-ci guard) (S29, 2026-09-23); `API_BIND_HOST` owner-STOP ratified
  (SPEC-008 Amendment 2026-09-23).
- Does: the api image builds and runs, and ts-ci builds ingest and api
  (#15, #16), so `task dev:up` works again.
- Work: apply the A' pattern to `services/api` + a `pnpm run build` step in
  the ts-ci ingest and api jobs; restore `README.md:54` once `task dev:up` is
  green.
- Gate (own): first-hand `task dev:up` with everything healthy + api reachable
  from the host + the ts-ci build steps green.
- Owner-STOP on the path: `API_BIND_HOST` (a new env var — the CLAUDE.md
  deployment-contract rule; precedent `INGEST_BIND_HOST`) and where the api
  config surface is documented (no SPEC covers it today).
- Blocked by: nothing (A' landed).

### B1 — Evaluator generalization

- **Status: DONE** — landed as `f006b9e` (condition parser) + `1f9aa4a`
  (evaluator) + `18fc2d3` (reject explicit `|exact`) (S30, 2026-09-23);
  elevated marquee green on the reviewed tip (37 files / 107 tests).
- Contract: SPEC-015 (Accepted 2026-09-23), amends SPEC-006 by scope.
- Does: relax the strict-reject validator
  (`services/ingest/src/detect/engine.ts:32-51` at `1fbb035`) to admit more Sigma
  fields and the `contains` operator; no read-model change (SPEC-015
  §Scope; widening belongs to B2, and for other classes to the detection
  SPEC that makes each load-bearing, SPEC-015 Amendment 2026-10-11). No new capture, no agent
  decision.
- Blocked by: A. Cheap.
- As planned, a prerequisite of C and D: network and login rules also need
  to leave the logsource pinned to `process_creation`
  (`services/ingest/src/detect/engine.ts:51` at `1fbb035`). This is the piece that
  must NOT travel inside the capture work. D, when it landed, delivered
  capture, delivery and storage, and no rule: network and login rules are
  deferred to the detection SPEC that makes each class load-bearing
  (ADR-0012 Amendment 2026-10-11).

### C — Criterion 1: the 10 rules

- **Status: DONE** — landed as `6f2ad9a` (loader contract) + `33ba7f3`
  (parent per child) + `c64172d` (marquee) + `72a40db` (rules) + `d68655a`
  (scenarios) + `ed391aa` (stale text) (S31, 2026-09-28); elevated marquee
  green on the reviewed tip (41 files / 152 tests).
- Contract: SPEC-016 (Accepted), amends SPEC-015 and SPEC-006 by scope.
- Blocked by: B1 (not B2).
- With B1 done (SPEC-015), the engine accepts exact / `endswith` /
  `startswith` / `contains` over `Image` and `ParentImage`, with named
  blocks and `and` / `or` / `not` conditions. That yields rules with real
  content — suspicious image paths, execution from Temp/AppData, parent
  lineage — WITHOUT touching the agent. Multi-hop lineage stays out of
  the MVP (SPEC-016); instead, the parent is resolved per child, with its
  own 24 h look-back.
- Only rules that inspect the COMMAND LINE or the USER stay out: B2
  carries the fields and B3 adds the rules over them; everything
  expressible over process image / path / lineage is in scope here.
- Quality bar: ten rules, each with a WIRED test. At `8a0ed9f`
  `rules/tests/` held a JSON fixture that no `.ts` loaded (and whose format
  had drifted from `rules/tests/README.md`); fixed here: `rules_ac_002`
  evaluates every fixture and `rules_ac_003` every scenario.
- Loader: `loadRules` (`services/ingest/src/detect/engine.ts`), hardened
  here (SPEC-016 §Data contracts §1).
- On a real agent the rules see events since G landed (§G): capture runs
  on the agent's normal run path.

### G — Agent capture on the normal run path

- **Status: DONE** — landed as `9250f68` … `24e0d04`, fourteen commits,
  one per push (S32, 2026-10-09); elevated gate green on the reviewed tip
  `4933dfb` (four real-ETW tests; 42 files / 154 tests). Details:
  `docs/handoff-session-32.md`.
- Contract: SPEC-017 (Accepted), amends SPEC-005, SPEC-003 and SPEC-001
  by scope, and ADR-0004 and ADR-0011 in place.
- Does: give the agent's normal run path (`run_secure`) the SPEC-005
  capture that only the test-mode path has today, with a session start
  that reports its failure (exit code 9 or 1), ADR-0009 §1 at-least-once
  delivery (a batch that fails transiently is resent with the same
  `event_id`s), a heartbeat on every interval without a POST, the
  going-offline handshake, and the SPEC-005 §Operational §3 device-path →
  Win32 translation. The test-mode path is removed.
- Why (observed at `8a0ed9f`): `agent/cg-agent/src/main.rs` reaches
  `run_test_mode`, the only path that opens the ETW session, only when
  `CG_AGENT_TEST_MODE=1`; `run_secure` sends heartbeats only
  (`agent/cg-agent/src/lib.rs`). The test-mode loop drops a drained batch
  on a transient send failure, sends nothing while no events are
  drained, and skips the going-offline handshake. No translation exists:
  the agent copies `ImageName` unchanged — the S31 marquee recorded
  `\Device\HarddiskVolume3\…` paths. Origin: the S15 fix moved mTLS
  into `run_test_mode` instead of ETW into `run_secure`
  (`docs/handoff-session-15.md:67`).
- Unblocks: process capture, and so detection, on a real deployment
  (today only with the test switch); D, whose network and login capture
  builds on this path.
- Blocked by: nothing technical. Sequencing: after C, before D — advisor
  decision under the owner's delegation, S31 (2026-09-27).
- Gate (own): the Rust ETW tests and both marquees, elevated, on the
  normal run path (SPEC-017 §Acceptance criteria).
- Owner decision, S32 (2026-10-04): an unelevated agent exits with code 9
  (SPEC-005 AC-002), instead of degrading to heartbeats only (Part (b)
  §7).

### H — Late events in detection

- **Status: DONE** — landed as `9ea6a07` and `f2d36ae`, one per push
  (S33, 2026-10-10); elevated gate green on the reviewed tip `b7bdbe2`
  (four real-ETW tests; 49 files / 163 tests). Details:
  `docs/handoff-session-33.md`.
- Contract: SPEC-018 (Accepted), amends SPEC-006 by scope, and ADR-0012
  in place.
- Does: make the detection read-model advance by arrival instead of by
  event time, so an event that reaches the server after the watermark has
  passed its `time` is still evaluated. The cursor is the pair
  `(arrived_at, event_id)`, read behind a 5 s settle margin and without
  `FINAL`; an index on `arrived_at` keeps the read from scanning the
  whole table.
- Why (observed at `e19f782`): `readNewEvents`
  (`services/ingest/src/detect/read-model.ts`) selects `time > watermark`
  per org (ADR-0012 §7). With two agents in one org, the events of the
  one that delivers later are never evaluated. `cges_events` already
  stores a server-assigned `arrived_at`. Read at `7a9160a`, it is wider:
  every agent is written under one org, so this is any two agents; and,
  deduced from the code, an agent whose clock runs ahead hides the
  others' events, and a single agent loses its own when its clock steps
  back.
- Unblocks: correct detection with more than one agent per org; D, whose
  classes share `cges_events` and its arrival order (SPEC-019 stores
  them; the read-model keeps reading class 1007).
- Blocked by: nothing technical. Sequencing: after G, before D — advisor
  decision under the owner's delegation, S32 (2026-10-04). With one agent
  and G's in-order retries, G does not make it worse.
- Gate (own): the `late_ac_*` tests in CI (SPEC-018 §Acceptance
  criteria), and the elevated gate with both marquees.
- Owner decisions, S33 (2026-10-09), delegated to the advisor: the
  vehicle; no lateness horizon; the cursor starts at the beginning after
  the upgrade (SPEC-018 §Ratification record).

### D — Criterion 2: new classes (4001 network + 3002 login)

- **Status: DONE** (S35). Both halves landed one commit per push, and
  the elevated gate was green on the tree each one landed.
  - **Network:** SPEC-019 (Accepted, amended 2026-10-10), landed as
    `8fd71eb` to `8fac5c3` on 2026-10-10. The gate on `599424d` ran six
    real-ETW tests, event 31 included; 54 files / 175 tests.
  - **Login:** ADR-0019 and SPEC-020 (Accepted, both amended 2026-10-11),
    landed as `89db206` to `45e7fb7` on 2026-10-11. The gate on `0d03697`
    ran seven elevated tests; 60 files / 197 tests.

  Details: `docs/handoff-session-35.md`.
- Does: agent capture, delivery and storage, end to end, for CGES 4001
  (network) and 3002 (login), with a marquee for each. No detection rule
  and no product surface in this phase.
- Split in two, network first:
  - Network — TCP connections opened, outbound and inbound, over IPv4
    and IPv6, from ETW Kernel-Network in the agent's existing session.
    Contract: ADR-0018 and SPEC-019 (Accepted). SPEC-019 also carries
    what both classes share: the agent's event types, the widening of
    `class_uid: z.literal(1007)`
    (`services/ingest/src/schemas.ts:54`) to a union, and the widening
    of `cges_events`.
  - Login — logons, successful and failed. Contract: ADR-0019 and
    SPEC-020 (Accepted, S35); landed. The source is the Windows Security
    log, read through the Event Log API: a second capture source that is
    not ETW.
- Blocked by: nothing; G, H and B1 are done.
- Gate (own): the `net_ac_*` tests (SPEC-019 §Acceptance criteria) and
  the `auth_ac_*` tests (SPEC-020 §Acceptance criteria), in CI and in the
  elevated gate.
- Discharges, network half:
  `docs/adr/0011-cges-process-activity-v0-1.md:197` and
  `docs/specs/SPEC-005-agent-process-telemetry-windows-etw.md:15` (the
  network provider's deferral);
  `docs/adr/0012-normalize-before-correlate-pipeline.md:240` (4001 stops
  being schema-only; its rules stay deferred).
- Discharges, login half:
  `docs/adr/0012-normalize-before-correlate-pipeline.md:16` (3002 is
  schema-only). No document defers an authentication provider.
- Schemas ready: `schemas/cges/v0.1/classes/4001_network_activity.json`,
  `schemas/cges/v0.1/classes/3002_authentication.json`, both in
  `schemas/cges/v0.1/event.json:106,107`.
- After D, not a phase yet: DNS, the first network follow-up. It needs
  another provider and a CGES class that does not exist (ADR-0018
  §Alternatives considered A3).
- Owner decisions, S34 (2026-10-10), delegated to the advisor: the scope
  of the phase; what "basic network" covers; the vehicle (SPEC-019
  §Ratification record).
- Owner decisions, S35 (2026-10-10): which logon data the agent collects
  (ADR-0019 §3–§5); the four points the draft left open, delegated to
  Claude Code (ADR-0019 §Decision record); ADR-0019 ratified. On
  2026-10-11: the gate's successful logon is an S4U logon of the current
  user (ADR-0019 Amendment 2026-10-11).

### B2 — CommandLine + subject_user_sid capture

- **Status: REOPENED** (S125, 2026-12-25) by Manuel, before the AI's
  triage (*The order to the AI-native SOC*): "La 3 sigo tu
  recomendación. Sigo tu recomendación.", read as his answers to the
  third and the fourth of four questions, the fourth being the capture
  of the command line before the AI. SPEC-021, drafted in S123 and
  written again in S125, was ratified by Manuel on 2026-12-25 with its
  closed list of what is hidden and an amendment of ADR-0020 for the
  backups: "si a las cinco y si expreso ala 4 y 5". The list was
  written again after a review found everyday lines whose password the
  first one left in clear, and closed with one last pass ("1- si
  hazlo"); what it does not hide is disclosed in SPEC-021 §Data
  contracts §1. **Its code landed:** the agent captures both fields, and
  they reach detection's read-model. No release ships the capture before
  a rule of §B3 or the AI's triage reads them (SPEC-021 §Operational §8;
  [the release-protection rule](../security/release-protection.md)).
  **Left:** the parent at the edge (below), with its own contract.
  SPEC-021 *Risks*' readings on a real machine were made on 2026-12-26
  ([validation plan](validation-plan.md), E17).
- Source measured and decided by Manuel (2026-10-11) and recorded in
  ADR-0020, Accepted on 2026-10-13 with its six co-located amendments:
  the kernel's process events, in a second session of the agent's,
  joined to Kernel-Process's Launch by PID and timestamp; secrets
  replaced on the agent; the user on the wire as `process.user.uid`;
  Windows 10 and Windows Server 2019 covered
  (`docs/handoff-session-37.md`).
- Parked from S38 (2026-10-14) to S125. In S37 the platform's safety
  classifier stopped Claude Code's drafting of SPEC-021 twice, with the
  instruction not to produce that content again (handoff-37
  §SPEC-021), Manuel had no text of it, and B2 is not one of the seven
  MVP criteria. The condition set then to reopen it, a SPEC-021 text
  from outside Claude Code, was not met: the draft of S123 and its
  revision of S125 are Claude Code's. **Manuel lifted that condition on
  2026-12-25:** "Sí, rehaz eso. Quita la condición de octubre y sigue
  escribiendo tú."
- Does: give the agent a real capture source for `command_line` and
  `subject_user_sid` (on the wire `process.command_line` and
  `process.user.uid`, ADR-0020), then carry them end-to-end (agent → wire
  schema → `services/ingest/src/detect/read-model.ts:114-115`). An agent decision with
  its OWN ADR.
- No rule reads the two fields in this phase: the rules over the command
  line and the user are §B3 (owner decision, S36, 2026-10-12).
- Also carries the parent at the edge (SPEC-016 §Scope): the agent stamps
  the parent's image from its own process table (ADR-0011 §5 already lets
  it emit `parent_process.name`; the CGES schema models `parent_process`),
  seeded by an initial process enumeration at startup (the destination
  SPEC-006 §Operational §2 names). That removes both the pre-agent false
  negative and the need for the server-side look-back.
- Blocked by: B1, G and D.
- Why a separate phase (S27 verification): Kernel-Process's ProcessStart
  (keyword 0x10) does NOT expose CommandLine or a usable UserSID. Until
  SPEC-021's code the agent tried both, and since the manifest carries
  neither property, both resolved to EMPTY — absent, not
  present-but-empty (SPEC-006 §Operational §4).
- Capture options, as listed before ADR-0020 decided between them: (1), in
  a second session joined to Kernel-Process, because the kernel's events
  carry no path (ADR-0020 §Context 5); (2) and (3) are its A2 and A3:
  - (1) NT Kernel Logger process events (Process_TypeGroup1) — carry
    CommandLine + ImageFileName; kernel-trace session.
  - (2) Security-Auditing 4688 + "include command line in process
    creation" audit policy — see Part (b) §6 (this option depends on the
    phase-F deployment contract).
  - (3) Out-of-band PEB read (NtQueryInformationProcess) — racy for
    short-lived processes; privilege concern.
- Sequencing: after D — owner decision, S27 (2026-09-19).

### B3 — Rules over the command line and the user

- **Status: the command line's half is built** (S128, SPEC-040): the
  evaluator reads the line, and 23 rules cover Manuel's ten threats
  (Part (b) §9), each with a fixture and two scenarios, which makes the
  set 69 rules. An hour of ordinary use on the development host raised no
  alert ([validation plan](validation-plan.md), *Results of 2026-12-29*);
  an administrator's work is not measured (SPEC-040 §Operational §4). **The user's half stays
  open:** the evaluator refuses `User`, until a rule needs to tell
  SYSTEM from a person (SPEC-040 §Out of scope). Parked with B2 from S38
  (2026-10-14) to S125.
- Does: the detection rules that read a process's command line or its
  user, which B2 carries to the detection read-model. B2 carries the
  user as a SID, not the account name Sigma's `User` holds, so the SPEC
  of the user's half states what a user selection matches.
- Unblocks: detection of what only the command line or the user shows.
  The blueprint's suspicious-PowerShell case was re-planted on process
  lineage because the command line was empty (SPEC-006 §Operational §4).
- Owner-STOP before the SPEC of the user's half is accepted: which
  threats its rules cover (Part (b) §9).
- Sequencing: right after B2, as a phase of its own — owner decision,
  S36 (2026-10-12). B2 delivers the fields and no rule, as D delivered
  its classes and no rule. The line's rules go before the evaluation of
  the AI's triage, since a new rule makes it be run again — owner
  decision, S128 (2026-12-29).
- Gate (own): the rules' tests in CI, and the elevated gate with
  `detect_ac_001`, since the rule set it evaluates changes.

### E — SOAR (criterion 6)

- **Status: DONE** — landed as `0dbe0a9..edbf8e9` (S38, 2026-10-14):
  ADR-0021 (ratified by Manuel, `71fbcca`), SPEC-022 (`0246936`) and its
  two amendments (`9f362e1`, `df69aa7`), the implementation after three
  fresh-context code reviews, and elevated gate 4 green at `4c4e5b0`
  (`docs/handoff-session-38.md`). Criterion 6 is delivered; F is the MVP
  criterion left.
- Does: one playbook executor on the incident-create seam. The seam
  exists: a create-only branch fires in `runDetectionCycle`
  (`services/ingest/src/detect/index.ts:87`) beside
  `notifyIncidentCreated`. SOAR attaches there as a second optional
  carrier, same fire-and-forget contract.
- Unblocks: criterion 6.
- Blocked by: A (incidents must actually be created in prod).
- Needed: ADR-0021 (Accepted) and its SPEC (SPEC-022); `services/soar/`
  and `playbooks/` were README stubs. SOAR now runs inside
  `services/ingest` (`src/soar/`), and `playbooks/` holds the shipped
  playbook.
- Precedent to copy: the email fire-and-forget
  (`docs/specs/SPEC-014-incident-notification.md`,
  `docs/adr/0017-incident-email-notification.md`; call site
  `services/ingest/src/detect/index.ts:87-94`).

### F — Installation / deployment (criterion 7)

- **Status: CONTRACT ACCEPTED** (S44, 2026-10-23); F2's implementation in progress since S50. ADR-0022, with
  co-located amendments to ADR-0001, ADR-0003 (two, the second for
  Valkey), ADR-0004, ADR-0016, ADR-0019 and ADR-0020, ratified by Manuel on
  2026-10-23, and SPEC-023, Accepted with it. They decide the
  deployment-contract points of Part (b) §2–§4 under Manuel's delegation.
  F1's server implementation and automated procedures have landed: its first change, the dev stack and the test
  backends on Valkey (deploy_ac_022), landed as `1fb731f`..`27764bf`
  (`docs/handoff-session-44.md`); in S45 the start-up checks, `/health`
  and the commands, the Postgres schemas and roles, the retention's TTL,
  enrollment over TLS (under the elevated gate), the dashboard's headers,
  cookies and health route, and the relay's CA, `0cfa4df`..`f397129`
  (`docs/handoff-session-45.md`); in S46 the four images, the bundle with
  its tests in `deploy-ci.yml` (deploy_ac_001 to 012), #122's lock wait and
  the licence check, `aa56b49`..`867ac68` (`docs/handoff-session-46.md`);
  in S47 the images' labels and third-party notices, the one-shots' bounded
  lock waits, the `app` addresses and the project name in `.env`, the
  proxy's `421`, no root compose and the release workflow with its dry run,
  `59c2bff`..`e58ca2b` (`docs/handoff-session-47.md`).
  In S48 the operations runbooks, executable installation/upgrade procedures,
  external-certificate and TLS logging checks, and both-mode proxy TLS matrix
  landed (`b04f2e4`..`6944ee6`, `docs/handoff-session-48.md`). Manual endpoint
  validation and first-release evidence remain; version tags are frozen by
  [the release-protection rule](../security/release-protection.md).
  S49 accepted F2's SPEC-024 and its SPEC-001/002/017/023 amendments
  (`765e122`): installer/service lifecycle, SYSTEM key custody (#87) and
  release version (#131). Implementation and execution evidence remain.
  The conflicting elevated-evidence rules (#46) were reconciled first
  (`f07fa39`); no runtime change or elevated-gate reuse occurred in S49.
  S50 began F2's implementation: the build-time product version in the
  agent's CLI, enrollment, heartbeats and lifecycle line (#131's
  install_ac_014, `9e68d56`), and `detect_ac_001`'s capture-first and drain
  fixes (#4, #37, `7297412`), green in elevated gate s50-gate1
  (`docs/handoff-session-50.md`). S51 landed SPEC-024's Amendment
  2026-11-01 (WiX v7, the test venue, Open questions 4 and 5), the
  release's tag check (#139, `d9932a6`) and the executable's version
  resource (`cf59c12`). S52 landed the CLAUDE.md change for the SCM/SYSTEM
  tests (`3c0ffa7`), the ADR-0008 and ADR-0010 amendments (`9d91b7c`) and
  SPEC-024's second amendment, the service's outcomes (`19fdee2`). S53
  landed the instance lock (install_ac_009) on `main` as `aacc5e1` (CI ALL
  GREEN; elevated gate green incl. the SPEC-005/006 marquees;
  `docs/handoff-session-53.md`). S54 landed the service (install_ac_007,
  `cc24b99`) and its rotating log (install_ac_010, with #137, `f4c6f28` and
  `61b2f67`), CI ALL GREEN, the SCM/SYSTEM tests running in rust-ci's
  Windows job, elevated gate s54-gate1 green
  (`docs/handoff-session-54.md`). S55 landed the service's fixed paths,
  custody checks and identity writes (install_ac_002's service half,
  install_ac_004, install_ac_005, #142) on its Amendment 2026-11-04
  (`85ef9f5`, `9053513`), CI ALL GREEN, elevated gate s55-gate1 green
  (`docs/handoff-session-55.md`). S56 landed the legacy migration's
  contract, SPEC-024 Amendment 2026-11-05 with the threat model's, approved
  by Manuel (`5979f61`), and #146's custody residuals (`cd4ab4c`, CI ALL
  GREEN, elevated gate s56-gate1 green), and installed the .NET SDK
  10.0.403 for WiX 7.0.1 (`docs/handoff-session-56.md`). S57 landed the
  migration (install_ac_013, `fb904ba`) and #146's residuals (`747926e`)
  on SPEC-024's two Amendments 2026-11-07, approved by Manuel, CI ALL GREEN,
  elevated gate s57-gate1 green (`docs/handoff-session-57.md`). S58 started
  the package: WiX 7.0.1's pins and hash check (`858c777`), its contract,
  SPEC-024 Amendment 2026-11-09 with the threat model's, approved by Manuel
  (`f31aca3`), and the agent's static C runtime and message table (`3f04ca7`,
  CI ALL GREEN, elevated gate s58-gate1 green; `docs/handoff-session-58.md`).
  S59 landed the host's classification (`e7067be`) and the service's
  adoption of the staged configuration (`8994b50`, SPEC-024 Amendment
  2026-11-09, item 6), CI ALL GREEN (`docs/handoff-session-59.md`).
  S60 landed `cg-setup` as a workspace member with preflight's inputs, the
  host's state and the staged configuration (C4: `427fa31`, `023504c`,
  `a801019`; install_ac_002's setup half for the inputs), CI ALL GREEN
  (`docs/handoff-session-60.md`). S61 landed SPEC-024 Amendment 2026-11-10,
  approved by Manuel (`db594a8`, `dc858ad`: the Windows floor, item 3's
  readings, the conflicting service, the downgrade, the record, the stop,
  the reversal, configure and the command line), and the floor's check
  (`70a2861`), CI ALL GREEN (`docs/handoff-session-61.md`). S62 landed the
  staging, `setup-attempt.json` and the reversal as a library (`6eaf8cb`,
  `5d51514`), CI ALL GREEN (`docs/handoff-session-62.md`). S63 landed the SCM
  client (`f081319`, `341f534`, `17082b6`: the conflict, `service_running`,
  the stop in 75 s, the failure actions, the start) and the installed
  binary's version (`0ba4489`: the downgrade, configure's 45 and 40), as
  libraries, CI ALL GREEN (`docs/handoff-session-63.md`). S64 landed SPEC-024
  Amendment 2026-11-11, approved by Manuel (`fe1a512`: the stop's reading in
  the record, the reversal's start, the observer's readings; #152, #153), and
  configure's observer as a library (`f0e37c3`), CI ALL GREEN
  (`docs/handoff-session-64.md`). S65 landed SPEC-024 Amendment 2026-11-11
  (second) and the threat model's Amendment 2026-11-11, approved by Manuel
  (`52443e3`, #155), the Amendment 2026-11-11 in the libraries (`4856d9d`)
  and `cg-setup.exe` with its verbs (`4ca972e`), CI ALL GREEN
  (`docs/handoff-session-65.md`). S66 landed the rest of C5: the SCM test
  of the adoption's code 10 with the real lock (`976d1c5`) and `package-ci`'s
  host test, the real `cg-setup` `preflight` then `reverse` under a token
  with no privilege (`83402db`), CI ALL GREEN
  (`docs/handoff-session-66.md`). S67 landed C6: SPEC-024 Amendment
  2026-11-12, approved by Manuel (`8431aad`: the MSI's launch conditions, the
  service's DACL, the uninstallation's stop left open), and the MSI with
  `package-ci`'s install tests (`b96918c`, install_ac_001's MSI half, #87's
  MSI half), CI ALL GREEN (`docs/handoff-session-67.md`). S68 landed C7's
  contract: SPEC-024 Amendment 2026-11-12 (second) and the threat model's
  Amendment 2026-11-12, approved by Manuel (`fe05912`: the bundle as read on
  probe #123, #156 and #157 settled), CI ALL GREEN
  (`docs/handoff-session-68.md`). S69 landed C7's code: SPEC-024 Amendment
  2026-11-12 (third), approved by Manuel (`99fcd17`: the failure page names
  Burn's log and its lines), cg-setup's system-directory loading (`fd2d546`),
  the MSI's same-version upgrade and test build (`fb03f68`) and the setup with
  `package-ci`'s `bundle` job (`3adfcd2`, install_ac_011/015, #156 and #157
  closed, #87 narrowed to its runbook), CI ALL GREEN
  (`docs/handoff-session-69.md`). S70 landed the wizard's contract: SPEC-024
  Amendment 2026-11-13 and the threat model's, approved by Manuel (`efccc4c`:
  the dialog's signal, states, fields, cancellation and isolated-machine
  reading; Burn skips an abandoned preflight's rollback, read on probe #127),
  and the fix of RUSTSEC-2026-0538 (`4935a4f`), CI ALL GREEN
  (`docs/handoff-session-70.md`). S71 landed the wizard's code: the input and
  the decision (`721e4d0`), the dialog (`2c20d07`) and the setup passing its
  window with `package-ci`'s tests through it (`3ce1ddc`), seen red first on
  probes #130 and #131, CI ALL GREEN (`docs/handoff-session-71.md`). S72 wrote
  C8's contract, SPEC-024 Amendment 2026-11-14 and the threat model's, approved
  by Manuel (`9ad26ea`), and its code (`c0ad344`, `671f641`, `0eb51cb`,
  `df48f45`): the release builds, checks against each other and attests the
  executable, the MSI, the setup and WiX's source archive, with a dry run in
  `package-ci`; and moved tokio and rustix past their advisories (`0e7fe6b`,
  #159) after three elevated gates (`docs/handoff-session-72.md`). S73 wrote
  C9's contract, SPEC-024 Amendment 2026-11-15 (the purge) and the threat
  model's, after the reading probe #134, approved by Manuel (`d3c3e3b`,
  `docs/handoff-session-73.md`). S74 landed C9's first two commits, the
  service's purge start (`a2b2016`, `851664a`) and `cg-setup purge` with the
  codes 46 and 47 (`c3307cb`), seen red first on probe #136
  (`docs/handoff-session-74.md`). S75 landed C9's third part: the review
  residuals (`6311f58`), SPEC-024 Amendment 2026-11-16, the step detected once
  the setup is installed and the setup's action as the purge's guard, approved
  by Manuel (`205c5f4`), and the bundle's step with `package-ci`'s tests
  (`ad8050d`), seen red first on probes #138 and #140
  (`docs/handoff-session-75.md`). C9 is done. S76 closed #163 (SPEC-024
  Amendment 2026-11-16 (second), `9f2a780`; the custody fix, `d333442`) and
  planned C10, the runbooks, in five commits (`docs/handoff-session-76.md`).
  S77 landed C10's first, `install.md`'s endpoint on the setup (`fdd0ea5`,
  `docs/handoff-session-77.md`); S78 its second, the uninstallation and the
  purge in `install.md` (`14afeb3`, `docs/handoff-session-78.md`); S79 its third, the
  agent's upgrade in `upgrade.md` (`1a04d1b`, `docs/handoff-session-79.md`), and #165's
  in-place edit of `agent.toml` in `configuration.md` (`711f8cb`); S80 its fifth, the
  disclosures (`241d14e`), after SPEC-024 Amendment 2026-11-17 (`a4bb95a`, Manuel's M1 and
  M2, with the release's images job after the agent's, `12b1d0b`), and designed its fourth, the
  migration's runbook and the repairs, on three elevated readings (`docs/handoff-session-80.md`);
  S81 wrote commit 4 and SPEC-024 Amendment 2026-11-18 on two branches, after reading 4, and
  checkpointed when a second review found its repair primitives need a redesign
  (`docs/handoff-session-81.md`); S82 redesigned them as a verb of `cg-setup`, `cg-setup custody`,
  on Manuel's choices, in SPEC-024 Amendment 2026-11-19, which he approved (`b2fbb1a`,
  `docs/handoff-session-82.md`); S83 landed the verb's first two commits, the product's names
  in one module and the handle primitives, and stopped before the third on four points of the
  amendment's fresh reading (#169, `docs/handoff-session-83.md`); S84 settled them in SPEC-024
  Amendment 2026-11-19 (second), which Manuel approved (`0a3c64a`, `docs/handoff-session-84.md`);
  S85, on Manuel's choices of 2026-11-20, made the console installation a
  development layout outside the product (SPEC-024 Amendment 2026-11-20, with
  the threat model's; `9f34228`, approved by Manuel,
  `docs/handoff-session-85.md`): the migration's triggers are to be refused, by that
  amendment's point 2's code, and its code kept dormant; R1 and #87 close by
  scope; C10's fourth commit is not landed, and
  the custody verb, reduced to the setup's hosts, moves after F3 and F4
  (*The remaining order to sale*, below). S86 landed that point 2's code
  and the runbooks with it (`8ea9a8e` to `9bd8f83`) and #167's fixes for
  every installation (`7f1b449`), and deleted C10's two branches
  (`docs/handoff-session-86.md`): step 1 is done.
  The phase is four SPECs, F1 to F4 (the order of their remaining work is
  *The remaining order to sale*, below):
  - F1, SPEC-023: the server's installation (the bundle, the configuration
    and secrets, a credential per service, the proxy, the agents' TLS, the
    images and the release, the forensic anchor, retention);
  - F2, SPEC-024 (contract Accepted, implementation in progress since S50): the agent's
    installer and service mode (ADR-0010 §Decision part 2), key custody (#87)
    and release version (#131). Its Amendment 2026-11-01 decides the
    packaging tool (WiX v7), the place of the real SCM/SYSTEM tests and,
    for F2, the audit-policy and endpoint-dump questions; ADR changes still
    require Manuel's yes;
  - F3: the dashboard's missing pages (TOTP enrollment and users, #83 and
    #98; the login deleting the prior session, #102; the agents and the
    enrollment tokens; the alerts; the export and the report; an incident's
    events, the drill; the playbook records; the password change; since
    S85, the triage of incidents and alerts and a read view of `audit_log`);
  - F4: the agents' certificate renewal (#88), with the rest of #89.

  Criterion 7 is delivered by a timed installation after F1 to F4
  (SPEC-023 deploy_ac_020); the first public release waits for F2 to F4.
- Does: a production compose, operator runbook, config/secrets surface,
  TLS/CA provisioning, published images, and dashboard in compose. Today
  the dev stack (`infra/dev/docker-compose.dev.yml`, "not for production")
  and the bundle (`deploy/docker/`, S46) exist, and no compose file is at
  the root (ADR-0001 Amendment 2026-10-19; debt #12, S47).
- Unblocks: criterion 7 (the "<30-min self-deploy" promise).
- Blocked by: F2's service and SYSTEM tests wait for the probe pull
  request (SPEC-024 Amendment 2026-11-01, point 4; CLAUDE.md's control §1
  now states it); F2's packages wait for the instance lock, the service and
  the logs, the first use of the .NET SDK and WiX being confirmed by Manuel
  on 2026-11-02 (reported with its version and command before it runs); F2's service
  against a real ingest and its endpoint validation wait for the isolated
  Windows machine (SPEC-024 Open question 2); the first release waits for
  F2–F4, #130, the Authenticode decision and Manuel's explicit approval;
  the rest of F, nothing since 2026-10-23. The deployment-contract decisions
  of Part (b), the compose's location (#12) and the forensic trust
  anchoring, which Manuel delegated on 2026-10-14, are decided in ADR-0022
  and its amendments, which he ratified. (B2 option (2)'s audit-policy dependency no
  longer waits here: ADR-0020 ruled the option out.)
- Needs: F2's implementation and Windows/package evidence under SPEC-024,
  F3/F4's SPECs and implementations, the manual endpoint validation,
  and first-release provenance/timed-install evidence. Next in F2: the
  code of SPEC-024 Amendment 2026-11-20's point 2, with the runbooks' lines
  on the console installation, and the fixes of C10's fourth commit that
  hold for every installation (#167); then the custody verb for the setup's
  hosts, after F3 and F4, as the order below gives it. Preserve #59/#50's
  external/isolated-machine limits.
- Carries, from S39 (`docs/handoff-session-39.md` §Debts and the threat
  model's Amendment 2026-10-15): the dashboard's TOTP enrollment and user
  management (#83, with #98; its login and logout landed in S40,
  `1697e60`); dashboard-to-api TLS (#97) is deferred to a multi-host
  deployment, outside the MVP, as ADR-0022 §3 specifies;
  the agents' certificate renewal (#88; the server certificate's reissue
  landed in S40, `b293500`); a Redis user and a Postgres role per
  service (#85, #86; the api's Redis user needs `@scripting`, since its
  login runs `EVAL`); TLS on the enrollment listener (#89); non-root
  containers, and a TLS key file written before `b293500` (#92); Postgres logging without
  parameters (#94); per-service grants and retention for the logon and
  connection telemetry (#95, #47); the bootstrap CLI's password off the
  command line (#77); trusting a relay's private CA (#78); the proxy's
  forwarded address (the `API_TRUSTED_PROXIES` list for its compose,
  SPEC-008's second Amendment 2026-10-15, built in S40 as `c9dad1c`, which
  closed #79; the listed proxies between the dashboard and the api append to
  `X-Forwarded-For` or pass it on unchanged, item 4). From S40
  (`docs/handoff-session-40.md`): the dashboard served only behind a TLS
  proxy (SPEC-009's second Amendment 2026-10-15, item 5) that appends to or
  sets `X-Forwarded-For` (#103), and that either passes the browser's `Host`
  as sent, dropping any `X-Forwarded-Host`, or sets `X-Forwarded-Host` to
  that `Host`; the dashboard's security headers (#104, without
  `Referrer-Policy: no-referrer`); `__Host-` names for the dashboard's
  cookies (#106); a ClickHouse user per service, the api's read-only
  (#108); the detection rules read-only in the image (#109). From S42: the
  retention of the api's request log, which records the requests refused
  for want of a session (SPEC-008 Amendment 2026-10-19, item 3).
- Discharges: `docs/adr/0010-agent-privilege-model-mvp.md:132` (packaging
  SPEC); the `deploy/` placeholders; debt #12.
- Last by dependency.

### The remaining order to sale (S85, 2026-11-20)

Manuel stated the goal on 2026-11-20: an MVP that works on client
companies' computers as soon as it is installed, validated on machines
that simulate them, installed with `setup.exe` as a client installs it,
then sold to enterprises, whose buyer is a security lead and a
data-protection officer. He chose this order that day, each step in the
recommended option:

1. **The console scope.** SPEC-024 Amendment 2026-11-20 and the threat
   model's; then its point 2's code (the migration's triggers and completions
   refused, the 28's line) with the runbooks' lines in one change; and, in a
   change of their own, #167's fixes for every installation, from C10's fourth
   commit (`docs/c10-migration`). Done: `9f34228` (S85), `8ea9a8e` to
   `9bd8f83` and `7f1b449` (S86).
2. **Owner items with calendar time, started now and in parallel:** the
   Authenticode decision and its purchase (ADR-0022 Open question 1; an
   application-control policy such as WDAC may also ask for a signature); #130's legal
   readings; the product's commercial licence and terms; the security
   contact of `SECURITY.md`; the isolated Windows 10, Windows 11 and Server
   2019 machines Manuel provides (M3); and a penetration test.
3. **F3's and F4's contracts together.** How F4 stores the enrollment
   tokens (#89) and revokes an agent shapes F3's tokens and agents pages.
   F3's scope also takes the incidents' and alerts' triage (acknowledge,
   assign, close; the Blueprint's P0) and a read view of `audit_log`
   (Manuel's delegation of 2026-11-20, for the enterprise buyer). A
   departure of F4 from ADR-0004 (a CSR, the CA's lifetime, a revocation
   store across Valkey's per-service prefixes) is an ADR amendment, for
   Manuel's yes. S87: Manuel took the recommendation on each question
   (2026-11-20); the amendments of ADR-0004, ADR-0022 and ADR-0014, the
   threat model's and SPEC-025 (F4) wait on the branch
   `docs/f3-f4-adr-amendments` for his ratification. S88: six more review
   rounds over that branch, and SPEC-026 (F3) with its threat-model amendment
   on `docs/f3-spec-026`, stacked on it; neither branch has yet had a round
   with no List A (`docs/handoff-session-88.md`). S89: four more rounds over
   the ADR branch (now `e62cb09`), the last of them with one item, fixed;
   SPEC-026's seventh round had no List A (`docs/handoff-session-89.md`).
   S90: done. Round 14 had no List A; Manuel ratified both branches on
   2026-11-22, and ADR-0004's, ADR-0022's and ADR-0014's Amendments
   2026-11-20, the threat model's two, SPEC-025 and SPEC-026 landed
   (`51a1cda` to `ac9e604`, `docs/handoff-session-90.md`).
4. **F4's server half** (#89, revocation, the renewal route), then **F3**
   (the api's routes and grants, the pages), then **F4's agent renewal**,
   under the elevated gate. S91: F4's server half done, landed in `9c67d8a`
   to `11c3832` with SPEC-025 Amendment 2026-11-22 (`f6c363b`), the second
   elevated gate green (`docs/handoff-session-91.md`). S92: SPEC-025's
   runbooks landed (`faae8e5`, `e5e207d`), and F3 began with the session
   route and #102 (`d259b31`). S93: the api's half of F3's phase 1, the
   accounts, landed (`5c5f404` to `cbf259e`: migration `0008`, the
   invitations, the reset, the users' lists). S94: the phase's pages
   landed (`9e1965e` to `a053795`: the mutation handlers, the navigation,
   `/account`, `/invitation`, `/users`; #83 and #98 closed), with `url`
   2.5.9 for RUSTSEC-2026-0592 (`cb073b4`). S95: ingest's migration `0011`
   and the detection change landed (`13c69e6`, `ec581c0`) under the elevated
   gate, after the harness's ETW stop (`f715eab`, #174); the triage routes
   and phase 2's pages are next (`docs/handoff-session-95.md`). S96: the
   api's triage routes and the triage history's read landed (`51704a8`,
   `30a8e23`), with R5's threat-model amendment (`445c0a1`) and #176's
   runbook restatement (`baa9c74`, `0354a04`); phase 2's pages are next
   (`docs/handoff-session-96.md`). S97: phase 2's pages landed (`cbd7f4c`,
   `a2f2bf0`, `94d8ca1`: the triage handlers, the downloads, `/incidents`,
   an incident's detail with its controls, `/alerts`), with #177's
   threat-model lines (`3dc6069`); phase 3, the tokens and the agents, is
   next (`docs/handoff-session-97.md`). S98: the dashboard's visual design
   (`ec34c83`, `8c45eca`), RUSTSEC-2026-0620's fix under the elevated gate
   (`f4075a0`), and phase 3's api half but the revocation landed (`c293692`
   to `55c6d46`: the agents' inventory, the enrollment tokens), with #178's
   threat-model lines (`b482426`); the revocation waits for the threat
   model's Amendment 2026-11-30 (SPEC-026), on an owner-review branch, then
   phase 3's pages (`docs/handoff-session-98.md`). S99: F3's pages are all
   built: SPEC-026's Amendment 2026-11-30 (`d16148b`), the revocation's
   route (`e1c2307`), `/agents` and `/tokens` (`39f2a93` to `b7c1a35`, #179
   closed), the audit log's route and `/audit` (`8b6b5cc`, `59beba3`); F4's
   agent renewal, after its SPEC-024 amendment, is next
   (`docs/handoff-session-99.md`). S100: F4 is built: SPEC-024's Amendment
   2026-11-30 (`20dd174`), the identity's next set (`1443171`) and the
   agent's renewal (`d027811`) under the elevated gate, R5 closed, the
   debts #88 and #119 closed and #180 opened; SPEC-026's runbooks branch,
   then step 5, are next (`docs/handoff-session-100.md`). S101:
   SPEC-026's runbooks landed (`7afc173`, `45020e1`, `f874f44`), and
   step 5's contract, SPEC-024's Amendment 2026-12-03 (`1edb56a`), on
   Manuel's choices and approval; the verb's code is next
   (`docs/handoff-session-101.md`).
5. **The custody verb for the setup's hosts** (`show`, `in-place` and
   `aside`, `legacy` folded into `in-place`; #166 and #171), its contract
   restated by SPEC-024's Amendment 2026-12-03: its code, then its
   runbook with the release's asset and the threat model's entries,
   which close #166 and R17. S102: its paragraph C (`981e7d7`, #171
   closed) and `show` (`3d727f2`) landed, and cross-spawn 7.1.2
   (`b0eaff9`); the dry run, `aside`, `in-place` and the runbook are
   next (`docs/handoff-session-102.md`). S103: the dry run (`954c11e`)
   and `aside`'s act (`8c00ffc`) landed, its `package-ci` host tests
   seen red on probe PR #183, and #182 opened; `in-place`'s act, then
   the runbook with the bundle job's custody tests, are next
   (`docs/handoff-session-103.md`). S104: `in-place`'s act (`2efc683`)
   landed, its host tests seen red on probe PR #189, and the bundle job's
   custody tests with #182's tests (`200aba6`), seen red on probe PR #191,
   #182 closed; the release's asset, then the runbook with the threat
   model's entries, are next (`docs/handoff-session-104.md`). S105: the
   release's `cg-setup` asset (`cb77d3b`) and the runbook of J with the
   threat model's Amendment 2026-12-03 (`347425f`) landed, #166 and R17
   closed, and a flake of `etw_reclaim`'s probe fixed (`b6dfc87`): step 5
   is done; step 6 is next (`docs/handoff-session-105.md`).
6. **Release preparation, and v1's product scope** (since Manuel's decisions of 2026-12-15:
   SPEC-030 to SPEC-034; S122 landed SPEC-030 to SPEC-033 with the webhook, `7546e98`, `9066fef`,
   `753cf7d`, under one elevated gate; SPEC-034, wave 2, under a second, `bf3596b`, 34 rules; the
   response channel is v1.1, ADR-0023 ratified, `3652dda`): the protection of `main` with required checks,
   failing closed and compatible with the workflows' path filters (#181,
   SPEC-027's Open question 1; Manuel's D8, 2026-12-04), #162 and #113,
   #42's connection reuse (moved
   here from F4 by Manuel on 2026-11-20), the pre-release sweeps, a sizing
   note from #25, #35 and #61, the agent's SBOM, and signing if bought.
   Since Manuel's answers of 2026-12-05 (`docs/handoff-session-105.md`,
   *After the close*), also: #125's control, the encryption moved from
   Postgres into the services, its contract first; #130's conservative
   notices; and the Authenticode signing, which he buys. S106: the
   contracts of #125 (SPEC-028, with ADR-0022's and ADR-0016's
   amendments), #162 (a SPEC-024 amendment of 2026-12-05) and #130
   (SPEC-029) are on owner review, their code after Manuel's
   ratification; #21's sweep landed (`0192715`), ingest's dead class left
   for the next detection change (`docs/handoff-session-106.md`). CI line
   5: #113 closed (`c69af78`); the bundle job's and `cg-setup`'s SCM
   tests run in shards with gates (`617bf30`, `3197deb`); #181's design
   waits on Manuel (`docs/handoff-ci-line-5.md`). S107: Manuel ratified
   the three contracts ("Ratificó todo") and they landed (`56052ce`,
   `bd953bf`, `b6395fe`); #125's code landed (`d02879b`, `e8f2cbb`),
   closing the threat model's R10; #162's and #130's code is next
   (`docs/handoff-session-107.md`). S108: #162's code landed (`f2fc149`),
   closing it; #130's Windows half (`bd4afdc`, `8fd22d5`) and the proxy's
   Go modules' notices (`4559071`) landed; #130's images' half is next
   (`docs/handoff-session-108.md`). S109: SPEC-029's Amendment 2026-12-05
   landed (`0a7a2da`) and #130's images' half (`c4c1203`, `a60d711`,
   `597d15c`), closing #130 (`docs/handoff-session-109.md`). S110: #42's
   contract (SPEC-003 Amendment 2026-12-06, `849859c`) and code
   (`3917900`) landed, closing #42; the sizing note landed (`2510e93`),
   with N = 500 endpoints per org, Manuel's choice; the sweep closed #39
   (`d4d3b89`); #21 waits for the next detection change
   (`docs/handoff-session-110.md`). S111: r read and #61 measured on the
   development host (no loss up to about 4970 events a second; #61 to
   step 7); #25 and #35's harness found #183 and #184, fixed with their
   contracts (SPEC-016, ADR-0012 and SPEC-018 Amendments 2026-12-06;
   `9847708`, `e11633d`), closing #21 with them; the corrected cycle was
   not measured, the host short of memory; #185, #186, #148 and #132
   closed (`docs/handoff-session-111.md`). S112: #25 and #35 measured on
   the development host at T/2 and T (2T stopped on the disk); #35's
   threshold was met at T with 1 % of the Launches firing, and SPEC-018's
   Amendment 2026-12-07 (`df56525`) and its code (`4533ebe`), with #25's
   change, closed both; the harness landed (`f433976`); #187 and #188
   opened; #133 not reached (`docs/handoff-session-112.md`). S113: the
   weekly `dependency-audit`'s `serde_json` advisories fixed (`716728b`);
   debt #133 closed (SPEC-023 Amendment 2026-12-08, `a79d68c`; `f44e246`);
   debt #187 measured, a projection ruled out and a table not following
   the batch, left for the Linux baseline with #188 (`9afcf84`); debts #189
   and #190 opened (`docs/handoff-session-113.md`). S114: #190's cause
   confirmed (Defender's real-time protection holds the cancellation of a
   waited rename), and #191 opened for SPEC-024's 30 s cancellation on the
   live custody paths; #189 closed (`9d23e32`); #114 closed and #32 narrowed
   to the unclassified 500 (SPEC-017 Amendment 2026-12-08, `d2d6ea8`;
   `97ab1ba`) (`docs/handoff-session-114.md`). S115: debt #191 closed by
   SPEC-024's and the threat model's Amendments 2026-12-08 (`b3926aa`,
   ratified by Manuel), a filter's hold of the 30 s cancellation measured
   on the custody verb's moves alone and declared; debt #190 closed
   (`70070a6`); debt #32 narrowed by SPEC-017's second Amendment 2026-12-08
   (`49be128`) and its code (`7b04161`), an element ClickHouse refuses kept
   apart; debt #192 opened and closed (`f054002`)
   (`docs/handoff-session-115.md`). S116: debt #193 opened and closed
   (`68b3eae`), an exception ClickHouse writes after a result's first rows
   no longer read as a row by the drill, the export, the report or
   detection; debt #180's contract, ADR-0004's and SPEC-025's Amendments
   2026-12-09 (a swap refused as superseded goes back to the older pair),
   on owner review (`docs/handoff-session-116.md`). S117: debt #194 opened and
   closed (SPEC-004 Amendment 2026-12-09, `3ebf7fc`; `444765c`), an
   enrollment's U+0000 written as U+FFFD instead of a `500`; debt #154's
   query records `logman`'s answer and retries WMI's transient (`df4c86d`),
   its cause still open; #180's amendments still on owner review
   (`docs/handoff-session-117.md`). S118: debt #138 closed (SPEC-006
   Amendment 2026-12-09, `dcf203f`; `f42db8b`), detect_ac_001 proving its
   drain and probe; the dependency sweep moved the development packages
   past their advisories (`dcb5524`, #110 narrowed) and the production ones
   past theirs (debt #195 opened and closed, `cdfd947`); debt #196 opened
   and closed (`0a26eec`); after the close, #180's amendments ratified by
   Manuel and landed (`1b5867e`), its code next, and the production audit
   failing from a moderate advisory (`9001899`)
   (`docs/handoff-session-118.md`). S119: debt #180 closed (`6f26033`,
   `c063cda`), a renewed certificate refused as superseded during a swap
   sending the agent back to its older pair, at a start too, with
   renew_ac_014 and the two runbooks; #172 and #66's remainder not yet due
   (`docs/handoff-session-119.md`). S120: none of the items came due; the
   release sizing on SPEC-023's Linux baseline is E1 of step 7's plan,
   on its server host (`docs/handoff-session-120.md`).
7. **Validation on the isolated machines,** with the release's dry-run
   setup installed as a client installs it: install_ac_003, 008 and 016,
   #59, #145 and #50, SPEC-024's Open questions 4 and 5, and the readings
   of R18 (#170), of a policy that re-applies `%ProgramData%`'s ACLs, and
   of a changed service account. S120: its plan,
   [`docs/product/validation-plan.md`](validation-plan.md) (`a5da56f`):
   the lab, the build under test, the experiments E1 to E12 and their
   evidence; the lab waits on Manuel's D1 to D7
   (`docs/handoff-session-120.md`). S121: Manuel's D1 to D7 answered and
   the plan rewritten (`6a29049`): the lab on H3 (S and KVM) and H2,
   the phone's hotspot for the campaign, Microsoft's evaluations, E13;
   its instruments landed, P2 (`d429e49`), P3 (`bca7d07`) and P1
   (`0c71d99`); the lab waits on Manuel's preparation checks
   (`docs/handoff-session-121.md`). S122: the per-run scripts of E2 to E14 prepared before the
   campaign under `harness/lab/` (`bca4117`), E14 the detection simulator
   (`docs/handoff-session-122.md`). S123, 2026-12-20: H3 out of reach,
   Manuel's choice of the lab on H1 (S in a WSL2 distribution) and H2
   (PE), with no virtual machine; what it leaves out is debts #203 and
   #204, and E1's sizing waits for a host of SPEC-023's baseline
   (validation-plan.md, *The lab of 2026-12-20*); its kit P6 and E14's
   simulator landed (`089b24d`, `1a7dbd8`), the WSL2 distribution `cg-lab`
   and the Windows assets 0.9.0 and 0.9.1 made ready; the campaign waits on
   Manuel (`docs/handoff-session-123.md`). S124: the campaign run from 2026-12-20
   to 2026-12-24, with its results in validation-plan.md (*Results of the lab
   of 2026-12-20*); #50 and #61 closed by it and #29 by its fixes; what it did
   not read is in #59, #145, #167, #170, #203, #204 and #206
   (`docs/handoff-session-124.md`).
8. **Manuel's approval, the freeze lifted** as
   `docs/security/release-protection.md` says, the first release,
   deploy_ac_019's release half and deploy_ac_020 from the published
   bundle.
9. **The client-simulation run, the penetration test and the buyer's
   documents** (a data-processing statement, an incident-response runbook
   for CyberGuard itself, a security overview from the threat model, the
   erasure and retention position), then the sale.

### The order to the AI-native SOC (S124, 2026-12-25)

Manuel's order of 2026-12-25 ("acepto ese orden"), for what the Blueprint promises and the
repository does not hold yet: no AI and no UEBA exists (`services/ml/` is a README), SOAR's
containment runs in dry-run only, and the only source of events is the Windows agent. The
Blueprint's §15 leaves UEBA and AI for its Phase 6; this order brings the AI analyst forward,
since it works on the data the product already has.

1. **The v1.1 response** (ADR-0023): isolate a host and kill a process, under a human's
   confirmation. **Landed in Session 125** (SPEC-037, `2612a28`), with the alert of an agent that was
   stopped or an always-on computer that goes silent (SPEC-036, `84e735f`). Its lab session on real
   PCs (E15, E6, E16) was run on 2026-12-26 ([validation plan](validation-plan.md), *Results of the
   lab of 2026-12-26*). It found that an isolation does not cut WSL with mirrored networking; Manuel
   decided that day that it is closed, before the AI's code ("Primera respuesta, yo digo que sí"): since
   `77386e1` (#274) an isolation turns WSL off while it lasts, read on PE on 2026-12-27 (the same plan,
   *Results of 2026-12-27*).
   Steps 7 to 9 above, the validation and the first release, go on in parallel.
2. **The AI analyst:** it summarises an incident, explains it citing its events, proposes the next
   steps and answers questions over the org's events, with read-only access. **Opened in Session 126**
   with Manuel's answers to the questions below. Its contract is ADR-0024, with
   the threat model's amendment and the second filter, ratified by him on 2026-12-26. The triage's SPECs, SPEC-038 (what
   leaves) and SPEC-039 (the service), were accepted that day, and **its code landed in Session 127**
   (`3088df2` to `0145e29`). **Its evaluation passed in Session 129,** at the limit: 113 of 125 attacks, where 113 were
   needed (SPEC-039, second Amendment of 2026-12-31; `ea8d135`). It is off as installed, and no client turns it on
   before TensorX answers in writing and #227 is paid. The investigation follows with a SPEC of its own. **After the triage, the mail** (his answer of 2026-12-26, below).
3. **More data:** files, and a first source that is not the agent. The command line (SPEC-021, §B2)
   was here and goes before the AI's triage (step 2; *The models*, below) since Manuel's answer of
   the same day (§B2): without it the triage sees no link a program is given. **It landed in Session
   125** (SPEC-021's code). SPEC-040's rules read it (§B3), and no model does yet. Sending one to a model is the AI's ADR
   to allow, not SPEC-021's.
4. **UEBA:** baselines per user, host and process (Blueprint §11), with its 14-day warm-up.
5. **XDR and SOAR complete:** endpoint, network, identity and mail correlated; live playbooks; the AI
   investigates each alert and leaves the response prepared for a human to approve.

**A second filter comes with the AI step: Manuel's decision of 2026-12-25.** Before any text of an
event goes to a service outside the client's server, a second and much stricter filter lets through
only what is known to be harmless. SPEC-021's list is not that filter: it hides the secrets it knows
from the client's own server, and says which forms it misses. The contract of the AI step specifies
the second one, and no text of an event leaves before it exists.

What holds in every step: ADR-0005, so no AI output isolates, kills or deletes on its own; an
evaluation over test incidents before each release of an AI function; the events the AI reads are
attacker-controlled text (a file's name can carry an instruction), so it holds no right to act; and
the product is not described as XDR, UEBA or AI before the step that makes it true has landed.

**The models: Manuel's choice of 2026-12-25,** hosted APIs, Mistral's and Jev's, for zero data
retention (ZDR) and European rules ("lo vamos a hacer por api de mistral y jev"). It replaces the
local model of Blueprint §1 and of ADR-0002, whose A4 rejects hosted AI APIs, so it needs an ADR of
its own with that amendment, his to ratify, and the threat model's. What the vendors' pages said that
day, to be read again when the step opens:

- **Mistral.** The EU endpoint, `api.eu.mistral.ai`, costs 10 % more and serves chat with function
  calling; its Agents, Batch and Files features are not regional. The default endpoint promises no
  location. ZDR is requested per account, on pay-as-you-go, for stateless calls, and Mistral may
  refuse it (<https://docs.mistral.ai/inference/regional-inference>,
  <https://docs.mistral.ai/admin/monitor-comply/zero-data-retention>).
- **Jev** (TypeSafe) answers typed questions with probabilities and writes no text, which fits triage
  and not summaries. ZDR is on request. Its privacy policy says it is hosted primarily in the United
  States, and no EU region was found (<https://typesafe.ai/legal/privacy-policy>,
  <https://docs.typesafe.ai/introduction>). **That conflicts with the reason for the choice:** until
  TypeSafe confirms EU processing in writing, or Manuel accepts the transfer, no customer data goes
  to it.

The questions for Manuel, with what he answered on 2026-12-25 and, where it says so, on 2026-12-26:

1. Whose account and key. **Answered:** each client's own.
2. What may leave the server. **Answered:** events with the names of users, computers and internal
   addresses replaced, which the server turns back. A path and a command line hold names too, so the
   second filter above reads them first.
3. Whether the AI is off until an admin of the client turns it on, and what a client that allows no
   egress gets. **Answered (2026-12-26):** off, with two keys: the client's technician writes the API
   key on the server, and then an admin turns it on in the dashboard with a code ("Apagada, con dos
   llaves (Recomendado)"). Clef is used through an API under the client's own account ("Del cliente, y
   le ayudamos (Recomendado)"). A client that lets nothing out keeps the rules, or points the triage at
   a Clef it runs itself.
4. Who triages. **Answered in part:** Jev or Clef, behind one interface, chosen by a measurement over
   the same incidents (he leans to Clef). No customer data goes to Jev until its conflict above is
   solved.
5. When it runs, and the ceiling. **Answered in part:** the triage reads each event as it arrives, and
   what it marks high goes to Mistral 5 to be investigated, in preview too, with the names replaced.
   **The spending (2026-12-26):** no ceiling, notices alone ("Sin tope, solo avisos").
6. What it may read, who may see its answers, and how long questions and answers are kept.
   **Answered (2026-12-26):** the case alone; the triage's mark for whoever sees the alert, the
   investigation for analysts and admins ("Solo el caso; detalle para analistas (Recomendado)"); the
   answers and the copy of what was sent 365 days, and what the triage rates low 30 ("365 días; 30 lo
   que sale bajo (Recomendado)").
7. Where it lives. **Answered (2026-12-26):** a component of its own ("Una pieza aparte
   (Recomendado)"), neither ingest nor the api.

He also asked, for later: a sandbox that opens malware, and reports to INCIBE, the AEPD and the police
that the AI prepares and **a person sends**; and mail inspected before anybody opens it. **The mail has
its place since 2026-12-26** ("Tras el triaje, en dos pasos (Recomendado)"): after the triage, first the
mailboxes' own API (Microsoft 365, Google), then a gateway in front of the mail server, with a contract
of its own. The sandbox and the reports are no phase before he gives them a place.
A new ADR, ADR-0002's amendment and the threat model's still need his "sí" before any code.

### On servers of his own (Manuel, 2026-12-31)

His decision of 2026-12-31: CyberGuard is hosted on a server now, and watches three virtual servers of his
own ("Yo creo que es lo mejor empezar ya a ver en sistemas reales que va funcionando"). When the triage's
evaluation ends the project is consolidated, and the investigator with Mistral is thought through after it.

What the repository holds for it, and what it does not:

- **The server** runs on Linux with Compose, and `docs/operations/install.md` installs it. No version has
  been released: the freeze of version tags stands until Manuel lifts it
  ([release protection](../security/release-protection.md)), so a first installation of his own takes images
  built from `main`, or waits for that word.
- **The agent captures on Windows alone.** On any other system its release build stops with an error
  (`agent/cg-agent/src/etw/session_stub.rs`, `secure_storage.rs`), `rules/linux/` is a README, and the
  Blueprint has a Linux agent as an optional second target of its Phase 3. His three servers run Linux, so
  they cannot be watched before there is a Linux agent: what it captures and how, where it keeps its key, its
  package and service, its rules. It is a new collector, so it needs an ADR that he ratifies. The server has
  to tell a Linux event from a Windows one before that: today it refuses a user that is no SID, and would
  read the rules of Windows over the rest.
- **People's data.** A server that others use has their data in its events: the notices and the records of
  [data protection](../operations/data-protection.md) come before its agent.

The server is a fourth machine, for CyberGuard alone ("me parece bien un cuarto servidor solo para CyberGuard"), so
that whoever enters one of the three cannot turn off what watches it.

**The order is ADR-0025's** (its §11), which he ratified that day ("Sí, a las 8"). It takes the place of the one he had
confirmed first, in which the first Linux agent had the starts of programs and the connections already, and the three
servers waited for them:

1. **The server,** with the Windows computers he already has, so that it runs for days on real use. *S130:* it is bought, and still
   empty; the installation is ready, from `main` at the private version 0.0.1 (`docs/handoff-session-130.md`).
2. **The first Linux agent:** that a server is alive, who enters it by SSH and who uses sudo. Before it, the server
   learns to tell Linux from Windows (SPEC-042), and the agent gets its SPEC, on what was read on 2026-12-31 on a
   machine of each system. It goes on CyberGuard's own server and then, once it has been quiet there for a week, on
   the three servers, one at a time. The first rules over those logons are ADR-0025's Open question 8. *S130:* SPEC-042 is
   whole on `main`, and so are SPEC-043's parts A and B, the service and the journal. Its part C, the package and its
   guide, waits on its branch, and no server gets an agent before it lands.
3. **The test of programs and connections** on a throwaway machine (ADR-0025 §10), and then an ADR of their own.
4. **Programs and connections,** as that ADR decides.

## Out of this plan (post-MVP deferrals — not phases)

- Event firehose (Go, `services/pipeline/`) — see the Scope section
  above. Exit: the event-firehose / NATS ADR with throughput evidence
  (`docs/adr/0007-ingest-language-typescript-mvp.md:36,60`); gate left
  intact by `docs/adr/0012-normalize-before-correlate-pipeline.md:288`.
- Forensic at-rest persistence (MinIO). Exit: a later
  forensic-persistence increment
  (`docs/specs/SPEC-012-forensic-evidence-hashchain.md:32` /
  `docs/specs/SPEC-013-forensic-report-render.md:35`).
- Persistent disk-backed agent buffer. Exit: a dedicated buffer SPEC or a
  superseding ADR (`docs/adr/0009-event-delivery-and-buffer.md:135`).

## Part (b) — owner-STOP decisions

1. RESOLVED (S38, 2026-10-14) — ADR-0002's amendment makes TypeScript
   the server-side default, with the named Go exceptions retained;
   `services/README.md` agrees. Debt #5 remains for the Blueprint's
   service/stage tables, which the Accepted ADR supersedes.
2. RESOLVED (S44, 2026-10-23) — criterion-7 deployment contract: the
   configuration surfaces the client operator sets, the production
   compose's location and the secrets' provisioning are ADR-0022's,
   ratified by Manuel on 2026-10-23, and SPEC-023's, Accepted with it; the
   production compose is `deploy/docker/`'s (ADR-0001 Amendment
   2026-10-19).
3. RESOLVED (S44, 2026-10-23) — forensic trust anchoring: the key's
   fingerprint, recorded outside CyberGuard at installation, and a
   verifier that starts from the record (ADR-0016 Amendment 2026-10-19,
   ratified by Manuel on 2026-10-23 with ADR-0022).
4. RESOLVED (S44, 2026-10-23) — compose basename collision (#12): no
   compose file at the root (ADR-0001 Amendment 2026-10-19, ratified by
   Manuel on 2026-10-23 with ADR-0022); the two stubs removed in S47
   (2026-10-26).
5. RESOLVED (S27, 2026-09-19) — relative order of B2 vs D: D first.
   Owner decision.
6. RESOLVED (S37, 2026-10-13) — B2 capture source vs the deployment
   contract: B2 lands between D and F with option (2) (Security-Auditing
   4688 + audit policy) ruled out, through option (1), the kernel's
   process events joined to Kernel-Process. Owner decision (S36,
   2026-10-11), recorded in ADR-0020, Accepted on 2026-10-13.
7. RESOLVED (S32, 2026-10-04) — an unelevated agent on the normal run
   path exits with code 9 (SPEC-017 §Operational §1). Owner decision.
8. RESOLVED (S36, 2026-10-12) — the rules over the command line and the
   user are a phase of their own right after B2 (§B3), not part of B2.
   Owner decision.
9. RESOLVED for the command line (S128, 2026-12-29) — B3's rule set
   covers ten threats: commands a deception has the user paste; hidden
   or encoded PowerShell; downloads with Windows' own tools; backups
   deleted; the antivirus, the firewall or the logs turned off; theft of
   the system's passwords; persistence by tasks, services or start-up;
   users or administrators created; movement to other computers; and
   data taken out, or tunnels. Owner decision (SPEC-040 *Decision
   record* 1). **Open for the user:** which threats a rule over the SID
   covers, before the SPEC of that half is accepted.
10. RESOLVED (S51, 2026-11-01) — F2's packaging tool (SPEC-024 Open
    question 3): WiX v7, under Manuel's delegation, with his acceptance of
    its EULA and fee, and its toolchain rows (SPEC-024 Amendment 2026-11-01,
    point 1). Only the pin's exact value remains, named by the packaging
    change before WiX is used.
11. RESOLVED (S85, 2026-11-20) — the console installation: a development
    layout outside the product, its migration's triggers to be refused by
    that amendment's point 2's code and its code kept dormant, R1 and #87 closed by scope, the custody verb reduced
    to the setup's hosts and built after F3 and F4, and the remaining order
    to sale above (SPEC-024 Amendment 2026-11-20, with the threat model's).
    Owner decision.
12. OPEN — before the first release and the sale, Manuel's: the
    Authenticode decision (ADR-0022 Open question 1); #130's legal
    readings; the product's commercial licence and terms; the security
    contact; the isolated machines (M3); a penetration test; the
    acceptance or control of #99, #124 and #125, which no delegation
    accepts; and his approval of the release. Manuel answered on
    2026-12-05 (`docs/handoff-session-105.md`, *After the close*): #99
    accepted for the first release, the CA's separation before general
    availability; #124 accepted; #125 controlled before the release, the
    encryption moving from Postgres into the services (step 6); the threat
    model's record by an amendment he ratifies; Authenticode bought before
    the release; #130
    read conservatively in step 6, then by a lawyer before the sale; the
    security contact `contacto@cyberguard.es`; the isolated machine a
    physical one he prepares. Still open: the commercial licence and
    terms, the penetration test, and his approval of the release.

Manuel delegated §1–§4 to Claude Code on 2026-10-14 ("lo que este
pendiente de mi decidelo tu en base al beneficio del proyecto"). They are
decided for an enterprise buyer: a security lead and a data-protection
officer.

- §1 is implemented by ADR-0002's Amendment 2026-10-14, ratified that day;
  its Go firehose stays behind its exit. The Blueprint remainder is #5.
- §2–§4 are decided by ADR-0022 and the relevant ADR amendments, ratified
  on 2026-10-23, and SPEC-023, Accepted with them.
- Those ADR decisions no longer wait for ratification. A new ADR or a new
  amendment still needs Manuel's explicit "sí" before it is Accepted.

§5–§8, §10 and §11 are resolved (above). §9 is open again since B2 was
reopened (S125), and §12 is open.
