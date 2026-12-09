# Handoff — Session 120

Session 120, 2026-12-09, ran Session 119's *How Session 120 resumes*.

- **Step 6's items:** none came due.
  - #172: deploy-ci passed on its first attempt in its last 15 runs, and the bundle's tests did
    not change.
  - #66's remainder: `etw_reclaim.rs` did not change.
- **What remains of step 6, and what step 7 needs:** reported to Manuel at the start.
- **The plan:** at his request, roadmap step 7's validation plan, `docs/product/validation-plan.md`.
  It evaluates the machines he offered and records his choices of the day.

No code changed. The CI line had no live session at the push to `main` (`ListAgents` before it),
so there was nobody to message; `main` was read again before the landing.

## Start and resulting state

- **Start:** `main` = `origin/main` = `9cc2ab0`, Session 119's close. The tree was clean, with no
  stash.
  - **Branches:** `main`, and the CI line's worktree `C:/Users/manul/cg-ci-land`, detached at
    `a0214a5` and clean, which `docs/handoff-ci-line-5.md` names. No pull request was open.
  - **The tip's CI.** SPEC-027's tool from `main` (blob `f8cd4e1`; `push --sha 9cc2ab0 --before
    c063cda`) gave `markdown-lint → PASS` (run 48365149973), the rest NOT_APPLICABLE, `Verdict:
    ALL GREEN`.
  - **Counts:** 22 ADRs / 28 SPECs, 36 open debts, no *Known CI debt*. The repo agreed with
    `docs/handoff-session-119.md` and `docs/handoff-ci-line-5.md`.
  - **The Monday weekly runs** of 2026-12-14 do not exist yet (2026-12-09). The last ones, of
    2026-12-07 on `246b37b`, were Session 113's (`716728b`).
- **The terminal** was unelevated: `whoami /groups` from PowerShell gave the medium mandatory
  level, `S-1-16-8192`. C: had 10.2 GB free. No suite ran.
- **Landed on `main`,** one commit per push, CI ALL GREEN on each:

| Commit | How | Change |
|---|---|---|
| `a5da56f` | docs only | roadmap step 7's validation plan |
| this close's commit | docs only | the session's close |

- **Branches at the close:** `main`, and the CI line's `cg-ci-land`, detached at `a0214a5`. The
  reviewer's worktree `C:/Users/manul/cg-s120-review` is removed.
- **Catalogs:** 22 ADRs / 28 SPECs, unchanged.

## Step 6: what remains on Manuel's side

Reported at the start, from the debts register, the CI line's record and Sessions 108 and 118:

- **The release's blockers:**
  - #181's four decisions (`docs/handoff-ci-line-5.md`, *#181*);
  - the Authenticode purchase (ADR-0022 Open question 1);
  - the Linux baseline host for the release sizing, on which #187 and #188 wait;
  - the threat model's R12 amendment, for his reading.
- **Two small decisions parked since Session 108** (`docs/handoff-session-108.md`, *Waiting on
  Manuel* 1 and 2):
  - notices_ac_003's `OSMFEULA.txt` against §1's LF. Recommended: option (a);
  - the engine's header fields.
- **The CI line's:** `schema-validation.yml`'s unpinned `ajv-cli` and `ajv-formats` (recommended:
  pinned in a change of their own), and the monitoring budgets later.
- **With calendar time:** the commercial licence, the penetration test, the lawyer's reading, the
  Windows assets' SBOM.
- **The development host:** the Docker VM's clock and the data disk's compaction.

## The plan (`a5da56f`)

`docs/product/validation-plan.md`, written for roadmap step 7 (`docs/product/roadmap.md:783`):

- **What step 7 must show:** each criterion, debt and reading, with its source. Most came from an
  inventory across SPEC-024's amendments, SPEC-020, the sizing note, the debts and the handoffs.
  - The setup's readings SPEC-024 leaves to the isolated machine are not named in step 7's text:
    the wizard's window with a real elevation prompt, the dialog's keys, the floor's build. They
    are listed with their lines.
  - Out of the lab, with the reason:
    - the legacy migration, refused since SPEC-024's Amendment 2026-11-20;
    - code 20, which no build of the lab reaches;
    - #51, which concerns the gate's tests;
    - deploy_ac_020, which is step 8's.
- **The lab:** seven roles.
  - S, the server, on Ubuntu Server 24.04 with SPEC-023's Docker floor.
  - A domain controller on Windows Server 2019.
  - Three virtual endpoints (V-2019, V-10, V-11), from checkpoints.
  - Two physical endpoints (P-11, P-10).
- **Manuel's machines evaluated, with a recommended allocation (D1):**
  - H1 (Ryzen 5 5500, 16 GB) as S, bare metal;
  - M, the Master's laptop (Ryzen AI 5 330, 4 cores, 32 GB), as the Hyper-V host of the
    controller and the three virtual endpoints;
  - H3 (Core i5 laptop, 16 GB) as P-11, and H2 (8 GB) as P-10.

  Discarded, with the reasons:
  - everything on M (no physical endpoint, four shared cores);
  - the home computers alone (four Windows roles for two machines, and no checkpoints);
  - the server on M (step 6's numbers would not be the host's).
- **The network:**
  - a segment behind a router of its own, cut off from the home network;
  - `cglab.internal`;
  - `CG_TLS_MODE=provided` with a certificate from the controller's enterprise CA.
- **The build:**
  - the Windows assets at `0.9.0` and `0.9.1`, built as `deploy/windows/README.md`'s *The release*
    gives it;
  - the images built on S from a `git archive` of the same commit, tagged as the compose names
    them.
- **The experiments:** E1 (the server, after step 6's sizing on the empty host) to E12 (#61 on the
  physical endpoints). Each names its machines, its steps and its record.
- **What Claude Code prepares:**
  - the scripts;
  - #61's instrument against a deployed server, since `measure-61.test.ts` needs local Docker;
  - E4's observer of the dialog's keys;
  - the build.
- **What waits on Manuel:** D1 to D7.

## Decisions

### Manuel's

On 2026-12-09, answering the start's report:

- **"Sí, redacta el plan del paso 7".**
- **The hardware:** he offered M, H1, H2 and H3, for the plan to evaluate. He has not chosen yet
  (D1).
- **The server of the real ingest:** "sigo tu recomendacion, recuerda que esto tiene que funcionar
  en entornos reales". It is the Linux baseline host.
- **The signature:** the campaign runs now with the unsigned setup, and the installation path runs
  again signed. "sigo tu recomendacion".
- **The domain:** a domain whose controller runs Windows Server 2019, with the Windows 10 and 11
  endpoints joined. "sigo tu recomendacion".
- **The window and the elevated runs:** by him. "sigo tu recomendacion".

### Anticipated (Claude Code)

1. **The plan in `docs/product/`, beside the sizing note.** Discarded: `docs/operations/`, whose
   runbooks CI tests read, and a SPEC, since the plan sets no requirement.
2. **The controller apart from V-2019.** This refines the recommendation Manuel took: a controller
   has no local accounts, and enterprises run the agent mostly on member servers. The agent on the
   controller is D6. Discarded: the agent's Server 2019 runs on the controller itself.
3. **Virtual twins of the physical endpoints for the destructive experiments.** This keeps Manuel's
   answer of 2026-12-05, "Otra máquina física", for the endpoints a client runs, and adds SPEC-024's
   *Disposable Windows VM* line. Discarded: destructive experiments on the physical machines, which
   would need a disk image for each reset.
4. **Two dry-run versions below any first release,** so that step 8's release can upgrade the lab.
   Discarded: CI's fixture `1.2.3` and `1.2.4`.
5. **#61 on the physical endpoints, against S, with an instrument of its own.** Discarded: Docker on
   an endpoint, which a client's endpoint does not run.
6. **Hyper-V's production checkpoints,** which boot anew on a revert. Discarded: standard
   checkpoints, whose revert resumes the agent's process and can raise `interleaved_process`
   (*The review*).

### Reactive corrections

- **Ten of SPEC-024's line ranges** were off by one or two lines in the draft. Each was read again
  and corrected before the commit, and so was the bench citation of #61's instrument.
- **D6's attribution:** the draft said the agent on the controller and sleep and resume came from
  Session 85's list. They are new; that list holds WDAC and the pre-created `C:\CyberGuardSetup`.
- **E1's sizing:** the draft ran `0.5,1,2,4`, but Manuel chose T and 2T on 2026-12-08.
- **E2's "expired token":** it became a token another endpoint has used, which the lab can make.

## The review (CLAUDE.md compensating control 5)

The plan is neither a SPEC nor an ADR. Because it fixes what closes each debt of step 7, it was
reviewed as a contract text.

1. **Claude Code's own pass.** Each `path:line` the draft cited was printed and read. Ten line
   ranges of SPEC-024 and the bench citation were corrected; D6's attribution, E1's sizing and E2's
   token were corrected (*Reactive corrections*).
2. **The fresh reviewer.** Then a fresh Sonnet reviewer read it with the fixed text prompt:
   - committed locally as `f99985f`, not pushed;
   - in the worktree `C:/Users/manul/cg-s120-review`, detached at that commit;
   - checked after the review (HEAD `f99985f`, status empty, no junction), then removed.
3. **The landing.** The fixes were folded into the unpushed commit, which landed as `a5da56f`.

### The reviewer

**List A, three items, each fixed before the landing:**

1. **E3's machines.** E3 named only the virtual machines, while the roles and the campaign's order
   run it on the physical ones too.
   - Fixed: E3 runs on P-11 and P-10 as their first installation, from which E2 goes on.
2. **"The hardware (Manuel's choice, D1)".** The heading claimed a choice the plan lists as
   waiting.
   - Fixed: "D1, for Manuel to choose".
3. **Burn's log as SYSTEM.** The draft read it in E4, whose setup starts from an administrator's
   desktop, not as SYSTEM (SPEC-024 `:2438`).
   - Fixed: the reading moved to E3 on V-2019, whose setup Group Policy starts as SYSTEM.

**List B:**

- **Fixed:**
  - **S's clock:** S's NTP client points at DC, so that E3 compares two clocks of one source.
  - **Windows 10's build:**
    - 22H2 (19045), or LTSC 2021 (19044) under D5's evaluation;
    - the build recorded is the one run;
    - Windows Update applied as far as the edition's servicing reaches.
  - **E9's signal:** `interleaved_process` with both copies heartbeating in turn, and
    `superseded_certificate` only after a renewal.
  - **E1:** named as step 6's item on S, citing #188's destination.
  - **H1's disk:** read before Ubuntu's installation.
- **Recorded, not changed:**
  - **1602 against 1223:** `install.md:473` gives 1602 for a declined elevation prompt, and SPEC-024
    `:2381`, unread when written, gives 1223. E4 now reads which, against both.
  - **Session 85's list:** also holds the readings E10 and E11 run. The plan's sentence names what
    step 7 took.
  - **Facts outside the repository:**
    - the evaluation windows and the 10-day activation, from Microsoft's Evaluation Center pages
      read this session;
    - `.internal`'s reservation, not read this session. D5 is Manuel's to confirm against the
      pages he downloads from.

**Found while checking E9, not by the reviewer:** a virtual machine reverted to a checkpoint that
saved the agent's running process can raise `interleaved_process`
(`docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:169`, `:241`). The plan now takes
Hyper-V's production checkpoints, which boot anew on a revert, and records a copy signal after a
revert apart from E9's.

**Its limit.** The reviewer shares Claude Code's model. Manuel's audit of this record is the
backstop.

## Gates and CI

- **markdownlint:** `markdownlint exit=0` on the plan (`0 issues`), and on this close's files.

### CI (the session's ledger, `C:\tmp\s120-ci-ledger.md`)

| SHA | Branch | Event | `--before` | Verdict |
|---|---|---|---|---|
| 9cc2ab0 | main (start) | push | c063cda | ALL GREEN (markdown-lint 48365149973; tool blob f8cd4e1) |
| a5da56f | main (the plan, docs) | push | 9cc2ab0 | ALL GREEN (markdown-lint 48381568565) |

This close's commit is judged by the tool from `main` after its push, and recorded in the ledger.

## Debts

- **Closed:** none. **Opened:** none. **Destinations changed:** none.
- **The plan cites the rows** of debts #50, #59, #61, #145, #167, #170, #187 and #188 as they
  stand.
- **Open at close: 36.**

## Waiting on Manuel

1. **The plan's D1 to D7** (`docs/product/validation-plan.md`, *What waits on Manuel*):
   - the hardware;
   - M's terms of use and edition;
   - H2 and H3 installed anew;
   - the lab's router;
   - the licences;
   - the readings beyond step 7's list;
   - Defender's sample submission.
2. **Step 6's, unchanged** (*Step 6: what remains on Manuel's side*):
   - #181;
   - Authenticode;
   - the Linux baseline host, which D1 makes H1;
   - R12;
   - notices_ac_003 and the engine's header fields;
   - `ajv-cli`;
   - the licence, the pentest and the lawyer;
   - the Windows assets' SBOM;
   - the Docker VM's clock and its disk.

## How Session 121 resumes

1. **Start.**
   - Run the start protocol, and read the CI line's latest record. Message the CI line before any
     push to `main`.
   - The Monday weekly runs of 2026-12-14 (`dependency-audit` and `deploy-ci`): read them, on
     whatever SHA they carry, with step 4.
2. **Step 7's plan.**
   - With Manuel's D1 to D7, update the plan where his choices differ.
   - Then its preparation, *What Claude Code prepares*:
     - P2, #61's instrument against a deployed server, a change of its own;
     - P3, E4's observer;
     - P1, the scripts, E1's first;
     - P4, the build, when the lab is ready.
3. **Roadmap step 6's remaining items,** none of which came due:
   - #172, when the bundle's tests change or the race recurs;
   - #66's remainder, at the next change to `etw_reclaim.rs`.
4. **#187 and #188** wait for the Linux baseline, the plan's E1 on S. #32's remainder stays as
   narrowed. #154 waits for a run that fails it.
5. **Reminders kept from Sessions 113 and 118:**
   - a bump of `next` needs `.github/scripts/vendored-licences.json` reviewed again, and reruns
     the dashboard image's *carries no TypeScript compiler*;
   - a change of a base image needs each root stage's kept list and the images test's `KEPT`
     measured again;
   - no ClickHouse alias may name a column its query filters;
   - a detection test that reads with no settle margin stamps its rows through the insert helpers'
     lead (debt #41), never at ClickHouse's present.
