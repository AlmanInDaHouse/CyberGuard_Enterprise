# Validation plan: roadmap step 7, the isolated machines

Session 120 wrote this plan for roadmap step 7 (`docs/product/roadmap.md:783`): the validation
on isolated machines, "with the release's dry-run setup installed as a client installs it". It
states what the step must show, the lab it runs in, the build under test, each experiment with the
criterion or debt it serves and the evidence it records, the order of the campaign, and what waits
on Manuel. It changes no code and no contract. Where an experiment needs an instrument the
repository does not hold, it says so (*What Claude Code prepares*).

The lab also serves steps 8 and 9: deploy_ac_020 from the published bundle, the client-simulation
run and the penetration test can run in it.

## What step 7 must show

| Item | What it needs | Source | Experiment |
|---|---|---|---|
| install_ac_003 | A fresh installation against a real ingest: one enrollment, the identity under SYSTEM, the first secure heartbeat with capture active within 60 s of the configuration's commit, with no interactive session | `docs/specs/SPEC-024-agent-installer-service.md:335`, `:608-613` | E3 |
| install_ac_016 | The endpoint runbook's commands against the packaged artifact, its failure and recovery paths and its read-only audit and dump readings included, on Windows 11, Windows 10 and Server 2019 apart | SPEC-024 `:348`, `:371-374` | E2 |
| #59 | Execution evidence on Windows 10 and Windows Server 2019, editions and builds recorded | `docs/debts.md` #59; SPEC-024 `:371-374` | E2 to E8 on those platforms |
| SPEC-024 Open questions 4 and 5 | The readings of `install.md`'s *Record the endpoint's audit and dump settings*, `LocalDumps` for `cg-setup.exe` too | SPEC-024 `:629-668`, `:2661-2663`; `docs/operations/install.md:703` | E2 |
| #167 | install_ac_016's run of the setup on an endpoint: its 27 "when the agent never enrolled there" | `docs/debts.md` #167 | E2 |
| install_ac_006, install_ac_007 | A real reboot and a real OS shutdown: the identity kept, `SHUTDOWN` within the 60 s deadline during delivery, enrollment and retry waits | SPEC-024 `:338-339`, `:359-363`, `:608-613` | E6 |
| install_ac_008 | Crash recovery at 60, 120 and 300 s and the reset policy; a deliberate stop not restarted; permanent failures neither loop nor enroll again | SPEC-024 `:340` | E5 |
| #145 | A real `SHUTDOWN`, the stop deadline expiring in the capture teardown or at the watchdog, a persistent log failure under the SCM, a rotated production archive | `docs/debts.md` #145 | E6 |
| The *Disposable Windows VM* line | Reboot, killed service, interrupted MSI, rollback and disk-failure experiments | SPEC-024 `:364-367`, `:2465-2468` | E5, E6, E8 |
| #50 | What `EvtNext` returns, and what the agent does, after the Event Log service restarts | `docs/debts.md` #50; `docs/specs/SPEC-020-agent-logon-telemetry-windows-security-log.md:292` | E7 |
| The setup's readings with a real elevation prompt | The wizard's dialog visible, in the foreground, taking the keyboard; its scaling; closing the setup's window while it shows; a cancellation; the unelevated start's duration; whether a process of lower integrity observes the keys typed; Burn's log when started as SYSTEM on the floor's build | SPEC-024 `:1533-1536`, `:1703-1705`, `:2438-2441`, `:2645-2646`, `:2663-2672`, `:2716-2718` | E4; E3 for Burn's log as SYSTEM |
| R18 (#170) | An enrolled endpoint imaged or cloned: what the copy carries, what the server sees, the runbook's lines, the volume's encryption as the control | `docs/debts.md` #170; `docs/operations/agent-identity.md:54` | E9 |
| A policy that re-applies `%ProgramData%`'s ACLs | A reading: what the setup, the service and the custody verb do after it | `docs/handoff-session-85.md:50-51`; roadmap `:786` | E10 |
| A changed service account | A reading: what the service and the setup do when an administrator changes the account | `docs/handoff-session-85.md:50-51`; roadmap `:787` | E11 |
| #61 | The ETW ladder, elevated, on a Windows host with four or more logical processors, against a server; P read on representative hosts | `docs/product/sizing-note.md:222-251`, `:276-277` | E12 |

Not in the lab:

- **The legacy migration** of SPEC-024 `:1099` and `:1334`: since SPEC-024's Amendment 2026-11-20 the
  setup refuses a console installation with 28, a development layout the product does not adopt
  (`install.md:485`, `:511`).
- **The setup's code 20**, a Windows 10 build below 17763: no machine of the lab runs one. A Windows
  10 1803 image would read it.
- **#51**, the S4U success on a domain-joined host: it concerns the elevated gate's tests, which need
  the repository's toolchain on the host, not the product on an endpoint.
- **deploy_ac_020 and the published assets' verification** (*Download the release*, *Verify the
  files*, `install.md:67`, `:91`): step 8's, from the published release.

## The lab

### Roles

| Role | Platform | Why |
|---|---|---|
| S, the server | Linux x86-64, Ubuntu Server 24.04 LTS, rootful Docker Engine 29.1.2 or later, Compose 2.40.3 or later | SPEC-023's supported baseline (`docs/specs/SPEC-023-production-deployment.md:585`); deploy-ci's runner is `ubuntu-24.04`. The real ingest of E3, and step 6's release sizing (#187, #188) |
| DC | Windows Server 2019, domain controller, DNS, an enterprise certification authority | The domain: Group Policy's audit policy (SPEC-024 `:641`), E10's policy, the dashboard's certificate |
| V-2019 | Windows Server 2019 Standard, Desktop Experience, member server | #59's Server 2019; build 17763, the setup's floor (`install.md:57`) |
| V-10 | Windows 10 22H2 (build 19045), Pro or Enterprise, or Enterprise LTSC 2021 (19044) under D5's evaluation; member | #59's Windows 10; the disposable twin of P-10 |
| V-11 | Windows 11 24H2 or later, Pro or Enterprise, member, virtual TPM and Secure Boot | The disposable twin of P-11 |
| P-11 | Windows 11 on a physical laptop, member, TPM 2.0, BitLocker | Real hardware: E12's numbers, the volume's encryption for E9, a real power loss |
| P-10 | Windows 10, as V-10, on a physical computer, member | Real hardware for #59's Windows 10; a low-memory endpoint (8 GB) |

The virtual machines carry the destructive experiments (E5, E6, E8) and the clone (E9), each from a
checkpoint taken before it: SPEC-024's *Disposable Windows VM* line. The physical machines carry
E2, E3, E4 and E12 as a client's computers run them. Every endpoint is a domain member, its user a
standard domain user, Microsoft Defender's real-time protection on as Windows installs it, and
Windows Update applied as far as the edition's servicing reaches. The build recorded for #59 is the
one each machine runs.

The checkpoints are Hyper-V's production checkpoints, its default, which boot the machine anew when
it is reverted. A checkpoint that saves the running state resumes the agent's process, and can
raise the server's `interleaved_process` copy signal on that agent
(`docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:169`, `:241`). A copy signal after a revert is
recorded, not read as E9's.

### The hardware (D1, for Manuel to choose)

Manuel's machines on 2026-12-09:

- **M**, the Master's laptop: AMD Ryzen AI 5 330 (4 cores, 8 threads), Radeon 820M, 32 GB.
- **H1**, a desktop: AMD Ryzen 5 5500 (6 cores, 12 threads), 16 GB, a discrete GPU of 8 GB.
- **H2**, a computer with 8 GB and a GPU of 4 GB.
- **H3**, a laptop with an Intel Core i5, 16 GB and a GPU of 8 GB.

No part of the product or of its tests uses a GPU.

**Recommended allocation:**

| Machine | Role | Load |
|---|---|---|
| H1 | S, bare metal | The stack; step 6's sizing harness before the stack's installation |
| M | Hyper-V host: DC, V-2019, V-10, V-11 | About 14 to 16 GB of virtual machines (DC 2 to 4 GB, each other 4 GB, 2 virtual processors each) and about 300 GB of disk for them and their checkpoints |
| H3 | P-11 | A clean installation |
| H2 | P-10 | A clean installation |

**Discarded:**

- **The three endpoints on M alone.** It gives the functional matrix and the checkpoints. But it gives
  no physical endpoint (no TPM-backed BitLocker, no power loss, no hardware a client runs), its
  four shared cores make E12's numbers worthless, and the server would still need a host of its
  own.
- **The three home computers alone, bare metal.** H1 is the only one fit for the server, which
  leaves two physical machines for four Windows roles, with no checkpoints for the destructive
  experiments and a disk image for each reset.
- **The server as a virtual machine on M.** It shares M's cores with the endpoints, so step 6's sizing
  numbers would not be the host's.

This keeps Manuel's answer of 2026-12-05, "Otra máquina física" (`docs/handoff-session-105.md:374`),
for the endpoints a client runs, and adds the virtual machines SPEC-024's *Disposable Windows VM* line
asks for. Server 2019, which enterprises mostly run virtualized, is a virtual machine.

### The network

- **A segment of its own.** The lab sits behind a router of its own: NAT to the internet, outbound
  traffic to the home network's range blocked, and every machine wired. On M, Hyper-V's external
  switch is bound to a wired adapter (USB, if M has no port).
- **Its own credentials.** The test domain, its certification authority, the clones and the broken
  states of E5 to E11 stay in the lab. No personal account or password is used in it.
- **Internet.**
  - Windows activation, Windows Update and the image builds need it. A Server 2019 evaluation
    activates online within its first 10 days.
  - SmartScreen's reputation check, part of a client's installation, needs it too.
- **Static addresses** for S and DC. DHCP from the router for the rest, with DNS pointing at DC.
- **Names.** The domain is `cglab.internal` (`.internal` is reserved for private use). S is
  `cyberguard.cglab.internal` in DC's zone, both for `CG_DASHBOARD_HOSTNAME` and in
  `CG_AGENT_SERVER_NAMES` (`install.md:41-42`).
- **Time.** DC takes NTP from the internet; the members take it from DC, and S's NTP client points
  at DC too, so that E3 compares two clocks of one source (`install.md:59`).
- **The dashboard's certificate.** `CG_TLS_MODE=provided` with a certificate DC's enterprise CA
  issues, whose root the members trust through the domain. Production uses `provided`; `internal`
  is for an evaluation (`install.md:145-146`).

### Preparation checks

Manuel runs these on each Windows machine, in an elevated Windows PowerShell, and returns the
output:

```powershell
Get-ComputerInfo | Select-Object WindowsProductName, WindowsEditionId, OsBuildNumber, OsHardwareAbstractionLayer, CsNumberOfLogicalProcessors, CsTotalPhysicalMemory
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors
Get-PSDrive C | Select-Object Used, Free
Get-Tpm | Select-Object TpmPresent, TpmReady
Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus
Get-MpComputerStatus | Select-Object AMProductVersion, RealTimeProtectionEnabled, IsTamperProtected
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed
```

On M also:

- `Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All`. Hyper-V needs Pro,
  Education or Enterprise; Home has none.
- Task Manager's *Memory* page, its *Hardware reserved* line: the memory the GPU holds back from
  the 32 GB.

On H1, before Ubuntu's installation: its disk, an SSD with about 250 GB for Docker's data, read
from Windows' `Get-PhysicalDisk | Select-Object FriendlyName, MediaType, Size` or the firmware.
After it:

```sh
docker version --format 'Docker Engine {{.Server.Version}}'
docker compose version
nproc; free -g; df -h /var/lib/docker
timedatectl show-timesync --all
```

## The build under test

- **One commit of `main`, all of whose CI is green.** Its full SHA and tree are recorded once and
  stand for every machine.
- **The Windows assets at two adjacent dry-run versions,** `0.9.0` and `0.9.1`: below any first
  release, so step 8's release can upgrade the lab's endpoints. Claude Code builds them on the
  development host, as `deploy/windows/README.md`'s *The release* gives it, once per version, and
  records each asset's SHA-256. The newer one serves install_ac_011's adjacent-version upgrade
  (`docs/operations/upgrade.md:184`) and *No downgrade* (`:294`). The assets are unsigned until the
  Authenticode certificate exists (D-signing).
- **The server's images,** built on S from that commit's `git archive`, so S needs no repository
  credential:
  - as deploy-ci's `images` job builds them (`.github/workflows/deploy-ci.yml:104-114`), with
    `CG_VERSION` the dry-run version;
  - tagged as the bundle's compose names them, `ghcr.io/almanindahouse/cyberguard-<name>:unreleased`
    (`deploy/docker/docker-compose.yml:42`, `:75`, `:104`, `:145`).
- **The server's bundle,** `deploy/docker/` from the same archive, installed as `install.md` gives
  it from *Unpack the bundle* (`:108`) on.
- **The endpoint's copy of the setup.** Each endpoint downloads it in its browser from a lab web
  server reached by a dotted name, which Windows places in the Internet zone, so the file carries
  the Mark of the Web as a client's download does.

## The evidence

Each experiment's evidence, on each machine:

- **The build.** The commit and tree, and the SHA-256 of the setup and of the installed
  `cg-agent.exe`.
- **The machine.** Edition, build and UBR; Defender's product version and real-time protection;
  elevation (`whoami /groups`, the mandatory level); the clock's source (`w32tm /query /source`).
- **The run.** The literal lines of each command, the exit codes, and the timestamps the criterion
  needs.
- **The cleanup** and the state left.

Claude Code writes each run as a script, `C:\tmp\s<N>-e<k>-<machine>.ps1`, each command's output
saved by `Tee-Object` under the machine's `C:\cg-evidence\` (as CLAUDE.md's *Environment facts*
gives the elevated gate), and gives Manuel the one line that runs it. Manuel copies the logs to the
development host's `C:\tmp\`, and Claude Code reads them.

The session's handoff records the literal result lines; raw logs are not committed. A debt closes
with the evidence that meets its row, or takes the change its reading decided, under a contract of
its own.

## The experiments

Each names its machines, what it runs and what it records.

### E1: the server

On S:

1. **The sizing.** Step 6's release sizing first, on the empty host, before the stack is installed:
   the harness of `services/ingest/bench/README.md` at N = 500, at T and 2T with the 2026-12-07
   driver (Manuel's choice of 2026-12-08, `docs/debts.md` #187), the parts, merges and disk read
   for #188. It decides #187 and #188 and gives the release's numbers. This is roadmap step 6's
   item, "Roadmap step 6's release sizing on SPEC-023's Linux baseline" (`docs/debts.md` #188), run
   here because S is its host; step 7's experiments follow it.
2. **The installation.** `install.md` from *Unpack the bundle* to *Create the first admin*
   (`:108` to `:279`), with `provided` TLS.
3. **The record.** Docker's and Compose's versions, and the forensic key's fingerprint (`:260`).

### E2: the endpoint runbook (install_ac_016, #59, Open questions 4 and 5, #167)

On V-2019, V-10, V-11, P-10 and P-11, each from a clean state.

**The installation:**

- with a bootstrap file (`install.md:378`), then its result (`:464`) and Burn's log (`:627`);
- *Check that the agent reports* (`:643`): each of the three capture classes seen on the dashboard;
- *Record the endpoint's audit and dump settings* (`:703`), with `LocalDumps` for `cg-setup.exe`
  too (SPEC-024 `:2661-2663`). It records each subcategory's success and failure apart, and
  coverage absent or unknown. DC's policy is the one Group Policy applies.

**Service and upgrade:**

- *The agent's service* (`:742`) and *The agent's exit codes* (`:754`);
- the setup run again on an enrolled endpoint;
- the upgrade from `0.9.0` to `0.9.1` (`upgrade.md:184` to `:304`), then `0.9.0` refused (`:294`).

**Uninstallation and purge:**

- *The default uninstallation* (`install.md:805`), then a reinstallation that reuses the identity
  (install_ac_012);
- *The purge* (`:826`) with the agent revoked first, and an installation with a new token.

**Repair:** the custody verb's `show` and dry run on a healthy endpoint (`:502`).

**The failure paths** of install_ac_002 and the setup's table (`:464`), each before any enrollment:

- a wrong anchor fingerprint;
- an `http://` URL;
- a bootstrap file another account can write;
- a pre-created `C:\CyberGuardSetup` (`install.md:338`);
- a token another endpoint has used.

**#167's subject:** a hand-made `C:\ProgramData\CyberGuard` whose DACL is changed, on an endpoint
where the agent never enrolled, read against the setup's 27.

**Records:** SPEC-024 `:348`'s list. install_ac_001 and install_ac_004 are read on the installed
service: the service's account and path, and a standard domain user's effective access to the
identity, configuration and staging. That reading is the run that confirms #87's evidence, and R1
reopens if it does not (SPEC-024 `:4318-4322`).

### E3: the first heartbeat within 60 s (install_ac_003)

On V-11, V-10 and V-2019, each from a clean checkpoint, and on P-11 and P-10 as their first
installation, from which E2 goes on:

- **The trigger.** The setup is run as SYSTEM by a computer-startup script that a Group Policy
  object assigns, as a deployment tool runs it (SPEC-024 `:2434`), with no user logged on.
- **On V-2019, build 17763:** where Burn writes its log when started so, SYSTEM's
  `%SystemRoot%\SystemTemp` or another folder (SPEC-024 `:2438-2441`).
- **The timing.**
  - The configuration's commit is read from the setup's record or Burn's log.
  - The first secure heartbeat is read from ingest's log on S, through `docker compose logs`, on
    S's clock, which is synchronized with DC's.
  - The difference between them is at most 60 s.
- **One enrollment.** The server lists exactly one agent for the host.

### E4: the setup with a real elevation prompt (SPEC-024's isolated-machine readings)

On P-11 and V-2019, from an administrator's desktop, the setup downloaded with the Mark of the Web:

- **SmartScreen's prompt** for the unsigned setup, recorded as a client meets it.
- **The wizard started without elevation**, then the UAC prompt.
  - Does the dialog show above the setup's window and take the keyboard at once, or after one click
    on it or its taskbar button (SPEC-024 `:2665-2672`)?
  - If it does not, item 1's choice reopens for the wizard.
- **Scaling.** The display at 100 %, 150 % and 200 %.
- **Closing the setup's window** while the dialog shows.
- **Cancellations.**
  - A cancellation during preflight.
  - A declined elevation prompt: the code read, against `install.md:473`'s 1602 and SPEC-024
    `:2381`'s 1223, which differ.
- **The unelevated start's duration** while the dialog waits (`:2645-2646`).
- **The wizard's first heartbeat** within 60 s of the configuration's commit, timed as E3 times it
  (`:1703-1705`).
- **The dialog's keys.** Does a process of medium or low integrity in the session observe the keys
  typed into the dialog (`:2663-2664`)? Read with the observer of *What Claude Code prepares*.

### E5: crash recovery (install_ac_008)

On V-10 and V-2019, each from a checkpoint:

- **Killing the service's process** (`taskkill /F`) three times. The restarts are expected after
  60, 120 and 300 s, then the reset period.
- **A deliberate stop** is not restarted.
- **Permanent failures**, each from the checkpoint:
  - a configuration it refuses;
  - an identity it cannot read;
  - a trust anchor that does not match;
  - the agent revoked on the dashboard.

  Each must end without a loop of restarts and without a new enrollment, its code as *The agent's
  exit codes* (`install.md:754`) gives it.

### E6: reboot, shutdown and the service's limits (install_ac_006, install_ac_007, #145)

On V-10, V-11 and V-2019, each from a checkpoint:

- **A reboot.** The agent's ID and key fingerprint are kept, and the service runs with no user
  logged on.
- **A real OS shutdown** during normal delivery, during enrollment (ingest stopped on S), and during
  a retry wait (the agents' two ports dropped by a `DOCKER-USER` rule on S). Each is read from the service's log and the
  System log: the stop within the 60 s deadline, and the capture teardown and final send in order.
- **A stalled final request.** Ingest's container is paused on S (`docker pause`), then the service
  is stopped. This reads the deadline's expiry and its diagnostics.
- **A persistent log failure under the SCM.** The log's volume is filled on a disposable
  checkpoint.
- **A rotated production archive.** The agent runs until its log rotates: one active file and five
  archives of 10 MiB (install_ac_010).

On P-11 the same reboot and shutdown, and a power loss: the battery removed or the power held off,
then the identity and the buffered events' outcome read.

### E7: the Event Log service restarted (#50)

On V-10 and V-2019:

1. The agent runs and reports logons.
2. `Restart-Service EventLog -Force` is run.
3. A logon is caused (a domain user's interactive logon).

The reading is whether it reaches the server, and what the agent logs about its subscription
(SPEC-020 `:292`). A logon not delivered with nothing logged is #50's defect, for a change under a
contract of its own.

### E8: interrupted installations, rollback and disk failure (*Disposable Windows VM*)

On V-10 and V-11, each from a checkpoint:

- the virtual machine powered off during the MSI's transaction, then booted;
- `msiexec` killed during the installation;
- an upgrade interrupted the same ways;
- the setup run with less free space than its payload.

Each records the state the next setup or the custody verb's `show` reads, and the runbook's way
back.

### E9: an enrolled endpoint copied (R18, #170)

- **V-11, cloned.** An enrolled V-11 is exported and imported as a copy, with its disk unchanged,
  and both copies boot on the lab's network. The reading:
  - the server's copy signal and what the dashboard shows (SPEC-025 §Operational §6). With both
    copies heartbeating in turn, the signal expected is `interleaved_process`
    (`docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:167`);
    `superseded_certificate` needs a renewal first, from 45 days before the certificate's end;
  - `agent-identity.md`'s *A copied identity* (`:54`), followed to its end: revocation, purge and
    a new installation.
- **V-11, read offline.** Its disk, unencrypted, is mounted on M, and what an offline reader finds
  of the identity's files and their protection is recorded.
- **P-11, encrypted.** BitLocker is on with the TPM, the machine boots from external media, and the
  system volume is shown unreadable: the control `install.md` names.

### E10: a policy that re-applies `%ProgramData%`'s ACLs

On V-10, enrolled:

1. A Group Policy object on DC sets `%ProgramData%`'s permissions with *Replace existing
   permissions on all subfolders and files*.
2. `gpupdate /force` is run, then a restart.
3. The readings:
   - `C:\ProgramData\CyberGuard`'s owner and DACL after the policy;
   - the service's start and its code;
   - the setup's result on a rerun;
   - the custody verb's `show` and dry run (`install.md:502`);
   - whether the runbook brings the endpoint back.

### E11: a changed service account

On V-10, enrolled:

1. An administrator changes `CyberGuardAgent`'s account to another (`sc.exe config CyberGuardAgent
   obj=`), then restarts the service.
2. The readings:
   - the service's code and log;
   - the setup's 26 on a rerun (`install.md:483`);
   - the runbook's way back to LocalSystem;
   - whether the identity, sealed in machine scope, is still used without a new enrollment
     (`docs/specs/SPEC-002-agent-enrollment.md:260`).

### E12: the ETW buffering mode (#61)

On P-11 and P-10, if each has four or more logical processors:

1. **P.** Read during an hour of an ordinary user's work, with the agent installed by the setup.
2. **The ladder.** The sizing note's ladder (`sizing-note.md:222-230`), elevated, the agent reporting
   to S.
3. **The comparison.**
   - What arrives in `cges_events` on S, against what the generators made.
   - `logman query CGAgent-KernelProcess -ets` before and after each step.
   - The agent's "ETW reported lost events" line.
   - `events_dropped_total`.
4. **The threshold** (`sizing-note.md:232-242`) decides the change, under a SPEC-017 amendment.

## The order of the campaign

1. **The lab.** Manuel builds it (D1 to D5) and returns the preparation checks.
2. **Claude Code's preparation:** the scripts, the instruments and the build (*What Claude Code
   prepares*).
3. **E1** on S.
4. **E2 and E3 on V-11,** the platform closest to the development host's evidence; then V-10, V-2019,
   P-11 and P-10. #59 closes with V-10's or P-10's and V-2019's runs.
5. **E4** on P-11 and V-2019.
6. **E5, E6 and E8,** on the virtual machines from their checkpoints, then E6's physical part on P-11.
7. **E7, E9, E10 and E11.**
8. **E12** on P-11 and P-10.
9. **With the Authenticode certificate** (D-signing): E2's installation path and E4's SmartScreen
   reading again, with the signed setup.

Each step is a session, or several. Its handoff records the evidence and the debts closed or
changed.

## What Claude Code prepares

- **P1: the scripts** of each experiment and machine, as *The evidence* says.
- **P2: E12's instrument against a deployed server.** Today's `measure-61.test.ts` runs the agent
  against an in-process ingest over local testcontainers backends
  (`services/ingest/bench/measure/measure-61.test.ts:8`; `services/ingest/bench/README.md:63-71`),
  so on an endpoint it would need Docker.
  - The instrument for the lab drives the agent the setup installed, reports to S, and counts on S's
    ClickHouse.
  - Its generators run on the endpoint, which runs only what the measurement needs, removed after
    it and recorded.
  - It is a change of its own, `measure-r` with it for P.
- **P3: E4's observer.** A program run in the administrator's session at medium and at low integrity.
  It tries to read the keys typed into the dialog with a low-level keyboard hook and with
  `GetAsyncKeyState`, and reports what it saw. It stays in the lab and is not part of the product.
- **P4: the build,** with the SHA-256 of each asset.

## What waits on Manuel

- **D1: the hardware allocation.** Recommended: H1 as S, M as the Hyper-V host of DC, V-2019, V-10
  and V-11, H3 as P-11, H2 as P-10 (*The hardware*).
- **D2: M.**
  - Whether a laptop of the Master's may run a commercial product's validation under its terms of
    use, and whether an institution manages it. A device management or security agent of the
    institution changes what the lab measures on the host.
  - Its Windows edition (Hyper-V), its free disk and its reserved memory.
- **D3: H2 and H3 installed anew.** Their current contents are lost.
- **D4: the lab's router and, if M needs one, a wired adapter.**
- **D5: the licences.** Windows Server 2019's evaluation lasts 180 days, Windows 11 Enterprise's 90
  days, and Windows 10's evaluation, LTSC 2021, may not be obtainable. Otherwise, licences Manuel
  holds. Each evaluation window must cover the campaign's use of it.
- **D6: readings beyond step 7's list, for a real environment (product scope):**
  - the agent on DC, which enterprises protect first and which has no local accounts;
  - P-11's sleep and resume;
  - WDAC with unsigned and with signed binaries;
  - a pre-created `C:\CyberGuardSetup` (already in E2's failure paths).

  WDAC and the pre-created `C:\CyberGuardSetup` come from `docs/handoff-session-85.md:50-51`'s list
  of host states, of which step 7 took three; the agent on DC and sleep and resume are new.
  Recommended: all of them.
- **D7: Microsoft Defender's automatic sample submission.** It can send the unsigned executables to
  Microsoft, as it will at a client. Recommended: Windows' default.

Decided by Manuel on 2026-12-09:

- the server of E3 is S, a real Linux host;
- the campaign runs with the unsigned dry-run setup now, and E2's installation path and E4's
  SmartScreen reading run again with the signed setup (D-signing);
- a domain whose controller runs Windows Server 2019, the endpoints its members. This plan keeps
  the controller apart from V-2019, which carries the agent: a controller has no local accounts,
  and the agent on it is D6's;
- the experiments run in a window he sets, elevated, by him.
