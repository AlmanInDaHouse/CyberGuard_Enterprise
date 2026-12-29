# Validation plan: roadmap step 7, the isolated machines

Session 120 wrote this plan for roadmap step 7 (`docs/product/roadmap.md:785`): the validation
on isolated machines, "with the release's dry-run setup installed as a client installs it". It
states what the step must show, the lab it runs in, the build under test, each experiment with the
criterion or debt it serves and the evidence it records, the order of the campaign, and what waits
on Manuel. It changes no code and no contract. Where an experiment needs an instrument the
repository does not hold, it says so (*What Claude Code prepares*).

Session 121 rewrote the lab with Manuel's answers to D1 to D7 of 2026-12-09 (*What waits on
Manuel*): two machines of his, H3 and H2, the phone's hotspot as the lab's network, Microsoft's
evaluations as its licences. It also set the contracts of the instruments Claude Code prepares.

Session 122 amended it on 2026-12-15, with Manuel's answers of that day on v1 (*What waits on
Manuel*): the scripts of E1's installation and of E2 to E14 are prepared before the campaign, under
`harness/lab/` (P1.4), and a new experiment, E14, runs v1's detection rules on V-11 against benign
triggers and an hour of ordinary use (P5). The text from before that amendment is kept; each passage
it changed carries a note dated 2026-12-15.

The lab also serves steps 8 and 9: deploy_ac_020 from the published bundle and the client-simulation
run can run in it; the penetration test needs a network of its own (*The network*).

Session 123 amended it on 2026-12-20 with Manuel's choice of that day: H3 cannot be reached, so the
lab is H1, the development host, as the server, and H2 as the one endpoint, with no virtual machine
(*The lab of 2026-12-20*). That section supersedes, where they differ, *The lab*'s roles, hardware,
network, licences and preparation checks, the experiments' machines and the order of the campaign.
What it leaves out is debts #203 and #204, and E1's sizing waits for a host of SPEC-023's baseline
(#187, #188). The text from before is kept; each section it supersedes carries a note dated
2026-12-20. The verdicts are at the end, in *Results of the lab of 2026-12-20*.

## The lab of 2026-12-20

### Manuel's choice

On 2026-12-20 Manuel could not reach H3. Asked whether H1 could be the server and H2 the agent, he
took Session 123's recommendation, "Vale, pues seguimos tu recomendación": H1 as S in a WSL2
distribution of its own, H2 as PE, no virtual machine at first, and what the lab lacks recorded as
debts. His aim, in his words: "que esta prueba sirva para probar lo básico de CyberGuard y poder
seguir con lo de la IA". The campaign reads the product end to end on real hardware: the server's
installation, an endpoint's installation and enrollment, capture, detection, incidents and the
dashboard, the agent across crashes, reboots, shutdowns, sleep and a power loss, and its cost on an
endpoint of 8 GB.

### The machines

| Machine | Role | What it is |
|---|---|---|
| H1, the development host | S, in a WSL2 distribution of its own, `cg-lab`; the lab's web server | AMD Ryzen 5 5500 (6 cores, 12 threads), 15.8 GB, AMD Radeon RX 6600, Windows 11 Home build 26300, 349 GB free on C:, a TP-Link USB Wi-Fi adapter and an Ethernet port; WSL 2.6.3 (read by Session 123 on 2026-12-20) |
| H2 | PE, a clean installation | 8 GB and a GPU of 4 GB; its edition, licence and logical processors from its preparation checks |

M, H3, DC, V-2019, V-10 and V-11 are not in this lab.

- **S.** Ubuntu 24.04 LTS as the WSL2 distribution `cg-lab`, with systemd, rootful Docker Engine
  29.1.2 or later and Compose 2.40.3 or later from Docker's apt repository: SPEC-023's software
  baseline (`docs/specs/SPEC-023-production-deployment.md:585`), on WSL2's kernel inside H1's
  Windows rather than on bare metal. It is not the supported deployment, and each record of the
  campaign says so; the bundle's installation on Ubuntu 24.04 itself stays deploy-ci's, on GitHub's
  `ubuntu-24.04` runner. WSL2's virtual machine keeps its default memory, half of H1's; S's free
  memory is read before each run and recorded with it, as H3's was.
- **The marks.** `cg-lab`'s `/etc/cg-lab/lab-host.json` names the role `S` and the distribution's
  name as `uname -n` prints it; PE's `C:\cg-lab\lab-host.json` names `PE`. H1's Windows carries no
  mark, so every Windows script still refuses there (P1.6).
- **H1's other loads stop during a run.** The self-hosted runner's distribution `cg-ci`, Docker
  Desktop and any build share H1's memory and WSL2's virtual machine, and the runner would draw on
  the phone's data. Manuel stops them before a run (`wsl --terminate cg-ci`, Docker Desktop's own
  quit) and starts them after it; the run's record lists what ran on H1.
- **PE.** Windows 11 if H2's hardware runs it, the version clients buy now, under H2's own licence;
  Windows 10 otherwise, which then gives #59's Windows 10 half. A workgroup computer, its user a
  standard local user: the workgroup case of *Licences*, so E3's trigger is a startup task that
  runs the setup as SYSTEM, and E2 reads the local audit policy. Defender as Windows installs it,
  and BitLocker with the TPM where the edition has it.

### The network

- **The phone's hotspot,** as D4 set it, with H1 and PE its only clients; the preparation on the
  home network.
- **From PE to S.** WSL2 puts `cg-lab` behind a NAT of H1's, so PE cannot reach S's published ports
  as they are. There were two ways, both a change to H1's firewall or WSL2's configuration, which
  needs Manuel's confirmation; on 2026-12-20 he chose A, "La A, adelante":
  - **A, Manuel's choice.** A port proxy on H1 (`netsh interface portproxy`) from H1's hotspot address
    to `cg-lab`'s address, for S's four published ports and the web server's, and an inbound rule
    of Windows Defender Firewall for those ports that admits PE's address alone; both are removed
    after the campaign, and neither `cg-ci` nor WSL2's mode changes. Inside `cg-lab` every
    connection then arrives from the proxy, so the `DOCKER-USER` rule of *The network* cannot tell
    PE apart, and the rule on H1 admits PE alone in its place. `cg-lab`'s address changes when WSL2
    restarts, and the proxy is set again then, recorded. Both need an elevated PowerShell on H1:
    Claude Code writes them as one script, `C:\tmp\s<N>-h1-network.ps1`, with an apply, a status
    and a remove, PE's address and S's ports its parameters, and Manuel runs it, as he runs the
    elevated gate. It is not part of the kit: H1's Windows carries no mark, and the script acts on
    the port proxy's entries and the firewall rule it names alone.
  - **B, discarded.** WSL2's mirrored networking (`networkingMode=mirrored` in `.wslconfig`): every
    distribution, `cg-ci` included, takes H1's interfaces, and inbound connections pass Hyper-V's
    firewall for WSL. It changes the runner's environment, which debt #200 concerns.
- **Names.** No DNS server: PE's `hosts` file maps `cyberguard.cglab.internal` (S, for
  `CG_DASHBOARD_HOSTNAME` and `CG_AGENT_SERVER_NAMES`, `install.md:42-43`) and
  `downloads.cglab.internal` (the lab's web server) to H1's hotspot address, set again when the
  phone changes the subnet. The dotted name keeps the download in the Internet zone, as *The build
  under test* asks.
- **Time.** H1's Windows and PE take Windows' default time source, and `cg-lab` takes H1's clock.
  E3 compares a time on PE with one on S, so each E3 run records, before and after, both machines'
  offsets from one source (`w32tm /stripchart /computer:time.windows.com /samples:3 /dataonly` on H1
  and on PE) and `cg-lab`'s clock against H1's.
- **The dashboard's certificate.** `CG_TLS_MODE=provided` (`install.md:146`), with a certificate for
  `cyberguard.cglab.internal` from a lab CA created on S with `openssl`, its key kept with the
  evidence and its root installed in PE's local machine trust store. The dashboard is read from PE's
  browser; no root is installed on H1.
- **Credentials.** As *The network* gives them: the lab's accounts, PE's local ones among them, are
  its own, and no personal account or password is used in it.
- **The evidence.** Scripts and assets reach PE on the removable drive, and its logs come back the
  same way. S's scripts and evidence move between H1's Windows and `cg-lab` as tar streams through
  `wsl -d cg-lab` that Manuel runs (no automount, no interop), its CA's keys never leaving `cg-lab`.

### The experiments in this lab

| Experiment | In this lab | Out of it |
|---|---|---|
| E1 | The installation and the record, on S | The sizing: S is not SPEC-023's baseline host, so its numbers would not decide #187 or #188, which wait for one |
| E2 | On PE: the failure paths before any enrollment, then, after E3, the service, the upgrade, the uninstallation, the purge, the repair and #167's subject | V-2019 and V-10 (#59); an audit policy applied by Group Policy (#203) |
| E3 | On PE, its first installation, by a startup task as SYSTEM | V-11, V-10 and V-2019; a Group Policy startup script (#203); Burn's log as SYSTEM on build 17763 (#59) |
| E4 | On PE | V-2019 (#59) |
| E5 | On PE: the kills, the reset period, the deliberate stop and the revoked agent | The refused configuration, the unreadable identity and the other anchor, which leave an endpoint broken on purpose (#204) |
| E6 | On PE: the reboot, the real shutdowns during delivery, enrollment and a retry wait, the power loss, the stalled final request and the rotated archive | The filled log volume (#204; #145) |
| E7 | On PE, the logon it causes a local user's interactive logon | None |
| E8 | None | All of it (#204) |
| E9 | PE's encrypted reading | The clone and the offline reading (#170, #204) |
| E10 | None | All of it: a Group Policy object on a disposable machine (#203, #204) |
| E11 | None | All of it (#204) |
| E12 | On PE, P and the ladder, with nothing else running on H1 | V-11's virtual reading |
| E13 | Sleep and resume on PE; the pre-created `C:\CyberGuardSetup` in E2 | The agent on a domain controller (#203); WDAC (#204) |
| E14 | On PE, enrolled after E3, its user the lab's standard local user: the hour, then the triggers | V-11; DC as the admin port's peer, which is PE's own hotspot address here (P6) |

What this lab shows: install_ac_003, install_ac_006 and install_ac_007 on PE; install_ac_008's
restarts, reset period, deliberate stop and revoked agent; install_ac_016 on PE's platform;
SPEC-024's Open questions 4 and 5 on PE; the wizard with a real elevation prompt; #50; #61; R18's
control, the volume's encryption; and v1's rules on a real Windows, with an hour of ordinary use
read for false positives (E14).

What it does not: install_ac_016 and #59 on Windows 10, unless PE runs it, and on Server 2019;
install_ac_008's permanent failures, E8 and SPEC-024's *Disposable Windows VM* line; the clone and
the offline reading of R18; E10, E11 and WDAC (#204); the agent on a domain controller and
Group Policy (#203); and step 6's release sizing (#187, #188).

### The order of the campaign in this lab

1. **On the home network.** Manuel installs PE and returns its preparation checks, before and after
   its installation; `cg-lab` is created with Docker Engine and Compose, and returns the Linux
   checks of *Preparation checks* but `kvm-ok` and the libvirt path.
2. **Claude Code's preparation:** P6, then P4's build.
3. **The hotspot.** H1 and PE join it; Manuel runs A's script with PE's address; PE reaching S's
   ports (`Test-NetConnection`), since H1's firewall answers no ping.
4. **E1's installation** on S.
5. **On PE:** E2's failure paths before any enrollment, but the used token; E3; E14; E7; E5 but the
   revoked agent; E6 but the shutdown during enrollment; E12; E13's sleep and resume; E9's encrypted
   reading; the rest of E2, its purge after E5's revoked agent; then, on the unenrolled PE, E2's used
   token (E3's, spent) and E6's shutdown during enrollment, an agent that never enrolled, purged
   after it; then E4 from a clean, unenrolled PE.
6. **With the Authenticode certificate** (D-signing): E2's installation path and E4's SmartScreen
   reading again.

### P6: the kit for this lab

A change through a branch and a pull request, under P1.5 to P1.7, before the campaign:

- The server's scripts and `h3/lab-web.sh` run on S in `cg-lab` under the mark's role `S`, the web
  server bound to `cg-lab`'s address and reached through H1's port proxy (A).
- E7's script, E5's kills, reset, stop and revoked steps, and E6's stalled request and rotation take
  PE among their roles. What breaks an endpoint on purpose stays on a disposable machine.
- E14 (P5) runs on PE in place of V-11: its role, its parameter file's example, and
  `e14AdminPortPeer` PE's own hotspot address, where PE's own SMB server answers on 445, so that no
  port of H1 opens to PE but A's. The hour's user is the lab's standard local user; no trigger needs
  an account's credential. PR #249, open on P5, takes this change before it lands.
- The kit's README and its folders' READMEs name this lab, with an example parameter file for S in
  `cg-lab` and for PE. The scripts of the roles this lab lacks stay as written, for #203 and #204.

### What waits on Manuel for it

- running A's script on H1, elevated, at the hotspot step and after the campaign (he chose A on
  2026-12-20);
- `cg-lab`, a change to WSL2: created by him, or by Claude Code with his OK;
- PE's preparation checks, its edition and licence among them, and its logical processors (E12
  needs four or more);
- the lab mark on PE and in `cg-lab`, once their checks are returned;
- stopping `cg-ci` and Docker Desktop before each run;
- the phone's data allowance, and the hotspot's check between H1 and PE.

## What step 7 must show

| Item | What it needs | Source | Experiment |
|---|---|---|---|
| install_ac_003 | A fresh installation against a real ingest: one enrollment, the identity under SYSTEM, the first secure heartbeat with capture active within 60 s of the configuration's commit, with no interactive session | `docs/specs/SPEC-024-agent-installer-service.md:335`, `:608-613` | E3 |
| install_ac_016 | The endpoint runbook's commands against the packaged artifact, its failure and recovery paths and its read-only audit and dump readings included, on Windows 11, Windows 10 and Server 2019 apart | SPEC-024 `:348`, `:371-374` | E2 |
| #59 | Execution evidence on Windows 10 and Windows Server 2019, editions and builds recorded | `docs/debts.md` #59; SPEC-024 `:371-374` | E2 to E8 on those platforms |
| SPEC-024 Open questions 4 and 5 | The readings of `install.md`'s *Record the endpoint's audit and dump settings*, `LocalDumps` for `cg-setup.exe` too | SPEC-024 `:629-668`, `:2661-2663`; `docs/operations/install.md:752` | E2 |
| #167 | install_ac_016's run of the setup on an endpoint: its 27 "when the agent never enrolled there" | `docs/debts.md` #167 | E2 |
| install_ac_006, install_ac_007 | A real reboot and a real OS shutdown: the identity kept, `SHUTDOWN` within the 60 s deadline during delivery, enrollment and retry waits | SPEC-024 `:338-339`, `:359-363`, `:608-613` | E6 |
| install_ac_008 | Crash recovery at 60, 120 and 300 s and the reset policy; a deliberate stop not restarted; permanent failures neither loop nor enroll again | SPEC-024 `:340` | E5 |
| #145 | A real `SHUTDOWN`, the stop deadline expiring in the capture teardown or at the watchdog, a persistent log failure under the SCM, a rotated production archive | `docs/debts.md` #145 | E6 |
| The *Disposable Windows VM* line | Reboot, killed service, interrupted MSI, rollback and disk-failure experiments | SPEC-024 `:364-367`, `:2465-2468` | E5, E6, E8 |
| #50 | What `EvtNext` returns, and what the agent does, after the Event Log service restarts | `docs/debts.md` #50; `docs/specs/SPEC-020-agent-logon-telemetry-windows-security-log.md:292` | E7 |
| The setup's readings with a real elevation prompt | The wizard's dialog visible, in the foreground, taking the keyboard; its scaling; closing the setup's window while it shows; a cancellation; the unelevated start's duration; whether a process of lower integrity observes the keys typed; Burn's log when started as SYSTEM on the floor's build | SPEC-024 `:1533-1536`, `:1703-1705`, `:2438-2441`, `:2645-2646`, `:2663-2672`, `:2716-2718` | E4; E3 for Burn's log as SYSTEM |
| R18 (#170) | An enrolled endpoint imaged or cloned: what the copy carries, what the server sees, the runbook's lines, the volume's encryption as the control | `docs/debts.md` #170; `docs/operations/agent-identity.md:77` | E9 |
| A policy that re-applies `%ProgramData%`'s ACLs | A reading: what the setup, the service and the custody verb do after it | `docs/handoff-session-85.md:50-51`; roadmap `:788` | E10 |
| A changed service account | A reading: what the service and the setup do when an administrator changes the account | `docs/handoff-session-85.md:50-51`; roadmap `:789` | E11 |
| #61 | The ETW ladder, elevated, on a Windows host with four or more logical processors, against a server; P read on representative hosts | `docs/product/sizing-note.md:222-251`, `:276-277` | E12 |
| D6's readings | The agent on the domain controller, sleep and resume, WDAC, a pre-created `C:\CyberGuardSetup` | Manuel's D6 (*What waits on Manuel*) | E13; E2 for the pre-created directory |
| v1's detection on an endpoint (added 2026-12-15) | Each rule of the build under test raising its alert and an incident on a real Windows 11, from a benign trigger; an hour of ordinary use read for false positives | Manuel's answers of 2026-12-15 (*What waits on Manuel*) | E14 |

Not in the lab:

- **The legacy migration** of SPEC-024 `:1099` and `:1334`: since SPEC-024's Amendment 2026-11-20 the
  setup refuses a console installation with 28, a development layout the product does not adopt
  (`install.md:531`, `:558`).
- **The setup's code 20**, a Windows 10 build below 17763: no machine of the lab runs one. A Windows
  10 1803 image would read it.
- **#51**, the S4U success on a domain-joined host: it concerns the elevated gate's tests, which need
  the repository's toolchain on the host, not the product on an endpoint.
- **deploy_ac_020 and the published assets' verification** (*Download the release*, *Verify the
  files*, `install.md:68`, `:92`): step 8's, from the published release.

## The lab

### Roles

**Note, 2026-12-20.** For the campaign, *The lab of 2026-12-20* gives the roles: S on H1, in
the WSL2 distribution `cg-lab`, and PE on H2. DC, V-2019, V-10 and V-11 are not in it.

| Role | Platform | Why |
|---|---|---|
| S, the server | Ubuntu Server 24.04 LTS on H3, bare metal, rootful Docker Engine 29.1.2 or later, Compose 2.40.3 or later | SPEC-023's supported baseline (`docs/specs/SPEC-023-production-deployment.md:585`); deploy-ci's runner is `ubuntu-24.04`. The real ingest of E3, and step 6's release sizing (#187, #188) |
| DC | Windows Server 2019 Standard evaluation, Desktop Experience, a KVM guest on H3: domain controller, DNS, an enterprise certification authority | The domain: Group Policy's audit policy (SPEC-024 `:641`), E10's policy, the dashboard's certificate; the agent on a controller (E13) |
| V-2019 | Windows Server 2019 Standard evaluation, Desktop Experience, member server, a KVM guest on H3 | #59's Server 2019; build 17763, the setup's floor (`install.md:58`) |
| V-10 | A Windows 10 Enterprise evaluation, 22H2 (build 19045) or LTSC 2021 (19044), whichever Microsoft's Evaluation Center offers; member; a KVM guest on H3 | #59's Windows 10, disposable. Without an evaluation, *Licences* gives the rule |
| V-11 | A Windows 11 Enterprise evaluation, 24H2 or later, member, a KVM guest on H3 with a virtual TPM 2.0 (swtpm) and Secure Boot (OVMF) | The disposable Windows 11 |
| PE, the physical endpoint | Windows 11 or Windows 10 on H2 (*Licences*), a member when its edition joins a domain | Real hardware: E12's numbers, the volume's encryption for E9, a real power loss, a low-memory endpoint (8 GB) |

The virtual machines carry the destructive experiments (E5, E6, E8) and the clone (E9), each from a
checkpoint taken before it: SPEC-024's *Disposable Windows VM* line. They use the emulated SATA
disk and e1000e network adapter, so that no third-party driver runs in a guest. PE carries E2, E3,
E4 and E12, E6's and E9's physical parts and E13's sleep and resume, as a client's computer runs
them. Every endpoint whose edition joins a domain is a
member, its user a standard domain user; an edition that cannot join one runs as a workgroup
computer, as a small client's does, its user a standard local user. On every endpoint Microsoft
Defender's real-time protection is on as Windows installs it, and Windows Update is applied as far
as the edition's servicing reaches. The build recorded for #59 is the one each machine runs.

The checkpoints are powered-off disk states. Each virtual machine's disk is a qcow2 image. Before
an experiment the machine is shut down and an overlay is created on the state it starts from, with
copies of its UEFI variables and its TPM state; the experiment runs on the overlay, and a revert
discards it and restores the copies. A machine reverted always boots anew. A checkpoint that saves
the running state would resume the agent's process, and can raise the server's
`interleaved_process` copy signal on that agent
(`docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:167`, `:241`). A copy signal after a
revert is recorded, not read as E9's.

### The hardware (D1, Manuel's choice)

**Note, 2026-12-20.** H3 cannot be reached. Manuel's choice of that day makes H1 S, inside
a WSL2 distribution and not with Ubuntu installed on it, and keeps H2 as PE (*The lab of
2026-12-20*). The allocation below is the record of 2026-12-09.

Manuel's machines on 2026-12-09:

- **M**, the Master's laptop: AMD Ryzen AI 5 330 (4 cores, 8 threads), Radeon 820M, 32 GB.
- **H1**, a desktop: AMD Ryzen 5 5500 (6 cores, 12 threads), 16 GB, a discrete GPU of 8 GB.
- **H2**, a computer with 8 GB and a GPU of 4 GB.
- **H3**, a laptop with an Intel Core i5, 16 GB and a GPU of 8 GB.

No part of the product or of its tests uses a GPU.

Two of them are out of the lab:

- **M** is the institution's, and cannot leave it (Manuel's D2).
- **H1 is the development host.** Session 121 read it on 2026-12-09: AMD Ryzen 5 5500, 15.8 GB,
  AMD Radeon RX 6600, one disk (WD Blue SN580, 1 TB) with 9.0 GB free on C:, Windows 11 Home
  (EditionID `Core`), build 26300. Session 120's recommendation made it S, with Ubuntu installed on
  it, which would have erased the development environment; Home has no Hyper-V either. It builds
  the assets (P4) and reads the evidence, and runs nothing of the lab.

**The allocation (Manuel's choice of 2026-12-09):**

| Machine | Role | Load |
|---|---|---|
| H3 | S, bare metal, and the KVM host (libvirt) of DC, V-2019, V-10 and V-11 | S's stack; beside it at most DC and one endpoint VM (DC about 3 GB, an endpoint 4 GB, 2 virtual processors each); DC runs throughout, since every member and PE resolve S through it; E9's two copies run with 3 GB each, and E12 with no other endpoint VM. About 400 GB of disk or more: Docker's data, and the VMs, their overlays and E9's copy |
| H2 | PE | A clean installation |

H3's free memory is read before each experiment, and recorded with it.

**Discarded:**

- **H3 keeping Windows, with Hyper-V.** S would be a virtual machine, so step 6's numbers would not
  be the host's; Hyper-V needs Pro, or a Server evaluation as the host, which expires; the host's
  own memory comes out of the 16 GB; and routing PE to the virtual machines is harder.
- **H3 as S alone,** with no domain controller or virtual machines: no Server 2019 for #59, and no
  checkpoints for the destructive experiments, which a disk image per reset would replace.

**What one physical endpoint loses.** Session 120 placed two physical endpoints, a Windows 11 and
a Windows 10. The lab now has one: the other Windows version runs virtual only, and E12 reads one
physical host, with a virtual reading beside it.

This keeps Manuel's answer of 2026-12-05, "Otra máquina física" (`docs/handoff-session-105.md:374`),
for the endpoint a client runs, and adds the virtual machines SPEC-024's *Disposable Windows VM* line
asks for. Server 2019, which enterprises mostly run virtualized, is a virtual machine.

### The network (D4, Manuel's choice)

**Note, 2026-12-20.** With no domain and no virtual machine, *The lab of 2026-12-20*'s
*The network* gives the campaign's: the hotspot with H1 and PE alone, H1's port proxy or WSL2's
mirrored networking, `hosts` names, and a lab CA on S for the dashboard's certificate.

The lab has no router of its own (D4). It uses the home network while it is prepared, and the
phone's Wi-Fi hotspot once the domain exists.

- **Preparation, on the home network.** Before the domain exists, H3 and H2 use the home network's
  Wi-Fi: Ubuntu's installation, the ISOs, the virtual machines' installation and first Windows
  Update, PE's installation, the images' build and E1's sizing. Every large download happens here.
  No credential of the domain exists yet.
- **The campaign, on the phone's hotspot.** Before the domain is created, H3 and PE join the
  phone's hotspot, whose only clients they are. No machine of the lab is on the home network again.
- **H3 routes the virtual machines.** They sit on a libvirt network of H3's own, in a private range
  of its own:
  - H3 forwards it to the internet with NAT;
  - forwarding from it to the rest of the hotspot's subnet is dropped, except to PE;
  - from the hotspot's subnet, PE alone reaches it.
- **PE** has a static address in the hotspot's subnet, set again if the phone changes the subnet
  when the hotspot is turned on, a route to the lab's network through H3, and DC as its DNS server.
- **S's published ports** take a `DOCKER-USER` rule that admits the lab's network and PE alone.
- **The hotspot's checks.**
  - PE and H3 reach each other. Some phones isolate their hotspot's clients from each other, which
    rules this mode out.
  - The hotspot's automatic switch-off is disabled, and the phone is charging.
  - A loss of the link between PE and S during E3 or E6 is recorded, and the run repeated. The
    virtual machines reach S inside H3, without the phone.
- **Mobile data.** Only the traffic to the internet counts: Windows Update and Defender's updates,
  activation, SmartScreen, DC's NTP. The large downloads stay in the preparation.
- **Its own credentials.** The test domain, its certification authority, the clones and the broken
  states of E5 to E11 stay in the lab. No personal account or password is used in it.
- **Internet.**
  - Windows activation and Windows Update need it. A Server 2019 evaluation activates online within
    its first 10 days.
  - SmartScreen's reputation check, part of a client's installation, needs it too.
- **Static addresses** for S, H3's address on the lab's network, and DC. DHCP from H3's network for
  the virtual endpoints, with DNS pointing at DC.
- **Names.** The domain is `cglab.internal` (`.internal` is reserved for private use). S is
  `cyberguard.cglab.internal` in DC's zone, both for `CG_DASHBOARD_HOSTNAME` and in
  `CG_AGENT_SERVER_NAMES` (`install.md:42-43`).
- **Time.** DC takes NTP from the internet; the members take it from DC, and S's NTP client points
  at DC too, so that E3 compares two clocks of one source (`install.md:60`).
- **The dashboard's certificate.** `CG_TLS_MODE=provided` with a certificate DC's enterprise CA
  issues, whose root the members trust through the domain. Production uses `provided`; `internal`
  is for an evaluation (`install.md:146-147`).
- **Step 9's penetration test** needs a network separated from any personal device, the phone's
  included. The choice is reopened then.

### Licences (D5)

**Note, 2026-12-20.** With no virtual machine, no evaluation is installed: PE runs under
H2's own licence, as *The lab of 2026-12-20* gives it.

Nothing is bought (Manuel's D5).

- **DC and V-2019:** Windows Server 2019's evaluation, 180 days.
- **V-11:** Windows 11 Enterprise's evaluation, 90 days.
- **V-10:** a Windows 10 Enterprise evaluation, if Microsoft's Evaluation Center still offers one.
- **PE:** H2's own licence, installed anew with the edition it holds.
  - Without a Windows 10 evaluation, PE runs Windows 10 and there is no V-10: V-11 takes V-10's
    place in E5 to E8, E10 and E11, and #59's Windows 10 evidence is PE's.
  - Otherwise PE runs Windows 11, if H2's hardware runs it: Pro under its own licence if it holds
    Pro, or Windows 11 Enterprise's evaluation, so that it joins the domain and has BitLocker.
  - A Home edition cannot join a domain. PE then runs as a workgroup computer: E3's trigger is a
    startup task that runs the setup as SYSTEM, in place of a Group Policy script, and E9's
    encrypted reading moves to V-11 and its virtual TPM, recorded as such.
- **Each evaluation's window runs from its installation in the preparation,** on the home
  network (*The network*), and must cover the experiments that use it. The windows are the
  evaluation pages' own, which Manuel confirms when he downloads them. A window that ends before
  its experiments do, the signed run's included, is met by installing that evaluation again,
  recorded.

### Preparation checks

**Note, 2026-12-20.** H1's Windows checks are the development host's, read by Session 123;
the Linux checks run in `cg-lab`, but `kvm-ok` and the libvirt path (*The lab of 2026-12-20*).

Manuel runs these on each Windows machine (H3 before Ubuntu replaces its Windows, H2 before and
after its installation, each virtual machine after its own), in an elevated Windows PowerShell, and
returns the output:

```powershell
Get-ComputerInfo | Select-Object WindowsProductName, WindowsEditionId, OsBuildNumber, OsHardwareAbstractionLayer, CsNumberOfLogicalProcessors, CsTotalPhysicalMemory
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors
Get-PSDrive C | Select-Object Used, Free
Get-PhysicalDisk | Select-Object FriendlyName, MediaType, Size
Get-Tpm | Select-Object TpmPresent, TpmReady
Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus, ProtectionStatus
Get-MpComputerStatus | Select-Object AMProductVersion, RealTimeProtectionEnabled, IsTamperProtected
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed
cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /dli
```

On H2, before its installation, the last line gives the edition and the channel of the licence it
holds.

On H3, after Ubuntu's installation and Docker's:

```sh
lscpu | grep -i -E 'model name|virtualization|^cpu\(s\)'
kvm-ok
nproc; free -g; lsblk; df -h / /var/lib/docker /var/lib/libvirt/images
ip -br link
timedatectl show-timesync --all
docker version --format 'Docker Engine {{.Server.Version}}'
docker compose version
```

On the hotspot, once H3 and PE have joined it: each one's address, and a ping from PE to H3 and
back.

## The build under test

- **One commit of `main`, all of whose CI is green.** Its full SHA and tree are recorded once and
  stand for every machine.
- **The Windows assets at two adjacent dry-run versions,** `0.9.0` and `0.9.1`: below any first
  release, so step 8's release can upgrade the lab's endpoints. Claude Code builds them on the
  development host, as `deploy/windows/README.md`'s *The release* gives it, once per version, and
  records each asset's SHA-256. The newer one serves install_ac_011's adjacent-version upgrade
  (`docs/operations/upgrade.md:225`) and *No downgrade* (`:366`). The assets are unsigned until the
  Authenticode certificate exists (D-signing).
- **The server's images,** built on S from that commit's `git archive`, so S needs no repository
  credential:
  - as deploy-ci's `images` job builds them (`.github/workflows/deploy-ci.yml:105-116`), with
    `CG_VERSION` the dry-run version;
  - tagged as the bundle's compose names them, `ghcr.io/almanindahouse/cyberguard-<name>:unreleased`
    (`deploy/docker/docker-compose.yml:48`, `:81`, `:110`, `:156`).
- **The server's bundle,** `deploy/docker/` from the same archive, installed as `install.md` gives
  it from *Unpack the bundle* (`:108`) on.
- **The endpoint's copy of the setup.** Each endpoint downloads it in its browser from a lab web
  server on H3 reached by a dotted name, which Windows places in the Internet zone, so the file
  carries the Mark of the Web as a client's download does.

**Note, 2026-12-15.** E14 may run a second time, on a later commit of `main` that holds v1's rules
(E14, step 5). That commit is a second build: all of its CI green, its full SHA and tree recorded as
the first's are, standing for E14's second run alone, while every other experiment keeps the
first. The rules run in ingest on S, so S's images and bundle are built again from that commit's
`git archive`, as above, with `CG_VERSION` the next dry-run version, `0.9.2`, and S moves to them as
`docs/operations/upgrade.md`'s *Upgrading to a newer release* gives it (`:5`). V-11 keeps the
setup at `0.9.1` unless that commit changes `agent/`; then the Windows assets are built at it too,
at `0.9.2`, each asset's SHA-256 recorded. "One commit of `main`" above stands for the campaign's
first build.

## The evidence

Each experiment's evidence, on each machine:

- **The build.** The commit and tree, and the SHA-256 of the setup and of the installed
  `cg-agent.exe`.
- **The machine.** Edition, build and UBR; Defender's product version and real-time protection;
  elevation (`whoami /groups`, the mandatory level); the clock's source (`w32tm /query /source`).
- **The run.** The literal lines of each command, the exit codes, and the timestamps the criterion
  needs.
- **The cleanup** and the state left.

Claude Code writes each run as a script, `C:\tmp\s<N>-e<k>-<machine>.ps1` (`.sh` on S), each
command's output saved by `Tee-Object` under the machine's `C:\cg-evidence\` (as CLAUDE.md's
*Environment facts* gives the elevated gate), and gives Manuel the one line that runs it. The
development host is not on the lab's network: the scripts, the assets and the instruments reach H3
and PE, and the logs come back to the development host's `C:\tmp\`, on a removable drive. Claude
Code reads them there.

**Note, 2026-12-15.** Since P1.4's amendment the scripts are written before the campaign, under
`harness/lab/`, and land through a pull request. A session copies the scripts a run needs, with the
run's parameter file, to the removable drive, and gives Manuel the one line that runs them. The
`C:\tmp\s<N>-e<k>-<machine>.ps1` of the paragraph above is that copy, on the development host.

The session's handoff records the literal result lines; raw logs are not committed. A debt closes
with the evidence that meets its row, or takes the change its reading decided, under a contract of
its own.

## The experiments

**Note, 2026-12-20.** *The lab of 2026-12-20*'s table gives where each experiment runs
for the campaign, and what is out of it.

Each names its machines, what it runs and what it records. Where V-10 does not exist, V-11 takes
its place (*Licences*).

### E1: the server

On S:

1. **The sizing.** Step 6's release sizing first, on the empty host, on the home network, before
   the stack is installed: the harness of `services/ingest/bench/README.md` at N = 500, at T and
   2T with the 2026-12-07 driver (Manuel's choice of 2026-12-08, `docs/debts.md` #187), the
   parts, merges and disk read for #188, run by P1's script. It decides #187 and #188 and gives
   the release's numbers. This is roadmap step 6's item, "Roadmap step 6's release sizing on
   SPEC-023's Linux baseline" (`docs/debts.md` #188), run here because S is its host; step 7's
   experiments follow it.
   - Its T rests on Session 110's r, the development host's higher reading: Launch and Terminate
     0.535 a second each, network 0.10, logon 0, so T about 585 rows a second
     (`docs/product/sizing-note.md:33`, `:47`).
   - E12 reads r on PE. If that r gives a T above E1's 2T, E1's sizing runs again at the lab's T
     and 2T, with the stack stopped, before the release.
2. **The installation.** `install.md` from *Unpack the bundle* to *Create the first admin*
   (`:108` to `:279`), with `provided` TLS, once the domain exists, on the hotspot.
3. **The record.** Docker's and Compose's versions, and the forensic key's fingerprint (`:260`).

### E2: the endpoint runbook (install_ac_016, #59, Open questions 4 and 5, #167)

On V-2019, V-10, V-11 and PE, each from a clean state.

**The installation:**

- with a bootstrap file (`install.md:414`), then its result (`:510`) and Burn's log (`:674`);
- *Check that the agent reports* (`:690`): each of the three capture classes seen on the dashboard;
- *Record the endpoint's audit and dump settings* (`:752`), with `LocalDumps` for `cg-setup.exe`
  too (SPEC-024 `:2661-2663`). It records each subcategory's success and failure apart, and
  coverage absent or unknown. DC's policy is the one Group Policy applies; on a workgroup PE, the
  local policy.

**Service and upgrade:**

- *The agent's service* (`:742`) and *The agent's exit codes* (`:754`);
- the setup run again on an enrolled endpoint;
- the upgrade from `0.9.0` to `0.9.1` (`upgrade.md:225` to `:379`), then `0.9.0` refused (`:366`).

**Uninstallation and purge:**

- *The default uninstallation* (`install.md:883`), then a reinstallation that reuses the identity
  (install_ac_012);
- *The purge* (`:905`) with the agent revoked first, and an installation with a new token.

**Repair:** the custody verb's `show` and dry run on a healthy endpoint (`:502`).

**The failure paths** of install_ac_002 and the setup's table (`:464`), each before any enrollment:

- a wrong anchor fingerprint;
- an `http://` URL;
- a bootstrap file another account can write;
- a pre-created `C:\CyberGuardSetup` (`install.md:360`);

and a token another endpoint has used, which the server refuses at the enrollment itself.

**#167's subject:** a hand-made `C:\ProgramData\CyberGuard` whose DACL is changed, on an endpoint
where the agent never enrolled, read against the setup's 27.

**Records:** SPEC-024 `:348`'s list. install_ac_001 and install_ac_004 are read on the installed
service: the service's account and path, and a standard user's effective access to the identity,
configuration and staging. That reading is the run that confirms #87's evidence, and R1 reopens if
it does not (SPEC-024 `:4318-4322`).

### E3: the first heartbeat within 60 s (install_ac_003)

On V-11, V-10 and V-2019, each from a clean checkpoint, and on PE as its first installation, from
which E2 goes on:

- **The trigger.** The setup is run as SYSTEM with no user logged on, as a deployment tool runs it
  (SPEC-024 `:2434`): by a computer-startup script that a Group Policy object assigns, or, on a
  workgroup PE, by a startup task that runs as SYSTEM.
- **On V-2019, build 17763:** where Burn writes its log when started so, SYSTEM's
  `%SystemRoot%\SystemTemp` or another folder (SPEC-024 `:2438-2441`).
- **The timing.**
  - The configuration's commit is read from the setup's record or Burn's log.
  - The first secure heartbeat is read from ingest's log on S, through `docker compose logs`, on
    S's clock, which is synchronized with DC's.
  - The difference between them is at most 60 s.
- **One enrollment.** The server lists exactly one agent for the host.

### E4: the setup with a real elevation prompt (SPEC-024's isolated-machine readings)

On PE and V-2019, from an administrator's desktop, the setup downloaded with the Mark of the Web:

- **SmartScreen's prompt** for the unsigned setup, recorded as a client meets it.
- **The wizard started without elevation**, then the UAC prompt.
  - Does the dialog show above the setup's window and take the keyboard at once, or after one click
    on it or its taskbar button (SPEC-024 `:2665-2672`)?
  - If it does not, item 1's choice reopens for the wizard.
- **Scaling.** The display at 100 %, 150 % and 200 %; on a screen that offers no 200 %, 175 % stands
  for it (Manuel, 2026-12-24).
- **Closing the setup's window** while the dialog shows.
- **Cancellations.**
  - A cancellation during preflight.
  - A declined elevation prompt: the code read, against `install.md:519`'s 1602 and SPEC-024
    `:2381`'s 1223, which differ.
- **The unelevated start's duration** while the dialog waits (`:2645-2646`).
- **The wizard's first heartbeat** within 60 s of the configuration's commit, timed as E3 times it
  (`:1703-1705`).
- **The dialog's keys.** Does a process of medium or low integrity in the session observe the keys
  typed into the dialog (`:2663-2664`)? Read with P3's observer, a string of the lab's own typed
  into the observer's window, then into the second control's (P3.3), then into the token field,
  never a real token.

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
  exit codes* (`install.md:831`) gives it.

### E6: reboot, shutdown and the service's limits (install_ac_006, install_ac_007, #145)

On V-10, V-11 and V-2019, each from a checkpoint:

- **A reboot.** The agent's ID and key fingerprint are kept, and the service runs with no user
  logged on.
- **A real OS shutdown** during normal delivery, during enrollment (ingest stopped on S), and during
  a retry wait (the agents' two ports dropped by a `DOCKER-USER` rule on S). Each is read from the service's log and the
  System log: the stop within the 60 s deadline, and the capture teardown and final send in order.
- **A stalled final request.** Ingest's container is paused on S (`docker pause`), then the service
  is stopped. This reads the deadline's expiry and its diagnostics, with `request_timeout_seconds`
  under `[heartbeat]` set to 90 before the case and taken out after it: with the default, 10, the
  request gives up first and the stop ends clean. The deadline expires for certain at 58 s or more.
- **A persistent log failure under the SCM.** The log's volume is filled on a disposable
  checkpoint.
- **A rotated production archive.** The agent runs until its log rotates: one active file and five
  archives of 10 MiB (install_ac_010). PE's log grew about 39 KiB an hour in the lab of 2026-12-20:
  at that rate the first rotation takes about eleven days and the six files about nine weeks.

On PE the same reboot and shutdown, and a power loss: its power cut (the battery removed too, on a
laptop), then the identity and the buffered events' outcome read.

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

- **V-11, cloned.** An enrolled V-11 is copied with its disk unchanged, its UEFI variables and its
  TPM state, as a second machine with a network adapter of its own, and both copies boot on the
  lab's network. The reading:
  - the server's copy signal and what the dashboard shows (SPEC-025 §Operational §6). With both
    copies heartbeating in turn, the signal expected is `interleaved_process`
    (`docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:167`);
    `superseded_certificate` needs a renewal first, from 45 days before the certificate's end;
  - `agent-identity.md`'s *A copied identity* (`:54`), followed to its end: revocation, purge and
    a new installation.
- **V-11, read offline.** Its disk, unencrypted, is attached read-only on H3 (`qemu-nbd
  --read-only`), and what an offline reader finds of the identity's files and their protection is
  recorded.
- **PE, encrypted.** BitLocker is on with the TPM, the machine boots from external media, and the
  system volume is shown unreadable: the control `install.md` names. Where PE's edition or hardware
  has no BitLocker with a TPM, V-11 does it with its virtual TPM, recorded as such.

### E10: a policy that re-applies `%ProgramData%`'s ACLs

On V-10, enrolled:

1. A Group Policy object on DC sets `%ProgramData%`'s permissions with *Replace existing
   permissions on all subfolders and files*.
2. `gpupdate /force` is run, then a restart.
3. The readings:
   - `C:\ProgramData\CyberGuard`'s owner and DACL after the policy;
   - the service's start and its code;
   - the setup's result on a rerun;
   - the custody verb's `show` and dry run (`install.md:549`);
   - whether the runbook brings the endpoint back.

### E11: a changed service account

On V-10, enrolled:

1. An administrator changes `CyberGuardAgent`'s account to another (`sc.exe config CyberGuardAgent
   obj=`), then restarts the service.
2. The readings:
   - the service's code and log;
   - the setup's 26 on a rerun (`install.md:529`);
   - the runbook's way back to LocalSystem;
   - whether the identity, sealed in machine scope, is still used without a new enrollment
     (`docs/specs/SPEC-002-agent-enrollment.md:260`).

### E12: the ETW buffering mode (#61)

On PE, if it has four or more logical processors, with P2's instrument:

1. **P,** the sizing note's highest 1-second event rate, and r. Read during an hour of an ordinary
   user's work on PE, with the agent installed by the setup (P2's r mode). It feeds E1's rule.
2. **The ladder.** The sizing note's ladder (`sizing-note.md:222-230`), elevated, the agent reporting
   to S, with DC and no endpoint VM running on H3.
3. **The comparison.**
   - What arrives in `cges_events` on S, against what the generators made.
   - `logman query CGAgent-KernelProcess -ets`, and since SPEC-021 `CGAgent-KernelTrace`'s, before
     and after each step.
   - The agent's "ETW reported lost events" line.
   - `events_dropped_total`.
4. **The threshold** (`sizing-note.md:232-242`) decides the change, under a SPEC-017 amendment.

After PE's run, V-11, given four virtual processors and the memory PE's run left free, runs the
same ladder alone beside DC: a second reading, recorded as a virtual one, which does not stand in
for a physical host.

### E13: D6's readings, for a real environment

- **The agent on DC.** E2's installation and E3's timing on the domain controller, which has no
  local accounts, and its capture of the domain's logons, from a checkpoint of DC.
- **Sleep and resume.** PE sleeps with the agent running, then resumes: its heartbeats after the
  resume, the events of the gap, and no copy signal on the server.
- **WDAC.** On V-11, an App Control for Business policy that admits Windows' own binaries, first in
  audit mode, then enforced, with the unsigned setup and agent: what it blocks, and what the setup
  and the service report. With signed binaries, at the campaign's last step.
- **A pre-created `C:\CyberGuardSetup`:** E2's failure paths.

### E14: the detection simulator (v1's rules; added 2026-12-15)

**Note, 2026-12-20.** In *The lab of 2026-12-20* E14 runs on PE, enrolled after E3, with its user
the lab's standard local user and PE's own hotspot address as the admin port's peer; for it, read PE
where this section and P5 name V-11, and PE's clock where they name V-11's, set from Windows'
default source rather than by DC (P6).

On V-11, from the clean checkpoint E3 starts from there (a member of the domain, with no agent), the
agent installed by the setup as E2's installation gives it and enrolled to S, with DC running and no
other endpoint VM, with P5's simulator:

1. **The hour.** An hour of ordinary use (P5.5), before any trigger runs. Every alert it raises is a
   false positive by construction. The reading is their count per rule, each with its source event.
2. **The triggers.** After 5 quiet minutes, each rule's benign trigger, once, one at a time (P5.1,
   P5.2).
3. **The verifier,** on S, at least 120 s after the last trigger ends (P5.3), then the comparison on
   the development host (P5.4).
4. **The readings.**
   - Each rule's trigger gives exactly one alert of that rule, from V-11's agent, with the rule's
     severity, held by an incident that it opened or joined. A rule with no alert, or another count,
     is a finding about the rule or the capture, for a change under a contract of its own.
   - The delay from each trigger's event to its alert's `created_at`, against the detection driver's
     interval (`CG_DETECT_INTERVAL_MS`, 5000 by default).
   - The alerts of other rules in each trigger's window.
   - Microsoft Defender's detections of a trigger, if any. Defender stays as Windows installs it.
     A trigger that Defender blocks or removes before the rule's event is made is recorded as
     blocked, with Defender's detection: the exactly-one reading does not apply to its rule, which
     stays unread on V-11 until a trigger under P5.1's terms reaches it. A blocked trigger is not a
     finding about the rule.
5. **The rule set.** The rules are the build under test's. When v1's rules (Manuel's answer (2) of
   2026-12-15: P1 to P11, N5, and L4 to L7) land after the campaign's build, E14 runs again on a
   build of `main` that holds them, all of whose CI is green, recorded as a second build beside the
   first, with S's images and bundle built from it (*The build under test*, its note of
   2026-12-15).

The hour's events are kept with the evidence, as the corpus a later rule is measured against: among
them P12, which Manuel's answer (2) holds back until a lab measurement. How that measurement runs is
that rule's contract.

## The order of the campaign

**Note, 2026-12-20.** *The lab of 2026-12-20* gives the campaign's order. The order below
is the record of the lab on H3.

1. **The lab, on the home network.** Manuel installs H3 and PE, downloads the ISOs, installs the
   virtual machines with their first updates, and returns the preparation checks (D1, D3, D5).
2. **Claude Code's preparation:** the scripts, the instruments and the build (*What Claude Code
   prepares*).
3. **E1's sizing** on S, still on the home network.
4. **The domain.** H3 and PE move to the phone's hotspot (D4); then DC, the members and the
   certification authority.
5. **E1's installation.**
6. **E2 and E3 on V-11,** the platform closest to the development host's evidence; then **E14 on
   V-11**; then E2 and E3 on V-10, V-2019 and PE. #59 closes with the Windows 10 run, V-10's or PE's,
   and V-2019's.
7. **E4** on PE and V-2019.
8. **E5, E6 and E8,** on the virtual machines from their checkpoints, then E6's physical part on PE.
9. **E7, E9, E10, E11 and E13.**
10. **E12** on PE, then V-11.
11. **With the Authenticode certificate** (D-signing): E2's installation path, E4's SmartScreen
    reading and E13's WDAC again, with the signed setup.

Each step is a session, or several. Its handoff records the evidence and the debts closed or
changed.

**Note, 2026-12-15.** Step 6 read, before this amendment: "**E2 and E3 on V-11,** the platform
closest to the development host's evidence; then V-10, V-2019 and PE." E14 enters it after E2 and E3
on V-11, from the clean checkpoint E3 starts from on V-11, a member of the domain with no agent. It
needs S, DC and V-11 alone, which E2 and E3 on V-11 already run, and a rule it finds silent or noisy
is known before the other platforms run. Step 2's scripts are P1.4's, amended, and P5's simulator.

## What Claude Code prepares

Each instrument is a change of its own, through a branch and a pull request, with these criteria
as its contract. Each lives beside the code it serves: ADR-0001 keeps one-off helpers next to the
service that uses them (`docs/adr/0001-monorepo-layout.md:61`). None is part of the product.

**Note, 2026-12-15.** P1.4's scripts and P5's simulator are the exception to the sentence above:
they serve no one service, but the product as a client installs it, end to end, on the lab's
machines. They live under `harness/lab/`. ADR-0001 gives `harness/` to the scenario-based
end-to-end harness (`docs/adr/0001-monorepo-layout.md:41`), and a folder inside an existing
top-level one is not a new top-level directory, which its criteria govern (`:53-59`). Its rule
on one-off helpers (`:61`) places a helper that one service uses, which these are not. Their
first change adds `lab/` to `harness/README.md`'s *Layout*. `ts-ci` runs on `harness/**`
(`.github/workflows/ts-ci.yml:13`), so a change to them runs it; `rules_ac_003` reads
`harness/scenarios/` alone.

### P1: the scripts

- **P1.1 E1's sizing,** `services/ingest/bench/lab-sizing.sh`, beside the harness it runs. On S,
  from the commit's source archive (`https://github.com/AlmanInDaHouse/CyberGuard_Enterprise/archive/<sha>.tar.gz`,
  its SHA-256 recorded), it runs `bench/detect-sizing.ts` at `--n 500 --steps 1,2 --launch 0.535
  --terminate 0.535 --network 0.10 --logon 0 --f 0.001`. It records the host (CPU, memory, disk,
  kernel, Docker's and Compose's versions, the clock's source) and each step's line, under the
  evidence folder.
- **P1.2 #188's parts.** Each of the harness's samples and steps also records the inactive parts of
  `cges_events` and their bytes, beside the active ones (`storeShape`, in `detect-sizing.ts`).
- **P1.3 Its limits on S.** It refuses to start while a Compose project runs on S. Its cleanup
  removes only what it brought, and lists each: Node.js, the source tree, the harness's containers
  and volumes, and the images that were not on S before it.
- **P1.4 The other experiments' scripts,** E1's installation's and E2's to E14's, are prepared before
  the campaign, under `harness/lab/`, each folder with a README naming its experiments and this
  plan. They serve no one service, so they sit in the end-to-end harness rather than beside a
  service's code (the note of 2026-12-15 above, with ADR-0001's basis).
  - **`harness/lab/endpoint/`:** what runs on an endpoint, V-2019, V-10, V-11 and PE: E2's runbook
    steps, the readings of E3 and E4, the actions and readings of E5, E6, E8 and E9. Windows
    PowerShell 5.1, as the endpoints carry it.
  - **`harness/lab/server/`:** what runs on S: E1's installation, E3's heartbeat read from ingest's
    log, E6's paused ingest and its dropped ports (`DOCKER-USER`), the agents' listing. Bash, as
    root in the bundle's directory.
  - **`harness/lab/h3/`:** what runs on H3 as the KVM host: the overlays, the copies of the UEFI
    variables and the TPM state, and the revert (*Roles*); E9's clone and its read-only attachment;
    the lab's web server for the setup's download; H3's free memory before each experiment. Bash.
  - **`harness/lab/policy/`:** the experiments that act through a policy or a system service, E7,
    E10, E11 and E13, each whole: its endpoint's part, DC as E13's endpoint included, and S's
    readings; and what DC applies: the Group Policy objects of E3's trigger, of E10's permissions and
    of the audit policy E2 reads, and E13's App Control policies, each as the script that creates it
    and the one that removes it.
  - **`harness/lab/detection-sim/`:** E14's simulator (P5).
- **P1.5 Parameterised by the preparation checks.** Each script takes its values from its machine's
  parameter file, written from that machine's preparation checks (*Preparation checks*): its names
  and addresses, its edition and build, S's ports, the evidence folder. The file is kept with the
  evidence, never committed; the repository holds its format and an example with placeholder
  values. A script asks for no value while it runs, and a value its file lacks stops it before its
  first action. One exception: an enrollment token, which the file would keep with the evidence, is
  read at the runbook's prompt before the first action, and an empty one refuses.
- **P1.6 Only on a marked lab host.** Each script refuses to act outside a marked lab host.
  - The mark is a file that Manuel creates on each machine of the lab once its preparation checks
    are returned: `C:\cg-lab\lab-host.json` on Windows, `/etc/cg-lab/lab-host.json` on H3. It names
    the machine's lab role, S and H3 together on H3, and its computer name. No script creates or
    changes it.
  - Before its first action, a script exits with code 2 and one line naming the reason when the mark
    is absent, names another role than the script's, or another computer name than the machine's, or
    when its parameter file is another machine's.
  - A script that breaks a machine's state (E5, E6's filled log volume, E8, E10, E11) also refuses on
    PE and DC: the disposable machines alone carry those (*Roles*).
  - The development host carries no mark, so every script refuses there.
  - The readers that act on no machine, but read evidence the campaign brought back and print or
    write a report, carry no mark's guard and run on the development host: E3's evaluator
    (`endpoint/e3-evaluate.ps1`), E13's logon comparison (`policy/compare-logons.mjs`), E14's
    verifier (`detection-sim/verify.mjs`) and the simulator's list mode (P5.6). Each refuses with
    code 2 a missing or malformed input.
  - A script that writes evidence keeps its evidence root as P1.5's file names it, refuses one
    outside the lab's folders, gives the root a protected access list (SYSTEM and Administrators on
    Windows, root on Linux) and keeps no enrollment token in it: a log that holds the token is not
    copied.
- **P1.7 Before they land.** Claude Code checks every PowerShell script with PowerShell's parser and
  every shell script with `bash -n`, and runs each on the development host, where it must refuse with
  the mark's reason and change nothing. The handoff records the lines.

**Note, 2026-12-20.** In P1.6, what breaks a machine's state and refuses on PE and DC is, since P6:
E5's refused configuration, unreadable identity and other anchor; E6's filled log volume; E8; E10;
E11; and E13's WDAC. E5's kills, reset period, deliberate stop and revoked agent, and E6's stalled
final request and rotated archive, take PE (*The lab of 2026-12-20*).

**Note, 2026-12-16.** The kit as written: the server's and H3's scripts are Bash, not POSIX `sh`
(Ubuntu Server carries Bash, and the scripts use its arrays); `policy/` holds E7, E10, E11 and E13
whole; an enrollment token is read at the prompt (P1.5); and the scripts write their evidence in
UTF-8 with their own records, not through `Tee-Object`, whose UTF-16 the paragraph on the scripts
above names for the development host's own runs.

**Note, 2026-12-15.** P1.4 read, before this amendment: "**P1.4 The other experiments' scripts** are
written in the session that runs each, from the preparation checks (*The evidence*)." P1.5 to P1.7
are new.

### P2: #61's and r's instrument against a deployed server

Today's `measure-61.test.ts` and `measure-r.test.ts` run the agent against an in-process ingest over
local testcontainers backends (`services/ingest/bench/README.md`, *`measure/`*), so on an endpoint
they would need Docker. P2 measures the agent the setup installed, reporting to S, with the same
load and the same arithmetic:

- **P2.1 One ladder and one set of generators.** The steps (their rates, 60 s each, the 15 s quiet
  after each, the 90 s tail) and the generators' scripts are defined once, and both
  `measure-61.test.ts` and the lab's instrument use them.
- **P2.2 One analysis.** What arrived and what is missing per step, and r's rates per class, come
  from the same functions in both venues, given the step records and the rows.
- **P2.3 The endpoint's part** runs with Node.js alone, no package installed, elevated, against the
  agent the setup installed.
  - It refuses to start unless it is elevated, the service `CyberGuardAgent` is running and its
    sessions `CGAgent-KernelProcess` and, since SPEC-021, `CGAgent-KernelTrace` exist.
  - It reads `logman query <name> -ets` of each before and after each step.
  - It copies the lines of the agent's log (`install.md:724`) and its archives that fall in its
    window, after the run, opening each file and closing it: a reader that holds `agent.jsonl` open
    stops its rotation (`install.md:740`).
  - It changes nothing of the agent.
- **P2.4 The server's part** reads S's `cges_events` for that agent and window alone, every class,
  as the bundle's ClickHouse administrator `cg_admin`, which reads every row (`:77`), in a read-only session (`readonly = 1`).
  The api's user `cg_api` does not serve it: its view gives classes 1007, 4001 and 3002
  alone (`deploy/docker/clickhouse/initdb/10-users.sh:10-23`, `:47`), and the measurement reads
  every class. The administrator's name and password are the clickhouse container's
  environment, which `clickhouse-client` reads, as the bundle's own initialisation does
  (`10-users.sh:39-40`): no password appears in a process's arguments on S.
- **P2.5 r's mode,** for E12's P: an hour's window and the same per-class rates as
  `measure-r.test.ts`, the agent's own connections to S counted apart, as that test counts the
  harness's: by S's ports in `agent.toml`, 8444 and 8443 by default (`install.md:51-52`). A port
  that web traffic shares, 80 or 443, is not set apart, and the result says so.
- **P2.6 Nothing stays on the endpoint.** Node.js and the instrument sit in one folder of their own,
  which the run's script removes after the run. The record gives Node.js's version and SHA-256,
  and the generators' SHA-256; the analysis checks Node.js's SHA-256 against nodejs.org's
  `SHASUMS256.txt` for that version.
- **P2.7 A dry mode** runs the endpoint's part unelevated, with no agent, over two short steps, so
  that the generators and the records are checked on the development host.

### P3: E4's observer

A program that tries to read the keys typed into the wizard's dialog from a process of lower
integrity in the administrator's session (SPEC-024 `:2663-2664`, `:2716-2718`):

- **P3.1 Its integrity.** It runs at medium integrity as started, or at low integrity by starting a
  copy of itself under its own token lowered to the low mandatory level, whose output it relays. It
  refuses to run at high or system integrity, and prints its level.
- **P3.2 Three ways to read.** A low-level keyboard hook, a poll of `GetAsyncKeyState`, and raw
  keyboard input received in the background (`RIDEV_INPUTSINK`). The raw input runs in a copy of
  the observer at the same integrity, whose lines it relays: on the development host a process
  that registered a raw input sink never had its own low-level hook called (Session 121).
- **P3.3 Two positive controls.** It shows a window of its own: keys typed into it must reach
  each way to read, or that way's reading is inconclusive, never "not observed". The marker is
  then typed into another process's window at the observer's integrity: Notepad's for the
  observer at medium integrity, and for the observer at low integrity the window of a second
  observer started at low integrity. A way's "not observed" in the dialog counts only where
  that way observed the marker in that second window.
- **P3.4 What it records.** For each way to read, for its own window and for each other
  foreground window apart, by class and process, with the title it had at its first press (eight
  by name, any further ones together): how many key presses it saw, whether it saw the marker's
  sequence, the longest part of the marker it saw, and the UTC times of the first press, of the
  last and of the marker's end, which tell a pass's steps apart. The marker is a string of the
  lab's own. It keeps no key: each window holds a count, a match state against the marker and
  those times. It uses no network, writes JSON lines to its standard output alone, its errors
  among them, and stops after a bounded time, at most 600 s, or when its window is closed: its
  `observer_start` line says when it started, and `observer_done` when it ended and which of
  the two ended it.
- **P3.5 A self-test** injects the marker into its own window and checks each way to read. Claude
  Code runs it on the development host, unelevated, at medium and low integrity, before it lands.
- **P3.6 Where it lives.** An example of `cg-setup`, `agent/cg-setup/examples/lab_key_observer.rs`,
  which the gates compile and test and no release builds. It runs in the lab alone.

### P4: the build

The Windows assets at `0.9.0` and `0.9.1`, with the SHA-256 of each, when the lab is ready. The
development host frees room on C: for it first.

### P5: E14's detection simulator (added 2026-12-15)

`harness/lab/detection-sim/`, under P1.5 to P1.7's terms, its endpoint part for V-11 alone:

- **P5.1 One trigger per rule.** For each rule of the build's `rules/windows/`, one trigger, named by
  the rule's id, that makes V-11 produce what the rule's positive scenario in `harness/scenarios/`
  describes, with benign content.
  - Its means: a renamed copy of a Windows binary that exits at once, an empty script, a connection
    to a lab address on H3's network, a logon of the lab's own test account. Where a rule matches a
    tool by its name (`rule.credential_theft_tool`, for one), the trigger is such a copy under that
    name.
  - No trigger runs, downloads or writes a real attack tool, connects to the internet, or changes
    Microsoft Defender: no exclusion, no switch-off. Defender's detection of a trigger is recorded as
    that trigger's outcome.
  - A trigger removes what it wrote.
  - The simulator refuses to run when a rule of the build has no trigger, and names the rule, as
    `rules_ac_003` fails for a rule with no positive scenario (`harness/README.md`).

  **Note, 2026-12-18.** With SPEC-035, 46 rules; 31 have a trigger under these terms. The other 15
  cannot be triggered here without breaking them, and each is listed as not simulated, with its
  reason, in `simulate.ps1`'s list, which the simulator and its tests read in place of the
  refusal above: a public peer (the six outbound rules to a public address, the inbound one, and
  the two logons from a public address), since no trigger connects to the internet; 25 private
  hosts that accept a connection within a minute (`internal_host_sweep`); a second machine logging
  on to V-11 (the burst, the spray and the success after failures); a locked-out or restricted lab
  account with its password (`logon_attempt_on_locked_out_account`,
  `failed_logon_restricted_account`). The verifier reports each as `NOT_SIMULATED`; such a rule
  stays unread on V-11, as a blocked trigger's does, until the lab gives it what it lacks (a
  listener on H3 at a documentation address is one way, in the simulator's README).
  `remote_admin_port_from_unexpected_process`'s trigger connects to DC's port 445, the parameter
  file's `e14AdminPortPeer`.

- **P5.2 The trigger record.** For each trigger: the rule's id, its start and end on V-11's clock,
  which DC synchronizes; the processes it started, with their ids; the connections and logons it
  made; its exit. JSON lines under the evidence folder. The triggers run one at a time, in the
  rules' id order, 30 s apart.
- **P5.3 The verifier,** on S. Given the agent's id, as the dashboard lists it for V-11, and a
  window, it reads ingest's `alerts` and `incidents` for that agent whose event time lies in the
  window, in a read-only transaction (`BEGIN READ ONLY`) inside the postgres container, as the
  bundle's Postgres superuser through the container's own socket, with no password in a process's
  arguments, as P2.4 reads ClickHouse. ADR-0022 §4 keeps the superuser to the database's
  initialisation and the backup and restore scripts: that is the product's use, and the verifier is
  a lab instrument outside it, which reads as `backup.sh` reads (`deploy/docker/backup.sh:76`),
  rather than bring a runtime role's password into a command. It writes, for each alert, its rule's
  id, severity, `event_time`, `created_at` and `source_events`, the incident that holds it, and
  whether that
  incident's first alert is this one; for each incident, its alert ids and severity. It changes
  nothing.
- **P5.4 The comparison,** on the development host, from P5.2's and P5.3's records, as P2.2's
  analysis runs. For each rule: its trigger; that rule's alerts in the trigger's window, one
  expected; the delay from the trigger's event to the alert's `created_at`; the incident the alert
  opened or joined; the other rules' alerts in the window. Then the hour's alerts, by rule.
- **P5.5 The hour.** An hour of ordinary use by the lab's standard domain user on V-11, with no
  trigger: the browser, File Explorer, Notepad, Settings, a lock and an unlock, a sign-out and a
  sign-in, and Windows Update as it runs. The verifier lists its alerts. Its events, read from S's
  `cges_events` for that agent and hour as P2.4 reads them, are kept with the evidence, never
  committed. The lab's accounts are its own (*The network*), so the corpus holds no person's data.
- **P5.6 A list mode,** which runs nothing, names each rule's trigger and checks that every rule of
  the build has one. It is the one mode that runs outside a marked lab host, and Claude Code runs it
  on the development host before the simulator lands.
- **P5.7 Nothing stays on V-11** but the agent: the run's script removes the simulator's folder
  after the run, and the record gives the SHA-256 of each of its files.

## What waits on Manuel

**Note, 2026-12-20.** Decided by Manuel that day, and what waits on him for the lab of
2026-12-20: *The lab of 2026-12-20*. The list at the end of this section is the record of the lab on
H3.

Decided by Manuel on 2026-12-09, answering Session 120's D1 to D7 in Session 121:

- **D1, the hardware.** "no" to Session 120's allocation, M being the institution's; then, of the
  allocations Session 121 put to him, "H3 Ubuntu+KVM, H2 físico" (*The hardware*).
- **D2, M.** "es de la institucion, no puedo llevarmelo a casa para testearlo": M is out.
- **D3, H2 and H3 installed anew.** "de acuerdo".
- **D4, the network.** "no tengo dinero de momento para un router propio, no se podria hacer con el
  de casa?"; then "podria hacerlo con compartiendo wifi desde mi movil como punto de acceso?", and,
  of the modes Session 121 put to him, "Casa para preparar, móvil para la campaña" (*The network*).
- **D5, the licences.** "tengo que comprar las liecencias??? no tengo dinero para ello": nothing is
  bought (*Licences*).
- **D6, the readings beyond step 7's list.** "sigo tu recomendacion": all of them, E13.
  - The agent on DC, which enterprises protect first and which has no local accounts.
  - Sleep and resume, now on PE.
  - WDAC with unsigned and with signed binaries.
  - A pre-created `C:\CyberGuardSetup`, already in E2's failure paths.

  WDAC and the pre-created `C:\CyberGuardSetup` come from `docs/handoff-session-85.md:50-51`'s list
  of host states, of which step 7 took three; the agent on DC and sleep and resume are new.
- **D7, Microsoft Defender's automatic sample submission.** "se deja por defecto": Windows'
  default. It can send the unsigned executables to Microsoft, as it will at a client.

Decided by Manuel on 2026-12-09, before Session 120's plan:

- the server of E3 is S, a real Linux host;
- the campaign runs with the unsigned dry-run setup now, and E2's installation path and E4's
  SmartScreen reading run again with the signed setup (D-signing);
- a domain whose controller runs Windows Server 2019, the endpoints its members. This plan keeps
  the controller apart from V-2019, which carries the agent: a controller has no local accounts,
  and the agent on it is E13's;
- the experiments run in a window he sets, elevated, by him.

Decided by Manuel on 2026-12-15, answering Session 122's four questions on v1, of which two bear on
this plan:

- **(1) v1's scope.** "B ahora, C en v1.1 (Recomendado)": v1 adds eleven process rules,
  single-event detection over the network and logon classes, and a webhook notification, among
  other items; real response waits for v1.1. E14 reads the rules on an endpoint.
- **(2) v1's rules.** "P1-P11 + red/logon (Recomendado)": P1 to P11, and N5, L4, L5, L6 and L7 over
  the network and logon classes, in v1; P12 only after a lab measurement. E14 runs them, and its hour
  is a corpus for that measurement.

The scripts' preparation before the campaign (P1.4) and E14 are this plan's, Session 122's under
those answers.

Waiting on Manuel:

- the preparation checks of H3, before Ubuntu replaces its Windows, and of H2, its edition and its
  licence among them;
- the lab mark on each machine once its checks are returned (P1.6), and E14's hour of ordinary use on
  V-11 (P5.5);
- whether Microsoft's Evaluation Center offers a Windows 10 Enterprise evaluation, and each
  evaluation's window on its page;
- the phone's data allowance, and the hotspot's check between PE and H3;
- the ISOs, downloaded on the home network.

## Results of the lab of 2026-12-20

The campaign ran in Session 124 on the machines of *The lab of 2026-12-20*: S in `cg-lab` on H1,
which is not the supported deployment, installed on 2026-12-20; and PE, H2 with Windows 11 Home
build 26300 and 4 logical processors, from 2026-12-21 to 2026-12-24. The build was `089b24d`,
unsigned: the server's images as 0.9.0, and on PE 0.9.1, but for E2's reinstallation with 0.9.0,
made to upgrade it. Manuel ran every step on PE. The evidence is on H1, outside this repository:
window titles and account names of the operator's are in it.

| Experiment | Verdict | What it showed | Not read |
|---|---|---|---|
| E1 | Pass, installation only | The bundle installed on S by the runbook, and served the campaign | The sizing (#187, #188) |
| E2 | Pass, with findings | The failure paths before enrollment, the service, the rerun, the upgrade to 0.9.1, the older setup refused (1638), the uninstallation and the reinstallation with the identity kept, the purge, a used token; `labuser` read and wrote nothing under the protected directories; #167's subject, below; the audit and dump settings, below | What the dashboard showed of the three capture classes rests on the operator's note; the server holds their rows |
| E3 | Pass, with findings | The setup as SYSTEM from a startup task, nobody signed in: enrolled, and the first heartbeat sent 4.6 s after the setup started | A Group Policy startup script (#203). The first attempt ended with 24, before any request to the server, and left no reason |
| E4 | Pass, with findings | The elevation asked when *Install* is pressed; its refusal, 1602; the dialog's *Cancel*, 22; the setup's window closed with the dialog open, 1602; the dialog in front and with the keyboard in five starts of five; readable at 100, 150 and 175 %; the keys typed in the dialog seen by no observer at medium or at low integrity; SmartScreen, below | An observer with UIAccess, an elevated one, the clipboard |
| E5 | Pass, with findings | Restarts at 60, 120 and 300 s, the reset period, a deliberate stop not restarted, a revoked agent that neither restarted nor enrolled again and dropped its refused batches | The other three permanent failures (#204) |
| E6 | Pass, with findings | The identity kept across a reboot, three shutdowns and a power loss, and none left by a shutdown during enrollment; the loss counted at the shutdown during delivery, during enrollment and, in its second run, during a retry wait, and the stop's order read in the first and the last; the 58 s deadline expired by a final request that got no answer (1066, code 12, entry 1003) | The expiry in the capture teardown and at the watchdog, a filled log volume, the rotated archive (#145, #204) |
| E7 | Pass | After the Event Log service restarted, the read ended with 1818, not 4317; the subscription was reopened, and the four logons after it reached the server, none missing (#50) | Windows 10 and Server 2019 |
| E9 | Not applicable | PE is a Home edition | R18's control, the volume's encryption (#170) |
| E12 | Pass | P was 27 events a second. The session lost no event at any step, up to about 4,880 made a second: no change is due (#61). The agent's ring dropped 56,638 events: at the step of about 4,880 a second, and at the one of about 2,530 that opened 200 processes and 2,000 connections a second; none up to 2,400. The server's detection reached its ceiling | The detection delay under that load |
| E13 | Pass | Sleep and resume; the pre-created `C:\CyberGuardSetup` in E2 | A domain controller (#203), WDAC (#204) |
| E14 | Pass, with findings | An hour of ordinary use, 1,613 events, with no alert; 31 of the build's 46 rules triggered, each by its own trigger and no other; an alert 11 to 19 s after its event | The other 15 rules, which no trigger of the kit simulates |
| E8, E10, E11 | Not in this lab | | All of them (#203, #204) |

The clocks of PE and S were up to about 3 s apart, so a time between the two carries that error.

### What the audit and dump readings say (SPEC-024, Open questions 4 and 5)

On PE, a Windows 11 Home whose audit and dump settings nobody had changed:

- successful and failed logons are both audited; for account lockouts only the successes, so
  the failures of the locked-out accounts are coverage the agent does not have there; no account has a
  policy of its own;
- a system crash leaves a small dump, five kept; no `LocalDumps` key exists, for the agent, the
  setup or any program, so Windows is not set to keep a local dump of either. The queue of Windows
  Error Reporting was not read;
- the page file is not cleared at a shutdown, hibernation is on and fast startup available: memory of
  the agent's can reach the disk through the page file and the hibernation file, which leaves R18's
  control to the volume's encryption.

### What #167's readings say

- **The setup's 27.** A hand-made `C:\ProgramData\CyberGuard` with the inherited access list, and one
  protected but with a read entry for the users, are refused with 27. One protected, with SYSTEM and
  the Administrators alone, is accepted, and the setup goes on.
- **The rerun** of the registered setup on an enrolled, running endpoint ends with 0: no enrollment,
  the same identity, executable and settings. It stops and starts the service, 0.3 s apart.
- **Not read:** a retry after any of 40 to 45.

### What SmartScreen does with the unsigned setup (E4)

One opening of each, with SmartScreen as Windows and Edge leave it:

- downloaded with Edge, which warned and asked whether to keep the file, and kept: the setup opened
  with no other warning;
- with the mark of a file from the internet and nothing of Edge's, written by hand as another way of
  downloading leaves it: Windows showed its blue warning before the setup, with the same bytes and
  with a file one byte longer.

Signing the setup is ADR-0022's Open question 1.

### What it found, and where it went

- **The server took a client gone in the middle of a request for a copy of the agent**, and flagged
  it for good: fixed (#252). The flag of the lab's first agent stays, since it is written once.
- **The agent's log said neither why a stop lost its events nor which control stopped it**, did not
  say that Windows had refused an Application log entry, logged a failed read of the Security log at
  five of the seven shutdowns of Windows it ran through, and added the batches the server refused to
  the ring's losses: the Amendments 2026-12-24 to SPEC-017, SPEC-020 and SPEC-024.
- **A process that ended just before the agent's 60 s sweep of its cache lost its identity**: its end
  arrived with a `process.uid` that is not its start's. It happened to 117 of 49,409 ends, three of them
  in E12's step of 200 processes a second. SPEC-005's Amendment 2026-12-24.
- **The end of a process carries its name cut to 14 characters, and no path**: 6,384 of 49,190 ends
  carry another name than their start (#29). An end now carries the whole name, and still no path:
  ADR-0011's Amendment 2026-12-24, which Manuel accepted that day.
- **An Application log entry is best effort when Windows shuts down**: the reboot and three of the
  four shutdowns left none. The runbook says so since #254.
- **In the first shutdown during a retry wait the agent left no record** after its capture ended:
  neither the loss nor the stop. The cause is not shown (#145).
- **Detection at its ceiling was logged as an error**: a warning since #254.
- **The api did not stop**: at the documented `docker compose stop` Docker killed it after 10 s (137),
  with the requests in flight. It ignored the signal; and in the api and in the ingest the connection
  of a request in flight held the stop for up to 72 s. Fixed in #258.
- **After the last openings of the setup on PE, all closed without installing,** one directory of the
  package cache, its preflight's, was waiting for Windows' next start to be removed.
- **The kit** passed readings that had no data, and expected outcomes the contract does not give:
  corrected (#253). E4's key observer gave no times and counted one window as several: corrected with
  the agent's fixes.

## Results of the lab of 2026-12-26

Session 126 read E15 (SPEC-037, *E15, on a real machine*), E16 (SPEC-036, *E16*, with install_ac_020 of SPEC-024, debt #207) and E17 (SPEC-021, *Risks*: the two ETW sessions under load). S ran in `cg-lab` on H1. PE is H2, with Windows 11 Home build 26300, on the phone's Wi-Fi with H1. The build was `acb32f7`, unsigned: 0.10.0 until E16's upgrade, and 0.10.1 from then on. Manuel ran the steps on PE. The orders were sent through the product's API, not through the dashboard's pages. The evidence is on H1, outside this repository.

| Experiment | Verdict | What it showed | Not read |
|---|---|---|---|
| E15, points 1, 3, 4, 5 | Pass | Isolated: PE and H1 lost each other, the agent went on reporting, a kill worked. Released by order and, with the service stopped, on the host. Through a VPN: the agent undid the isolation at 300 s; the server showed it 54 s later, at the end of a retry wait. Uninstalled: the network was back. Removed with `msiexec`: cut until a restart. No echo was answered in the seven isolated stretches in which H1 tried | The dashboard's pages, IPv6, an isolation longer than about 12 minutes |
| E15, point 2 | Partial | After a restart, nobody signed in, H1 got no TCP or echo answer from PE; with the service stopped PE stayed cut, its Wi-Fi away for 69 s of that stretch (below) | What the start of Windows lets through: the Wi-Fi was down until Windows had run about 16 s |
| E15, point 6 | Pass, with findings | WSL started while isolated: with its default network, cut; with mirrored networking, not cut. Without an isolation, two Hyper-V firewall block rules for WSL cut its new connections in mirrored mode; a connection already open went on | A distribution already running when the order arrives; Hyper-V or bridged machines; those rules with an isolation or across a restart |
| E16 | Pass, with findings | Start's shutdown with fast startup, sleep and hibernation: a suspend goodbye. With it off, `shutdown /s` and restart: shutdown. `sc stop` and an upgrade: stop; `sc stop` raised `cg.agent_stopped` at 304.7 s. Power cut, adapter off and kill: none. With the server unreachable no goodbye arrived. After sleep and hibernation the server read `reached_again` | The lid and Modern Standby: PE is a desktop with S3. One sleep ended after 228 s, under the 5 minutes its reading needed; a later idle sleep read it |
| E16, E6's shutdowns (#207) | Pass | Restart, `shutdown /s` and Start's shutdown (fast startup off): the service's stop took 0.17 to 0.90 s with the server up, and 8.01 to 8.03 s with it unreachable, where the deadline expired and the 179, 413 and 834 events lost were counted | A shutdown during enrollment |
| E17 | Pass, with findings | Ladder, sleep and restart with the installed service: both ETW sessions read 0 in `EventsLost` and 0 buffers lost; the service's stop at the restart under load took 0.34 s. 15 of 54,486 process starts (0.03 %) reached the server with an unknown command line: ladder 1, sleep 12, after the restart 2. The agent's ring dropped 15,448 events in the ladder, which is not an ETW loss | The seconds between the last counter reading and the restart; `shutdown /s` under load |

The E12 row above (2026-12-20) stands: E17 ran the ladder again, on a newer build with two sessions, and read Windows' `EventsLost` at 0. `logman` prints the buffers a session lost, not the events.

### What a restart while isolated did to the Wi-Fi

After a restart of an isolated PE, Windows' NCSI log (event 4042) read capability 1 where it read 2 after the release that ended each of the two readings. About 32 s after the connection WLAN AutoConfig logged a recovery from limited connectivity (4003) and the adapter was away 7 s; 65 s after the reconnection Windows disconnected it (8003, reason 13) for 69 s. In the second reading the pair came again 6 min 26 s later; in the first, the next recovery came 7 min 8 s after the one before, and the release followed it. Read in two restarts of two. In the isolations made without a restart, the longest 5 minutes, the Wi-Fi did not drop. PE's log holds the same pair on 2026-12-25, before the agent was installed. The isolation permits none of NCSI's probes (SPEC-037 §Operational §5); that this is what sets Windows off is an inference. Which component asks for the second disconnection is not established.

## Results of 2026-12-27: an isolation turns WSL off

E15's step 6, read again as SPEC-037's Amendment 2026-12-26 asks. PE and S are those of the day before; the agent is `77386e1` as 0.10.2, unsigned. WSL is 2.6.3, with a distribution of mirrored networking, the mode that was not cut on 2026-12-26. Both computers were on a home Wi-Fi. A distribution ran before each order with a connection to H1 open, a line each second on it. Manuel ran the steps on PE; the orders were sent through the product's API as PE asked for them. The evidence is on H1, outside this repository.

353 readings, 10 not as expected, and none of those is WSL's.

| What the amendment asks | Verdict | What it showed | Not read |
|---|---|---|---|
| 1. A distribution that runs when the order comes | Pass, 5 of 5 | WSL's machine was gone when it was looked for, 0.9 to 1.6 s after the order ended. H1 got no line after the order's end, by the two clocks. In the four that the server could hear of, it read `partial` first and `isolated` 4 to 7 s later, at the agent's next reading | Docker Desktop; a distribution with systemd, or one being imported |
| 2. A start while isolated | Pass, 6 of 6 | Refused by the policy after each of the five orders and, after a restart, at the first try with a user signed in | The first moments after that restart: the first try came some 9 minutes after it |
| 3. Given back by an order, by the release on the host with the service stopped, and by the 5 minutes without an answer | Pass | The policy's value and the record were gone each time. WSL started 2.6 to 3.5 s after it was asked, with its network whole. The undo came at 300 s, through a VPN | A VPN whose adapter has a hardware address of its own |
| 4. The uninstallation, and `msiexec` | Pass | Uninstalled: WSL started, with its network. Removed with `msiexec` and restarted: the network was back, WSL was refused, and the runbook's command gave it back: a start took 4.9 s | A record that cannot be understood |

The ten others:

- **Eight are H1's echo requests.** The Wi-Fi lost 12 to 16 % of them before the orders, more than the reading allows for a baseline: four readings say so, and four that follow are not judged. H1 got no answer to one in any isolated stretch. The TCP attempts, four a second, had their baseline each time and were cut.
- **Two are of the restart while isolated.** PE was not on the Wi-Fi until its user connected it, since the day before it had been told not to connect to it by itself: the server did not answer the agent, nor the resolver PE. The isolation and WSL's policy were in force all the while.

## Results of 2026-12-29: an hour of ordinary use, with the command lines

SPEC-040 §Operational §4 asks how often the rules raise an alert in real use. The real agent ran for 60 minutes, elevated and not installed, on the development host, a Windows 11 Home, in Manuel's ordinary use and with his consent. The tree is `e879b0e`'s. The events went to containers that the run deleted; this is all that it kept (`services/ingest/bench/measure/measure-alerts.test.ts`).

| What was counted | |
|---|---|
| Events | 4,170: 972 starts, 2,253 connections, no logon, and the ends |
| Different command lines | 170; none not known, empty, hidden in part or cut |
| Rules evaluated | 69, of which 23 read the line |
| Alerts, and incidents | 0 and 0 |

So no level and no word changes. **It is one hour of one person who does no administrator's work:** nobody opened a server, made a scheduled task, added a user or restored a copy, which are the uses SPEC-040 §Data contracts §4 expects to raise its rules. How often they do so there is not measured.
