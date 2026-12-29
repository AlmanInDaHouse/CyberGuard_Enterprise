# Step 7's lab kit

The per-run scripts of roadmap step 7's validation campaign on the isolated lab
([`docs/product/validation-plan.md`](../../docs/product/validation-plan.md), *What Claude Code
prepares*, P1.4 to P1.7, E14's simulator, P5, and the kit for the lab of 2026-12-20, P6). They are
written before the campaign and run on the lab's machines alone: each refuses to act outside a
marked lab host (*The lab mark*), and the development host's Windows carries no mark. None of them
is part of the product.

This file is the kit's index: its labs, folders and experiments, the mark, the parameter files and
their keys, the exit codes, and how a session carries the scripts to the lab. Each folder's README
gives its scripts, their steps and their evidence, and points here for the rest.

## Two labs

- **The lab of 2026-12-20** (the plan's section of that name, `validation-plan.md:31`), the one
  the campaign runs in now. S, the server, is `cg-lab`, a WSL2 distribution of H1, the development
  host: Ubuntu 24.04 with systemd and rootful Docker Engine. PE is H2, a physical Windows workgroup
  computer whose user is a standard local user. There is no H3, no DC, no virtual machine and no
  domain. PE reaches S through H1's port proxy (A, Manuel's choice, `:80-90`): an elevated script
  on H1, `C:\tmp\s<N>-h1-network.ps1`, which is not part of the kit, forwards H1's hotspot address
  to `cg-lab`'s `eth0` address for S's four published ports (443, 80, 8444 and 8443 by default)
  and the lab web server's, and a rule of Windows Defender Firewall admits PE's address alone.
  Inside `cg-lab` every connection then arrives from the proxy, whose source is `cg-lab`'s default
  gateway. E15 needs two more, for PE's address alone too: the VPN's port, 1194, proxied to
  `cg-lab` with the others, and 47815, where E15's peer listens on H1 itself
  ([`peer/`](peer/)). That script opens no other port of H1 to PE.
- **H3's lab** (the plan's *Roles*): H3 as S and as the KVM host of DC, V-2019, V-10 and V-11, with
  PE. Its scripts stay as written, for debts #203 (the agent on a domain controller and Group
  Policy) and #204 (what breaks an endpoint on purpose, on a disposable machine), and keep working
  for those roles.

What breaks an endpoint on purpose still refuses on PE in both labs (*The guard*).

## Folders

| Folder | In the lab of 2026-12-20 | In H3's lab (#203, #204) | Experiments | Language |
|---|---|---|---|---|
| [`h3/`](h3/) | On S in `cg-lab`, under the role `S`: `lab-web.sh`, the web server of the setup's download, and `lab-memory.sh`, S's memory and its containers' before each experiment, with no virtual machine; `lab-lib.sh`, sourced by `server/` and `policy/lab-server-reading.sh`. The other scripts refuse there: their role is H3 | H3 as the KVM host: the lab's network, the virtual machines, their checkpoints, E9's copy and offline reading, the web server of the setup's download, H3's free memory | The preparation; the checkpoints of E3, E5, E6, E8, E9, E13 and E14; E9; the download of E2 to E4; every experiment's memory reading, H3's or S's in `cg-lab` | Bash, as root |
| [`server/`](server/) | S in `cg-lab` on H1: the bundle's installation and E14's second build, the server's readings, E6's faults, and E15's orders with what the server holds of E15, E16 and E17 (`lab-server-response.sh`); and, in `cg-lab` alone, `lab-s-admit.sh`, the admission of S's ports, `lab-s-ca.sh`, the lab CA and the dashboard's certificate, and E15's VPN | S, which is H3 too | E1's installation; the server's side of E2 to E9 and E14 to E17 | Bash, as root in the bundle's directory |
| [`endpoint/`](endpoint/) | PE: E2, E3, E4, E5's kills, reset, stop and revoked steps, E6 but the filled log volume, E9's encrypted reading, and E15, E16 and E17 | V-2019, V-10, V-11 and PE; E2's and E3's scripts on DC too, for E13 | E2, E3, E4, E5, E6, E8, E9, E15, E16 and E17 | Windows PowerShell 5.1 |
| [`peer/`](peer/) | H1's Windows, which has no mark: the other machine of E15's network, which connects to PE and answers it alone | None | E15 | Node.js |
| [`policy/`](policy/) | PE: E7 and E13's sleep and resume; S in `cg-lab`: their readings | DC, the endpoints and S: E7, E10, E11 and E13, and what DC applies | E7, E10, E11 and E13, each whole, S's readings included; and what DC applies: the Group Policy objects of E2's audit policy, E3's trigger and E10's permissions, and E13's App Control policies | Windows PowerShell 5.1; Bash on S |
| [`detection-sim/`](detection-sim/) | PE, S in `cg-lab`, and H1's Windows, the development host | V-11, S and the development host | E14 (P5) | Windows PowerShell 5.1; Bash on S; Node.js on the development host |

E1's sizing is [`services/ingest/bench/lab-sizing.sh`](../../services/ingest/bench/lab-sizing.sh)
(P1.1 to P1.3), and E12 is P2's instrument under
[`services/ingest/bench/measure/`](../../services/ingest/bench/measure/): both sit beside the
harness they run, outside this kit. The lab of 2026-12-20 runs E12 on PE and leaves E1's sizing
out (the plan's *The experiments in this lab*). E17 runs E12's instrument again, from this kit.

## Experiments

| Experiment | Scripts | In the lab of 2026-12-20 |
|---|---|---|
| E1, the server | `server/lab-server-install.sh` `build`, `install`, `anchor`, `token`; `server/lab-server-collect.sh`; in `cg-lab`, `server/lab-s-admit.sh` `apply`, `status`, `remove`, and `server/lab-s-ca.sh` `create`, `status`, which give S what H3's `h3/lab-network.sh` and DC's CA give it on H3 | All of it, on S in `cg-lab` |
| E2, the endpoint runbook | `endpoint/e2-runbook.ps1`, `e2-failure.ps1`, `e2-access-probe.ps1`; on DC, `policy/e2-dc-audit-gpo.ps1`; the download, `h3/lab-web.sh` on S | On PE, but `e2-dc-audit-gpo.ps1` (#203): PE's local audit policy is read instead |
| E3, the first heartbeat within 60 s | `endpoint/e3-arm.ps1`, `e3-system-run.ps1`; on DC, `policy/e3-dc-gpo.ps1`; on S, `server/lab-evaluate.sh`; on the development host, `endpoint/e3-evaluate.ps1` | On PE with `e3-arm.ps1 -Trigger task`, the startup task as SYSTEM; `-Trigger gpo` and `e3-dc-gpo.ps1` wait (#203). `e3-evaluate.ps1`'s `-ServerOffsetMs` is (time server - S): in `cg-lab`, H1's SNTP offset to the time server plus H1's clock minus `cg-lab`'s, read through `wsl.exe` between two readings of H1's clock; the session's run script on H1 prints it before and after each E3 run |
| E4, the setup with a real elevation prompt | `endpoint/e4-wizard.ps1`; `h3/lab-web.sh` on S; `endpoint/e3-evaluate.ps1` | All of it, on PE |
| E5, crash recovery | `endpoint/e5-crash.ps1`; `h3/lab-checkpoint.sh` | `e5-crash.ps1`'s `kills`, `reset`, `stop` and `revoked` on PE; `config`, `identity` and `anchor` refuse on PE (#204); no checkpoint |
| E6, reboot, shutdown and the service's limits | `endpoint/e6-ladder.ps1`, `e6-limits.ps1`; on S, `server/lab-server-fault.sh` | On PE, but `e6-limits.ps1 -Case log-fill`, which refuses on PE (#204) |
| E7, the Event Log service restarted | `policy/e7-eventlog-restart.ps1`, `lab-server-reading.sh`, `compare-logons.mjs` | All of it: the restart on PE, the readings on S |
| E8, interrupted installations | `endpoint/e8-interrupt.ps1`; `h3/lab-checkpoint.sh` | None (#204) |
| E9, an enrolled endpoint copied | `endpoint/e9-copy.ps1`; `h3/lab-e9-clone.sh`; `server/lab-evaluate.sh` | `e9-copy.ps1 -Step bitlocker` and `note` on PE; the clone and `-Step read` wait (#170, #204) |
| E10, a policy that re-applies `%ProgramData%`'s ACLs | `policy/e10-endpoint.ps1`, `e10-dc-gpo.ps1`, `e10-programdata-replace.inf`, `lab-server-reading.sh` | None (#203, #204) |
| E11, a changed service account | `policy/e11-service-account.ps1`, `lab-server-reading.sh` | None (#204) |
| E12, the ETW buffering mode | P2's instrument, outside this kit | On PE |
| E13, D6's readings | `policy/e13-dc-logons.ps1`, `e13-sleep-resume.ps1`, `e13-wdac.ps1`, `lab-server-reading.sh`, `compare-logons.mjs`; the agent's installation and timing on DC are E2's and E3's scripts run there | `e13-sleep-resume.ps1` on PE and its readings on S; `e13-dc-logons.ps1` and the agent on DC wait (#203), `e13-wdac.ps1` (#204) |
| E14, the detection simulator | `detection-sim/simulate.ps1`, `export-detections.sh`, `verify.mjs`; S's second build, `server/lab-server-install.sh upgrade` | On PE, enrolled after E3, in place of V-11, its user the lab's standard local user; the export on S in `cg-lab`. The admin port's peer, `e14AdminPortPeer`, is PE's own hotspot address, where PE's own SMB server answers on 445: no rule for 445 is made on H1, and no trigger needs an account's credential (`detection-sim/README.md`) |
| E15, an isolated host (SPEC-037, *Acceptance criteria*) | `endpoint/e15-isolation.ps1`; on H1's Windows, `peer/e15-peer.mjs`; on S, `server/lab-server-response.sh` `order`, `orders`, `starts` and `vpn` | On PE, but a Hyper-V virtual machine, which Windows 11 Home cannot run |
| E16, what the agent says as it leaves, and E6's shutdowns again (SPEC-036, *Acceptance criteria*; install_ac_020, #207) | `endpoint/e16-goodbyes.ps1`; on S, `server/lab-server-response.sh` `watch` and `goodbyes`, and `server/lab-server-fault.sh` | On PE, but the lid and Modern Standby, which it does not have |
| E17, the two ETW sessions under load, across a sleep and a restart (SPEC-021, *Risks*) | `endpoint/e17-sessions.ps1`, with E12's instrument; on S, `server/lab-server-response.sh capture` | All of it, on PE |

## The lab mark

The mark (P1.6) is a file that Manuel creates on each machine of the lab once its preparation
checks are returned; no script creates or changes it.

- **Where.** `C:\cg-lab\lab-host.json` on each Windows machine, PE among them;
  `/etc/cg-lab/lab-host.json` on S, in `cg-lab` or on H3. H1's Windows carries none
  (`validation-plan.md:60-62`). By the kit's own rule, no other WSL2 distribution of H1's carries
  one either, `cg-ci` among them: of H1, `cg-lab` alone is marked, as S.
- **What.** A JSON object with two keys, the same on both platforms:
  - `role`: the machine's lab role, one of `DC`, `V-2019`, `V-10`, `V-11` and `PE` on Windows;
    `S` in `cg-lab`; on H3 a list, `["S", "H3"]`, since H3 is S too. A guard accepts a string or a
    list.
  - `computerName`: the machine's name, as `$env:COMPUTERNAME` prints it on Windows and `uname -n`
    on Linux: `cg-lab` in `cg-lab`, which its `/etc/wsl.conf` sets (`[network]`, `hostname =
    cg-lab`). Every guard compares it without regard to case.
- **Who can change it.** On Windows, the mark and `C:\cg-lab` belong to Administrators, and only
  SYSTEM, Administrators and TrustedInstaller can change them; the machine's users read them, since
  some steps run unelevated. On S, the mark and `/etc/cg-lab` are root's, and root alone can write
  them. A guard refuses a mark that another account could change, or a link in its place.
- **E9's copy** of V-11 carries V-11's mark and computer name: it is the same lab machine, copied.

On a Windows machine, in Windows PowerShell opened with *Run as administrator*, with `<role>`
replaced by the machine's role, `PE` on H2:

```powershell
$folder = New-Object System.Security.AccessControl.DirectorySecurity
$folder.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
[void][System.IO.Directory]::CreateDirectory('C:\cg-lab', $folder)
$mark = [ordered]@{ role = '<role>'; computerName = $env:COMPUTERNAME }
[System.IO.File]::WriteAllText('C:\cg-lab\lab-host.json', (ConvertTo-Json -InputObject $mark))
$file = Get-Acl -LiteralPath 'C:\cg-lab\lab-host.json'
$file.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
Set-Acl -LiteralPath 'C:\cg-lab\lab-host.json' -AclObject $file
(Get-Acl C:\cg-lab).Sddl; (Get-Acl C:\cg-lab\lab-host.json).Sddl
```

A `C:\cg-lab` that existed before keeps its own owner and DACL, which a guard then refuses if
another account can change them: remove it and run the block again, or start from the machine's
checkpoint. In `cg-lab`, once `uname -n` prints `cg-lab` (after `wsl.conf` is written, a
`wsl --terminate cg-lab` from H1's Windows applies it):

```sh
sudo install -d -o root -g root -m 0755 /etc/cg-lab
printf '{"role": "S", "computerName": "%s"}\n' "$(uname -n)" | sudo tee /etc/cg-lab/lab-host.json
sudo chmod 0644 /etc/cg-lab/lab-host.json
```

On H3:

```sh
sudo install -d -o root -g root -m 0755 /etc/cg-lab
printf '{"role": ["S", "H3"], "computerName": "%s"}\n' "$(uname -n)" | sudo tee /etc/cg-lab/lab-host.json
sudo chmod 0644 /etc/cg-lab/lab-host.json
```

## The guard

Before its first action, a dry run's included, each script that acts on a lab machine exits with
code 2 and one line, `<script>: refused: <reason>`, when:

- the mark is absent, another account could change it or its folder, or it is not a JSON object
  naming a role and a computer name;
- the mark names another role than the script's, or another computer than this one;
- the parameter file is not given, is absent or not a JSON object, or is another machine's: its
  `computerName` is not this machine's (and on Windows its `role` is not the mark's); on S, in
  `cg-lab` or on H3, the file must also be root's, writable by root alone;
- the parameter file lacks a value the run needs, or holds one of the wrong form, an
  `evidenceRoot` outside the lab's folders among them (*The evidence*);
- the run's own preconditions fail: the command line, the elevation (root on Linux), the evidence
  root (*The evidence*), a protected folder, a machine that runs, a file that exists.

A script that breaks a machine's state also refuses on PE and DC: the disposable virtual machines
alone carry those. Per P1.6's note of 2026-12-20 (`validation-plan.md:874-877`), they are E5's
refused configuration, unreadable identity and other anchor (`e5-crash.ps1`'s `config`,
`identity` and `anchor` steps); E6's filled log volume (`e6-limits.ps1 -Case log-fill`); E8; E10;
E11; and E13's WDAC, its App Control policies (`e13-wdac.ps1`). E5's other steps, the kills, the
reset period, the deliberate stop and the revoked agent (`kills`, `reset`, `stop` and `revoked`),
and E6's stalled final request and rotated archive (`e6-limits.ps1 -Case stall` and `rotation`)
take PE among their roles (P6, `validation-plan.md:166-167`). `e5-crash.ps1` and `e6-limits.ps1`
pass this per step through `common.ps1`'s `Enter-Lab -Breaks`, naming what the run leaves broken;
`e8-interrupt.ps1` refuses PE and DC by its role list; and `policy/`'s
through `LabPolicy.Common.ps1`'s `Assert-LabHost -Disposable`. The development host's Windows
carries no mark, so every such script refuses there with the mark's reason; in the lab of
2026-12-20 only its distribution `cg-lab` is marked, as S.

The line goes to standard error, but for the Windows scripts of `policy/` that dot-source
`LabPolicy.Common.ps1`, which write it to standard output: ConstrainedLanguage mode, which
`e13-wdac.ps1` runs under once its policy is enforced, admits no call on `[Console]::Error`. A
usage error is one line too; the Bash scripts' `--help` prints the usage and exits 0.

Four readers run on the development host, where the evidence comes back, and have no guard:
`endpoint/e3-evaluate.ps1`, `policy/compare-logons.mjs`, `detection-sim/verify.mjs` and
`simulate.ps1 -List` (P5.6). Each reads the files it is given, runs no command on a lab machine,
connects to nothing and changes nothing. E15's peer, `peer/e15-peer.mjs`, runs there without a guard
too: it connects to PE's address alone, answers it alone, and writes its own file.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. A reading that differs from what the runbook or the criterion expects is a result, recorded, not an exit code. |
| 1 | Failed: an action or a read failed, the runbook said to stop, or a path was left behind. |
| 2 | Refused, with one line naming the reason: the mark, the parameter file, the usage, or a precondition, before the action it guards. |

No script of the kit exits 3.

## The parameter files

Each script takes its machine's values from that machine's one parameter file (P1.5): a JSON
object written from the machine's preparation checks, given as `-ParameterFile` on Windows and
`--params` on S and H3. A script asks for no value while it runs, and a value its file lacks stops
it before its first action. The command line chooses what a run does (the action, the phase, the
step, the checkpoint's label, the experiment), never a fact of the machine.

The file is kept with the evidence, never committed: each run copies it into its evidence folder
as `parameters.json`. The repository holds the format, here, and examples with placeholder values,
each giving the keys of one folder or one machine:

- [`server/lab-params.example.cg-lab.json`](server/lab-params.example.cg-lab.json): S's one file
  in `cg-lab`, which `server/`, `h3/lab-web.sh`, `policy/lab-server-reading.sh` and
  `detection-sim/export-detections.sh` read: `computerName` (`cg-lab`), `evidenceRoot`, the `s`
  keys and the web server's under `web`, with no `h3` part;
- [`h3/lab-params.example.json`](h3/lab-params.example.json): H3's one file, which `h3/`,
  `server/`, `policy/lab-server-reading.sh` and `detection-sim/export-detections.sh` read;
- [`endpoint/lab-params.example.json`](endpoint/lab-params.example.json): an endpoint's keys for
  `endpoint/`; [`endpoint/lab-params.example.pe.json`](endpoint/lab-params.example.pe.json): PE's,
  every key of `endpoint/` but `otherCaSource`, which E5's `anchor` step alone reads, and which
  refuses on PE;
- [`policy/lab-params.example.endpoint.json`](policy/lab-params.example.endpoint.json) and
  [`policy/lab-params.example.dc.json`](policy/lab-params.example.dc.json): the keys of
  `policy/`, an endpoint's (PE's among them) and DC's;
- [`detection-sim/lab-params.example.v11.json`](detection-sim/lab-params.example.v11.json) and
  [`detection-sim/lab-params.example.pe.json`](detection-sim/lab-params.example.pe.json): V-11's
  and PE's keys for `simulate.ps1`.

A Windows machine's one file holds the keys of every folder that runs there, side by side: PE's
holds `endpoint/`'s, `policy/`'s and `detection-sim/`'s. Each guard checks the keys it reads and
ignores the others. The keys are spelt the same in every folder and on both platforms, in
camelCase; S's and H3's nest under `s`, `web` and `h3`, named here by their dotted path. JSON
records the scripts write as evidence (E14's `triggers.json`, for one) are records, not parameter
files, and keep their own field names.

### Every Windows machine

| Key | Value | Read by |
|---|---|---|
| `computerName`, `role` | The mark's, for this machine | Every Windows script |
| `evidenceRoot` | The evidence folder, a local path of letters, digits, `.`, `_` and `-` with a `cg-lab*`, `cglab*` or `cg-evidence*` folder (*The evidence*), `C:\cg-evidence` | Every Windows script |
| `editionId`, `build` | The preparation checks' `WindowsEditionId` and `OsBuildNumber`; each run records them against the machine's | `endpoint/`, `policy/e3-dc-gpo.ps1` |
| `timeServer` | The clock's source: DC's name on a member, the internet NTP server on DC; on PE, a workgroup computer, Windows' default source, `time.windows.com` (`validation-plan.md:99-102`); each run reads its offset to it | `endpoint/`, `policy/e3-dc-gpo.ps1` |
| `commit`, `tree` | The build under test's full SHAs, 40 lowercase hexadecimal digits each | `endpoint/`'s steps that record the build; every Windows script of `policy/` but `e3-dc-gpo.ps1`; `simulate.ps1` reads `commit` |
| `version` | The setup's dry-run version, the newer of the two builds a file names: `0.9.1` in the campaign, `0.10.1` for E15 to E17 | `endpoint/`, `simulate.ps1` |
| `setupSource`, `setupSha256` | The setup under test, its absolute path without spaces, and its line in `SHA256SUMS`, checked before any action | `endpoint/`'s setup runs; every Windows script of `policy/` but its three Group Policy scripts |
| `olderVersion`, `olderSetupSource`, `olderSetupSha256` | The older release, for the upgrade, the downgrade, E8's upgrades and E16's, which `e2-runbook.ps1 -Step install -Older` installs first | `endpoint/e2-runbook.ps1`, `e8-interrupt.ps1`, `e16-goodbyes.ps1` |
| `agentSha256` | The `cg-agent` asset's line in `SHA256SUMS` | `endpoint/e2-runbook.ps1` |
| `cgSetupSource`, `cgSetupSha256` | The `cg-setup` asset, for the custody verb, and its line in `SHA256SUMS` | `endpoint/e2-runbook.ps1`, `e2-failure.ps1`, `e8-interrupt.ps1`; `policy/e10-endpoint.ps1`, `e13-wdac.ps1` |
| `inputsDir`, `custodyDir` | The runbook's inputs' directory, `C:\CyberGuardSetup`, and the custody verb's, `C:\CyberGuardCustody` | `endpoint/` |
| `server`, `enrollPort`, `heartbeatPort` | A name of `CG_AGENT_SERVER_NAMES` and S's two published ports, 8444 and 8443 by default | `endpoint/`, each step that writes a bootstrap file; `e15-isolation.ps1` reads `server` and `heartbeatPort` |
| `fingerprints`, `anchorSource` | The anchor's recorded `sha256:` lines, a list, and `server-ca.pem` as `export-ca.js` wrote it | `endpoint/`, each step that writes a bootstrap file |
| `commandKey` | The server's public command key, the first line `command-key.js` prints on S, 43 characters, which `server/lab-server-install.sh install` records. Without it the agent installed takes no order | `endpoint/`, each run of the setup that installs, upgrades and reinstallations among them (`common.ps1`'s `Start-LabSetup`) |
| `bootstrapPath` | The bootstrap file the operator wrote (`install.md:420-442`) | `policy/e10-endpoint.ps1 -Phase Recover -WithBootstrap`, `e13-wdac.ps1 -Phase Install` |
| `probeHost`, `probePort` | A host and port `check -Generate` connects to: DC's LDAP on 389; on PE, S's dashboard, `cyberguard.cglab.internal` on 443 | `endpoint/e2-runbook.ps1` |
| `otherCaSource` | The PEM of a CA that did not issue ingest's certificate, DC's root; not in PE's file, since the step that reads it refuses on PE | `endpoint/e5-crash.ps1 -Step anchor` |
| `downloadedSetup` | The setup as the browser saved it, with the Mark of the Web | `endpoint/e4-wizard.ps1` |
| `e7LogonUser` | The lab's domain user, `DOMAIN\name`; on PE, the lab's standard local user, `<PE's computer name>\name`, as its 4624 names it, and another name before the backslash refuses there | `policy/e7-eventlog-restart.ps1` |
| `e11Account` | `NT AUTHORITY\LocalService`, `NT AUTHORITY\NetworkService` or a group managed service account `DOMAIN\name$` | `policy/e11-service-account.ps1` |
| `serverParameterFile` | S's parameter file, its absolute path on S (in `cg-lab`, or on H3), for the export line the endpoint prints | `detection-sim/simulate.ps1` |
| `e14AdminPortPeer` | A private IPv4 address whose SMB port, 445, E14's connection trigger reaches: on PE, PE's own address on the phone's hotspot, where PE's own SMB server (the Server service) answers, so that no port of H1 opens to PE but A's and no rule for 445 is made on H1 (`detection-sim/README.md`); set again from `Get-NetIPAddress` on PE's hotspot adapter before each E14 run, since the phone's DHCP may change it; on V-11, DC's address on the lab's network, `h3.network.dcAddress` | `detection-sim/simulate.ps1` |

### DC

| Key | Value | Read by |
|---|---|---|
| `e2AuditLinkTarget` | The distinguished name the audit policy's GPO links to, the domain's or an OU's | `policy/e2-dc-audit-gpo.ps1` |
| `e3Members` | The endpoints E3's GPO may target, their computer names, a list | `policy/e3-dc-gpo.ps1` |
| `e3MemberInputsDir` | Their inputs' directory, `C:\CyberGuardSetup` when absent | `policy/e3-dc-gpo.ps1` |
| `e3LinkTarget` | The distinguished name E3's GPO links to, the domain's when absent | `policy/e3-dc-gpo.ps1` |
| `e10TargetComputer`, `e10LinkTarget` | V-10's computer name, or V-11's where there is no V-10, and an OU that holds it and no domain controller | `policy/e10-dc-gpo.ps1` |

### S and H3

| Key | Value | Read by |
|---|---|---|
| `computerName` | The machine's name, as `uname -n` prints it: `cg-lab` in `cg-lab`, H3's on H3 | Every Bash script |
| `evidenceRoot` | The evidence folder, `/var/lib/cg-evidence` (*The evidence*) | Every Bash script |
| `h3.poolDir` | H3 alone. The machines' folder: `<poolDir>/<name>/disk.qcow2` | `h3/lab-vm-create.sh`, `lab-checkpoint.sh`, `lab-e9-clone.sh` |
| `h3.machines.<dc\|v2019\|v10\|v11>.name`, `.iso` | H3 alone. Each machine's libvirt name and installation ISO; optionally `.memoryMib`, `.vcpus`, `.diskGib`, `.mac` | `h3/lab-vm-create.sh`, `lab-checkpoint.sh`, `lab-e9-clone.sh` |
| `h3.machines.v11Copy.name` | H3 alone. The name of V-11's copy | `h3/lab-e9-clone.sh` |
| `h3.network.name`, `.bridge`, `.address`, `.dhcpRange`, `.domain`, `.dcAddress` | H3 alone. The libvirt network, H3's address on it with its prefix, the DHCP range, the domain, and DC's static address outside the range | `h3/lab-network.sh`; `lab-vm-create.sh` reads the name |
| `h3.uplink`, `h3.peAddress` | H3 alone. H3's interface on the home network or the hotspot, and PE's static address in the hotspot's subnet | `h3/lab-network.sh` |
| `web.root`, `.address`, `.port`, `.name` | In `cg-lab`: the folder served, `cg-lab`'s `eth0` IPv4 address (`ip -4 -br addr show eth0`, without its prefix; it changes when WSL2 restarts, and is set again then), the port it listens on, which A's script forwards too, and the dotted name PE's `hosts` file gives H1's hotspot address | `h3/lab-web.sh`, which reads `web.*` when the file holds a key under `web`, and `h3.web.*` otherwise; `server/lab-server-response.sh vpn create` reads `web.name` |
| `h3.web.root`, `.address`, `.port`, `.name` | On H3: the folder served, this host's address and the port it listens on, and the dotted name DC's zone gives that address | `h3/lab-web.sh`, when the file holds no key under `web` |
| `s.bundleDir` | The installed bundle's directory, `/srv/cyberguard` | `server/` but `build`, `lab-s-admit.sh` and `lab-s-ca.sh`; `policy/lab-server-reading.sh`; `detection-sim/export-detections.sh` |
| `s.dashboardHostname`, `s.agentServerNames` | `CG_DASHBOARD_HOSTNAME`, and `CG_AGENT_SERVER_NAMES` as a list of 1 to 20 names or IPv4 addresses | `server/lab-server-install.sh install`; `server/lab-s-ca.sh` reads `s.dashboardHostname`, the certificate's name and the lab CA's one permitted name |
| `s.ports.https`, `.http`, `.enroll`, `.heartbeat` | S's published ports, 443, 80, 8444 and 8443 by default | `server/lab-server-install.sh install` and `upgrade`; `lab-server-fault.sh` reads the last two |

On S and H3, a path a script creates, fills or removes (`evidenceRoot`, `h3.poolDir`,
`web.root` or `h3.web.root`) must have a folder named `cg-lab*`, `cglab*` or `cg-evidence*`, so
that no value puts a script in a system folder; the file itself lies in a folder of root's, such
as `/root/cg-lab/`. In `cg-lab` that folder is on the distribution's own file system: its
`/etc/wsl.conf` mounts no drive of H1's, so there is no `/mnt/c`, and none of these paths may lie
on H1's drive, which H1's Windows accounts can change. Every Windows machine's `evidenceRoot`
follows the same rule (*The evidence*).

### The enrollment token

The enrollment token is the one value no parameter file holds (P1.5): the file is kept with the
evidence, and the token reaches no evidence.

- On an endpoint, a step that writes a real token into a bootstrap file reads it before its first
  action, at the runbook's own prompt (`Enrollment token`, without echo), and an empty one, or one
  that has not the server's 43 characters, refuses with code 2. The failure paths and E8's interrupted runs write a token that is no token,
  `cg-lab-not-a-token`.
- On S, `server/lab-server-install.sh token` prints a token to the terminal alone, refused when
  its standard output is not a terminal, and records only `issue-token.js`'s identifier line.
- In `policy/`, no script asks for a token or writes one: `e10-endpoint.ps1 -Phase Recover
  -WithBootstrap` and `e13-wdac.ps1 -Phase Install` run the setup with the bootstrap file the
  operator wrote (`bootstrapPath`, `install.md:420-442`), and read its token only to check the
  setup's logs for it (*The evidence*).

## The evidence

Each script that writes evidence writes it under its machine's `evidenceRoot` (P1.5), in UTF-8,
every time in UTC, with the parameter file kept in it as `parameters.json`. P1.6's rules for the
root hold in every folder, each checked before the script's first action, and a rule that fails
refuses the run with code 2:

- **A lab folder.** The root is an absolute path one of whose folders begins with `cg-lab`,
  `cglab` or `cg-evidence`, with no `.` or `..` folder, so that no value puts the evidence in a
  system folder. On S and H3 it is `h3/lab-lib.sh`'s `lab_is_lab_path`, which
  `detection-sim/export-detections.sh` repeats in its own guard; on Windows a local path of
  letters, digits, `.`, `_` and `-`, which `endpoint/common.ps1`, `policy/LabPolicy.Common.ps1`
  and `detection-sim/simulate.ps1` check alike.
- **Protected.** On Windows, an existing root is used only when no account but SYSTEM,
  Administrators and TrustedInstaller can change it; an absent one is made owned by
  Administrators (by SYSTEM when SYSTEM makes it) with a protected DACL for SYSTEM and
  Administrators, then read again, since a folder another account placed at that name first is
  refused, not used. On S and H3 a real run is root's, an existing root is a folder, not a link,
  that is root's and writable by root alone, and an absent one is made mode `0700`. The run's
  folders inherit the root's DACL on Windows and are made mode `0700` on Linux.
- **No enrollment token.** No parameter file holds the token (*The enrollment token*). A setup's
  logs are written outside the evidence, read for the bootstrap file's token, and copied into the
  run's `burn\` only when they do not hold it: on an endpoint Burn writes them in the runbook's
  inputs' directory, or where it writes them by itself for E3's `-BurnLog default`
  (`endpoint/common.ps1`'s `Start-LabSetup`), and in `policy/` beside the bootstrap file, or
  beside the setup when the run gives none (`LabPolicy.Common.ps1`'s `Invoke-LabSetup`). A
  withheld log stays where Burn wrote it, and the run records it.

| Where | Each run's evidence | Written by |
|---|---|---|
| Windows | `<evidenceRoot>\<experiment>\<UTC stamp>-<step>\`, the step being the script's step, phase or action | `endpoint/`; `policy/`'s Windows scripts, `e3-dc-gpo.ps1` through `endpoint/common.ps1` and the others through `LabPolicy.Common.ps1` |
| PE or V-11, E14 | `<evidenceRoot>\e14\<run>\`, the run's id being `e14-<UTC stamp>` | `detection-sim/simulate.ps1` |
| H3 and S | `<evidenceRoot>/<experiment>/<H3 or S>/<UTC stamp>-<script>[-<action>]/` | `h3/`, `server/` |
| S in `cg-lab`, the lab CA | `<evidenceRoot>/lab-ca/`, mode `0700`: the CA's and the dashboard's keys, mode `0600`, the certificates, and `ca.txt`, their record; made once, never overwritten. The two keys, `ca.key` and `dashboard.key`, never leave `cg-lab`; `cg-lab-ca.crt` and `ca.txt` may: PE imports the `.crt` and checks it against `ca.txt` | `server/lab-s-ca.sh create` |
| S, E14 | `<evidenceRoot>/e14/<run>/export/` | `detection-sim/export-detections.sh` |
| S, the readings of E7, E10, E11 and E13 | `<evidenceRoot>/<reading>-<UTC stamp>.jsonl` and its `.cmd.txt`, mode `0600` | `policy/lab-server-reading.sh` |

The unelevated steps of `endpoint/` write under the user's `%TEMP%\cg-evidence`, which an
elevated step copies in (`endpoint/README.md`, *The evidence*).

## Shared code

The kit shares code between folders in three places, so the folders travel together:

- `server/`'s scripts, `h3/lab-web.sh` and `policy/lab-server-reading.sh` source
  [`h3/lab-lib.sh`](h3/lab-lib.sh), the Bash guard, the parameter file's reader, the dry run and
  the evidence; `server/`'s scripts, `lab-s-admit.sh` and `lab-s-ca.sh` among them, then source
  their own `lab-server-lib.sh` (those two for `lab_cg_lab_only`). `h3/` therefore goes to `cg-lab` with `server/`, though only `lab-web.sh`
  and `lab-memory.sh` of its scripts run there.
- `policy/e3-dc-gpo.ps1` dot-sources [`endpoint/common.ps1`](endpoint/common.ps1), the guard and
  the evidence of E3's endpoint scripts, whose run it prepares. `policy/`'s other Windows scripts
  dot-source `policy/LabPolicy.Common.ps1`, which does not dot-source `common.ps1`: `e13-wdac.ps1`
  runs it in ConstrainedLanguage mode, where `common.ps1` does not load. It applies the same rules
  of the evidence (*The evidence*) in the forms that mode admits, each naming the `common.ps1`
  function it follows.
- `detection-sim/simulate.ps1` and `export-detections.sh` carry guards of their own, so that each
  runs from a folder of its own: they read the same mark and the same keys, and check
  `evidenceRoot` and the root's protection as `endpoint/common.ps1` and `h3/lab-lib.sh` do.

## Carrying the scripts to the lab

In H3's lab the development host is not on the lab's network (the plan's *The evidence*). In the
lab of 2026-12-20 it is H1, which carries S in `cg-lab` and joins the hotspot, but its Windows is
no lab machine: the kit reaches PE on the removable drive, and reaches `cg-lab` through copies
Manuel makes on H1 (`validation-plan.md:109-111`). `cg-lab` has neither automount nor interop:
its `/etc/wsl.conf` disables both, so the distribution has no `/mnt/c`, and H1's Windows does not
reach `\\wsl.localhost\cg-lab\`. What crosses between H1's Windows and `cg-lab` is therefore a tar
stream through `wsl.exe`'s standard input or output, which `cmd.exe` redirects from or to a file
in H1's `C:\tmp\s<N>-lab\`, byte for byte; `tar.exe` ships with Windows. For each run, the session
that runs an experiment:

1. Copies, from a commit of `main`, the folders the run needs, with the kit's layout kept (`h3\`
   beside `server\` and `policy\`, `endpoint\` beside `policy\`), since the scripts find their
   shared code by relative path; and the run's parameter file beside them, written from the
   machine's preparation checks. The handoff records the commit.
   - **For PE** (and in H3's lab every Windows machine, and H3), to the removable drive under
     `cg-lab\kit\`.
   - **For `cg-lab`,** into one tar archive on H1, `C:\tmp\s<N>-lab\kit-s.tar`: the folders under
     `kit/`, and S's parameter file as `lab-params.json` beside it, so that the archive unpacks
     into `/root/cg-lab/kit/` and `/root/cg-lab/lab-params.json`.
2. Gives Manuel the one line that runs the script on its machine.
   - On a Windows machine the kit is copied into `C:\cg-lab\`, which only SYSTEM and
     Administrators can change, so that no other account changes what an elevated script runs:
     `C:\cg-lab\endpoint\`, `C:\cg-lab\policy\`, and E14's simulator in `C:\cg-lab\e14-sim\`
     (`detection-sim/README.md`); the parameter file in `C:\cg-lab\`. What E15 and E17 need beside
     the kit goes to `C:\cg-lab\e15\` and `C:\cg-lab\e17\` (`endpoint/README.md`, *What the operator
     brings*).
   - On H3 into a folder of root's, such as `/root/cg-lab/kit/`, with the parameter file in
     `/root/cg-lab/`.
   - In `cg-lab` the same folders, which Manuel unpacks from H1's Windows, in Windows PowerShell
     (which turns each `""` into `"` before `cmd.exe` reads the line), as root (`-u root`), so that
     what lands there is root's (`--no-same-owner`) and writable by root alone (`chmod -R go-w`),
     as the guard asks of the parameter file. A former copy of the kit is removed first, so that no
     file of it stays beside the new one:

     ```powershell
     wsl.exe -d cg-lab -u root -- rm -rf /root/cg-lab/kit
     cmd /c "wsl.exe -d cg-lab -u root -- sh -c ""mkdir -p /root/cg-lab && tar --no-same-owner -xf - -C /root/cg-lab && chmod -R go-w /root/cg-lab"" < C:\tmp\s<N>-lab\kit-s.tar"
     ```

     The scripts run as root there, in a shell of the distribution opened from H1's Windows with
     `wsl -d cg-lab -u root`, its default user, as `bash <script>`.
3. Reads the evidence where it comes back, in the development host's `C:\tmp\`: PE's on the
   drive; S's streamed out of `cg-lab` by Manuel from H1's Windows, in the same way, into
   `C:\tmp\s<N>-lab\evidence-s.tar`: the evidence root, less the lab CA's key and the dashboard's,
   which never leave `cg-lab` (*The evidence*):

   ```powershell
   cmd /c "wsl.exe -d cg-lab -u root -- tar -cf - -C <evidenceRoot> --exclude=lab-ca/ca.key --exclude=lab-ca/dashboard.key . > C:\tmp\s<N>-lab\evidence-s.tar"
   ```

   `lab-ca/cg-lab-ca.crt` and `lab-ca/ca.txt` come out with it: PE imports the `.crt`, carried on
   the removable drive, and checks it against `ca.txt`. The session unpacks the archive on H1 with
   `tar.exe` and reads it there.

The `C:\tmp\s<N>-e<k>-<machine>.ps1` of the plan's *The evidence* (`validation-plan.md:462-472`)
is that copy, on the development host. In the lab of 2026-12-20 the session's run script on H1 also
prints E3's `-ServerOffsetMs` before and after each E3 run (*Experiments*). A run on S in `cg-lab`
also needs H1's port proxy and firewall rule in place, from A's script, and
`server/lab-s-admit.sh apply` again after every restart of WSL2 or of Docker, since `cg-lab`'s
address, its gateway and its firewall rules change or go then (`server/README.md`, *Order of use
in cg-lab*).

## Checks before they land

P1.7's checks run on the development host, from the repository's root, and change nothing there:

- every PowerShell script through PowerShell's parser,
  `[System.Management.Automation.Language.Parser]::ParseFile`, with no error, and each of them
  ASCII with CRLF line endings alone, since Windows PowerShell 5.1 reads a file with no byte order
  mark in the ANSI code page;
- every shell script with `bash -n`;
- each folder's tests:
  - `node --test harness/lab/h3/lab-h3.test.mjs`;
  - `node --test harness/lab/server/lab-server.test.mjs`;
  - `node --test harness/lab/server/lab-server-response.test.mjs`;
  - `node --test harness/lab/endpoint/endpoint.test.mjs`, and `e15.test.mjs`, `e16.test.mjs` and
    `e17.test.mjs` beside it;
  - `node --test harness/lab/peer/e15-peer.test.mjs`;
  - `node --test harness/lab/policy/compare-logons.test.mjs`;
  - `node --test harness/lab/policy/labpolicy-common.test.mjs`;
  - `node --test harness/lab/detection-sim/verify.test.mjs`, with `services/ingest` built
    (`detection-sim/README.md`, *Checks on the development host*);
- each guarded script run with `-DryRun` or `--dry-run` and a parameter file that names no real
  machine, which must refuse with code 2 and the mark's reason, on one line, and make nothing;
- `simulate.ps1 -List`, which must exit 0 with every rule of the build given its trigger.

The handoff records the lines.
