# Step 7's lab kit

The per-run scripts of roadmap step 7's validation campaign on the isolated lab
([`docs/product/validation-plan.md`](../../docs/product/validation-plan.md), *What Claude Code
prepares*, P1.4 to P1.7, and E14's simulator, P5). They are written before the campaign and run on
the lab's machines alone: each refuses to act outside a marked lab host (*The lab mark*), and the
development host carries no mark. None of them is part of the product.

This file is the kit's index: its folders and experiments, the mark, the parameter files and
their keys, the exit codes, and how a session carries the scripts to the lab. Each folder's README
gives its scripts, their steps and their evidence, and points here for the rest.

## Folders

| Folder | Where it runs | Experiments | Language |
|---|---|---|---|
| [`h3/`](h3/) | H3 as the KVM host: the lab's network, the virtual machines, their checkpoints, E9's copy and offline reading, the web server of the setup's download, H3's free memory | The preparation; the checkpoints of E3, E5, E6, E8, E9, E13 and E14; E9; the download of E2 to E4; every experiment's memory reading | Bash, as root |
| [`server/`](server/) | S, which is H3 too: the bundle's installation and E14's second build, the server's readings, E6's faults | E1's installation; the server's side of E2 to E9 and E14 | Bash, as root in the bundle's directory |
| [`endpoint/`](endpoint/) | V-2019, V-10, V-11 and PE | E2, E3, E4, E5, E6, E8 and E9 | Windows PowerShell 5.1 |
| [`policy/`](policy/) | DC, the endpoints and S | E7, E10, E11 and E13, each whole, S's readings included; and what DC applies: the Group Policy objects of E2's audit policy, E3's trigger and E10's permissions, and E13's App Control policies | Windows PowerShell 5.1; Bash on S |
| [`detection-sim/`](detection-sim/) | V-11, S and the development host | E14 (P5) | Windows PowerShell 5.1; Bash on S; Node.js on the development host |

E1's sizing is [`services/ingest/bench/lab-sizing.sh`](../../services/ingest/bench/lab-sizing.sh)
(P1.1 to P1.3), and E12 is P2's instrument under
[`services/ingest/bench/measure/`](../../services/ingest/bench/measure/): both sit beside the
harness they run, outside this kit.

## Experiments

| Experiment | Scripts |
|---|---|
| E1, the server | `server/lab-server-install.sh` `build`, `install`, `anchor`, `token`; `server/lab-server-collect.sh` |
| E2, the endpoint runbook | `endpoint/e2-runbook.ps1`, `e2-failure.ps1`, `e2-access-probe.ps1`; on DC, `policy/e2-dc-audit-gpo.ps1`; the download, `h3/lab-web.sh` |
| E3, the first heartbeat within 60 s | `endpoint/e3-arm.ps1`, `e3-system-run.ps1`; on DC, `policy/e3-dc-gpo.ps1`; on S, `server/lab-evaluate.sh`; on the development host, `endpoint/e3-evaluate.ps1` |
| E4, the setup with a real elevation prompt | `endpoint/e4-wizard.ps1`; `h3/lab-web.sh`; `endpoint/e3-evaluate.ps1` |
| E5, crash recovery | `endpoint/e5-crash.ps1`; `h3/lab-checkpoint.sh` |
| E6, reboot, shutdown and the service's limits | `endpoint/e6-ladder.ps1`, `e6-limits.ps1`; on S, `server/lab-server-fault.sh` |
| E7, the Event Log service restarted | `policy/e7-eventlog-restart.ps1`, `lab-server-reading.sh`, `compare-logons.mjs` |
| E8, interrupted installations | `endpoint/e8-interrupt.ps1`; `h3/lab-checkpoint.sh` |
| E9, an enrolled endpoint copied | `endpoint/e9-copy.ps1`; `h3/lab-e9-clone.sh`; `server/lab-evaluate.sh` |
| E10, a policy that re-applies `%ProgramData%`'s ACLs | `policy/e10-endpoint.ps1`, `e10-dc-gpo.ps1`, `e10-programdata-replace.inf`, `lab-server-reading.sh` |
| E11, a changed service account | `policy/e11-service-account.ps1`, `lab-server-reading.sh` |
| E12, the ETW buffering mode | P2's instrument, outside this kit |
| E13, D6's readings | `policy/e13-dc-logons.ps1`, `e13-sleep-resume.ps1`, `e13-wdac.ps1`, `lab-server-reading.sh`, `compare-logons.mjs`; the agent's installation and timing on DC are E2's and E3's scripts run there |
| E14, the detection simulator | `detection-sim/simulate.ps1`, `export-detections.sh`, `verify.mjs`; S's second build, `server/lab-server-install.sh upgrade` |

## The lab mark

The mark (P1.6) is a file that Manuel creates on each machine of the lab once its preparation
checks are returned; no script creates or changes it.

- **Where.** `C:\cg-lab\lab-host.json` on each Windows machine, `/etc/cg-lab/lab-host.json` on H3.
- **What.** A JSON object with two keys, the same on both platforms:
  - `role`: the machine's lab role, one of `DC`, `V-2019`, `V-10`, `V-11` and `PE` on Windows; on
    H3 a list, `["S", "H3"]`, since H3 is S too. A guard accepts a string or a list.
  - `computerName`: the machine's name, as `$env:COMPUTERNAME` prints it on Windows and `uname -n`
    on H3. Every guard compares it without regard to case.
- **Who can change it.** On Windows, the mark and `C:\cg-lab` belong to Administrators, and only
  SYSTEM, Administrators and TrustedInstaller can change them; the machine's users read them, since
  some steps run unelevated. On H3, the mark and `/etc/cg-lab` are root's, and root alone can write
  them. A guard refuses a mark that another account could change, or a link in its place.
- **E9's copy** of V-11 carries V-11's mark and computer name: it is the same lab machine, copied.

On a Windows machine, in Windows PowerShell opened with *Run as administrator*, with `<role>`
replaced by the machine's role:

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
checkpoint. On H3:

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
  `computerName` is not this machine's (and on Windows its `role` is not the mark's); on H3 the
  file must also be root's, writable by root alone;
- the parameter file lacks a value the run needs, or holds one of the wrong form, an
  `evidenceRoot` outside the lab's folders among them (*The evidence*);
- the run's own preconditions fail: the command line, the elevation (root on H3), the evidence
  root (*The evidence*), a protected folder, a machine that runs, a file that exists.

A script that breaks a machine's state (E5, E6's filled log volume, E8, E10, E11) also refuses on
PE and DC: the disposable virtual machines alone carry those. The development host carries no
mark, so every such script refuses there with the mark's reason.

The line goes to standard error, but for the Windows scripts of `policy/` that dot-source
`LabPolicy.Common.ps1`, which write it to standard output: ConstrainedLanguage mode, which
`e13-wdac.ps1` runs under once its policy is enforced, admits no call on `[Console]::Error`. A
usage error is one line too; the Bash scripts' `--help` prints the usage and exits 0.

Four readers run on the development host, where the evidence comes back, and have no guard:
`endpoint/e3-evaluate.ps1`, `policy/compare-logons.mjs`, `detection-sim/verify.mjs` and
`simulate.ps1 -List` (P5.6). Each reads the files it is given, runs no command on a lab machine,
connects to nothing and changes nothing.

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
`--params` on H3. A script asks for no value while it runs, and a value its file lacks stops it
before its first action. The command line chooses what a run does (the action, the phase, the
step, the checkpoint's label, the experiment), never a fact of the machine.

The file is kept with the evidence, never committed: each run copies it into its evidence folder
as `parameters.json`. The repository holds the format, here, and examples with placeholder values,
each giving the keys of one folder:

- [`h3/lab-params.example.json`](h3/lab-params.example.json): H3's one file, which `h3/`,
  `server/`, `policy/lab-server-reading.sh` and `detection-sim/export-detections.sh` read;
- [`endpoint/lab-params.example.json`](endpoint/lab-params.example.json): an endpoint's keys for
  `endpoint/`;
- [`policy/lab-params.example.endpoint.json`](policy/lab-params.example.endpoint.json) and
  [`policy/lab-params.example.dc.json`](policy/lab-params.example.dc.json): the keys of
  `policy/`, an endpoint's and DC's;
- [`detection-sim/lab-params.example.v11.json`](detection-sim/lab-params.example.v11.json):
  V-11's keys for `simulate.ps1`.

A Windows machine's one file holds the keys of every folder that runs there, side by side: each
guard checks the keys it reads and ignores the others. The keys are spelt the same in every folder
and on both platforms, in camelCase; H3's nest under `h3` and `s`, named here by their dotted
path. JSON records the scripts write as evidence (E14's `triggers.json`, for one) are records, not
parameter files, and keep their own field names.

### Every Windows machine

| Key | Value | Read by |
|---|---|---|
| `computerName`, `role` | The mark's, for this machine | Every Windows script |
| `evidenceRoot` | The evidence folder, a local path of letters, digits, `.`, `_` and `-` with a `cg-lab*`, `cglab*` or `cg-evidence*` folder (*The evidence*), `C:\cg-evidence` | Every Windows script |
| `editionId`, `build` | The preparation checks' `WindowsEditionId` and `OsBuildNumber`; each run records them against the machine's | `endpoint/`, `policy/e3-dc-gpo.ps1` |
| `timeServer` | The clock's source: DC's name on a member, the internet NTP server on DC; each run reads its offset to it | `endpoint/`, `policy/e3-dc-gpo.ps1` |
| `commit`, `tree` | The build under test's full SHAs, 40 lowercase hexadecimal digits each | `endpoint/`'s steps that record the build; every Windows script of `policy/` but `e3-dc-gpo.ps1`; `simulate.ps1` reads `commit` |
| `version` | The setup's dry-run version, `0.9.1` | `endpoint/`, `simulate.ps1` |
| `setupSource`, `setupSha256` | The setup under test, its absolute path without spaces, and its line in `SHA256SUMS`, checked before any action | `endpoint/`'s setup runs; every Windows script of `policy/` but its three Group Policy scripts |
| `olderVersion`, `olderSetupSource`, `olderSetupSha256` | The older release, for the upgrade, the downgrade and E8's upgrades | `endpoint/e2-runbook.ps1`, `e8-interrupt.ps1` |
| `agentSha256` | The `cg-agent` asset's line in `SHA256SUMS` | `endpoint/e2-runbook.ps1` |
| `cgSetupSource`, `cgSetupSha256` | The `cg-setup` asset, for the custody verb, and its line in `SHA256SUMS` | `endpoint/e2-runbook.ps1`, `e2-failure.ps1`, `e8-interrupt.ps1`; `policy/e10-endpoint.ps1`, `e13-wdac.ps1` |
| `inputsDir`, `custodyDir` | The runbook's inputs' directory, `C:\CyberGuardSetup`, and the custody verb's, `C:\CyberGuardCustody` | `endpoint/` |
| `server`, `enrollPort`, `heartbeatPort` | A name of `CG_AGENT_SERVER_NAMES` and S's two published ports, 8444 and 8443 by default | `endpoint/`, each step that writes a bootstrap file |
| `fingerprints`, `anchorSource` | The anchor's recorded `sha256:` lines, a list, and `server-ca.pem` as `export-ca.js` wrote it | `endpoint/`, each step that writes a bootstrap file |
| `bootstrapPath` | The bootstrap file the operator wrote (`install.md:384-406`) | `policy/e10-endpoint.ps1 -Phase Recover -WithBootstrap`, `e13-wdac.ps1 -Phase Install` |
| `probeHost`, `probePort` | A host and port `check -Generate` connects to, DC's LDAP on 389 | `endpoint/e2-runbook.ps1` |
| `otherCaSource` | The PEM of a CA that did not issue ingest's certificate, DC's root | `endpoint/e5-crash.ps1` |
| `downloadedSetup` | The setup as the browser saved it, with the Mark of the Web | `endpoint/e4-wizard.ps1` |
| `e7LogonUser` | The lab's domain user, `DOMAIN\name` | `policy/e7-eventlog-restart.ps1` |
| `e11Account` | `NT AUTHORITY\LocalService`, `NT AUTHORITY\NetworkService` or a group managed service account `DOMAIN\name$` | `policy/e11-service-account.ps1` |
| `serverParameterFile` | H3's parameter file, its absolute path on H3, for the export line V-11 prints | `detection-sim/simulate.ps1` |
| `e14AdminPortPeer` | DC's IPv4 address on the lab's network, `h3.network.dcAddress`, a private one: E14's connection trigger reaches its SMB port, 445 | `detection-sim/simulate.ps1` |

### DC

| Key | Value | Read by |
|---|---|---|
| `e2AuditLinkTarget` | The distinguished name the audit policy's GPO links to, the domain's or an OU's | `policy/e2-dc-audit-gpo.ps1` |
| `e3Members` | The endpoints E3's GPO may target, their computer names, a list | `policy/e3-dc-gpo.ps1` |
| `e3MemberInputsDir` | Their inputs' directory, `C:\CyberGuardSetup` when absent | `policy/e3-dc-gpo.ps1` |
| `e3LinkTarget` | The distinguished name E3's GPO links to, the domain's when absent | `policy/e3-dc-gpo.ps1` |
| `e10TargetComputer`, `e10LinkTarget` | V-10's computer name, or V-11's where there is no V-10, and an OU that holds it and no domain controller | `policy/e10-dc-gpo.ps1` |

### H3, S included

| Key | Value | Read by |
|---|---|---|
| `computerName` | H3's name, as `uname -n` prints it | Every Bash script |
| `evidenceRoot` | The evidence folder, `/var/lib/cg-evidence` (*The evidence*) | Every Bash script |
| `h3.poolDir` | The machines' folder: `<poolDir>/<name>/disk.qcow2` | `h3/lab-vm-create.sh`, `lab-checkpoint.sh`, `lab-e9-clone.sh` |
| `h3.machines.<dc\|v2019\|v10\|v11>.name`, `.iso` | Each machine's libvirt name and installation ISO; optionally `.memoryMib`, `.vcpus`, `.diskGib`, `.mac` | `h3/lab-vm-create.sh`, `lab-checkpoint.sh`, `lab-e9-clone.sh` |
| `h3.machines.v11Copy.name` | The name of V-11's copy | `h3/lab-e9-clone.sh` |
| `h3.network.name`, `.bridge`, `.address`, `.dhcpRange`, `.domain`, `.dcAddress` | The libvirt network, H3's address on it with its prefix, the DHCP range, the domain, and DC's static address outside the range | `h3/lab-network.sh`; `lab-vm-create.sh` reads the name |
| `h3.uplink`, `h3.peAddress` | H3's interface on the home network or the hotspot, and PE's static address in the hotspot's subnet | `h3/lab-network.sh` |
| `h3.web.root`, `.address`, `.port`, `.name` | The folder served, H3's address and the port it listens on, and the dotted name DC's zone gives that address | `h3/lab-web.sh` |
| `s.bundleDir` | The installed bundle's directory, `/srv/cyberguard` | `server/` but `build`; `policy/lab-server-reading.sh`; `detection-sim/export-detections.sh` |
| `s.dashboardHostname`, `s.agentServerNames` | `CG_DASHBOARD_HOSTNAME`, and `CG_AGENT_SERVER_NAMES` as a list of 1 to 20 names or IPv4 addresses | `server/lab-server-install.sh install` |
| `s.ports.https`, `.http`, `.enroll`, `.heartbeat` | S's published ports, 443, 80, 8444 and 8443 by default | `server/lab-server-install.sh install` and `upgrade`; `lab-server-fault.sh` reads the last two |

On H3, a path a script creates, fills or removes (`evidenceRoot`, `h3.poolDir`, `h3.web.root`)
must have a folder named `cg-lab*`, `cglab*` or `cg-evidence*`, so that no value puts a script in
a system folder; the file itself lies in a folder of root's, such as `/root/cg-lab/`. Every
Windows machine's `evidenceRoot` follows the same rule (*The evidence*).

### The enrollment token

The enrollment token is the one value no parameter file holds (P1.5): the file is kept with the
evidence, and the token reaches no evidence.

- On an endpoint, a step that writes a real token into a bootstrap file reads it before its first
  action, at the runbook's own prompt (`Enrollment token`, without echo), and an empty one refuses
  with code 2. The failure paths and E8's interrupted runs write a token that is no token,
  `cg-lab-not-a-token`.
- On S, `server/lab-server-install.sh token` prints a token to the terminal alone, refused when
  its standard output is not a terminal, and records only `issue-token.js`'s identifier line.
- In `policy/`, no script asks for a token or writes one: `e10-endpoint.ps1 -Phase Recover
  -WithBootstrap` and `e13-wdac.ps1 -Phase Install` run the setup with the bootstrap file the
  operator wrote (`bootstrapPath`, `install.md:384-406`), and read its token only to check the
  setup's logs for it (*The evidence*).

## The evidence

Each script that writes evidence writes it under its machine's `evidenceRoot` (P1.5), in UTF-8,
every time in UTC, with the parameter file kept in it as `parameters.json`. P1.6's rules for the
root hold in every folder, each checked before the script's first action, and a rule that fails
refuses the run with code 2:

- **A lab folder.** The root is an absolute path one of whose folders begins with `cg-lab`,
  `cglab` or `cg-evidence`, with no `.` or `..` folder, so that no value puts the evidence in a
  system folder. On H3 it is `h3/lab-lib.sh`'s `lab_is_lab_path`, which
  `detection-sim/export-detections.sh` repeats in its own guard; on Windows a local path of
  letters, digits, `.`, `_` and `-`, which `endpoint/common.ps1`, `policy/LabPolicy.Common.ps1`
  and `detection-sim/simulate.ps1` check alike.
- **Protected.** On Windows, an existing root is used only when no account but SYSTEM,
  Administrators and TrustedInstaller can change it; an absent one is made owned by
  Administrators (by SYSTEM when SYSTEM makes it) with a protected DACL for SYSTEM and
  Administrators, then read again, since a folder another account placed at that name first is
  refused, not used. On H3 a real run is root's, an existing root is a folder, not a link, that is
  root's and writable by root alone, and an absent one is made mode `0700`. The run's folders
  inherit the root's DACL on Windows and are made mode `0700` on H3.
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
| V-11, E14 | `<evidenceRoot>\e14\<run>\`, the run's id being `e14-<UTC stamp>` | `detection-sim/simulate.ps1` |
| H3 and S | `<evidenceRoot>/<experiment>/<H3 or S>/<UTC stamp>-<script>[-<action>]/` | `h3/`, `server/` |
| S, E14 | `<evidenceRoot>/e14/<run>/export/` | `detection-sim/export-detections.sh` |
| S, the readings of E7, E10, E11 and E13 | `<evidenceRoot>/<reading>-<UTC stamp>.jsonl` and its `.cmd.txt`, mode `0600` | `policy/lab-server-reading.sh` |

The unelevated steps of `endpoint/` write under the user's `%TEMP%\cg-evidence`, which an
elevated step copies in (`endpoint/README.md`, *The evidence*).

## Shared code

The kit shares code between folders in three places, so the folders travel together:

- `server/`'s scripts and `policy/lab-server-reading.sh` source
  [`h3/lab-lib.sh`](h3/lab-lib.sh), the Bash guard, the parameter file's reader, the dry run and
  the evidence; `server/` then sources its own `lab-server-lib.sh`.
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

The development host is not on the lab's network (the plan's *The evidence*). For each run, the
session that runs an experiment:

1. Copies, from a commit of `main`, the folders the run needs to the removable drive under
   `cg-lab\kit\`, with the kit's layout kept (`h3\` beside `server\` and `policy\`, `endpoint\`
   beside `policy\`), since the scripts find their shared code by relative path; and the run's
   parameter file beside them, written from the machine's preparation checks. The handoff records
   the commit.
2. Gives Manuel the one line that runs the script on its machine. On a Windows machine the kit is
   copied into `C:\cg-lab\`, which only SYSTEM and Administrators can change, so that no other
   account changes what an elevated script runs: `C:\cg-lab\endpoint\`, `C:\cg-lab\policy\`, and
   E14's simulator in `C:\cg-lab\e14-sim\` (`detection-sim/README.md`); the parameter file in
   `C:\cg-lab\`. On H3 into a folder of root's, such as `/root/cg-lab/kit/`, with the parameter
   file in `/root/cg-lab/`.
3. Reads the evidence where it comes back, on the drive, in the development host's `C:\tmp\`.

The `C:\tmp\s<N>-e<k>-<machine>.ps1` of the plan's *The evidence* is that copy, on the development
host.

## Checks before they land

P1.7's checks run on the development host, from the repository's root, and change nothing there:

- every PowerShell script through PowerShell's parser,
  `[System.Management.Automation.Language.Parser]::ParseFile`, with no error;
- every shell script with `bash -n`;
- each folder's tests: `node --test harness/lab/h3/lab-h3.test.mjs`,
  `harness/lab/endpoint/endpoint.test.mjs`, `harness/lab/policy/compare-logons.test.mjs` and
  `harness/lab/detection-sim/verify.test.mjs`;
- each guarded script run with `-DryRun` or `--dry-run` and a parameter file that names no real
  machine, which must refuse with code 2 and the mark's reason, on one line, and make nothing;
- `simulate.ps1 -List`, which must exit 0 with every rule of the build given its trigger.

The handoff records the lines.
