# Step 7's lab: what DC applies, and the host-state experiments

The per-run material of roadmap step 7's validation campaign, as
[docs/product/validation-plan.md](../../../docs/product/validation-plan.md) specifies it (P1.4,
`:646-650`), for:

- what DC applies, each as the script that creates it and the one that removes it: the Group
  Policy objects of the audit policy E2 reads (`e2-dc-audit-gpo.ps1`; E2, `:331-334`), of E3's
  trigger (`e3-dc-gpo.ps1`; E3, `:350-352`) and of E10's permissions (`e10-dc-gpo.ps1`; E10,
  `:488-489`), and E13's App Control policies (`e13-wdac.ps1`; E13, `:536-538`);
- E7, the Event Log service restarted (debt #50, `:442-452`);
- E10, a policy that re-applies `%ProgramData%`'s ACLs (`:484-496`);
- E11, a changed service account (`:498-509`);
- E13, Manuel's D6 readings (`:530-539`);
- the readings on S of E7, E10, E11 and E13 (`lab-server-reading.sh`).

None of it is part of the product, and none of it acts on the development host: each script
refuses unless it is on a marked lab machine. The lab mark, the guard, the parameter file's keys
and the exit codes are the kit's, in [`../README.md`](../README.md).

A pre-created `C:\CyberGuardSetup`, the fourth of E13's readings, is one of E2's failure paths
(`validation-plan.md:355`, `:539`), and runs with E2's material. E13's agent on the domain
controller is E2's installation and E3's timing run there, from a checkpoint of DC (`:532-533`),
with `../endpoint/`'s scripts; `e13-dc-logons.ps1` reads what follows them.

## The scripts

| Script | Roles | Plan | Writes |
|---|---|---|---|
| `e2-dc-audit-gpo.ps1` | DC | `:331-334`, `:648-650` | `gpo-report.xml`, `summary.json` |
| `e3-dc-gpo.ps1` | DC | `:350-352`, `:648-650` | `gpo-<label>.xml`, `results.jsonl`, as `../endpoint/` writes its evidence |
| `e7-eventlog-restart.ps1` | V-10, V-2019 (V-11) | `:442-452` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e10-endpoint.ps1` | V-10 (V-11) | `:484-496` | the filled template, `gpresult-computer.xml`, Burn's logs, `summary.json` |
| `e10-dc-gpo.ps1` | DC | `:488-489`, `:648-650` | `gpo-report.xml`, `summary.json` |
| `e10-programdata-replace.inf` | (template) | `:488-489` | |
| `e11-service-account.ps1` | V-10 (V-11) | `:498-509` | Burn's logs, `summary.json` |
| `e13-dc-logons.ps1` | DC | `:532-533` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e13-sleep-resume.ps1` | PE | `:534-535` | `agent-log.jsonl`, `summary.json` |
| `e13-wdac.ps1` | V-11 | `:536-538`, `:592-593`, `:648-650` | the policies and their binaries, CiTool's lists, Burn's logs, `summary.json` |
| `lab-server-reading.sh` | S | the readings on S of E7, E10, E11 and E13 | `<reading>-<stamp>.jsonl` and `.cmd.txt` |
| `compare-logons.mjs` | the development host | `:450-452`, `:532-533` | standard output |
| `LabPolicy.Common.ps1` | (dot-sourced) | `:270-296`, `:652-669` | the run's folder |
| `lab-params.example.endpoint.json`, `lab-params.example.dc.json` | (examples) | `:652-658` | |

Where V-10 does not exist, V-11 takes its place (`validation-plan.md:188-189`). Each script's
header gives its parameters, its phases and the plan lines each phase implements.

`e3-dc-gpo.ps1` dot-sources `../endpoint/common.ps1`, the guard and the evidence of E3's endpoint
scripts, whose run it prepares (`../endpoint/README.md`, *Order*); the other Windows scripts here
dot-source `LabPolicy.Common.ps1`, and `lab-server-reading.sh` sources `../h3/lab-lib.sh`. The
folders travel together (`../README.md`, *Shared code*).

## The guard here

Each script's first call, before any action, `-DryRun`'s included, reads the kit's mark and the
machine's parameter file (`../README.md`, *The lab mark* and *The guard*), and exits with code 2
and one line, `<script>: refused: <reason>`, when either refuses the run (P1.6,
`validation-plan.md:664-666`).

- **Its line** goes to standard output: `LabPolicy.Common.ps1` writes it with `Write-Host`, which
  ConstrainedLanguage mode admits, since `e13-wdac.ps1` runs in that mode once its policy is
  enforced. `e3-dc-gpo.ps1`, through `../endpoint/common.ps1`, writes it to standard error.
- **The scripts that break a machine's state,** `e10-endpoint.ps1`, `e11-service-account.ps1` and
  `e13-wdac.ps1`, also refuse on PE and DC (`:667-668`): the disposable virtual machines alone
  carry them. The development host carries no mark, so every script refuses there (`:669`), with
  the mark's reason.
- **A value the run reads** that the parameter file lacks, or holds in the wrong form, refuses
  with code 2 too, and so does a setup whose SHA-256 is not `setupSha256`, and an `evidenceRoot`
  outside the lab's folders (`../README.md`, *The evidence*).
- **The evidence root**, in a real run, before the run's folder is made: an existing root another
  account than SYSTEM, Administrators and TrustedInstaller can change refuses (2); an absent one
  is made with a protected DACL for SYSTEM and Administrators and read again. In
  ConstrainedLanguage mode an absent root refuses, since only FullLanguage can make it with its
  DACL: the phases of `e13-wdac.ps1` before the enforcement have made it.
- **`lab-server-reading.sh`** refuses a real run that is not root's, and an evidence root that is
  a link or not root's alone, as `../h3/lab-lib.sh`'s scripts do.
- **`-DryRun`** prints each step, its description and its commands, and runs, reads and writes
  nothing. It passes the lab guard first.
- **Elevation.** The Windows scripts refuse a PowerShell below high integrity, read from the
  token's mandatory label SID, before the run's folder is made.
- **No localized output is parsed.** The readings are exit codes, CIM objects, events by id
  through `Get-WinEvent -FilterHashtable` with their insertion strings, SIDs, and the product's
  own ASCII lines (the agent's JSON log, the custody verb's lines, Burn's result lines). Commands
  whose output Windows localizes (`whoami /groups`, `w32tm`, `auditpol`, `sc.exe qc`,
  `powercfg /a`) are recorded as they print, for the reader.

## The parameter file

Each script takes its values from its machine's parameter file (`validation-plan.md:652-658`),
given as `-ParameterFile` on Windows and `--params` on S. On Windows it is the machine's one JSON
object, which `../endpoint/` reads too: its `computerName` and `role` are the mark's, and the keys
of every folder sit side by side. `lab-params.example.endpoint.json` and
`lab-params.example.dc.json` give this folder's keys with placeholder values; `../README.md` says
what each one is and which script reads it. The scripts here read, beside `computerName`, `role`
and `evidenceRoot`: `commit`, `tree`, `setupSource`, `setupSha256`, `cgSetupSource`,
`cgSetupSha256`, `bootstrapPath`, `e7LogonUser` and `e11Account` on an endpoint; and on DC
`e2AuditLinkTarget`, `e3Members`, `e3MemberInputsDir`, `e3LinkTarget`, `e10TargetComputer` and
`e10LinkTarget` (`e3-dc-gpo.ps1` also reads `editionId`, `build` and `timeServer`, as
`../endpoint/`'s guard does).

On S, the parameter file is H3's one file (`../h3/lab-params.example.json`):
`lab-server-reading.sh` reads `computerName`, `evidenceRoot` and `s.bundleDir`.

The command line holds the phase or the action, `-DryRun`, and what an earlier run printed (a
dry run's mode and plan, the Build run's folder, the filled template), never a value of the lab.
No script asks for a value while it runs: E7's logon and E13's sleep and sign-ins are the
operator's acts, which the script waits for.

## Running a script

Copy this directory to `C:\cg-lab\policy\` on each Windows machine of the lab, with
`../endpoint/` beside it in `C:\cg-lab\endpoint\` and the machine's parameter file in
`C:\cg-lab\`; and `lab-server-reading.sh` to S with `../h3/` beside it (`../README.md`, *Carrying
the scripts to the lab*). On a lab machine, in an elevated Windows PowerShell 5.1 (`net session`
answers without access denied):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\cg-lab\policy\<script> -ParameterFile C:\cg-lab\<machine>.json <its options>
```

The session that runs an experiment copies the scripts and the run's parameter file to the
removable drive and gives Manuel the one line that runs them (`validation-plan.md:289-292`).

## The evidence

Each run of a script that dot-sources `LabPolicy.Common.ps1` writes one folder,
`<evidenceRoot>\<experiment>\<UTC stamp>-<phase>\`, the kit's Windows layout, which `../endpoint/`
writes too (`../README.md`, *The evidence*), as the plan's evidence asks (`:270-296`), in UTF-8.
The folder inherits the evidence root's protected DACL (*The guard here*):

- `parameters.json` and `lab-host.json`: the parameter file and the mark the run read;
- `NN-<step>.log`: each step's output, written by the script, not through `Tee-Object` (the
  plan's note of 2026-12-16);
- `steps.jsonl`: each step's name, description, start and end in UTC, `$LASTEXITCODE` and the
  error it threw;
- `run.log`: the script's own lines, stamped in UTC, the next commands and the setup logs
  withheld among them;
- `burn\`: the setup's logs, copied in. Burn writes each run's log,
  `cg-lab-<experiment>-<label>-<UTC stamp>.log`, and its package logs outside the evidence:
  beside the bootstrap file when the run gives one (`CG_BOOTSTRAP`, the runbook's inputs'
  directory, where `../endpoint/` writes its logs), and beside the setup otherwise, where they
  stay after the run. Each log is read for the bootstrap file's token, as `../endpoint/` reads
  its logs, and copied only when it does not hold it; when no token line can be read from the
  bootstrap file, every log is withheld. A withheld log is named, with its reason, in `run.log`
  and in `summary.json`;
- `summary.json`: the readings the experiment asks for, the window in UTC and in milliseconds,
  the setup logs copied and withheld (`setupLogs`), and the next commands, on the endpoint and
  on S.

`e3-dc-gpo.ps1` writes its evidence through `../endpoint/common.ps1`, in the same layout,
`<evidenceRoot>\e3\<UTC stamp>-gpo-<action>\`, with `../endpoint/`'s files.

Every run first records the build (the commit and tree, the SHA-256 of the setup and of the
installed `cg-agent.exe`) and the machine (edition, build and UBR, Defender's product version and
real-time protection, `whoami /groups` and the integrity level, `w32tm /query /source`). The logs
come back to the development host on a removable drive (`:285-287`). The agent's log lines are
read by opening each file and closing it at once: a reader that keeps `agent.jsonl` open stops its
rotation (`docs/operations/install.md:691`).

## E2's audit policy

On DC, before E2's installations: `e2-dc-audit-gpo.ps1 -Action Create`, a GPO named "CG-Lab E2
Audit Policy" whose only setting is the advanced audit policy of Logon and Account Lockout,
success and failure, the subcategories `install.md:711-716` reads, linked to
`e2AuditLinkTarget`; then `gpupdate /target:computer /force` on each member, and E2's audit
reading (`../endpoint/e2-runbook.ps1`), which records what each machine applies. `-Action Report`
saves the GPO's report; `-Action Remove` removes the lab's GPO alone, and what each member keeps
of its settings afterwards is read with `auditpol`, not assumed. Where the scripted GPO does not
apply, the same settings are made in the Group Policy Management editor, and the run records it.

## E3's trigger

On DC, for each member E3 runs on: `e3-dc-gpo.ps1 -Action create -Computer <member>`, a GPO
named `CG-Lab-E3-Startup-<member>` whose computer-startup script runs `e3-system-run.ps1` from the
member's inputs' directory (`e3MemberInputsDir`), applied to that computer alone and linked to
`e3LinkTarget`; `-Computer` must be one of `e3Members`. Then, on the member,
`../endpoint/e3-arm.ps1 -Trigger gpo`, and after E3's run `-Action remove` on DC. `-Action show`
saves the GPO's report. A GPO left half-made is removed. The script writes the GPO's script entry,
extension list and version itself; where it fails, its header gives the same entry by hand in the
Group Policy editor.

## E7: the Event Log service restarted

On V-10, then V-2019, the agent enrolled and reporting:

1. `e7-eventlog-restart.ps1 -FailedLogonProbe`. In one run: the agent, its id and its
   subscription line; the Event Log service's process and its dependents;
   `Restart-Service EventLog -Force` (`:447`); the domain user's interactive logon (`:448`), which
   the operator signs in at the console while the script waits for its 4624 (the script handles
   no password); with `-FailedLogonProbe` a failed network logon of a random name before and
   after the restart, so that the server's rows show the subscription working before it.
2. On S, the `logons` reading of the window `summary.json` gives.
3. On the development host, `compare-logons.mjs` with `--split` at the restart: whether the
   logons after it reached the server, against the agent's subscription lines in
   `agent-log.jsonl` (`Security log subscription failed`, with its operation and Win32 code). A
   logon missing with nothing logged is #50's defect (`:450-452`).

The state it leaves: the Event Log service restarted, and the services that depend on it as the
restart left them (recorded before and after); the machine goes back to its checkpoint.

## E10: a policy that re-applies `%ProgramData%`'s ACLs

On V-10, enrolled, from a checkpoint: the permissions the policy writes stay on the disk after the
GPO is removed, and V-10 goes back to its checkpoint after the experiment
(`validation-plan.md:80-87`).

1. On V-10: `e10-endpoint.ps1 -Phase Before`. It fills `e10-programdata-replace.inf` with
   `%ProgramData%`'s own DACL and writes it to its run's folder.
2. On DC, with that file copied there: `e10-dc-gpo.ps1 -Action Create -TemplatePath <file>`.
   The OU `e10LinkTarget` holds V-10 and no domain controller; the GPO applies to
   `e10TargetComputer` alone. In the Group Policy Management Console, the GPO's *Security
   Settings*, *File System*, shows `%SystemDrive%\ProgramData` with *Replace existing permissions
   on all subfolders and files with inheritable permissions*: record it. Where the scripted GPO
   does not apply, the same template is imported by hand with the editor's *Security Settings*,
   *Import Policy*, and the run records it.
3. On V-10: `-Phase Apply`: `gpupdate /force`, the security extension's events, the owners and
   DACLs after the policy, then the restart (`:490`).
4. On V-10, after the restart: `-Phase Readings`: the owners and DACLs, the service's start and
   its code, the setup's result on a rerun, the custody verb's show and dry run (`:492-495`), from
   `C:\CyberGuardCustodyE10`, the `cg-setup` asset copied there only when its SHA-256 is
   `cgSetupSha256`.
5. After a restart and a sign-in as another administrator (`install.md:553`): `-Phase Act -Mode
   <mode> -Plan <plan>`, as many times as the dry run names acts left (`install.md:606`); then
   `-Phase Recover`, with `-WithBootstrap` where the dry run named an identity. Its result is
   whether the runbook brings the endpoint back (`:496`).
6. With the GPO still linked, `-Phase Apply` then `-Phase Readings` again read the repair against
   the policy. Then `e10-dc-gpo.ps1 -Action Remove`, which removes the lab's GPO alone (its
   comment begins with the lab's prefix), and V-10 back to its checkpoint.

The owners and DACLs are read with `Get-Acl`, through Windows' MARTA, which can recompute a
DACL against its parent's; the custody verb's show reads the stored descriptor
(`install.md:571`), and both are kept. A *Replace* policy is not applied by `secedit` here: the
plan puts it in a Group Policy object on DC (`:488-489`).

The state it leaves: `%ProgramData%`'s permissions as the policy wrote them, the custody
directory with `cg-setup.exe`, the bootstrap file when the setup did not exit 0 (a note in
`run.log` says so), and the setup's logs beside the bootstrap file or the setup (*The evidence*).

## E11: a changed service account

On V-10, enrolled, from a checkpoint:

1. `e11-service-account.ps1 -Phase Before`.
2. `-Phase Change`: `sc.exe config CyberGuardAgent obj= e11Account` (`:502-503`), the service
   stopped and started, its codes and its log, then the setup's rerun, whose result
   `install.md:483` gives as 26. No account with a password is taken.
3. `-Phase Back`, with `setupSource` the installed version's setup: the repair before and after an
   administrator's `sc.exe config CyberGuardAgent obj= LocalSystem`, then whether the identity is
   used again without a new enrollment (`:508-509`): the agent's id before and after, the
   enrollment lines, and on S the `heartbeats` reading of the phase under that id and the
   `agents` reading for the host, whose commands the summary gives.

The state it leaves: the service under `e11Account` from Change until Back, and the setup's logs
beside the setup (*The evidence*).

## E13: D6's readings

- **The agent on DC** (`:532-533`): after E2's installation and E3's timing there,
  `e13-dc-logons.ps1` opens a window in which domain users sign in and out on the members, then
  reads DC's 4624 and 4625 records as the agent treats each, and counts the Kerberos and NTLM
  events it does not subscribe to. On S, the `logons` reading; then `compare-logons.mjs`. It
  changes nothing.
- **Sleep and resume** (`:534-535`): `e13-sleep-resume.ps1` on PE. The operator puts PE to sleep
  for at least five minutes and wakes it; the script reads the power events, the agent's
  heartbeats and refusals after the resume, and whether its process is the same. On S, the
  `heartbeats`, `events`, `agents` and `ingest-log` readings: the heartbeats after the resume and
  their computed process start, the events of the gap, and no copy signal (SPEC-025, `:169`). It
  changes nothing.
- **WDAC** (`:536-538`): `e13-wdac.ps1` on V-11, from a checkpoint, in order: `-Phase Build`;
  `-Phase Deploy -PolicyMode Audit -PolicyDir <Build's folder>`; `-Phase Install`; `-Phase Read
  -CustodyShow`; `-Phase Deploy -PolicyMode Enforced`, which restarts V-11; `-Phase Read
  -SetupRerun -CustodyShow`; `-Phase Remove`, which restarts V-11; `-Phase Read`; then V-11 back
  to its checkpoint. The policy is Windows' own example base policy, `DefaultWindows_Audit.xml`,
  which admits Windows' binaries; the run keeps the XML and the binaries it built. Build records
  `CiTool.exe -h` first, the commands that build of Windows offers. The policy is applied with
  CiTool on V-11, not by a Group Policy object: E13 puts it on V-11 alone, and Group Policy's App
  Control setting deploys a single-policy-format policy, which this one is not. Deploy and Remove
  act only on a Build run's policy (a GUID that the folder's `policy-audit.xml` carries with the
  lab's policy name), and Remove only on one CiTool lists. Enforced, Windows PowerShell runs the
  unsigned script in ConstrainedLanguage mode, which the phases after it support, the guard
  included, and the run records. The custody verb runs only when its executable's SHA-256 is
  still `cgSetupSha256`. With the signed setup, at the campaign's last step, the same phases run
  again (`:592-593`). The state it leaves: the policy until Remove, the custody directory
  `C:\CyberGuardCustodyE13`, the bootstrap file when the setup did not exit 0, and the setup's
  logs beside the bootstrap file or the setup (*The evidence*).

## The server's readings

`lab-server-reading.sh`, on S, as root, which runs the bundle's Docker Compose (a real run as
another account refuses), each reading written to `<evidenceRoot>/<reading>-<UTC stamp>.jsonl`,
mode `0600`, in an evidence root that is absent, then made mode `0700`, or root's alone:

```sh
sudo bash lab-server-reading.sh --params <H3's parameter file> logons --agent-id <id> --from <ms> --to <ms>
```

Its readings are `agents --hostname`, `logons`, `heartbeats` and `events` (each `--agent-id`,
`--from`, `--to`), and `ingest-log --agent-id --since [--until]`. Its guard is `../h3/lab-lib.sh`'s,
which `../server/` shares: the mark `/etc/cg-lab/lab-host.json` names S and this machine, and the
parameter file is H3's, root's and writable by root alone. ClickHouse is read as `lab-export.sh`
reads it (`services/ingest/bench/measure/lab-export.sh`): as `cg_admin`, read-only, its password
from the container's environment. Postgres is read as `deploy/docker/restore.sh:79` reads it, as
the image's superuser over its local socket, in a read-only transaction (`BEGIN TRANSACTION READ
ONLY`), selecting no key, certificate or token hash. It changes nothing.

## `compare-logons.mjs`

On the development host, from the repository's root:

```sh
node harness/lab/policy/compare-logons.mjs --endpoint <logon-records.jsonl> --server <logons-*.jsonl> [--split <ms>]
```

It matches each record the agent should report to the server's row of the same time, SID and
outcome, and prints one JSON line: the counts, before and after `--split` when given, the records
missing on the server, the rows with no record, and the logon types that differ from the agent's
mapping. Its tests, which need no lab:

```sh
node --test harness/lab/policy/compare-logons.test.mjs
```
