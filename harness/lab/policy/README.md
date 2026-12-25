# Step 7's lab: what DC applies, and the host-state experiments

The per-run material of roadmap step 7's validation campaign, as
[docs/product/validation-plan.md](../../../docs/product/validation-plan.md) specifies it (P1.4,
`:837-841`), for:

- what DC applies, each as the script that creates it and the one that removes it: the Group
  Policy objects of the audit policy E2 reads (`e2-dc-audit-gpo.ps1`; E2, `:514-517`), of E3's
  trigger (`e3-dc-gpo.ps1`; E3, `:555-557`) and of E10's permissions (`e10-dc-gpo.ps1`; E10,
  `:671-672`), and E13's App Control policies (`e13-wdac.ps1`; E13, `:719-721`);
- E7, the Event Log service restarted (debt #50, `:625-635`);
- E10, a policy that re-applies `%ProgramData%`'s ACLs (`:667-679`);
- E11, a changed service account (`:681-692`);
- E13, Manuel's D6 readings (`:713-722`);
- the readings on S of E7, E10, E11 and E13 (`lab-server-reading.sh`).

None of it is part of the product, and none of it acts on the development host: each script
refuses unless it is on a marked lab machine. The lab mark, the guard, the parameter file's keys
and the exit codes are the kit's, in [`../README.md`](../README.md).

A pre-created `C:\CyberGuardSetup`, the fourth of E13's readings, is one of E2's failure paths
(`validation-plan.md:538`, `:722`), and runs with E2's material. E13's agent on the domain
controller is E2's installation and E3's timing run there, from a checkpoint of DC (`:715-716`),
with `../endpoint/`'s scripts; `e13-dc-logons.ps1` reads what follows them.

## The lab of 2026-12-20

In the lab Manuel chose on 2026-12-20 (`validation-plan.md:31`), S is the WSL2 distribution
`cg-lab` on H1, its mark naming the role `S`, and PE is H2, a workgroup computer whose user is a
standard local user (`:53-71`); DC, V-2019, V-10, V-11 and H3 are not in it (`:51`). This folder's
part of it:

- **E7 on PE** (`:123`). `e7-eventlog-restart.ps1` takes PE among its roles: the restart leaves
  the endpoint working (`:166-167`). The logon it causes is the lab's standard local user's
  interactive logon, so on PE `e7LogonUser` is `<PE's computer name>\<user>`, as the user's 4624
  names it, and the script refuses another computer's name there. PE has no checkpoint: the
  summary names the Event Log service's dependents that were running before the restart and are
  not at the run's end, and its next lines then ask for PE's restart before the next experiment.
- **E13's sleep and resume on PE** (`:129`). `e13-sleep-resume.ps1` as written: it reads PE and
  S alone, and needs no domain and no DC; PE's clock source is Windows' default (`:99-102`),
  recorded as `w32tm` prints it.
- **The readings on S,** in `cg-lab`: `lab-server-reading.sh` as root there, under the mark's role
  `S`, with S's parameter file (*The server's readings*). Its record also gives the kernel, which
  names WSL2: S there is not the supported deployment (`:56-57`).
- **`compare-logons.mjs`** matches a record and a row by time, SID and outcome, never by name, so
  PE's local accounts compare as a domain's do.

The rest of the folder stays as written, for the lab with DC and the virtual machines, and the
experiments it serves wait on two debts (`:138-141`): #203, the agent on a domain controller and
Group Policy, and #204, what breaks an endpoint on purpose, on a disposable machine:

- **#203:** `e2-dc-audit-gpo.ps1` (E2 reads PE's local audit policy instead, `:118`),
  `e3-dc-gpo.ps1` (E3's trigger on PE is a startup task, `:119`, `../endpoint/`'s),
  `e10-dc-gpo.ps1` with `e10-programdata-replace.inf`, and `e13-dc-logons.ps1` (`:129`);
- **#204:** `e10-endpoint.ps1` (E10, `:126`, whose Group Policy object is #203's too),
  `e11-service-account.ps1` (`:127`) and `e13-wdac.ps1` (`:129`), which refuse on PE.

## The scripts

| Script | Roles | Plan | Writes |
|---|---|---|---|
| `e2-dc-audit-gpo.ps1` | DC | `:514-517`, `:839-841` | `gpo-report.xml`, `summary.json` |
| `e3-dc-gpo.ps1` | DC | `:555-557`, `:839-841` | `gpo-<label>.xml`, `results.jsonl`, as `../endpoint/` writes its evidence |
| `e7-eventlog-restart.ps1` | V-10, V-2019 (V-11), PE | `:625-635`, `:123` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e10-endpoint.ps1` | V-10 (V-11) | `:667-679` | the filled template, `gpresult-computer.xml`, Burn's logs, `summary.json` |
| `e10-dc-gpo.ps1` | DC | `:671-672`, `:839-841` | `gpo-report.xml`, `summary.json` |
| `e10-programdata-replace.inf` | (template) | `:671-672` | |
| `e11-service-account.ps1` | V-10 (V-11) | `:681-692` | Burn's logs, `summary.json` |
| `e13-dc-logons.ps1` | DC | `:715-716` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e13-sleep-resume.ps1` | PE | `:717-718`, `:129` | `agent-log.jsonl`, `summary.json` |
| `e13-wdac.ps1` | V-11 | `:719-721`, `:783-784`, `:839-841` | the policies and their binaries, CiTool's lists, Burn's logs, `summary.json` |
| `lab-server-reading.sh` | S, on H3 or in `cg-lab` | the readings on S of E7, E10, E11 and E13 | `<reading>-<stamp>.jsonl` and `.cmd.txt` |
| `compare-logons.mjs` | the development host | `:633-635`, `:715-716` | standard output |
| `LabPolicy.Common.ps1` | (dot-sourced) | `:450-476`, `:843-869` | the run's folder |
| `lab-params.example.endpoint.json`, `lab-params.example.dc.json` | (examples) | `:843-849` | |

Where V-10 does not exist, V-11 takes its place (`validation-plan.md:365-366`). Each script's
header gives its parameters, its phases and the plan lines each phase implements.

`e3-dc-gpo.ps1` dot-sources `../endpoint/common.ps1`, the guard and the evidence of E3's endpoint
scripts, whose run it prepares (`../endpoint/README.md`, *Order*); the other Windows scripts here
dot-source `LabPolicy.Common.ps1`, and `lab-server-reading.sh` sources `../h3/lab-lib.sh`. The
folders travel together (`../README.md`, *Shared code*).

## The guard here

Each script's first call, before any action, `-DryRun`'s included, reads the kit's mark and the
machine's parameter file (`../README.md`, *The lab mark* and *The guard*), and exits with code 2
and one line, `<script>: refused: <reason>`, when either refuses the run (P1.6,
`validation-plan.md:855-857`).

- **Its line** goes to standard output: `LabPolicy.Common.ps1` writes it with `Write-Host`, which
  ConstrainedLanguage mode admits, since `e13-wdac.ps1` runs in that mode once its policy is
  enforced. `e3-dc-gpo.ps1`, through `../endpoint/common.ps1`, writes it to standard error.
- **The scripts that break a machine's state,** `e10-endpoint.ps1`, `e11-service-account.ps1` and
  `e13-wdac.ps1`, also refuse on PE and DC (`:858-859`, and P1.6's note of 2026-12-20,
  `:874-877`): the disposable virtual machines alone carry them. The development host carries no
  mark, so every script refuses there (`:860`), with the mark's reason; in the lab of 2026-12-20,
  where S is H1's distribution `cg-lab`, H1's Windows still carries none
  (`validation-plan.md:60-62`), and only `cg-lab` is marked.
- **E7 on PE** refuses an `e7LogonUser` whose name before the backslash is not PE's computer
  name, with code 2, before any action.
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

Each script takes its values from its machine's parameter file (`validation-plan.md:843-849`),
given as `-ParameterFile` on Windows and `--params` on S. On Windows it is the machine's one JSON
object, which `../endpoint/` reads too: its `computerName` and `role` are the mark's, and the keys
of every folder sit side by side. `lab-params.example.endpoint.json` and
`lab-params.example.dc.json` give this folder's keys with placeholder values; `../README.md` says
what each one is and which script reads it. The scripts here read, beside `computerName`, `role`
and `evidenceRoot`: `commit`, `tree`, `setupSource`, `setupSha256`, `cgSetupSource`,
`cgSetupSha256`, `bootstrapPath`, `e7LogonUser` and `e11Account` on an endpoint; and on DC
`e2AuditLinkTarget`, `e3Members`, `e3MemberInputsDir`, `e3LinkTarget`, `e10TargetComputer` and
`e10LinkTarget` (`e3-dc-gpo.ps1` also reads `editionId`, `build` and `timeServer`, as
`../endpoint/`'s guard does). On PE, a workgroup computer, `e7LogonUser` is the lab's standard
local user as `<PE's computer name>\<user>`, and `timeServer`, which `../endpoint/` reads, the
source Windows gives PE (`validation-plan.md:99-102`); PE's file needs no `e11Account`, since
`e11-service-account.ps1` refuses there.

On S, the parameter file is S's: H3's one file on H3 (`../h3/lab-params.example.json`), and
`cg-lab`'s own in the lab of 2026-12-20 (`../README.md`, *The parameter files*).
`lab-server-reading.sh` reads `computerName` (in `cg-lab`, the name `uname -n` prints there),
`evidenceRoot` and `s.bundleDir`.

The command line holds the phase or the action, `-DryRun`, and what an earlier run printed (a
dry run's mode and plan, the Build run's folder, the filled template), never a value of the lab.
No script asks for a value while it runs: E7's logon and E13's sleep and sign-ins are the
operator's acts, which the script waits for.

## Running a script

Copy this directory to `C:\cg-lab\policy\` on each Windows machine of the lab, with
`../endpoint/` beside it in `C:\cg-lab\endpoint\` and the machine's parameter file in
`C:\cg-lab\`; and `lab-server-reading.sh` to S with `../h3/` beside it, into a folder of root's on
H3 or in `cg-lab` (`../README.md`, *Carrying the scripts to the lab*). On a Windows machine of the
lab, in an elevated Windows PowerShell 5.1 (`net session` answers without access denied):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\cg-lab\policy\<script> -ParameterFile C:\cg-lab\<machine>.json <its options>
```

The session that runs an experiment copies the scripts and the run's parameter file to the
removable drive and gives Manuel the one line that runs them (`validation-plan.md:469-472`).

## The evidence

Each run of a script that dot-sources `LabPolicy.Common.ps1` writes one folder,
`<evidenceRoot>\<experiment>\<UTC stamp>-<phase>\`, the kit's Windows layout, which `../endpoint/`
writes too (`../README.md`, *The evidence*), as the plan's evidence asks (`:450-476`), in UTF-8.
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
come back to the development host on a removable drive (`:465-467`). The agent's log lines are
read by opening each file and closing it at once: a reader that keeps `agent.jsonl` open stops its
rotation (`docs/operations/install.md:714`).

## E2's audit policy

On DC, before E2's installations: `e2-dc-audit-gpo.ps1 -Action Create`, a GPO named "CG-Lab E2
Audit Policy" whose only setting is the advanced audit policy of Logon and Account Lockout,
success and failure, the subcategories `install.md:734-739` reads, linked to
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

On V-10, then V-2019, the agent enrolled and reporting; in the lab of 2026-12-20, on PE, after
E3 and E14 (`validation-plan.md:152`):

1. `e7-eventlog-restart.ps1 -FailedLogonProbe`. In one run: the agent, its id and its
   subscription line; the Event Log service's process and its dependents;
   `Restart-Service EventLog -Force` (`:630`); an interactive logon (`:631`), the domain user's on
   a member and the lab's standard local user's on PE (`:123`), which the operator signs in at the
   console while the script waits for its 4624 (the script handles no password); with
   `-FailedLogonProbe` a failed network logon of a random name before and after the restart, so
   that the server's rows show the subscription working before it.
2. On S, the `logons` reading of the window `summary.json` gives.
3. On the development host, `compare-logons.mjs` with `--split` at the restart: whether the
   logons after it reached the server, against the agent's subscription lines in
   `agent-log.jsonl` (`Security log subscription failed`, with its operation and Win32 code). A
   logon missing with nothing logged is #50's defect (`:633-635`).

The state it leaves: the Event Log service restarted, and the services that depend on it as the
restart left them (recorded before and after). A virtual machine goes back to its checkpoint; PE
has none, and when a dependent running before the restart is not at the run's end,
`summary.json` names it (`eventLogDependentsNotRunning`) and its next lines ask for PE's restart
before the next experiment.

## E10: a policy that re-applies `%ProgramData%`'s ACLs

On V-10, enrolled, from a checkpoint: the permissions the policy writes stay on the disk after the
GPO is removed, and V-10 goes back to its checkpoint after the experiment
(`validation-plan.md:246-253`).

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
   DACLs after the policy, then the restart (`:673`).
4. On V-10, after the restart: `-Phase Readings`: the owners and DACLs, the service's start and
   its code, the setup's result on a rerun, the custody verb's show and dry run (`:675-678`), from
   `C:\CyberGuardCustodyE10`, the `cg-setup` asset copied there only when its SHA-256 is
   `cgSetupSha256`.
5. After a restart and a sign-in as another administrator (`install.md:576`): `-Phase Act -Mode
   <mode> -Plan <plan>`, as many times as the dry run names acts left (`install.md:629`); then
   `-Phase Recover`, with `-WithBootstrap` where the dry run named an identity. Its result is
   whether the runbook brings the endpoint back (`:679`).
6. With the GPO still linked, `-Phase Apply` then `-Phase Readings` again read the repair against
   the policy. Then `e10-dc-gpo.ps1 -Action Remove`, which removes the lab's GPO alone (its
   comment begins with the lab's prefix), and V-10 back to its checkpoint.

The owners and DACLs are read with `Get-Acl`, through Windows' MARTA, which can recompute a
DACL against its parent's; the custody verb's show reads the stored descriptor
(`install.md:594`), and both are kept. A *Replace* policy is not applied by `secedit` here: the
plan puts it in a Group Policy object on DC (`:671-672`).

The state it leaves: `%ProgramData%`'s permissions as the policy wrote them, the custody
directory with `cg-setup.exe`, the bootstrap file when the setup did not exit 0 (a note in
`run.log` says so), and the setup's logs beside the bootstrap file or the setup (*The evidence*).

## E11: a changed service account

On V-10, enrolled, from a checkpoint:

1. `e11-service-account.ps1 -Phase Before`.
2. `-Phase Change`: `sc.exe config CyberGuardAgent obj= e11Account` (`:685-686`), the service
   stopped and started, its codes and its log, then the setup's rerun, whose result
   `install.md:505` gives as 26. No account with a password is taken.
3. `-Phase Back`, with `setupSource` the installed version's setup: the repair before and after an
   administrator's `sc.exe config CyberGuardAgent obj= LocalSystem`, then whether the identity is
   used again without a new enrollment (`:691-692`): the agent's id before and after, the
   enrollment lines, and on S the `heartbeats` reading of the phase under that id and the
   `agents` reading for the host, whose commands the summary gives.

The state it leaves: the service under `e11Account` from Change until Back, and the setup's logs
beside the setup (*The evidence*).

## E13: D6's readings

- **The agent on DC** (`:715-716`): after E2's installation and E3's timing there,
  `e13-dc-logons.ps1` opens a window in which domain users sign in and out on the members, then
  reads DC's 4624 and 4625 records as the agent treats each, and counts the Kerberos and NTLM
  events it does not subscribe to. On S, the `logons` reading; then `compare-logons.mjs`. It
  changes nothing.
- **Sleep and resume** (`:717-718`; in the lab of 2026-12-20, `:129`): `e13-sleep-resume.ps1` on
  PE. The operator puts PE to sleep for at least five minutes and wakes it; the script reads the
  power events, the agent's heartbeats and refusals after the resume, and whether its process is
  the same. On S, the `heartbeats`, `events`, `agents` and `ingest-log` readings: the heartbeats
  after the resume and their computed process start, the events of the gap, and no copy signal
  (SPEC-025, `:169`). It changes nothing, and needs no domain and no DC.
- **WDAC** (`:719-721`): `e13-wdac.ps1` on V-11, from a checkpoint, in order: `-Phase Build`;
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
  again (`:783-784`). The state it leaves: the policy until Remove, the custody directory
  `C:\CyberGuardCustodyE13`, the bootstrap file when the setup did not exit 0, and the setup's
  logs beside the bootstrap file or the setup (*The evidence*).

## The server's readings

`lab-server-reading.sh`, on S, as root, which runs the bundle's Docker Compose (a real run as
another account refuses), each reading written to `<evidenceRoot>/<reading>-<UTC stamp>.jsonl`,
mode `0600`, in an evidence root that is absent, then made mode `0700`, or root's alone. S is H3,
or, in the lab of 2026-12-20, the WSL2 distribution `cg-lab` on H1, where the script runs alike:

```sh
sudo bash lab-server-reading.sh --params <S's parameter file> logons --agent-id <id> --from <ms> --to <ms>
```

Its readings are `agents --hostname`, `logons`, `heartbeats` and `events` (each `--agent-id`,
`--from`, `--to`), and `ingest-log --agent-id --since [--until]`. Its guard is `../h3/lab-lib.sh`'s,
which `../server/` shares: the mark `/etc/cg-lab/lab-host.json` names S (H3's names S and H3,
`cg-lab`'s S alone) and this machine, and the parameter file is S's, root's and writable by root
alone. Its `.cmd.txt` records the host and the kernel, which in `cg-lab` names WSL2 (*The lab of
2026-12-20*). No query selects the address an agent connects from; in `cg-lab`, where PE arrives
through H1's port proxy, an ingest log line that names a peer names the proxy's address, H1's on
WSL2's virtual switch, not PE's. ClickHouse is read as `lab-export.sh`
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
mapping. No account name is compared, so a workgroup computer's local accounts, PE's, match as a
domain's do. Its tests, which need no lab:

```sh
node --test harness/lab/policy/compare-logons.test.mjs
```
