# Step 7's lab: the host-state experiments

The per-run material of four experiments of roadmap step 7's validation campaign, as
[docs/product/validation-plan.md](../../../docs/product/validation-plan.md) specifies them: E7,
the Event Log service restarted (debt #50, `validation-plan.md:420-430`); E10, a policy that
re-applies `%ProgramData%`'s ACLs (`:462-474`); E11, a changed service account (`:476-487`); and
E13, Manuel's D6 readings (`:508-517`). None of it is part of the product, and none of it runs on
the development host: each script refuses unless it is on a lab machine (*The lab guard*).

A pre-created `C:\CyberGuardSetup`, the fourth of E13's readings, is one of E2's failure paths
(`validation-plan.md:333`, `:517`), and runs with E2's material. E13's agent on the domain
controller is E2's installation and E3's timing run there, from a checkpoint of DC (`:510-511`);
`e13-dc-logons.ps1` reads what follows them.

## The scripts

| Script | Where | Plan | Writes |
|---|---|---|---|
| `e7-eventlog-restart.ps1` | V-10, V-2019 | `:420-430` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e10-endpoint.ps1` | V-10 | `:462-474` | the filled template, `gpresult-computer.xml`, Burn's logs, `summary.json` |
| `e10-dc-gpo.ps1` | DC | `:466-467` | `gpo-report.xml`, `summary.json` |
| `e10-programdata-replace.inf` | (template) | `:466-467` | |
| `e11-service-account.ps1` | V-10 | `:476-487` | Burn's logs, `summary.json` |
| `e13-dc-logons.ps1` | DC | `:510-511` | `logon-records.jsonl`, `agent-log.jsonl`, `summary.json` |
| `e13-sleep-resume.ps1` | PE | `:512-513` | `agent-log.jsonl`, `summary.json` |
| `e13-wdac.ps1` | V-11 | `:514-516`, `:535-536` | the policies and their binaries, CiTool's lists, Burn's logs, `summary.json` |
| `lab-server-reading.sh` | S | the readings on S of all four | `<reading>-<stamp>.jsonl` and `.cmd.txt` |
| `compare-logons.mjs` | the development host | `:428-430`, `:510-511` | standard output |
| `LabPolicy.Common.ps1` | (dot-sourced) | `:253-274` | the run's folder |

Where V-10 does not exist, V-11 takes its place (`validation-plan.md:181-182`). Each script's
header gives its parameters, its phases and the plan lines each phase implements.

## Running a script

Copy this directory to `C:\cg-lab\policy\` on each Windows machine of the lab, and
`lab-server-reading.sh` to S. On a lab machine, in an elevated Windows PowerShell 5.1 (`net
session` answers without access denied):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\cg-lab\policy\<script> -LabHost <computer name> -Machine <V-10, DC, ...> -Commit <full SHA> -Tree <full SHA> <its options>
```

The session that runs an experiment writes this line, with the lab's facts, as the run's script
`C:\tmp\s<N>-e<k>-<machine>.ps1` and gives Manuel the one line that runs it
(`validation-plan.md:265-267`). The facts the scripts take as parameters are the ones the plan
leaves open until the lab exists: the machines' names, the build's commit and tree, the setup's
path and version (`0.9.0` or `0.9.1`), the `cg-setup` asset and its line in `SHA256SUMS`, the
lab domain's user and organizational unit, and S's bundle directory.

- **The lab guard.** Every script refuses with exit code 3, before it reads or changes
  anything, unless `-LabHost` (`--lab-host` on S) names the machine it runs on and the lab
  marker exists: `C:\cg-lab\lab-host.marker` on Windows, `/etc/cg-lab-host` on S. Manuel creates
  the marker once on each lab machine. The development host has neither.
- **`-DryRun`** (`--dry-run`) prints each step, its description and its commands, and runs,
  reads and writes nothing. It passes the lab guard first.
- **Exit codes:** 0 done, 1 failed, 2 usage, 3 refused.
- **Elevation.** The Windows scripts refuse (3) a PowerShell below high integrity, read from
  the token's mandatory label SID.
- **No localized output is parsed.** The readings are exit codes, CIM objects, events by id
  through `Get-WinEvent -FilterHashtable` with their insertion strings, SIDs, and the product's
  own ASCII lines (the agent's JSON log, the custody verb's lines, Burn's result lines). Commands
  whose output Windows localizes (`whoami /groups`, `w32tm`, `auditpol`, `sc.exe qc`,
  `powercfg /a`) are recorded as they print, for the reader.

## The evidence

Each run writes one folder under `C:\cg-evidence\` (`-EvidenceRoot`), named
`<experiment>-<machine>-<phase>-<UTC stamp>`, as the plan's evidence asks (`:253-274`):

- `NN-<step>.log`: each step's output, through `Tee-Object` (UTF-16, as Windows PowerShell 5.1
  writes it);
- `steps.jsonl`: each step's name, description, start and end in UTC, `$LASTEXITCODE` and the
  error it threw;
- `run.log`: the script's own lines, stamped in UTC, the next commands among them;
- `summary.json`: the readings the experiment asks for, the window in UTC and in milliseconds,
  and the next commands, on the endpoint and on S.

Every run first records the build (the commit and tree, the SHA-256 of the setup and of the
installed `cg-agent.exe`) and the machine (edition, build and UBR, Defender's product version and
real-time protection, `whoami /groups` and the integrity level, `w32tm /query /source`). The logs
come back to the development host on a removable drive (`:268-270`). The agent's log lines are
read by opening each file and closing it at once: a reader that keeps `agent.jsonl` open stops its
rotation (`docs/operations/install.md:691`).

## E7: the Event Log service restarted

On V-10, then V-2019, the agent enrolled and reporting:

1. `e7-eventlog-restart.ps1 -LogonUser <DOMAIN>\<user> -FailedLogonProbe`. In one run: the agent,
   its id and its subscription line; the Event Log service's process and its dependents;
   `Restart-Service EventLog -Force` (`:425`); the domain user's interactive logon (`:426`), by
   default signed in at the console while the script waits for its 4624, or with
   `-LogonMethod LogonUser` a type 2 logon the script makes with the user's lab password; with
   `-FailedLogonProbe` a failed network logon of a random name before and after the restart.
2. On S, the `logons` reading of the window `summary.json` gives.
3. On the development host, `compare-logons.mjs` with `--split` at the restart: whether the
   logons after it reached the server, against the agent's subscription lines in
   `agent-log.jsonl` (`Security log subscription failed`, with its operation and Win32 code). A
   logon missing with nothing logged is #50's defect (`:428-430`).

## E10: a policy that re-applies `%ProgramData%`'s ACLs

On V-10, enrolled, from a checkpoint: the permissions the policy writes stay on the disk after the
GPO is removed, and V-10 goes back to its checkpoint after the experiment
(`validation-plan.md:73-80`).

1. On V-10: `e10-endpoint.ps1 -Phase Before`. It fills `e10-programdata-replace.inf` with
   `%ProgramData%`'s own DACL and writes it to its run's folder.
2. On DC, with that file copied there: `e10-dc-gpo.ps1 -Action Create -TemplatePath <file>
   -TargetComputer <V-10's name> -LinkTarget <OU>`. The OU holds V-10 and no domain controller; the
   GPO applies to V-10 alone. In the Group Policy Management Console, the GPO's *Security
   Settings*, *File System*, shows `%SystemDrive%\ProgramData` with *Replace existing permissions
   on all subfolders and files with inheritable permissions*: record it. Where the scripted GPO
   does not apply, the same template is imported by hand with the editor's *Security Settings*,
   *Import Policy*, and the run records it.
3. On V-10: `-Phase Apply`: `gpupdate /force`, the security extension's events, the owners and
   DACLs after the policy, then the restart (`:468`).
4. On V-10, after the restart: `-Phase Readings -SetupPath <setup> -CustodyAsset <cg-setup asset>
   -CustodySha256 <its SHA-256>`: the owners and DACLs, the service's start and its code, the
   setup's result on a rerun, the custody verb's show and dry run (`:470-473`).
5. After a restart and a sign-in as another administrator (`install.md:553`): `-Phase Act -Mode
   <mode> -Plan <plan>`, as many times as the dry run names acts left (`install.md:606`); then
   `-Phase Recover -SetupPath <setup>`, with `-BootstrapPath` where the dry run named an identity.
   Its result is whether the runbook brings the endpoint back (`:474`).
6. With the GPO still linked, `-Phase Apply` then `-Phase Readings` again read the repair against
   the policy. Then `e10-dc-gpo.ps1 -Action Remove`, and V-10 back to its checkpoint.

The owners and DACLs are read with `Get-Acl`, through Windows' MARTA, which can recompute a
DACL against its parent's; the custody verb's show reads the stored descriptor
(`install.md:571`), and both are kept. A *Replace* policy is not applied by `secedit` here: the
plan puts it in a Group Policy object on DC (`:466-467`).

## E11: a changed service account

On V-10, enrolled, from a checkpoint:

1. `e11-service-account.ps1 -Phase Before`.
2. `-Phase Change -Account <account> -SetupPath <setup>`: `sc.exe config CyberGuardAgent obj=`
   (`:480-481`), the service stopped and started, its codes and its log, then the setup's rerun,
   whose result `install.md:483` gives as 26. `-Account` is `NT AUTHORITY\NetworkService`,
   `NT AUTHORITY\LocalService` or a group managed service account; none with a password.
3. `-Phase Back -SetupPath <the installed version's setup>`: the repair before and after an
   administrator's `sc.exe config CyberGuardAgent obj= LocalSystem`, then whether the identity is
   used again without a new enrollment (`:486-487`). On S, the `agents` reading for the host.

## E13: D6's readings

- **The agent on DC** (`:510-511`): after E2's installation and E3's timing there,
  `e13-dc-logons.ps1` opens a window in which domain users sign in and out on the members, then
  reads DC's 4624 and 4625 records as the agent treats each, and counts the Kerberos and NTLM
  events it does not subscribe to. On S, the `logons` reading; then `compare-logons.mjs`.
- **Sleep and resume** (`:512-513`): `e13-sleep-resume.ps1` on PE. The operator puts PE to sleep
  for at least five minutes and wakes it; the script reads the power events, the agent's
  heartbeats and refusals after the resume, and whether its process is the same. On S, the
  `heartbeats`, `events`, `agents` and `ingest-log` readings: the heartbeats after the resume and
  their computed process start, the events of the gap, and no copy signal (SPEC-025, `:169`).
- **WDAC** (`:514-516`): `e13-wdac.ps1` on V-11, from a checkpoint, in order: `-Phase Build`;
  `-Phase Deploy -PolicyMode Audit -PolicyDir <Build's folder>`; `-Phase Install -SetupPath
  <setup> -BootstrapPath <bootstrap file>`; `-Phase Read`; `-Phase Deploy -PolicyMode Enforced`,
  which restarts V-11; `-Phase Read -SetupPath <setup> -CustodyExe <cg-setup.exe>`; `-Phase
  Remove`, which restarts V-11; `-Phase Read`; then V-11 back to its checkpoint. The policy is
  Windows' own example base policy, `DefaultWindows_Audit.xml`, which admits Windows' binaries;
  the run keeps the XML and the binaries it built. Build records `CiTool.exe -h` first, the
  commands that build of Windows offers. Enforced, Windows PowerShell runs the unsigned script in
  ConstrainedLanguage mode, which the phases after it support and the run records. With the
  signed setup, at the campaign's last step, the same phases run again (`:535-536`).

## The server's readings

`lab-server-reading.sh`, on S, as the account that runs the bundle's Docker Compose:

```sh
lab-server-reading.sh --lab-host <S> --project-dir <the bundle's directory> --evidence <folder> \
  logons --agent-id <id> --from <ms> --to <ms>
```

Its readings are `agents --hostname`, `logons`, `heartbeats` and `events` (each `--agent-id`,
`--from`, `--to`), and `ingest-log --agent-id --since [--until]`. ClickHouse is read as
`lab-export.sh` reads it (`services/ingest/bench/measure/lab-export.sh`): as `cg_admin`, read-only,
its password from the container's environment. Postgres is read as `deploy/docker/restore.sh:79`
reads it, in a read-only transaction. It changes nothing.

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
