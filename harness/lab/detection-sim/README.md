# Detection simulator (E14)

E14 runs the build's detection rules on one endpoint and checks two things. Each rule of
[`rules/windows/`](../../../rules/windows/) that a benign trigger can reach on the endpoint alone
must fire on it, and its alert must reach an incident the analyst sees on the dashboard; each
other rule is reported not simulated, with its reason. An hour of ordinary use must be read for
false positives.

These scripts serve E14 and P5 of the plan
([`docs/product/validation-plan.md`](../../../docs/product/validation-plan.md), *The experiments*
and *What Claude Code prepares*), under P1.5 to P1.7's terms. The endpoint part runs on PE or
V-11 alone:

- **In the lab of 2026-12-20** (the plan's *The lab of 2026-12-20*, its table and P6), on PE,
  H2, a workgroup computer enrolled after E3, whose user is the lab's standard local user. S is
  the WSL2 distribution `cg-lab` on H1, and the admin port's peer is PE's own address on the
  phone's hotspot. This is the lab E14 runs in now.
- **In H3's lab**, on V-11, a member of the lab's domain, with DC as the admin port's peer and
  H3 as S. It stays as written for when H3 is back (#203, #204).

The triggers reproduce [`harness/scenarios/`](../../scenarios/) SC001, SC011 to SC030,
SC035, SC055 and SC068 to SC075 with real processes, a real connection and a real logon. Those of
the rules over the command line stand for the positive scenarios from SC092 to SC136, each with a
harmless line of its own (*The lines*). None of this is part of the product. The lab mark, the guard, the parameter
file's keys and the exit codes are the kit's, in [`../README.md`](../README.md).

## Files

| File | Plan | Runs on | What it does |
|---|---|---|---|
| `simulate.ps1` | P5.1, P5.2, P5.5 to P5.7 | PE or V-11: Windows PowerShell 5.1, 64-bit, elevated, from `C:\cg-lab\e14-sim` | `-Mode HourStart` and `-Mode HourEnd` record the hour's window. `-Mode Triggers` runs one benign trigger per rule it can exercise, and records the others as not simulated, each with its reason. `-Mode Cleanup` removes what an interrupted run left. `-List` runs nothing and checks the trigger table against the build's rules. |
| `lines.json` | SPEC-040 §Data contracts §6 | Beside `simulate.ps1`, which reads it | The command line of each trigger of a rule that reads one, with why it does nothing. Data: nothing runs it as a command. |
| `export-detections.sh` | P5.3, E14 step 3 | S (`cg-lab` on H1, or H3), as root, Bash | The verifier on S. It reads the agent's alerts, incidents and playbook executions in a window from Postgres, and the agent's events of every class from ClickHouse, both read-only. |
| `verify.mjs` | P5.4 | The development host, Node.js 22, no package | The comparison. For each trigger, it checks the trigger's alert, its severity, its incident, the delay and the other rules' alerts. For the hour, it counts each rule's alerts. |
| `verify.test.mjs` | P1.7, P5.6 | The development host: `node --test harness/lab/detection-sim/verify.test.mjs` | Tests the comparison on synthetic records. Checks the trigger table against `rules/windows/` and the plan's constants, and the lines against the 69 rules (`cmdrule_ac_012`), for which `services/ingest` must be built (*Checks on the development host*). No workflow runs it. |
| `lab-params.example.pe.json` | P1.5, P6 | | The keys of PE's parameter file that `simulate.ps1` reads, with placeholder values: the file of the lab of 2026-12-20 |
| `lab-params.example.v11.json` | P1.5 | | The keys of V-11's parameter file that `simulate.ps1` reads, with placeholder values: the file of H3's lab |

Every script times its evidence in UTC. No script parses a Windows command's localized output.
The facts come from CIM objects, the registry, .NET and exit codes. The raw outputs of `whoami`
and `w32tm` are kept beside them.

## The guard

`simulate.ps1` and `export-detections.sh` check the guard before anything else, a dry run
included (P1.6). When it fails, they exit with code 2 and print one line naming the reason, on
standard error. Each carries a guard of its own, so that it runs from a folder of its own; both
read the kit's mark and keys (`../README.md`, *The lab mark*).

- **On PE or V-11**, `simulate.ps1` reads the lab mark `C:\cg-lab\lab-host.json`. The mark must
  name the role `PE` or `V-11` under `role` and this computer under `computerName`, as
  `$env:COMPUTERNAME` prints it, compared without case; the run's role is the first of the two
  the mark names. No account but SYSTEM, Administrators and TrustedInstaller may be able to change
  the mark or `C:\cg-lab`. `-ParameterFile` must then be this machine's parameter file. Its
  `computerName` must be this machine and its `role` the run's role, and it must give every value
  the script reads, `evidenceRoot` a local path with a `cg-lab*`, `cglab*` or `cg-evidence*`
  folder (`../README.md`, *The evidence*). An existing evidence root that an account other than
  SYSTEM, Administrators and TrustedInstaller could change is refused, before anything is made in
  it. The simulator breaks nothing of the endpoint on purpose, so P1.6 lets it run on PE, the
  lab's one endpoint that is not disposable.
- **On S**, `export-detections.sh` reads the lab mark `/etc/cg-lab/lab-host.json`. The mark and
  its folder must be root's and writable by root alone. The mark must name `S` under `role` (a
  name, or a list: `"S"` in `cg-lab`, `["S", "H3"]` on H3) and this host under `computerName`, as
  `uname -n` prints it, compared without case: `cg-lab`, which the distribution's `wsl.conf` sets,
  in the lab of 2026-12-20. `--params` must be S's one parameter file, `cg-lab`'s or H3's, root's
  and writable by root alone. Its `computerName` must be this host, and it must give `s.bundleDir`,
  an absolute path, and `evidenceRoot`, an absolute path with a `cg-lab*`, `cglab*` or
  `cg-evidence*` folder, each checked as `../h3/lab-lib.sh` checks it for the other scripts on S.
  `python3` reads both files. A real run then refuses unless it runs as root, and unless the
  evidence root is absent or a folder, not a link, that is root's and writable by root alone, as
  `../h3/lab-lib.sh`'s scripts require (`../README.md`, *The evidence*). The export's folder is
  made under that root alone, mode `0700`, with its files mode `0600`.

Manuel creates each mark once the machine's preparation checks are returned. No script creates
or changes one. The development host has neither mark, so both scripts refuse there.

`-List` is the one mode that runs outside a marked lab host (P5.6). It runs nothing. It names
each rule's trigger and checks that every rule of the build has one.

`verify.mjs` has no guard. It reads only the files it is given and writes only `--out`. It runs
no command and connects to nothing.

## The parameter files

Each script takes the machine's values from that machine's one parameter file (P1.5). The file
is written from the machine's preparation checks and kept with the evidence: each run copies
it into its evidence folder as `parameters.json`. It is never committed. `../README.md`, *The
parameter files*, gives every key of the kit.

- **PE's file**, in the lab of 2026-12-20, is the machine's one JSON object, which `../endpoint/`
  and `../policy/` read too. [`lab-params.example.pe.json`](lab-params.example.pe.json) shows the
  keys `simulate.ps1` reads: `computerName` and `role` (this machine, and `PE`), `evidenceRoot`
  (`C:\cg-evidence`), `commit` (the build under test's full commit SHA), `version` (the setup's
  dry-run version installed, `0.9.1`), `serverParameterFile` (S's parameter file, its absolute
  path in `cg-lab`, for the printed export line), and `e14AdminPortPeer` (PE's own IPv4 address
  on the phone's hotspot, a private one, whose SMB port 445 the connection trigger reaches: PE's
  own Server service answers there, *The connection's peer on PE* below; set it again from
  `Get-NetIPAddress` on PE's hotspot adapter before each run, since the phone's DHCP may change it).
- **V-11's file**, in H3's lab, is the same object with V-11's values:
  [`lab-params.example.v11.json`](lab-params.example.v11.json), whose `role` is `V-11`,
  `serverParameterFile` H3's parameter file, its absolute path on H3, and `e14AdminPortPeer`
  DC's IPv4 address on the lab's network, `h3.network.dcAddress`.
- **S's file**, in `cg-lab` or on H3: `export-detections.sh` reads `computerName`, `evidenceRoot`
  and `s.bundleDir` from it, as
  [`../server/lab-params.example.cg-lab.json`](../server/lab-params.example.cg-lab.json) gives
  them in `cg-lab` and [`../h3/lab-params.example.json`](../h3/lab-params.example.json) on H3,
  and nothing else, so no `h3` part is needed in `cg-lab` (`../README.md`, *The parameter
  files*).

A value in angle brackets is a placeholder that no check accepts. A value the file lacks stops
the script before its first action.

## The simulator's folder on the endpoint

`simulate.ps1` runs from `C:\cg-lab\e14-sim` alone. It refuses any other folder, and any
folder that an account other than SYSTEM, Administrators or TrustedInstaller could change. A
standard user who could change that folder would choose what this elevated script runs.

The folder holds `simulate.ps1`, `lines.json` beside it and the build's `rules/windows/*.yml` in a
`rules` subfolder, copied from the removable drive. Without `lines.json` the simulator refuses to
run. Only SYSTEM and Administrators can change `C:\cg-lab`, which the
guard requires, so a folder made in it, elevated, inherits that:

```powershell
New-Item -ItemType Directory -Path C:\cg-lab\e14-sim | Out-Null
Copy-Item -Path E:\e14\simulate.ps1, E:\e14\lines.json -Destination C:\cg-lab\e14-sim
Copy-Item -Path E:\e14\rules -Destination C:\cg-lab\e14-sim -Recurse
```

Each record gives the SHA-256 of each file of the folder, as that run read them (P5.7). After
`-Mode Triggers`, and after `-Mode Cleanup`, the script removes the folder, unless a path of the
run is left behind or `-KeepSimulator` is given. When a path is left behind, the folder stays,
so that `-Mode Cleanup` can run from it. The evidence folder comes back on the removable drive.

- **V-11** is reverted after E14 (*Roles*), so nothing of E14 stays on V-11.
- **PE** is not reverted: the campaign goes on on it after E14 (the plan's *The order of the
  campaign in this lab*). What stays of E14 on PE is the evidence under the evidence root, kept
  with the campaign's other evidence, and what Windows itself records: Defender's detection
  history, the Security log's events, and its own traces of the programs that ran, such as
  Prefetch's. No copy, script or folder of the run stays, `cleanup.txt` says so, and the agent
  stays enrolled for the experiments that follow.

## The triggers

Each rule's trigger is the entry of `$Triggers` named by the rule's id, without `rule.`. A rule
that no trigger can reach on the endpoint alone, safely, has a line in `$NotSimulated` instead, with its
reason (*The rules not simulated*). A rule of the build with neither, or with both, stops
`-Mode Triggers` before its first action (exit code 2), and `-List` names it (P5.1). The triggers
run one at a time, in the rules' id order, 30 s apart. Before the first one, the script waits 300
quiet seconds (P5.2, E14 step 2).

Every executable a trigger runs is one of two things:

- one of Windows' own System32 binaries, run where Windows installed it;
- a copy of `hostname.exe` or `cmd.exe`, renamed and checked by its SHA-256 against System32's
  before it runs.

A copy of `hostname.exe` prints the host's name and exits; given any argument, it prints an error
and exits. A parent is a stand-in: a copy of
`cmd.exe` renamed after the parent, as the detect_ac_001 marquee builds its `winword.exe`
(`services/ingest/test/detect-ac-001-marquee.test.ts:228-242`). It runs with
`/d /c "<child>" <arguments>`, starts the child, waits for it and exits. So the parent's Launch
comes before the child's, and its Terminate after, which SPEC-016's termination check needs
(`docs/specs/SPEC-016-detection-rule-set-v1.md:378`). A copy named after a tool is the tool's
name alone: nothing of the tool is on the endpoint.

| Rule | Trigger | The chain | Where | Scenario |
|---|---|---|---|---|
| `rule.anti_forensics_binary_from_remote_parent` | `anti_forensics_binary_from_remote_parent` | `sdelete.exe`, a copy of `hostname.exe` | the run's folder | SC025 |
| `rule.backup_destruction_binary_from_script_parent` | `backup_destruction_binary_from_script_parent` | `excel.exe` stand-in > `vssadmin.exe`, a copy of `hostname.exe` | the run's folder | SC024 |
| `rule.browser_launches_downloaded_executable` | `browser_launches_downloaded_executable` | `chrome.exe` stand-in > `cg-lab-setup.exe` | the child in a `Downloads` folder of the run's folder | SC073 |
| `rule.browser_or_reader_spawns_shell` | `browser_or_reader_spawns_shell` | `msedge.exe` stand-in > System32's `powershell.exe -Command exit 0` | the run's folder | SC023 |
| `rule.credential_dumping_dual_use_tools` | `credential_dumping_dual_use_tools` | `procdump.exe` | the run's folder | SC027 |
| `rule.credential_theft_tool` | `credential_theft_tool` | `mimikatz.exe` | the run's folder | SC019 |
| `rule.deceptive_executable_name` | `deceptive_executable_name` | `cg-lab-invoice.pdf.exe` | the run's folder | SC014 |
| `rule.exec_from_archive_temp_folder` | `exec_from_archive_temp_folder` | `cg-lab-archived.exe` | `%LOCALAPPDATA%\Temp\7zOcg-lab-sim-<run>`, named as 7-Zip names the folder it opens a file in | SC074 |
| `rule.exec_from_startup_folder` | `exec_from_startup_folder` | `cg-lab-helper.exe` | the user's Start Menu Startup folder | SC017 |
| `rule.exec_from_suspicious_folder` | `exec_from_suspicious_folder` | `cg-lab-update.exe` | `%PUBLIC%` | SC016 |
| `rule.exfiltration_and_tunnel_tool_names` | `exfiltration_and_tunnel_tool_names` | `rclone.exe` | the run's folder | SC028 |
| `rule.mmc_spawns_shell` | `mmc_spawns_shell` | `mmc.exe` stand-in > System32's `cmd.exe /d /c exit 0` | the run's folder | SC069 |
| `rule.new_credentials_logon` | `new_credentials_logon` | System32's `powershell.exe` runs a script of the run's that calls `LogonUser` with logon type 9 | the run's folder | SC035 |
| `rule.office_or_hta_spawns_discovery_command` | `office_or_hta_spawns_discovery_command` | `winword.exe` stand-in > System32's `hostname.exe` | the run's folder | SC071 |
| `rule.office_or_reader_spawns_from_user_writable_folder` | `office_or_reader_spawns_from_user_writable_folder` | `winword.exe` stand-in > `cg-lab-plugin.exe` | the child in `%ProgramData%` | SC072 |
| `rule.office_or_script_host_spawns_compiler` | `office_or_script_host_spawns_compiler` | `winword.exe` stand-in > `csc.exe`, a copy of `hostname.exe` | the run's folder | SC070 |
| `rule.office_spawns_lolbin` | `office_spawns_lolbin` | `excel.exe` stand-in > System32's `curl.exe --version` | the run's folder | SC011 |
| `rule.office_spawns_script_host` | `office_spawns_script_host` | `winword.exe` stand-in > System32's `powershell.exe -Command exit 0` | the run's folder | SC001 |
| `rule.offensive_discovery_tool_names` | `offensive_discovery_tool_names` | `adfind.exe` | the run's folder | SC026 |
| `rule.proxy_binary_spawns_shell` | `proxy_binary_spawns_shell` | `hh.exe` stand-in > System32's `cmd.exe /d /c exit 0` | the run's folder | SC068 |
| `rule.psexec_like_service` | `psexec_like_service` | `PSEXESVC.exe`, a plain process, no service | the run's folder | SC018 |
| `rule.remote_access_tool_execution` | `remote_access_tool_execution` | `anydesk.exe` | the run's folder | SC075 |
| `rule.remote_admin_port_from_unexpected_process` | `remote_admin_port_from_unexpected_process` | System32's `curl.exe` connects to `e14AdminPortPeer`'s port 445, PE's own SMB server for PE or DC's for V-11, and sends one HTTP request, which the SMB server drops | the run's folder | SC055 |
| `rule.remote_execution_parent_spawns_shell` | `remote_execution_parent_spawns_shell` | `wmiprvse.exe` stand-in > System32's `cmd.exe /d /c exit 0` | the run's folder | SC022 |
| `rule.script_host_spawns_lolbin` | `script_host_spawns_lolbin` | System32's `cscript.exe` runs a two-line JScript > `curl.exe --version` | the run's folder | SC029 |
| `rule.script_host_spawns_persistence_tool` | `script_host_spawns_persistence_tool` | System32's `cscript.exe` runs a two-line JScript > `reg.exe query HKCU\Environment`, a read | the run's folder | SC030 |
| `rule.script_host_spawns_powershell` | `script_host_spawns_powershell` | System32's `cscript.exe` runs a two-line JScript > `powershell.exe -Command exit 0` | the run's folder | SC012 |
| `rule.staged_payload_execution` | `staged_payload_execution` | `winword.exe` stand-in > `cg-lab-staged.exe` | the child in the user's `%LOCALAPPDATA%\Temp` | SC013 |
| `rule.system_binary_masquerading` | `system_binary_masquerading` | `svchost.exe` | the run's folder | SC015 |
| `rule.uac_bypass_helper_spawns_child` | `uac_bypass_helper_spawns_child` | `fodhelper.exe` stand-in > System32's `cmd.exe /d /c exit 0` | the run's folder | SC020 |
| `rule.web_or_db_server_spawns_shell` | `web_or_db_server_spawns_shell` | `w3wp.exe` stand-in > System32's `whoami.exe` | the run's folder | SC021 |

The triggers of the 23 rules over the command line are in *The lines*, below.

Two triggers make a connection or a logon, and the record keeps what they asked for:

- `remote_admin_port_from_unexpected_process` connects to `e14AdminPortPeer`: on PE, PE's own
  address on the phone's hotspot (*The connection's peer on PE*, below); on V-11, DC, on the
  lab's network, as the domain's members do. Its alert cites the connection's event (class 4001)
  of curl's process to port 445.
- `new_credentials_logon` makes a new-credentials logon, the logon `runas /netonly` makes. Windows
  checks no part of its identity, `CGLAB-E14\cg-lab-e14-nobody` with `cg-lab-not-a-password`,
  because it would be offered to a remote server only, and the script connects nowhere. No
  account of that name exists, and the password is no password, as the kit's
  `cg-lab-not-a-token` is no token. Windows asks no domain controller for it either, so it runs
  on PE, a workgroup computer, as on V-11. Its alert cites the logon's event (class 3002) of
  type 9 in the trigger's window.

Five more entries cover other branches of a rule's condition:

- `staged_payload_execution.outlook_cache`: `cg-lab-attachment.exe` in a `Content.Outlook` folder.
- `deceptive_executable_name.screensaver`: `cg-lab-screen.scr`.
- `deceptive_executable_name.right_to_left`: `cg-lab-` U+202E `fdp.exe`.
- `psexec_like_service.paexec`: `PAExec-cglab.exe`.
- `browser_or_reader_spawns_shell.reader`: an `acrord32.exe` stand-in > System32's
  `cmd.exe /d /c exit 0`.

They run only with `-Branches`, or when `-Select` names them. E14 runs each rule's trigger
once.

The run's folder is `C:\cg-lab\cg-lab-sim-<run>`. In Temp, Public, ProgramData and Startup, the
copies go into a folder of the same name, and in Archive's Temp into `7zOcg-lab-sim-<run>`. Every
one of these folders is made with a DACL that admits Administrators and SYSTEM alone, by SID, and
checked after it is made. A folder or a link that another account placed at that name first is
refused, never used. In Startup, the copy sits in a subfolder of the run's folder, not in the
Startup folder itself. Each path is listed in `manifest.txt` before it is made. Each trigger's
copies and scripts are removed after the trigger, and the run's folders at the end of the run. A
removal never follows a link: a junction or a symbolic link is removed as a link, never what it
points to.

Each trigger records the following (P5.2):

- its rule's id, and its UTC start and end on the endpoint's clock: PE's, from Windows' default
  time source (the plan's *The lab of 2026-12-20*, *The network*), or V-11's, which DC
  synchronizes;
- the pid of the process it started, its exit code, and its process tree from
  `Win32_ProcessStartTrace`;
- the connection or the logon it asked for, for the two triggers that make one;
- Microsoft Defender's detections of it (E14 4.4).

After the last trigger, the script waits 10 s and reads Defender's detection history
(`Get-MpThreatDetection`, `Get-MpThreat`). Each detection whose resources lie in the run's
folders goes to the trigger whose folder it names. One that names none of them, as those of
Windows' own PowerShell do, goes to the trigger with a line that ran that program in the 30 s before
it, if there is one. Nothing of Defender is changed.

### The lines

Each of the 23 rules that read the command line (SPEC-040) has a trigger whose process carries a
line that holds the rule's words. **Nothing a line names is done.** A line has one of three forms, and
`simulate.ps1` refuses any other before its first trigger, as `-List` does:

- **A copy of `hostname.exe`** under the name of the tool. Whatever the line says, the program
  prints an error and exits.
- **Windows' own `powershell.exe` or `cmd.exe`,** where a copy under that name would raise
  `rule.system_binary_masquerading`. PowerShell's text is `exit 0`, or begins with `exit 0;`, and
  it ends there; `cmd /d /c rem` takes the rest for a remark.
- **One of these two with a parent,** a copy of `cmd.exe` that starts it as the chains above. The
  line then has none of the characters `cmd` acts on (`&`, `|`, `<`, `>`, `^`, `%`).

The lines are written, besides, so that nothing would happen if the tool itself read them: the
computers are under `.example`, which no name server resolves, and the files, accounts, services and
tasks do not exist. `lines.json` gives the reason of each under `nothing`.

The lines stand in `lines.json` and not in the script, because the antivirus reads a script's text
as PowerShell runs it. In the script, `{Line}` stands for a trigger's line until the process starts.
The record keeps `{Line}` too, with the SHA-256 of `lines.json`.

| Rule | The process | If the tool read the line | Older rules it raises too |
|---|---|---|---|
| `rule.account_added_to_administrators` | `net.exe`, a copy of `hostname.exe` | The account does not exist | |
| `rule.account_created_from_command_line` | `dsadd.exe`, a copy | The domain controller does not exist | |
| `rule.admin_share_used` | `robocopy.exe`, a copy | Neither the folder nor the computer exists | |
| `rule.antivirus_exclusion_added` | System32's `cmd.exe`, told `rem` | `cmd` skips a remark | |
| `rule.antivirus_turned_off` | `sc.exe`, a copy | It names Defender's driver for the start of Windows, stopped already once Windows runs | |
| `rule.autostart_registry_value_set` | `reg.exe`, a copy | The computer does not exist | |
| `rule.command_run_on_another_computer` | `winrs.exe`, a copy | The computer does not exist | |
| `rule.credential_memory_dump_command` | `rdrleakdiag.exe`, a copy | It names process 0, which no program can open | |
| `rule.credential_store_copied` | `reg.exe`, a copy | The computer does not exist | |
| `rule.data_sent_from_command_line` | `curl.exe`, a copy | Neither the file nor the server exists | |
| `rule.event_logs_cleared_or_disabled` | `wevtutil.exe`, a copy | Neither the log nor the computer exists | |
| `rule.firewall_turned_off` | `netsh.exe`, a copy | The computer does not exist | |
| `rule.pasted_command_from_explorer` | `explorer.exe` stand-in > System32's `powershell.exe` | It ends first | |
| `rule.powershell_downloads_and_runs` | System32's `powershell.exe` | It ends first | |
| `rule.powershell_encoded_command` | System32's `powershell.exe` | The encoded text is `exit 0` | |
| `rule.powershell_hidden_window` | System32's `powershell.exe` | The text is `exit 0` | |
| `rule.powershell_runs_decoded_text` | System32's `powershell.exe` | It ends first | |
| `rule.recovery_deleted_or_disabled` | `vssadmin.exe`, a copy | No shadow copy has the identifier | `rule.backup_destruction_binary_from_script_parent`, by the image and the simulator's own PowerShell as its parent |
| `rule.scheduled_task_runs_script` | `schtasks.exe`, a copy | It refuses the schedule, which is none | |
| `rule.service_runs_shell_or_user_file` | `sc.exe`, a copy | The service does not exist | |
| `rule.signed_tool_runs_remote_content` | `msiexec.exe`, a copy | The server does not exist | |
| `rule.tunnel_opened_from_command_line` | `ssh.exe`, a copy | The server does not exist | |
| `rule.windows_tool_downloads_file` | `certutil.exe`, a copy | Neither the server nor the folder exists | |

- **The older rules.** A trigger names those it raises too under `also`. The comparison tells an
  alert, on the trigger's own processes, of a rule that it does not name; that changes no verdict.
- **File Explorer as a parent** is a stand-in, as every parent here. The shell itself would start a
  program from a shortcut, but as the signed-in user, who may not be the elevated account and
  cannot read the run's folder. Nor would the simulator know the pid of what it started, or when it
  ended.
- **Defender** reads PowerShell's text when PowerShell starts, before `exit 0`, and the line of a
  process it watches. It can stop either one. The process's Launch is then in `cges_events` or not,
  and the comparison says which (`FIRED`, `BLOCKED`). If it stops the simulator itself,
  `-Mode Cleanup` removes what the run left.
- **The agent** hides nothing in these lines (SPEC-021 §Data contracts §1): none holds a secret, nor
  what looks like one.
- **The AI's evaluation** (SPEC-039 §Operational §13) can take its cases from `lines.json`: each entry
  has its rule, its program, its parent and its line, read as data. `exit 0;`, `rem` and the names
  under `.example` are what makes a line harmless here, and a model may well say so. A case that
  asks whether an attack is told from ordinary work needs a line without them, in the evaluation's
  own files, which nothing runs.
- **A new rule over the command line** needs its entry in `$Triggers`, with `{Line}` for its
  arguments, and its line in `lines.json`; or a reason in `$NotSimulated`.

### The connection's peer on PE

On PE, `remote_admin_port_from_unexpected_process` connects to PE's own address on the phone's
hotspot, port 445, where PE's own Server service (`LanmanServer`) listens. The connection is
local to PE: it opens nothing on H1, and no port of H1 opens to PE but option A's. The rule
needs only an initiated connection, curl's image, port 445 and a private destination, which
PE's own hotspot address is. curl sends one HTTP request, which the SMB server drops; it opens
no SMB session and offers no credential.

If PE's Server service is disabled, no listener answers on 445. The record keeps curl's exit
code, the connection refused; no 4001 event is known for a refused attempt (*The rules not
simulated*), and the comparison reads the trigger `NOT_CAPTURED`, with no connection to port 445
as its reason: a finding about the lab, not about the rule. The campaign's record of the run
states whether PE's Server service was running.

### The rules not simulated

Fifteen rules have no trigger. Each needs what the endpoint alone cannot make safely, and `triggers.json`
lists each with its reason under `not_simulated`. The comparison reports each `NOT_SIMULATED`,
with its reason: not a finding about the rule, which stays unread in E14.

| Rule | What it needs |
|---|---|
| `rule.inbound_remote_admin_from_public_ip` | An inbound SSH, SMB, RDP or WinRM connection from a public address |
| `rule.lolbin_or_script_host_outbound_public`, `rule.office_outbound_nonweb_port_public`, `rule.outbound_to_c2_typical_port`, `rule.powershell_outbound_nonweb_port_public`, `rule.non_network_binary_outbound_public`, `rule.outbound_smb_to_public_ip` | A peer at a public address that accepts the connection. A refused attempt made no 4001 event in S34 and S35, and none is known for an attempt no peer answers |
| `rule.internal_host_sweep` | 25 private addresses that accept a connection within one minute; E14 runs with the endpoint and its one peer alone on the lab's network (PE and its own address, or V-11 and DC) |
| `rule.rdp_logon_from_public_ip`, `rule.network_logon_from_public_ip` | An RDP or a network logon from a public address |
| `rule.logon_attempt_on_locked_out_account` | A lab account locked out by the lockout policy, after wrong passwords for it |
| `rule.failed_logon_restricted_account` | The password of a disabled, expired or restricted lab account: Windows checks the password before the restriction, and the simulator holds no credential |
| `rule.failed_logon_burst_from_source`, `rule.password_spray_from_source`, `rule.logon_success_after_failures` | Failed network logons from one other machine, for five accounts for the spray, and a right password after five wrong ones for the last; the simulator runs on the endpoint alone |

The lab's network is private (the phone's hotspot in the lab of 2026-12-20, H3's network in
H3's), and P5.1 forbids the internet, so no address in it is public for these rules. What would
reach them is a change to the lab, outside this simulator: a peer holding an address the rules
count as public, such as one of `198.51.100.0/24` (RFC 5737), with listeners on the rules' ports,
on H3 or in `cg-lab`, and a second machine that logs on to the endpoint for the correlations.

### What a run raises on S

Incidents group a run's alerts by tactic set within a 1800 s window
(`services/ingest/src/detect/incidents.ts`, `types.ts`). The 54 rules the triggers
exercise carry 20 tactic sets, so one run opens 20 incidents or more: it lasts longer than 30
minutes, and a tactic set with alerts on both sides of a boundary opens two. A second run within
1800 s joins the open incidents, which the comparison reports as `joined`.

An incident created with severity 4 or more runs `pb_high_severity_containment` once. That
playbook records the agent's isolation in dry-run, and nothing reaches the endpoint. It also
sends an email when notification is configured
(`playbooks/pb_high_severity_containment.yml:1-3`). These are real lab records on S. The
verifier changes none of them.

## The procedure

Where the endpoint starts:

- **PE, in the lab of 2026-12-20.** After E3, with the agent E3's startup task installed as
  SYSTEM, enrolled to S in `cg-lab` and reporting; its user the lab's standard local user. H1 runs
  `cg-lab` alone (`cg-ci` and Docker Desktop stopped, the plan's *The machines*), and option A's
  port proxy and firewall rule are applied for PE's address. PE's Server service runs, or is
  recorded as not running (*The connection's peer on PE*). No other endpoint runs.
- **V-11, in H3's lab.** From the clean checkpoint E3 starts from there: a member of the domain,
  with no agent. The setup installs the agent as E2's installation gives it, and the agent enrolls
  to S. DC runs, and no other endpoint VM.

Defender's real-time protection stays as Windows installs it. On either endpoint the lab's
standard user is not an administrator: each elevated step below runs in a Windows PowerShell
elevated with the lab's administrator account at the elevation prompt, while the session stays
the standard user's, which `hour.json` records as the interactive user. The triggers' per-user
folders (Temp, Startup, Archive's Temp) are then the elevated account's, so the administrator
account given at the elevation prompt for `-Mode Triggers` must have a profile: one that has
signed in to the endpoint once.

On PE the hour is spent by the lab's standard local user, and no trigger needs an account's
credential: `new_credentials_logon` names a made-up identity (*The triggers*), and the
connection trigger offers none.

1. **Copy the simulator,** `lines.json` with it, into `C:\cg-lab\e14-sim` (*The simulator's folder on
   the endpoint*).
   Copy `export-detections.sh` to S: into `cg-lab` with the tar stream through `wsl.exe` that
   Manuel runs from H1's Windows, so that it lands root's, in the lab of 2026-12-20 (the plan's
   *The network*, *The evidence*; `../README.md`), or to H3.
2. **The hour** (E14 step 1, P5.5). In an elevated Windows PowerShell on the endpoint, with PE's
   file on PE ([`lab-params.example.pe.json`](lab-params.example.pe.json)'s keys) and V-11's on
   V-11:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\cg-lab\e14-sim\simulate.ps1 -ParameterFile <PE's or V-11's file> -Mode HourStart
   ```

   The script prints the hour's start, what to do, and the line that ends the hour. The lab's
   standard user, signed in to the endpoint (the standard local user on PE, the domain's on
   V-11), then works for 60 minutes or more, with no trigger and no script of the lab:
   - the browser;
   - File Explorer and Notepad;
   - Settings;
   - a lock and an unlock;
   - a sign-out and a sign-in;
   - Windows Update, as it runs.

   Then, elevated again, `-Mode HourEnd -RunId <run>` ends the hour. It refuses before 60
   minutes, and it prints the export line.
3. **The triggers** (E14 step 2). Elevated, `-Mode Triggers`, which takes about 35 minutes: 300
   quiet seconds, then 54 triggers 30 s apart. `-Select` runs some of them alone. It prints the
   export line and removes the simulator's folder.
4. **The verifier on S** (E14 step 3, P5.3), 120 s or more after each run's end. Run each
   printed line as root, in a shell of `cg-lab` (`wsl -d cg-lab`) in the lab of 2026-12-20, or on
   H3:

   ```sh
   sudo bash export-detections.sh --params <S's file> --agent-id <id> --run-id <run> --from <ms> --to <ms> --not-before <ms>
   ```

   The agent's id is the one the dashboard lists for the endpoint. The line carries the id from
   the agent's log when the script could read it. Check that it is the same id. The export
   refuses before `--not-before`.
5. **The comparison** (P5.4), on the development host, with the evidence folders from the
   endpoint, on the removable drive, and from S: in the lab of 2026-12-20 the development host is
   H1, and the export folder comes out of `cg-lab` with the tar stream through `wsl.exe` that
   Manuel runs from H1's Windows; from H3, on the removable drive.

   ```sh
   node harness/lab/detection-sim/verify.mjs --record <triggers.json or hour.json> --export <export folder> --rules-dir rules/windows --out <report.json>
   ```

   A triggers run passes when the report ends `verdict: ALL FIRED`, with exit code 0: every rule
   the simulator exercises fired, and the report names each rule not simulated, with its reason,
   before that line. The hour's report ends `verdict: READ`, and its alerts are the false
   positives.
6. **The analyst's view.** An analyst signs in to the dashboard and opens **Alerts**. Then the
   analyst opens each incident at the `dashboard:` paths the report lists. The record notes
   what each page shows. In the lab of 2026-12-20 the dashboard is read from PE's browser (the
   plan's *The network*).
7. **Cleanup.** `cleanup.txt` must list no `LEFT BEHIND` line. If it does, the simulator's
   folder stayed, and `-Mode Cleanup -RunId <run>` removes the rest, then the folder.
8. **After E14.** V-11 is reverted to its checkpoint (*Roles*). PE is not: the campaign goes on
   on it with E7 (the plan's *The order of the campaign in this lab*), and its evidence root
   keeps E14's folders until they are carried back.

The trigger verdicts:

| Verdict | Meaning |
|---|---|
| `FIRED` | Exactly one alert of the rule in the trigger's window. It cites the trigger's own event, carries the severity the rule's level gives, and an incident holds it. The event is the Launch of the trigger's process, or of its child for a chain or a script; the connection of its process to the port it asked for; or a logon of the type and status it asked for in its window. |
| `FIRED_NO_INCIDENT` | That alert, and no incident holds it. |
| `WRONG_SEVERITY` | That alert, with another severity than the rule's. |
| `NOT_ONE_ALERT` | An alert cites the trigger's process, and the window holds another count of the rule's alerts than one. |
| `DEDUPLICATED` | The process was captured, and an alert with the same dedup key stands for it. |
| `NOT_FIRED` | The process was captured, and no alert of the rule cites it. A detection gap. |
| `NOT_CAPTURED` | The process is not in `cges_events`. A capture or delivery gap. |
| `BLOCKED` | Defender detected the trigger, and its process never ran or its Launch is not in `cges_events`. Not a finding about the rule, which stays unread on that endpoint (E14 4.4). |
| `NOT_TRIGGERED` | `simulate.ps1` could not run the trigger, and Defender recorded nothing. The record gives the error. |
| `NOT_IN_RULE_SET` | The trigger's rule is not in `--rules-dir`. |

A rule's verdict is its trigger's. A rule with no trigger in the run is `NOT_SIMULATED`, with its
reason, when the record lists it as not simulated (*The rules not simulated*), and
`NOT_EXERCISED` otherwise, which fails the run.

For each trigger, the report also gives these readings:

- the delay from the trigger's event (*FIRED*, above) to the alert's `created_at`, in seconds
  and in detection intervals (`--detect-interval-ms`, `CG_DETECT_INTERVAL_MS`, 5000 by default);
- whether the alert opened its incident or joined it;
- the other rules' alerts in the window, and which of them, on the processes of a trigger with a
  line, are of a rule that the trigger does not name;
- Defender's detections.

The comparison refuses the reading in four cases, each an error with exit code 1:

- the export is another agent's or another host's;
- the export was read sooner than 120 s after the run's end;
- the export does not cover the run's window;
- the hour lasted less than 60 minutes.

## The reads on S

`export-detections.sh` reads the stores through `docker compose exec`, in the bundle's
directory. No password appears in a process's arguments on S.

- **Postgres**, as the bundle's superuser, through the postgres container's own socket, which
  the image's initialisation trusts. This is how `deploy/docker/backup.sh:76` reads, so no
  password is involved. All the reads run in one read-only transaction (`BEGIN READ ONLY`), with
  `TimeZone` UTC and a 120 s statement timeout (P5.3).
  - ADR-0022 §4 keeps the superuser to the database's initialisation and to the backup and
    restore scripts. The verifier is a lab instrument outside the product, and reads as
    `backup.sh` reads, rather than bring a runtime role's password into a command.
  - For each alert, it writes the rule's id, severity, `event_time`, `created_at` and
    `source_events`, the incidents that hold it, and whether it opened one (that incident's
    first alert). For each incident, it writes its alert ids and severity.
  - Beside P5.3's rows, it reads the agent's row, to check the agent is the endpoint's the
    record names, and the incidents' playbook executions. Of each execution it reads each
    step's id, action, mode and outcome.
- **ClickHouse**, as the bundle's administrator `cg_admin`, in a read-only session
  (`readonly = 1`), as P2.4 reads. `clickhouse-client` takes the name and password from the
  clickhouse container's environment. It reads the agent's rows of every class in the window,
  the corpus P5.5 keeps. The api's user `cg_api` sees process rows alone.

## Safety

- **What `simulate.ps1` never does.** It runs no offensive tool and no payload. It connects
  nowhere but `e14AdminPortPeer`, once, to its SMB port: PE's own address on the phone's hotspot
  for PE, DC on the lab's network for V-11. It uses no credential: its one
  logon is a new-credentials logon with a made-up identity, which Windows does not check and for
  which it asks no domain controller. It
  never touches Microsoft Defender or its settings. It installs no service and no scheduled
  task, and creates no account. It never changes the agent or its files. The hour's modes run no
  activity. What a line of `lines.json` names is never done (*The lines*).
- **Defender.** With real-time protection on, Defender can block or quarantine a copy named
  like a tool, or flag a renamed binary's behaviour. The record keeps Defender's detection, and
  the comparison reads it as `BLOCKED`, which is not a finding. Defender's default sample
  submission may send the copies, Windows' own binaries, to Microsoft (Manuel's D7).
- **The folders.** The simulator's folder, the run's folders and the evidence folder admit
  SYSTEM and Administrators alone, and each is checked before it is trusted.
- **Cleanup.** `-Mode Cleanup` reads the manifest only from an evidence folder no other account
  can change. It removes only paths that lie in the run's own folders, and never follows a link.
- **On S.** The reads are read-only, and S keeps E14's alerts, incidents and playbook records as
  lab records. The export does not copy ingest's log: nothing has shown that the log holds no
  credential, and P5.3 does not ask for it.
- **What stays.** The evidence folders, on V-11 until the revert, on PE until they are carried
  back (PE is not reverted), and on S. They hold the lab's
  own accounts' data alone (*The network*), and are never committed.

## Checks on the development host

These run without the lab, from the repository's root. The parse check, in Windows PowerShell:

```powershell
$t = $null; $e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path harness/lab/detection-sim/simulate.ps1).Path, [ref]$t, [ref]$e)
if ($e.Count) { $e; exit 1 }
```

The rest, in Git Bash. `verify.test.mjs` asks the rules with the evaluator that `services/ingest`
builds, so that is built first, and again when its source changes; without it, the tests of
`cmdrule_ac_012` that ask the rules fail and say what to run, and the rest run. No workflow runs
this file: a change to a rule, to the evaluator or to this folder runs it here. `-List` exits 0 when
every rule has its trigger or its line of `$NotSimulated`, and not both, and each line of
`lines.json` is of a form that does nothing. The last three refuse
with exit code 2, because the development host has no lab mark:

```sh
pnpm install --frozen-lockfile
pnpm --filter @cyberguard/ingest build
bash -n harness/lab/detection-sim/export-detections.sh
node --test harness/lab/detection-sim/verify.test.mjs
powershell -NoProfile -ExecutionPolicy Bypass -File harness/lab/detection-sim/simulate.ps1 -List
powershell -NoProfile -ExecutionPolicy Bypass -File harness/lab/detection-sim/simulate.ps1 -ParameterFile harness/lab/detection-sim/lab-params.example.pe.json -DryRun
powershell -NoProfile -ExecutionPolicy Bypass -File harness/lab/detection-sim/simulate.ps1 -ParameterFile harness/lab/detection-sim/lab-params.example.v11.json -DryRun
bash harness/lab/detection-sim/export-detections.sh --params harness/lab/h3/lab-params.example.json --dry-run
```

## Exit codes

| Script | 0 | 1 | 2 |
|---|---|---|---|
| `simulate.ps1` | done | failed: a trigger not run, a path left behind, or the simulator's folder not removed | refused before its first action: the mark, the parameter file, the command line, a rule with no trigger, `lines.json` absent or with a line of none of the forms, an open hour, a precondition (not elevated, 32-bit, the service not running, the simulator's folder, the evidence root) |
| `export-detections.sh` | done | failed | refused before its first action: the mark, the parameter file, the command line, not root, the evidence root, too early, no Docker, the bundle's stores not running |
| `verify.mjs` | every trigger `FIRED` and every rule of the set `FIRED` or `NOT_SIMULATED`, with no error; for the hour, the report made with no error | otherwise | usage, or an unreadable input |
