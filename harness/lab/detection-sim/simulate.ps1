# E14: the detection simulator, its endpoint part, on PE or V-11 alone (harness/lab/detection-sim/
# README.md; docs/product/validation-plan.md, *The experiments* E14, *What Claude Code prepares*
# P1.5 to P1.7 and P5, and *The lab of 2026-12-20*, P6). On PE in the lab of 2026-12-20, enrolled
# after E3; on V-11 in H3's lab, from the clean checkpoint E3 starts from there; either with the
# agent the setup installed enrolled and reporting to S:
#
#   -Mode HourStart, later -Mode HourEnd   the window of E14's hour of ordinary use (P5.5). The
#                                          lab's standard user (a local one on PE, the domain's
#                                          on V-11) spends the hour by hand; the script runs no
#                                          activity, it records the hour's start and end on the
#                                          endpoint's clock.
#   -Mode Triggers                         after 300 quiet seconds (E14 step 2), one benign
#                                          trigger per rule of the build (P5.1), once, one at a
#                                          time, in the rules' id order, 30 s apart (P5.2); each
#                                          one's record, with Microsoft Defender's detections of
#                                          it (E14 4.4).
#   -Mode Cleanup                          removes what an interrupted run left.
#   -List                                  runs nothing: names each rule's trigger and checks that
#                                          every rule of the build has one (P5.6).
#
# export-detections.sh then reads, on S, the alerts, incidents and events of the run's window
# (P5.3), and verify.mjs compares them with the record on the development host (P5.4).
#
# In an elevated 64-bit Windows PowerShell 5.1, from C:\cg-lab\e14-sim, the simulator's folder
# on the endpoint (P5.7):
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\cg-lab\e14-sim\simulate.ps1
#     -ParameterFile <PE's or V-11's parameter file> -Mode HourStart|Triggers [-Select <ids>] [-Branches]
#     [-AgentId <id>] [-KeepSimulator] [-DryRun]
#   ... -Mode HourEnd|Cleanup -RunId <e14-yyyyMMddTHHmmssZ>
#   powershell -NoProfile -ExecutionPolicy Bypass -File simulate.ps1 -List [-RulesDir <dir>]
#
# What it never does: run an offensive tool or a payload (every executable it runs is Windows'
# own binary from System32, or a copy of hostname.exe or cmd.exe whose SHA-256 is checked against
# System32's before it runs), touch Microsoft Defender or its settings, connect anywhere but the
# parameter file's e14AdminPortPeer, a private address of the lab's own (one trigger, to its SMB
# port: PE's own hotspot address for PE, DC's on the lab's network for V-11), use a credential (one
# trigger's new-credentials logon names a made-up identity, which Windows does not check, so that
# it needs no domain), install a service or a scheduled task, or change the agent. A rule that no
# trigger can reach on the endpoint alone, safely, is listed in $NotSimulated with its reason.
# A trigger of a rule that reads the command line carries a line of lines.json, beside this script,
# and nothing that line names is done (*The lines*, below: SPEC-040 Data contracts 6). The
# simulator's copies sit in folders of the run's own,
# named cg-lab-sim-<run>, made with a DACL that admits Administrators and SYSTEM alone and checked
# after they are made; each trigger's copies are removed after it and the run's folders at its
# end, each path listed in manifest.txt before it is made, so that -Mode Cleanup removes what an
# interrupted run left. A removal never follows a link: a junction or a symbolic link is removed
# as a link, never what it points to.
#
# The guard (P1.6): before anything else but -List, -DryRun included, it refuses with exit code 2
# and one line naming the reason unless the lab mark C:\cg-lab\lab-host.json, which no account but
# SYSTEM, Administrators and TrustedInstaller can change, names the role PE or V-11 (`role`) and
# this computer (`computerName`), and -ParameterFile is this machine's parameter file (P1.5),
# naming the same role and computer, with every value this script reads (e14AdminPortPeer among
# them: a private IPv4 address, PE's own on the hotspot for PE, DC's on the lab's network for
# V-11).
# It breaks nothing of the endpoint on purpose, so P1.6 lets it run on PE. -DryRun then prints each
# action and changes nothing: it writes no evidence and waits for nothing.
#
# Evidence, under <evidenceRoot>\e14\<run>\, made for Administrators and SYSTEM alone, times in
# UTC: parameters.json (the parameter file), machine.json, whoami-groups.csv, w32tm-source.txt,
# triggers.json or hour.json (the record verify.mjs reads, with the SHA-256 of each file of the
# simulator's folder), manifest.txt, simulate.log, cleanup.txt and export-command.txt. No output of
# a Windows command is parsed: the raw outputs are kept, and the facts come from CIM objects, the
# registry, .NET and exit codes.
#
# Exit codes: 0 done, 1 failed (a trigger not run, a path left behind, or the simulator's folder
# not removed, among it), 2 refused before its first action (the mark, the parameter file, the
# command line, a rule of the build with no trigger, a precondition).

param(
  [string]$ParameterFile = '',
  [string]$Mode = 'Triggers',
  [string]$Select = '',
  [string]$RunId = '',
  [string]$AgentId = '',
  [string]$RulesDir = '',
  [switch]$Branches,
  [switch]$KeepSimulator,
  [switch]$List,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# The lab's roles this script serves, PE in the lab of 2026-12-20 and V-11 in H3's (P6), the lab
# mark (P1.6), the lab's folder and the simulator's folder on the endpoint (P5.7). $script:Role is
# the one of them the mark and the parameter file name, set by the guard.
$Roles = @('PE', 'V-11')
$script:Role = $null
$script:HourUser = $null
$LabMark = 'C:\cg-lab\lab-host.json'
$LabRoot = 'C:\cg-lab'
$SimulatorHome = 'C:\cg-lab\e14-sim'
$ServiceName = 'CyberGuardAgent'
$Sys32 = Join-Path $env:SystemRoot 'System32'
# P5.2: the triggers run 30 s apart. E14 step 2: after 5 quiet minutes. 300 s is also ingest's
# alert dedup bucket (services/ingest/src/detect/alerts.ts:12): an alert of the same agent, rule
# and process name in the same 300 s bucket is not written again, and 300 s after any earlier
# alert a trigger's event lies in a later bucket, wherever that earlier run was recorded.
$PauseSeconds = 30
$QuietSeconds = 300
# P5.5: the hour. E14 step 3: the verifier reads 120 s or more after the last trigger ends.
$HourMinutes = 60
$SettleMs = 120000
# The printed export reads this much more each side of the run's window.
$ExportMarginMs = 300000
# Defender's detection history is read this long after the last trigger.
$DefenderSettleSeconds = 10
$RecordSchema = 'cg-lab-e14/2'
$AdminsSid = 'S-1-5-32-544'
$SystemSid = 'S-1-5-18'
# SYSTEM, Administrators and TrustedInstaller: the accounts that may change the mark, the
# simulator's folder and the run's folders.
$script:TrustedSids = @($SystemSid, $AdminsSid,
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# The triggers, one entry each. Fields:
#   Id        the trigger's id. A rule's trigger (P5.1) is the entry whose Id is the rule's id
#             without `rule.`; it runs by default. The other entries are further branches of a
#             rule's condition, which run only with -Branches or when -Select names them.
#             -Select takes an Id, or a Rule for that rule's trigger (and its branches with
#             -Branches).
#   Rule      the id the rule must fire, the `id` of its rules/windows/<name>.yml.
#   Branch    the part of the rule's condition the trigger meets.
#   Kind      direct: a copy of System32's Copy (hostname.exe by default) renamed Name, which this
#                     script runs with Arguments, or with none; it prints the host's name, or an
#                     error when it is given any argument, and exits;
#             chain:  a stand-in parent, a copy of cmd.exe renamed Parent, run with
#                     `/d /c "<child>" <ChildArgs>`: it starts the child, waits for it and exits,
#                     so the parent's Terminate follows the child's Launch, as SPEC-016's
#                     termination check needs (docs/specs/SPEC-016-detection-rule-set-v1.md:378).
#                     The child is Child, a System32 binary, or a copy of ChildCopy (hostname.exe
#                     by default) renamed ChildName, in the parent's folder, or in ChildFolder
#                     when given, and in ChildSubPath below that folder when given;
#             script: System32's cscript.exe runs a two-line JScript of this script's own that
#                     starts Child with ChildArgs, hidden, waits for it and exits with its code;
#             run:    System32's File, run as it is with Arguments. With ScriptName, this
#                     script's ScriptText is first written to the trigger's folder under that
#                     name, and {Script} in Arguments names it. {AdminPortPeer} in Arguments is
#                     the parameter file's e14AdminPortPeer.
#             Arguments, or a chain's ChildArgs, that are {Line} alone are the trigger's line in
#             lines.json (*The lines*, below).
#   Subject   what the rule's alert cites, for a run: self, its own Launch; connection, the
#             connection events of the run's process to DstPort (class 4001); logon, the logon
#             events of LogonType with StatusId (1 a success, 2 a failure) in the trigger's window
#             (class 3002). A direct trigger's alert cites its own Launch, a chain's or a script's
#             the child's.
#   Folder    where the copies go: Work (C:\cg-lab\cg-lab-sim-<run>, the default), Temp (the
#             user's %LOCALAPPDATA%\Temp), Archive (the user's %LOCALAPPDATA%\Temp, in a folder
#             named 7zO<the run's folder>, as 7-Zip names the folder it opens a file in), Public
#             (%PUBLIC%), ProgramData (%ProgramData%) or Startup (the user's Start Menu Startup
#             folder), each in the run's own cg-lab-sim-<run> folder (7zOcg-lab-sim-<run> for
#             Archive), in a subfolder per trigger, and SubPath below it when given. In Startup,
#             the copy sits in that subfolder, not in the Startup folder itself, and is removed
#             right after it ran.
#   Scenario  the harness scenario the trigger reproduces, when one does; for a trigger with a line,
#             its rule's positive scenario, whose line is another.
# Two triggers make a connection or a logon: remote_admin_port_from_unexpected_process connects
# System32's curl.exe to e14AdminPortPeer's SMB port, 445 (PE's own address on the hotspot for PE,
# where its own Server service listens, so that nothing of H1 opens; DC's on the lab's network for
# V-11), and sends one HTTP request that the SMB server drops;
# new_credentials_logon makes a new-credentials logon (type 9), which Windows grants without
# checking the identity, a made-up one, or asking any domain controller, so that it runs on a
# workgroup's PE as on the domain's V-11, and which nothing then uses. The triggers of one rule
# have different process names: the dedup key holds the rule and the process name.

# new_credentials_logon's script: LogonUser with logon type 9 (LOGON32_LOGON_NEW_CREDENTIALS)
# and the WINNT50 provider. Windows checks no part of the identity for this type: it would be
# offered to a remote server only, and the script connects nowhere. No account of that name
# exists, and the password is no password, as the kit's cg-lab-not-a-token is no token.
$NewCredentialsScript = @'
$ErrorActionPreference = 'Stop'
Add-Type -Namespace CgLab -Name Logon -MemberDefinition @"
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool CloseHandle(IntPtr handle);
"@
$token = [IntPtr]::Zero
if (-not [CgLab.Logon]::LogonUser('cg-lab-e14-nobody', 'CGLAB-E14', 'cg-lab-not-a-password', 9, 3, [ref]$token)) {
  exit 1
}
[void][CgLab.Logon]::CloseHandle($token)
exit 0
'@

$Triggers = @(
  @{ Id = 'office_spawns_script_host'; Rule = 'rule.office_spawns_script_host'; Kind = 'chain'
    Branch = 'selection'; Parent = 'winword.exe'
    Child = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    ChildArgs = '-NoProfile -NonInteractive -Command exit 0'; Scenario = 'SC001' }
  @{ Id = 'office_spawns_lolbin'; Rule = 'rule.office_spawns_lolbin'; Kind = 'chain'
    Branch = 'selection'; Parent = 'excel.exe'; Child = '{System32}\curl.exe'
    ChildArgs = '--version'; Scenario = 'SC011' }
  @{ Id = 'script_host_spawns_powershell'; Rule = 'rule.script_host_spawns_powershell'
    Kind = 'script'; Branch = 'selection'
    Child = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    ChildArgs = '-NoProfile -NonInteractive -Command exit 0'; Scenario = 'SC012' }
  @{ Id = 'staged_payload_execution'; Rule = 'rule.staged_payload_execution'; Kind = 'chain'
    Branch = 'document_or_script_parent and staging_folder'; Parent = 'winword.exe'
    ChildFolder = 'Temp'; ChildName = 'cg-lab-staged.exe'; Scenario = 'SC013' }
  @{ Id = 'staged_payload_execution.outlook_cache'; Rule = 'rule.staged_payload_execution'
    Kind = 'direct'; Branch = 'outlook_attachment_cache'; SubPath = 'Content.Outlook'
    Name = 'cg-lab-attachment.exe'; Scenario = '' }
  @{ Id = 'deceptive_executable_name'; Rule = 'rule.deceptive_executable_name'; Kind = 'direct'
    Branch = 'double_extension'; Name = 'cg-lab-invoice.pdf.exe'; Scenario = 'SC014' }
  @{ Id = 'deceptive_executable_name.screensaver'; Rule = 'rule.deceptive_executable_name'
    Kind = 'direct'; Branch = 'screensaver_or_pif and not system_folder'
    Name = 'cg-lab-screen.scr'; Scenario = '' }
  @{ Id = 'deceptive_executable_name.right_to_left'; Rule = 'rule.deceptive_executable_name'
    Kind = 'direct'; Branch = 'right_to_left_override'
    Name = ('cg-lab-{0}fdp.exe' -f [char]0x202E); Scenario = '' }
  @{ Id = 'system_binary_masquerading'; Rule = 'rule.system_binary_masquerading'
    Kind = 'direct'; Branch = 'system_binary_name and not system_folder'
    Name = 'svchost.exe'; Scenario = 'SC015' }
  @{ Id = 'exec_from_suspicious_folder'; Rule = 'rule.exec_from_suspicious_folder'
    Kind = 'direct'; Branch = 'selection'; Folder = 'Public'; Name = 'cg-lab-update.exe'
    Scenario = 'SC016' }
  @{ Id = 'exec_from_startup_folder'; Rule = 'rule.exec_from_startup_folder'; Kind = 'direct'
    Branch = 'selection'; Folder = 'Startup'; Name = 'cg-lab-helper.exe'; Scenario = 'SC017' }
  @{ Id = 'psexec_like_service'; Rule = 'rule.psexec_like_service'; Kind = 'direct'
    Branch = 'service_binary'; Name = 'PSEXESVC.exe'; Scenario = 'SC018' }
  @{ Id = 'psexec_like_service.paexec'; Rule = 'rule.psexec_like_service'; Kind = 'direct'
    Branch = 'paexec_service'; Name = 'PAExec-cglab.exe'; Scenario = '' }
  @{ Id = 'credential_theft_tool'; Rule = 'rule.credential_theft_tool'; Kind = 'direct'
    Branch = 'selection'; Name = 'mimikatz.exe'; Scenario = 'SC019' }
  @{ Id = 'uac_bypass_helper_spawns_child'; Rule = 'rule.uac_bypass_helper_spawns_child'
    Kind = 'chain'; Branch = 'selection'; Parent = 'fodhelper.exe'; Child = '{System32}\cmd.exe'
    ChildArgs = '/d /c exit 0'; Scenario = 'SC020' }
  @{ Id = 'web_or_db_server_spawns_shell'; Rule = 'rule.web_or_db_server_spawns_shell'
    Kind = 'chain'; Branch = 'selection'; Parent = 'w3wp.exe'; Child = '{System32}\whoami.exe'
    Scenario = 'SC021' }
  @{ Id = 'remote_execution_parent_spawns_shell'; Rule = 'rule.remote_execution_parent_spawns_shell'
    Kind = 'chain'; Branch = 'selection'; Parent = 'wmiprvse.exe'; Child = '{System32}\cmd.exe'
    ChildArgs = '/d /c exit 0'; Scenario = 'SC022' }
  @{ Id = 'browser_or_reader_spawns_shell'; Rule = 'rule.browser_or_reader_spawns_shell'
    Kind = 'chain'; Branch = 'browser_spawns_script'; Parent = 'msedge.exe'
    Child = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    ChildArgs = '-NoProfile -NonInteractive -Command exit 0'; Scenario = 'SC023' }
  @{ Id = 'browser_or_reader_spawns_shell.reader'; Rule = 'rule.browser_or_reader_spawns_shell'
    Kind = 'chain'; Branch = 'reader_spawns_shell'; Parent = 'acrord32.exe'
    Child = '{System32}\cmd.exe'; ChildArgs = '/d /c exit 0'; Scenario = '' }
  @{ Id = 'backup_destruction_binary_from_script_parent'; Rule = 'rule.backup_destruction_binary_from_script_parent'
    Kind = 'chain'; Branch = 'selection'; Parent = 'excel.exe'; ChildName = 'vssadmin.exe'
    Scenario = 'SC024' }
  @{ Id = 'anti_forensics_binary_from_remote_parent'; Rule = 'rule.anti_forensics_binary_from_remote_parent'
    Kind = 'direct'; Branch = 'wiping_tool'; Name = 'sdelete.exe'; Scenario = 'SC025' }
  @{ Id = 'offensive_discovery_tool_names'; Rule = 'rule.offensive_discovery_tool_names'
    Kind = 'direct'; Branch = 'selection'; Name = 'adfind.exe'; Scenario = 'SC026' }
  @{ Id = 'credential_dumping_dual_use_tools'; Rule = 'rule.credential_dumping_dual_use_tools'
    Kind = 'direct'; Branch = 'selection'; Name = 'procdump.exe'; Scenario = 'SC027' }
  @{ Id = 'exfiltration_and_tunnel_tool_names'; Rule = 'rule.exfiltration_and_tunnel_tool_names'
    Kind = 'direct'; Branch = 'selection'; Name = 'rclone.exe'; Scenario = 'SC028' }
  @{ Id = 'script_host_spawns_lolbin'; Rule = 'rule.script_host_spawns_lolbin'; Kind = 'script'
    Branch = 'selection'; Child = '{System32}\curl.exe'; ChildArgs = '--version'
    Scenario = 'SC029' }
  @{ Id = 'script_host_spawns_persistence_tool'; Rule = 'rule.script_host_spawns_persistence_tool'
    Kind = 'script'; Branch = 'script_or_wmi_parent'; Child = '{System32}\reg.exe'
    ChildArgs = 'query HKCU\Environment'; Scenario = 'SC030' }
  @{ Id = 'new_credentials_logon'; Rule = 'rule.new_credentials_logon'; Kind = 'run'
    Branch = 'selection'; File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{Script}"'
    ScriptName = 'cg-lab-logon.ps1'; ScriptText = $NewCredentialsScript
    Subject = 'logon'; LogonType = 9; StatusId = 1; Scenario = 'SC035' }
  @{ Id = 'remote_admin_port_from_unexpected_process'; Rule = 'rule.remote_admin_port_from_unexpected_process'
    Kind = 'run'; Branch = 'admin_port and private_destination and not expected_client'
    File = '{System32}\curl.exe'; Arguments = '-s -o NUL --max-time 5 http://{AdminPortPeer}:445/'
    Subject = 'connection'; DstPort = 445; Scenario = 'SC055' }
  @{ Id = 'proxy_binary_spawns_shell'; Rule = 'rule.proxy_binary_spawns_shell'; Kind = 'chain'
    Branch = 'proxy_binary_parent'; Parent = 'hh.exe'; Child = '{System32}\cmd.exe'
    ChildArgs = '/d /c exit 0'; Scenario = 'SC068' }
  @{ Id = 'mmc_spawns_shell'; Rule = 'rule.mmc_spawns_shell'; Kind = 'chain'; Branch = 'selection'
    Parent = 'mmc.exe'; Child = '{System32}\cmd.exe'; ChildArgs = '/d /c exit 0'
    Scenario = 'SC069' }
  @{ Id = 'office_or_script_host_spawns_compiler'; Rule = 'rule.office_or_script_host_spawns_compiler'
    Kind = 'chain'; Branch = 'selection'; Parent = 'winword.exe'; ChildName = 'csc.exe'
    Scenario = 'SC070' }
  @{ Id = 'office_or_hta_spawns_discovery_command'; Rule = 'rule.office_or_hta_spawns_discovery_command'
    Kind = 'chain'; Branch = 'selection'; Parent = 'winword.exe'; Child = '{System32}\hostname.exe'
    Scenario = 'SC071' }
  @{ Id = 'office_or_reader_spawns_from_user_writable_folder'; Rule = 'rule.office_or_reader_spawns_from_user_writable_folder'
    Kind = 'chain'; Branch = 'selection'; Parent = 'winword.exe'; ChildFolder = 'ProgramData'
    ChildName = 'cg-lab-plugin.exe'; Scenario = 'SC072' }
  @{ Id = 'browser_launches_downloaded_executable'; Rule = 'rule.browser_launches_downloaded_executable'
    Kind = 'chain'; Branch = 'selection'; Parent = 'chrome.exe'; ChildSubPath = 'Downloads'
    ChildName = 'cg-lab-setup.exe'; Scenario = 'SC073' }
  @{ Id = 'exec_from_archive_temp_folder'; Rule = 'rule.exec_from_archive_temp_folder'
    Kind = 'direct'; Branch = 'selection'; Folder = 'Archive'; Name = 'cg-lab-archived.exe'
    Scenario = 'SC074' }
  @{ Id = 'remote_access_tool_execution'; Rule = 'rule.remote_access_tool_execution'
    Kind = 'direct'; Branch = 'selection'; Name = 'anydesk.exe'; Scenario = 'SC075' }
  # The rules over the command line (SPEC-040 Data contracts 4, C1 to C23), each with its line in
  # lines.json. The first one's parent is File Explorer: a stand-in, as every parent here. The
  # shell itself could start the program from a shortcut, but as the signed-in user, who may not be
  # this elevated script's and cannot read the run's folder, and with nothing that tells this
  # script the pid or the end of what it started.
  @{ Id = 'pasted_command_from_explorer'; Rule = 'rule.pasted_command_from_explorer'
    Kind = 'chain'; Branch = 'tool_with_an_address or runs_text'
    Parent = 'explorer.exe'; Child = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    ChildArgs = '{Line}'; Scenario = 'SC092' }
  @{ Id = 'powershell_encoded_command'; Rule = 'rule.powershell_encoded_command'
    Kind = 'run'; Branch = 'encoded_switch and powershell'
    File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Arguments = '{Line}'; Subject = 'self'; Scenario = 'SC094' }
  @{ Id = 'powershell_hidden_window'; Rule = 'rule.powershell_hidden_window'
    Kind = 'run'; Branch = 'no_policy_or_profile and hidden_window'
    File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Arguments = '{Line}'; Subject = 'self'; Scenario = 'SC096' }
  @{ Id = 'powershell_downloads_and_runs'; Rule = 'rule.powershell_downloads_and_runs'
    Kind = 'run'; Branch = 'downloads and runs'
    File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Arguments = '{Line}'; Subject = 'self'; Scenario = 'SC098' }
  @{ Id = 'powershell_runs_decoded_text'; Rule = 'rule.powershell_runs_decoded_text'
    Kind = 'run'; Branch = 'decodes and runs'
    File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Arguments = '{Line}'; Subject = 'self'; Scenario = 'SC100' }
  @{ Id = 'windows_tool_downloads_file'; Rule = 'rule.windows_tool_downloads_file'
    Kind = 'direct'; Branch = 'certutil and script_or_archive'
    Name = 'certutil.exe'; Arguments = '{Line}'; Scenario = 'SC102' }
  @{ Id = 'signed_tool_runs_remote_content'; Rule = 'rule.signed_tool_runs_remote_content'
    Kind = 'direct'; Branch = 'msiexec'
    Name = 'msiexec.exe'; Arguments = '{Line}'; Scenario = 'SC104' }
  @{ Id = 'recovery_deleted_or_disabled'; Rule = 'rule.recovery_deleted_or_disabled'
    Kind = 'direct'; Branch = 'copies_or_catalogue_deleted'
    Name = 'vssadmin.exe'; Arguments = '{Line}'; Scenario = 'SC106' }
  @{ Id = 'antivirus_turned_off'; Rule = 'rule.antivirus_turned_off'
    Kind = 'direct'; Branch = 'service_stopped'
    Name = 'sc.exe'; Arguments = '{Line}'; Scenario = 'SC108' }
  @{ Id = 'antivirus_exclusion_added'; Rule = 'rule.antivirus_exclusion_added'
    Kind = 'run'; Branch = 'preference_written and exclusion_named'
    File = '{System32}\cmd.exe'
    Arguments = '{Line}'; Subject = 'self'; Scenario = 'SC110' }
  @{ Id = 'firewall_turned_off'; Rule = 'rule.firewall_turned_off'
    Kind = 'direct'; Branch = 'state_off and profile_of_netsh'
    Name = 'netsh.exe'; Arguments = '{Line}'; Scenario = 'SC112' }
  @{ Id = 'event_logs_cleared_or_disabled'; Rule = 'rule.event_logs_cleared_or_disabled'
    Kind = 'direct'; Branch = 'wevtutil_named and wevtutil_act'
    Name = 'wevtutil.exe'; Arguments = '{Line}'; Scenario = 'SC114' }
  @{ Id = 'credential_memory_dump_command'; Rule = 'rule.credential_memory_dump_command'
    Kind = 'direct'; Branch = 'tool_command'
    Name = 'rdrleakdiag.exe'; Arguments = '{Line}'; Scenario = 'SC116' }
  @{ Id = 'credential_store_copied'; Rule = 'rule.credential_store_copied'
    Kind = 'direct'; Branch = 'hive_key and key_saved'
    Name = 'reg.exe'; Arguments = '{Line}'; Scenario = 'SC118' }
  @{ Id = 'scheduled_task_runs_script'; Rule = 'rule.scheduled_task_runs_script'
    Kind = 'direct'; Branch = 'task_written and task_action and powershell_word'
    Name = 'schtasks.exe'; Arguments = '{Line}'; Scenario = 'SC120' }
  @{ Id = 'service_runs_shell_or_user_file'; Rule = 'rule.service_runs_shell_or_user_file'
    Kind = 'direct'; Branch = 'sc_program and shell_or_user_folder'
    Name = 'sc.exe'; Arguments = '{Line}'; Scenario = 'SC122' }
  @{ Id = 'autostart_registry_value_set'; Rule = 'rule.autostart_registry_value_set'
    Kind = 'direct'; Branch = 'run_key and written'
    Name = 'reg.exe'; Arguments = '{Line}'; Scenario = 'SC124' }
  @{ Id = 'account_created_from_command_line'; Rule = 'rule.account_created_from_command_line'
    Kind = 'direct'; Branch = 'user_cmdlet'
    Name = 'dsadd.exe'; Arguments = '{Line}'; Scenario = 'SC126' }
  @{ Id = 'account_added_to_administrators'; Rule = 'rule.account_added_to_administrators'
    Kind = 'direct'; Branch = 'net_group and added'
    Name = 'net.exe'; Arguments = '{Line}'; Scenario = 'SC128' }
  @{ Id = 'command_run_on_another_computer'; Rule = 'rule.command_run_on_another_computer'
    Kind = 'direct'; Branch = 'winrs and winrs_target'
    Name = 'winrs.exe'; Arguments = '{Line}'; Scenario = 'SC130' }
  @{ Id = 'admin_share_used'; Rule = 'rule.admin_share_used'
    Kind = 'direct'; Branch = 'share and connected_or_copied'
    Name = 'robocopy.exe'; Arguments = '{Line}'; Scenario = 'SC132' }
  @{ Id = 'data_sent_from_command_line'; Rule = 'rule.data_sent_from_command_line'
    Kind = 'direct'; Branch = 'curl and curl_file'
    Name = 'curl.exe'; Arguments = '{Line}'; Scenario = 'SC134' }
  @{ Id = 'tunnel_opened_from_command_line'; Rule = 'rule.tunnel_opened_from_command_line'
    Kind = 'direct'; Branch = 'ssh_client and forward_switch'
    Name = 'ssh.exe'; Arguments = '{Line}'; Scenario = 'SC136' }
)

# The rules of the build that no trigger exercises, each with its reason, one line: what the
# rule needs that the endpoint alone cannot make safely. E14 reports each NOT_SIMULATED (verify.mjs); a
# rule is in the trigger table or here, never both, and never neither (P5.1).
$NotSimulated = @(
  @{ Rule = 'rule.inbound_remote_admin_from_public_ip'
    Reason = 'needs an inbound SSH, SMB, RDP or WinRM connection from a public address; the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.lolbin_or_script_host_outbound_public'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.office_outbound_nonweb_port_public'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.outbound_to_c2_typical_port'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.powershell_outbound_nonweb_port_public'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.non_network_binary_outbound_public'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.outbound_smb_to_public_ip'
    Reason = 'needs a peer at a public address that accepts the connection; a refused attempt made no 4001 event (S34, S35), the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.internal_host_sweep'
    Reason = 'needs 25 private addresses that accept a connection within one minute; E14 runs with the endpoint and its one peer alone on the lab network' }
  @{ Rule = 'rule.rdp_logon_from_public_ip'
    Reason = 'needs an RDP logon from a public address; the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.network_logon_from_public_ip'
    Reason = 'needs a network logon from a public address; the lab network is private and P5.1 forbids the internet' }
  @{ Rule = 'rule.logon_attempt_on_locked_out_account'
    Reason = 'needs a lab account locked out by the lockout policy, after wrong passwords for it; the endpoint keeps no such account for E14' }
  @{ Rule = 'rule.failed_logon_restricted_account'
    Reason = 'needs the password of a disabled, expired or restricted lab account, since Windows checks the password before the restriction; the simulator holds no credential' }
  @{ Rule = 'rule.failed_logon_burst_from_source'
    Reason = 'needs ten failed network logons from one other machine within five minutes; the simulator runs on the endpoint alone' }
  @{ Rule = 'rule.password_spray_from_source'
    Reason = 'needs wrong passwords for five existing accounts from one other machine; the simulator runs on the endpoint alone' }
  @{ Rule = 'rule.logon_success_after_failures'
    Reason = 'needs a logon with a right password after five wrong ones, from one other machine; the simulator runs on the endpoint alone and holds no credential' }
)
# ---- End of the trigger table.

# What the lab's standard user does in the hour (P5.5), printed by -Mode HourStart.
$HourActivities = @(
  'the browser: open and read a few pages',
  'File Explorer: browse the user''s folders, open and copy a document',
  'Notepad: write and save a note',
  'Settings: open a few pages, change nothing of the lab',
  'a lock and an unlock (Windows+L)',
  'a sign-out and a sign-in',
  'Windows Update as it runs: neither started nor paused by hand'
)

# ---- Refusals.

function Exit-Refused([string]$Why) {
  [Console]::Error.WriteLine('simulate.ps1: refused: ' + $Why)
  exit 2
}

$Usage = @'
usage: simulate.ps1 -ParameterFile <PE's or V-11's file> [-Mode Triggers] [-Select <id>[,<id>...]] [-Branches]
         [-AgentId <id>] [-KeepSimulator] [-DryRun]
       simulate.ps1 -ParameterFile <PE's or V-11's file> -Mode HourStart [-AgentId <id>] [-DryRun]
       simulate.ps1 -ParameterFile <PE's or V-11's file> -Mode HourEnd -RunId <e14-...> [-DryRun]
       simulate.ps1 -ParameterFile <PE's or V-11's file> -Mode Cleanup -RunId <e14-...>
         [-KeepSimulator] [-DryRun]
       simulate.ps1 -List [-RulesDir <dir>]
'@

# A usage error: one line, exit 2, as every refusal of the kit; the usage's forms joined on it.
function Exit-Usage([string]$Why) {
  $forms = ($Usage.Trim() -replace '\s*\r?\n\s*', ' ')
  [Console]::Error.WriteLine('simulate.ps1: refused: ' + $Why + ' (' + $forms + ')')
  exit 2
}

# ---- The build's rules and the trigger table (P5.1, P5.6).

# The build's rule files: -RulesDir, or the rules folder beside the simulator (its copy of the
# build's rules/windows/), or the repository's rules/windows/ when it runs from
# harness/lab/detection-sim.
function Get-RulesDir {
  if ($RulesDir) { return $RulesDir }
  $beside = Join-Path $PSScriptRoot 'rules'
  if (Test-Path -LiteralPath $beside -PathType Container) { return $beside }
  $repo = Join-Path $PSScriptRoot '..\..\..\rules\windows'
  if (Test-Path -LiteralPath $repo -PathType Container) { return [IO.Path]::GetFullPath($repo) }
  return $null
}

# The id of each rule file, its top-level `id:`, as verify.mjs reads them.
function Get-RuleIds([string]$Dir) {
  $ids = New-Object System.Collections.ArrayList
  $files = @(Get-ChildItem -LiteralPath $Dir -File | Where-Object { $_.Name -match '\.ya?ml$' } |
      Sort-Object Name)
  foreach ($f in $files) {
    $m = [regex]::Match([IO.File]::ReadAllText($f.FullName), '(?m)^id:[ \t]*(\S+)[ \t]*\r?$')
    if ($m.Success) { [void]$ids.Add($m.Groups[1].Value) }
  }
  return , $ids
}

function Test-Primary($T) {
  return ($T.Rule.StartsWith('rule.') -and $T.Id -ceq $T.Rule.Substring(5))
}

# What makes the table and the build disagree, each named: a rule of the build with neither a
# trigger nor a line of $NotSimulated, or with both (P5.1), a trigger or a line whose rule the
# build does not hold, a line with no reason, or a folder with no rule.
function Get-TableMismatch($RuleIds) {
  $why = New-Object System.Collections.ArrayList
  if ($RuleIds.Count -eq 0) { [void]$why.Add('the rules folder holds no rule') }
  foreach ($id in $RuleIds) {
    $own = @($Triggers | Where-Object { $_.Rule -ceq $id -and (Test-Primary $_) })
    $not = @($NotSimulated | Where-Object { $_.Rule -ceq $id })
    if ($own.Count -eq 0 -and $not.Count -eq 0) { [void]$why.Add('rule ' + $id + ' has no trigger') }
    elseif ($own.Count -gt 1 -or $not.Count -gt 1 -or ($own.Count -eq 1 -and $not.Count -eq 1)) {
      [void]$why.Add('rule ' + $id + ' has a trigger and a not-simulated line, or two of either')
    }
  }
  foreach ($t in $Triggers) {
    if ($RuleIds -cnotcontains $t.Rule) {
      [void]$why.Add('trigger ' + $t.Id + ' names ' + $t.Rule + ', which the build''s rules do not hold')
    }
  }
  foreach ($n in $NotSimulated) {
    if ($RuleIds -cnotcontains $n.Rule) {
      [void]$why.Add('the not-simulated line of ' + $n.Rule + ' names a rule the build does not hold')
    }
    if ([string]::IsNullOrWhiteSpace($n.Reason)) {
      [void]$why.Add('the not-simulated line of ' + $n.Rule + ' gives no reason')
    }
  }
  foreach ($w in (Get-LineMismatch)) { [void]$why.Add($w) }
  return , $why
}

# ---- The lines (SPEC-040 Data contracts 6): what a trigger of a rule over the command line has
# for arguments, by its Id. They stand in lines.json, beside this script, because the antivirus
# reads a script's text as it runs, and a line is data that no trigger does. It has one of
# three forms, and no other:
#   - for a copy of hostname.exe, whatever it says: the program prints an error and exits;
#   - for Windows' own powershell.exe, a text that is `exit 0` or begins with `exit 0;`, or for its
#     own cmd.exe the command `rem`: both end without doing the rest;
#   - with a stand-in of the parent, a copy of cmd.exe that starts a program of the first two
#     forms: the line then has none of the characters cmd acts on.
# A line of another form is refused before the first trigger, as a rule without one is.
# PowerShell's operators alone touch a line: the antivirus can read what a .NET method is given.
$script:Lines = $null
$CmdCharacters = '[&|<>^%]'
$EndsFirst = '^-NoProfile -NonInteractive (-WindowStyle Hidden )?(-ExecutionPolicy Bypass )?' +
  '(-EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit 0')) + '\z' +
  '|-Command (exit 0\z|"exit 0"\z|exit 0; |"exit 0; ))'

function Test-HasLine($T) {
  return ($T.Arguments -ceq '{Line}' -or $T.ChildArgs -ceq '{Line}')
}

# lines.json's entries, by their trigger's id; an entry given twice is refused.
function Get-Lines {
  if ($null -ne $script:Lines) { return $script:Lines }
  $path = Join-Path $PSScriptRoot 'lines.json'
  $data = Read-LabJson $path 'the file of the lines'
  if ($null -eq $data) { Exit-Refused ('no ' + $path + ': copy it beside the simulator') }
  $byId = @{}
  foreach ($l in @($data.lines)) {
    $id = [string]$l.trigger
    if ($byId.ContainsKey($id)) { Exit-Refused ($path + ' gives ' + $id + ' two lines') }
    $byId[$id] = $l
  }
  $script:Lines = $byId
  return $script:Lines
}

# Why the line of a trigger is of none of the three forms, or $null. It never quotes the line.
function Get-LineProblem($T, $Entry) {
  if ($null -eq $Entry) { return 'has no line in lines.json' }
  if ($Entry.rule -cne $T.Rule) { return 'has a line that lines.json gives to another rule' }
  $text = [string]$Entry.arguments
  if ($text -cnotmatch '^[\x20-\x7E]+\z') { return 'has a line that is empty or not of printable ASCII' }
  if ($T.Kind -ceq 'chain' -and $text -match $CmdCharacters) { return 'has a line with a character cmd.exe acts on' }
  if ($T.Copy -or $T.ChildCopy) { return 'gives its line to a copy of another program than hostname.exe' }
  $own = $T.Child
  if ($T.Kind -ceq 'run') { $own = $T.File }
  elseif ($T.Kind -cne 'chain' -and $T.Kind -cne 'direct') { return 'takes no line: it is of the kind ' + $T.Kind }
  if (-not $own) { return $null }
  if ($own -ceq '{System32}\WindowsPowerShell\v1.0\powershell.exe') {
    if ($text -cnotmatch $EndsFirst) { return 'has a line that does not tell PowerShell to end first' }
    return $null
  }
  if ($own -ceq '{System32}\cmd.exe' -and $T.Kind -ceq 'run') {
    if ($text -cnotmatch '^/d /c rem ' -or $text -match $CmdCharacters) { return 'has a line that is not cmd.exe''s rem' }
    return $null
  }
  return 'gives its line to a program of Windows that would read it'
}

# What makes the table and lines.json disagree, or a line not harmless, each named.
function Get-LineMismatch {
  $why = New-Object System.Collections.ArrayList
  $lines = Get-Lines
  $with = @($Triggers | Where-Object { Test-HasLine $_ })
  foreach ($t in $with) {
    $problem = Get-LineProblem $t $lines[$t.Id]
    if ($problem) { [void]$why.Add('trigger ' + $t.Id + ' ' + $problem) }
  }
  foreach ($id in @($lines.Keys | Sort-Object)) {
    if (@($with | Where-Object { $_.Id -ceq $id }).Count -eq 0) {
      [void]$why.Add('lines.json gives a line to ' + $id + ', which is no trigger that takes one')
    }
  }
  return , $why
}

# The build's rules that no trigger exercises, each with its reason, for the record.
function Get-NotSimulatedRecord($RuleIds) {
  $list = New-Object System.Collections.ArrayList
  foreach ($n in @($NotSimulated | Sort-Object { $_.Rule })) {
    if ($RuleIds -ccontains $n.Rule) { [void]$list.Add([ordered]@{ rule_id = $n.Rule; reason = $n.Reason }) }
  }
  return , $list
}

# The entries in the rules' id order (ordinal), each rule's trigger before its branches. Each
# key holds the entry's Id, which the table keeps unique.
function Get-OrderedTriggers($Entries) {
  $byKey = @{}
  $keys = New-Object System.Collections.Generic.List[string]
  foreach ($e in @($Entries)) {
    $rank = '1'
    if (Test-Primary $e) { $rank = '0' }
    $key = $e.Rule + [char]9 + $rank + [char]9 + $e.Id
    $byKey[$key] = $e
    $keys.Add($key)
  }
  $keys.Sort([StringComparer]::Ordinal)
  $ordered = New-Object System.Collections.ArrayList
  foreach ($k in $keys) { [void]$ordered.Add($byKey[$k]) }
  return , $ordered.ToArray()
}

function Get-Chain($T) {
  $childLeaf = $T.ChildName
  if ($T.Child) { $childLeaf = Split-Path -Leaf $T.Child }
  if ($T.Kind -eq 'chain') { return ($T.Parent + ' > ' + $childLeaf) }
  if ($T.Kind -eq 'script') { return ('cscript.exe > ' + $childLeaf) }
  if ($T.Kind -eq 'run' -and $T.Subject -ne 'self') { return ((Split-Path -Leaf $T.File) + ', its ' + $T.Subject) }
  if ($T.Kind -eq 'run') { return (Split-Path -Leaf $T.File) }
  return $T.Name
}

# P5.6: runs nothing; names each rule's trigger and checks that every rule of the build has one.
# The one mode that runs outside a marked lab host.
function Show-List {
  $dir = Get-RulesDir
  if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
    Exit-Refused 'no rules folder: give -RulesDir, or copy the build''s rules/windows/ beside the simulator as rules'
  }
  $ruleIds = Get-RuleIds $dir
  Write-Host ('the build''s rules: ' + $dir + ', ' + $ruleIds.Count + ' rules')
  foreach ($t in (Get-OrderedTriggers $Triggers)) {
    $what = 'trigger'
    if (-not (Test-Primary $t)) { $what = 'branch' }
    $folder = 'Work'
    if ($t.Folder) { $folder = $t.Folder }
    if ($t.ChildFolder) { $folder = $folder + ', child in ' + $t.ChildFolder }
    $chain = Get-Chain $t
    if (Test-HasLine $t) { $chain += ' with its line' }
    Write-Host ('{0,-34} {1,-7} {2,-40} {3,-6} {4} ({5})' -f $t.Rule, $what, $t.Id, $t.Kind,
      $chain, $folder)
  }
  foreach ($n in @($NotSimulated | Sort-Object { $_.Rule })) {
    Write-Host ('{0,-34} {1} {2}' -f $n.Rule, 'not simulated:', $n.Reason)
  }
  $why = Get-TableMismatch $ruleIds
  foreach ($w in $why) { [Console]::Error.WriteLine('simulate.ps1: ' + $w) }
  if ($why.Count -gt 0) { exit 2 }
  $notCount = @($NotSimulated).Count
  Write-Host ('every rule of the build has its trigger or its reason: ' + $ruleIds.Count + ' rules, ' +
    ($ruleIds.Count - $notCount) + ' triggered, ' + $notCount + ' not simulated')
  Write-Host ('the lines: ' + (Get-Lines).Count + ', each of a form that does nothing')
  exit 0
}

# ---- The guard (P1.5, P1.6).

function Read-LabJson([string]$Path, [string]$What) {
  if (-not [IO.File]::Exists($Path)) { return $null }
  try { return ([IO.File]::ReadAllText($Path) | ConvertFrom-Json) }
  catch { Exit-Refused ($What + ' ' + $Path + ' is not readable JSON: ' + $_.Exception.Message) }
}

# The roles a mark names under `role`: one name, or a list of them.
function Get-LabRoles($Obj) {
  $roles = @()
  $p = $Obj.PSObject.Properties['role']
  if ($null -ne $p -and $null -ne $p.Value) { $roles += @($p.Value | ForEach-Object { [string]$_ }) }
  return , $roles
}

# A dotted IPv4 address in 10/8, 172.16/12 or 192.168/16.
function Test-PrivateIPv4([string]$Text) {
  $m = [regex]::Match([string]$Text, '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$')
  if (-not $m.Success) { return $false }
  $o = New-Object 'int[]' 4
  for ($i = 0; $i -lt 4; $i++) {
    $o[$i] = [int]$m.Groups[$i + 1].Value
    if ($o[$i] -gt 255) { return $false }
  }
  return ($o[0] -eq 10 -or ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
    ($o[0] -eq 192 -and $o[1] -eq 168))
}

function Get-LabValue($Obj, [string]$Name) {
  $p = $Obj.PSObject.Properties[$Name]
  if ($null -eq $p -or $null -eq $p.Value) { return '' }
  return [string]$p.Value
}

# Why an account other than SYSTEM, Administrators, TrustedInstaller or this run's own could
# change Path, or $null: Path is a link, another account owns it, or an allow entry that applies
# to Path gives another account a right to write, delete, change its DACL or take it
# (../endpoint/common.ps1 reads the mark the same way).
function Get-WriterProblem([string]$Path) {
  # FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES,
  # DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
  $writeMask = [int64]0x500D0156
  $sidType = [System.Security.Principal.SecurityIdentifier]
  $trusted = @($script:TrustedSids) + @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
  try {
    $item = Get-Item -Force -LiteralPath $Path -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return 'is a link' }
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor
    [System.Security.AccessControl.AccessControlSections]::Access
    $acl = $item.GetAccessControl($sections)
    $owner = $acl.GetOwner($sidType).Value
    if ($trusted -notcontains $owner) { return ('is owned by ' + $owner) }
    foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
      if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
      if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
      $sid = $rule.IdentityReference.Value
      if ($trusted -contains $sid) { continue }
      if (([int64]([int]$rule.FileSystemRights) -band $writeMask) -ne 0) { return ('gives ' + $sid + ' a right to change it') }
    }
  } catch {
    return ('cannot be read: ' + $_.Exception.Message)
  }
  return $null
}

# P1.6: the mark names the role PE or V-11 and this computer, and no account but SYSTEM's and
# Administrators' can change it or its folder; then P1.5: the parameter file is this machine's,
# naming the same role, with every value this script reads. The role is the first role the mark
# names that is one of $Roles, as ../endpoint/common.ps1's Get-LabMarkRole takes it.
function Assert-LabHost {
  if (-not [IO.File]::Exists($LabMark)) { Exit-Refused ('no lab mark ' + $LabMark + ': this is not a marked lab host') }
  foreach ($guarded in @($LabRoot, $LabMark)) {
    $why = Get-WriterProblem $guarded
    if ($why) { Exit-Refused ('the lab mark is not SYSTEM''s and Administrators'' alone: ' + $guarded + ' ' + $why) }
  }
  $mark = Read-LabJson $LabMark 'the lab mark'
  $markRoles = Get-LabRoles $mark
  foreach ($r in $markRoles) { if ($Roles -ccontains $r) { $script:Role = $r; break } }
  if ($null -eq $script:Role) {
    Exit-Refused ('the lab mark names the role ' + ($markRoles -join ' and ') + ', not ' +
      ($Roles -join ' or ') + ': E14''s endpoint part runs on PE or V-11 alone')
  }
  $markName = Get-LabValue $mark 'computerName'
  if ($markName -ine $env:COMPUTERNAME) {
    Exit-Refused ('the lab mark names the computer ' + $markName + ', not this one, ' + $env:COMPUTERNAME)
  }
  if (-not $ParameterFile) { Exit-Refused ('no -ParameterFile: give ' + $script:Role + '''s parameter file') }
  $script:ParamPath = [IO.Path]::GetFullPath($ParameterFile)
  $params = Read-LabJson $script:ParamPath 'the parameter file'
  if ($null -eq $params) { Exit-Refused ('no parameter file ' + $script:ParamPath) }
  $pRole = Get-LabValue $params 'role'
  $pName = Get-LabValue $params 'computerName'
  if ($pRole -cne $script:Role -or $pName -ine $env:COMPUTERNAME) {
    Exit-Refused ('the parameter file ' + $script:ParamPath + ' is another machine''s: it names ' +
      $pName + ' (' + $pRole + '), and this machine is ' + $env:COMPUTERNAME + ' (' + $script:Role + ')')
  }
  # P5.5: the hour's user, the lab's standard local user on PE (*The lab of 2026-12-20*), the
  # domain's on V-11.
  $script:HourUser = 'the lab''s standard domain user'
  if ($script:Role -ceq 'PE') { $script:HourUser = 'the lab''s standard local user' }
  $script:EvidenceRoot = (Get-LabValue $params 'evidenceRoot').TrimEnd('\')
  $script:CommitSha = Get-LabValue $params 'commit'
  $script:ReleaseVersion = Get-LabValue $params 'version'
  $script:ServerParams = Get-LabValue $params 'serverParameterFile'
  $script:AdminPortPeer = Get-LabValue $params 'e14AdminPortPeer'
  $lacks = @()
  # The kit's rule for an evidence root (../README.md, *The evidence*; P1.6): a local path of
  # letters, digits, '.', '_' and '-', with no '.' or '..' folder, one of whose folders begins with
  # cg-lab, cglab or cg-evidence, as ../endpoint/common.ps1 and ../policy/LabPolicy.Common.ps1
  # check it.
  if ($script:EvidenceRoot -notmatch '^[A-Za-z]:(\\[A-Za-z0-9._-]+)+$' -or
    ('\' + $script:EvidenceRoot + '\') -match '\\\.\.?\\' -or
    ('\' + $script:EvidenceRoot + '\') -notmatch '\\(cg-lab|cglab|cg-evidence)[A-Za-z0-9._-]*\\') {
    $lacks += 'evidenceRoot (a local folder with a cg-lab, cglab or cg-evidence folder, without spaces, such as C:\cg-evidence)'
  }
  if ($script:CommitSha -cnotmatch '^[0-9a-f]{40}$') { $lacks += 'commit (the build''s full SHA)' }
  if ($script:ReleaseVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    $lacks += 'version (the setup''s dry-run version, such as 0.9.1)'
  }
  if ($script:ServerParams -cnotmatch '^/[A-Za-z0-9._/-]+$' -or $script:ServerParams -match '/\.\.?(/|$)') {
    $lacks += ('serverParameterFile (S''s parameter file, an absolute path on S: cg-lab''s in the ' +
      'lab of 2026-12-20, H3''s on H3)')
  }
  # remote_admin_port_from_unexpected_process connects to this address's port 445: PE's own on
  # the hotspot for PE, where PE's own Server service answers, DC's on the lab's network for V-11;
  # a private IPv4 address (10/8, 172.16/12 or 192.168/16), as the rule's private_destination
  # needs. One of this machine's own addresses is accepted: nothing here requires a remote peer.
  if (-not (Test-PrivateIPv4 $script:AdminPortPeer)) {
    $lacks += ('e14AdminPortPeer (a private IPv4 address whose SMB port 445 accepts a connection: ' +
      'PE''s own on the hotspot for PE, DC''s on the lab''s network for V-11)')
  }
  if ($lacks.Count -gt 0) {
    Exit-Refused ('the parameter file ' + $script:ParamPath + ' lacks ' + ($lacks -join '; '))
  }
}

# ---- Helpers.

function Get-Now { return [DateTimeOffset]::UtcNow }

function Format-Utc([DateTimeOffset]$T) {
  return $T.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
    [Globalization.CultureInfo]::InvariantCulture)
}

$script:EvidenceDir = $null
$script:AdminPortPeer = ''
$script:Created = New-Object System.Collections.ArrayList
$script:MadeBases = @{}
$script:TraceId = $null
$script:TraceError = $null
$script:DryBases = @{}
$script:ParamsSha = $null
$script:SimulatorFiles = $null
$script:RunStart = [DateTime]::UtcNow

function Write-Log([string]$Message) {
  $line = (Format-Utc (Get-Now)) + ' ' + $Message
  Write-Host $line
  if ($script:EvidenceDir -and -not $DryRun) {
    Add-Content -LiteralPath (Join-Path $script:EvidenceDir 'simulate.log') -Value $line -Encoding UTF8
  }
}

function Write-Dry([string]$Message) { Write-Host ('DRY: ' + $Message) }

function Write-Utf8([string]$Path, [string]$Text) {
  [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Sha256([string]$Path) {
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# A path the run is about to make, listed first, so that Cleanup finds it after an interruption.
function Add-Manifest([string]$Path) {
  [void]$script:Created.Add($Path)
  Add-Content -LiteralPath (Join-Path $script:EvidenceDir 'manifest.txt') -Value $Path -Encoding UTF8
}

function Test-Elevated {
  $principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-InteractiveUser {
  try { return [string](Get-CimInstance Win32_ComputerSystem).UserName } catch { return $null }
}

function Expand-Tokens([string]$Text) {
  if ($null -eq $Text) { return '' }
  return $Text.Replace('{System32}', $Sys32).Replace('{AdminPortPeer}', $script:AdminPortPeer)
}

# The run's folder of each kind: cg-lab-sim-<run> under the lab's folder, the user's Temp, the
# public profile, ProgramData or the user's Startup folder; 7zOcg-lab-sim-<run> in the user's
# Temp for Archive, as 7-Zip names the folder it opens a file of an archive in.
function Get-Base([string]$Kind) {
  switch ($Kind) {
    'Work' { return (Join-Path $LabRoot $script:SimName) }
    'Temp' {
      $temp = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Temp'
      return (Join-Path $temp $script:SimName)
    }
    'Archive' {
      $temp = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Temp'
      return (Join-Path $temp ('7zO' + $script:SimName))
    }
    'Public' { return (Join-Path $env:PUBLIC $script:SimName) }
    'ProgramData' { return (Join-Path $env:ProgramData $script:SimName) }
    'Startup' { return (Join-Path ([Environment]::GetFolderPath('Startup')) $script:SimName) }
  }
  throw ('unknown folder kind ' + $Kind)
}

# The run's base folder that holds Path, or $null when Path lies in none of them.
function Get-RunBase([string]$Path) {
  foreach ($k in @('Work', 'Temp', 'Archive', 'Public', 'ProgramData', 'Startup')) {
    $b = Get-Base $k
    if ($Path -ieq $b -or $Path.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase)) { return $b }
  }
  return $null
}

# Why a folder is not this run's to trust, or $null: it is not a folder, or another account could
# change it (Get-WriterProblem).
function Get-OwnFolderProblem([string]$Path) {
  if (-not [IO.Directory]::Exists($Path)) { return 'is not a folder' }
  return (Get-WriterProblem $Path)
}

# A folder of the run's own: made with a protected DACL that admits Administrators and SYSTEM
# alone (by SID), inherited by what it holds, then checked, so that a folder or a link another
# account placed at that name first is refused, never used: no standard user can place or
# replace a file there that this elevated script then runs.
function New-OwnFolder([string]$Path) {
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw ('absent: ' + $parent) }
  $sec = New-Object System.Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  foreach ($sid in @($AdminsSid, $SystemSid)) {
    $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id,
      [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
      [System.Security.AccessControl.PropagationFlags]::None,
      [System.Security.AccessControl.AccessControlType]::Allow)
    $sec.AddAccessRule($rule)
  }
  [void][System.IO.Directory]::CreateDirectory($Path, $sec)
  $problem = Get-OwnFolderProblem $Path
  if ($problem) { throw ($Path + ' ' + $problem + ': it is not the folder this run made') }
}

# One of the run's base folders: absent before the run, listed in the manifest, then made.
function New-ProtectedFolder([string]$Path) {
  if (Test-Path -LiteralPath $Path) { throw ('exists already: ' + $Path) }
  Add-Manifest $Path
  New-OwnFolder $Path
  $script:MadeBases[$Path] = $true
}

# A copy of a System32 binary, checked by its SHA-256 against the source before it runs.
function Copy-LabBinary([string]$Source, [string]$Target) {
  if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw ('absent on this machine: ' + $Source) }
  if (Test-Path -LiteralPath $Target) { throw ('exists already: ' + $Target) }
  Add-Manifest $Target
  Copy-Item -LiteralPath $Source -Destination $Target
  $hs = Get-Sha256 $Source
  $ht = Get-Sha256 $Target
  if ($hs -ne $ht) { throw ('the copy ' + $Target + ' differs from ' + $Source) }
  return [ordered]@{ source = $Source; target = $Target; sha256 = $ht }
}

# Removes a file or a folder and what it holds, never following a link: a junction or a symbolic
# link is removed as a link, and what it points to is left as it is.
function Remove-Tree([string]$Path) {
  $attr = [IO.File]::GetAttributes($Path)
  $isDir = ($attr -band [IO.FileAttributes]::Directory) -ne 0
  if (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    if ($isDir) { [IO.Directory]::Delete($Path, $false) } else { [IO.File]::Delete($Path) }
    return
  }
  if ($isDir) {
    foreach ($child in @([IO.Directory]::GetFileSystemEntries($Path))) { Remove-Tree $child }
    [IO.Directory]::Delete($Path, $false)
  } else {
    if (($attr -band [IO.FileAttributes]::ReadOnly) -ne 0) {
      [IO.File]::SetAttributes($Path, [IO.FileAttributes]::Normal)
    }
    [IO.File]::Delete($Path)
  }
}

# Removes the paths, the last made first, and says which are still there. A path outside the
# run's folders, or in a run folder that is not the run's own (Get-OwnFolderProblem), is kept.
function Remove-LabPaths($Paths) {
  $removed = New-Object System.Collections.ArrayList
  $remaining = New-Object System.Collections.ArrayList
  $list = @($Paths)
  [array]::Reverse($list)
  $baseProblem = @{}
  foreach ($p in $list) {
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $base = Get-RunBase $p
    if ($null -eq $base) {
      Write-Log ('kept ' + $p + ': it lies outside the run''s folders')
      [void]$remaining.Add($p)
      continue
    }
    if (-not $baseProblem.ContainsKey($base)) {
      $why = $null
      try { $why = Get-OwnFolderProblem $base } catch { $why = 'cannot be read: ' + $_.Exception.Message }
      $baseProblem[$base] = $why
    }
    if ($baseProblem[$base]) {
      Write-Log ('kept ' + $p + ': ' + $base + ' ' + $baseProblem[$base])
      [void]$remaining.Add($p)
      continue
    }
    try {
      Remove-Tree $p
      [void]$removed.Add($p)
    } catch {
      Write-Log ('could not remove ' + $p + ': ' + $_.Exception.Message)
    }
    if (Test-Path -LiteralPath $p) { [void]$remaining.Add($p) }
  }
  return [ordered]@{ removed = $removed; remaining = $remaining }
}

# Stops a run's process and the processes it started, on its timeout; never this script.
function Stop-ProcessTree([int]$RootId, [DateTime]$Since) {
  $procs = @(Get-CimInstance Win32_Process)
  $ids = @{}
  $ids[$RootId] = $true
  $grew = $true
  while ($grew) {
    $grew = $false
    foreach ($p in $procs) {
      $id = [int]$p.ProcessId
      if ($ids.ContainsKey($id)) { continue }
      if ($p.CreationDate -and $p.CreationDate.ToUniversalTime() -lt $Since.AddSeconds(-1)) { continue }
      if ($ids.ContainsKey([int]$p.ParentProcessId)) { $ids[$id] = $true; $grew = $true }
    }
  }
  foreach ($id in @($ids.Keys)) {
    if ($id -eq $PID) { continue }
    try { Stop-Process -Id $id -Force -ErrorAction Stop } catch { }
  }
}

# A console program, hidden, its output read and discarded; on its timeout, its tree is stopped.
function Start-Hidden([string]$File, [string]$Arguments, [int]$TimeoutSeconds) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $File
  $psi.Arguments = $Arguments
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.WorkingDirectory = $script:WorkDir
  $since = [DateTime]::UtcNow
  $proc = [System.Diagnostics.Process]::Start($psi)
  [void]$proc.StandardOutput.ReadToEndAsync()
  [void]$proc.StandardError.ReadToEndAsync()
  $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
  if (-not $exited) {
    Stop-ProcessTree $proc.Id $since
    [void]$proc.WaitForExit(5000)
  }
  $code = $null
  if ($proc.HasExited) { $code = $proc.ExitCode }
  return [ordered]@{ pid = $proc.Id; exit_code = $code; timed_out = (-not $exited) }
}

# The process ids of a run, from Win32_ProcessStartTrace: RootId's descendants started since
# FromMs. ProcessName there is the kernel's short name.
function Start-ProcessTrace {
  if ($DryRun) { Write-Dry 'subscribe to Win32_ProcessStartTrace, to record each trigger''s process ids'; return }
  $script:TraceId = 'cg-lab-' + $script:RunIdValue
  try {
    [void](Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier $script:TraceId)
  } catch {
    $script:TraceError = $_.Exception.Message
    $script:TraceId = $null
    Write-Log ('the process trace is unavailable, the ids come from cges_events alone: ' + $script:TraceError)
  }
}

function Stop-ProcessTrace {
  if (-not $script:TraceId) { return }
  try { Unregister-Event -SourceIdentifier $script:TraceId } catch { }
  try { Get-Event -SourceIdentifier $script:TraceId -ErrorAction SilentlyContinue | Remove-Event } catch { }
  $script:TraceId = $null
}

function Get-TracedTree([int]$RootId, [long]$FromMs) {
  $tree = New-Object System.Collections.ArrayList
  if (-not $script:TraceId) { return , $tree }
  Start-Sleep -Milliseconds 1500
  $rows = New-Object System.Collections.ArrayList
  foreach ($ev in @(Get-Event -SourceIdentifier $script:TraceId -ErrorAction SilentlyContinue)) {
    $ne = $ev.SourceEventArgs.NewEvent
    $created = [DateTime]::FromFileTimeUtc([long]$ne.TIME_CREATED)
    [void]$rows.Add([pscustomobject]@{
        ProcessId = [int]$ne.ProcessID; ParentId = [int]$ne.ParentProcessID
        Name = [string]$ne.ProcessName; Ms = ([DateTimeOffset]$created).ToUnixTimeMilliseconds()
      })
    Remove-Event -EventIdentifier $ev.EventIdentifier
  }
  $ids = @{}
  $ids[$RootId] = $true
  $grew = $true
  while ($grew) {
    $grew = $false
    foreach ($r in $rows) {
      if ($r.Ms -lt ($FromMs - 1000) -or $ids.ContainsKey($r.ProcessId)) { continue }
      if ($ids.ContainsKey($r.ParentId)) {
        $ids[$r.ProcessId] = $true
        $grew = $true
        [void]$tree.Add([ordered]@{
            pid = $r.ProcessId; parent_pid = $r.ParentId; name = $r.Name
            time_utc = (Format-Utc ([DateTimeOffset]::FromUnixTimeMilliseconds($r.Ms)))
          })
      }
    }
  }
  return , $tree
}

# The endpoint's facts for the evidence (*The evidence*), from CIM, the registry and .NET; the raw
# outputs of whoami and w32tm are kept beside them, not parsed.
function Save-MachineEvidence {
  $os = Get-CimInstance Win32_OperatingSystem
  $cs = Get-CimInstance Win32_ComputerSystem
  $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $machine = [ordered]@{
    computer_name = $env:COMPUTERNAME; caption = $os.Caption; version = $os.Version
    build = $os.BuildNumber; ubr = $cv.UBR; edition_id = $cv.EditionID
    display_version = $cv.DisplayVersion; architecture = $os.OSArchitecture
    domain = $cs.Domain; part_of_domain = $cs.PartOfDomain
    logical_processors = $cs.NumberOfLogicalProcessors; memory_bytes = $cs.TotalPhysicalMemory
    interactive_user = $cs.UserName
    user = [Security.Principal.WindowsIdentity]::GetCurrent().Name; elevated = (Test-Elevated)
    defender = $null
  }
  try {
    $mp = Get-MpComputerStatus
    $machine.defender = [ordered]@{
      am_product_version = $mp.AMProductVersion; real_time_protection = $mp.RealTimeProtectionEnabled
      tamper_protected = $mp.IsTamperProtected
    }
  } catch {
    $machine.defender = [ordered]@{ error = $_.Exception.Message }
  }
  $agent = [ordered]@{ service = $ServiceName; installed = $false }
  $svc = Get-CimInstance Win32_Service -Filter ("Name='" + $ServiceName + "'")
  if ($null -ne $svc) {
    $exe = $null
    $line = [string]$svc.PathName
    $close = $line.IndexOf('"', 1)
    if ($line.StartsWith('"') -and $close -gt 1) { $exe = $line.Substring(1, $close - 1) }
    $hash = $null
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) { $hash = Get-Sha256 $exe }
    $agent = [ordered]@{
      service = $ServiceName; installed = $true; state = $svc.State; start_mode = $svc.StartMode
      account = $svc.StartName; executable = $exe; executable_sha256 = $hash
    }
  }
  $facts = [ordered]@{ machine = $machine; agent = $agent }
  Write-Utf8 (Join-Path $script:EvidenceDir 'machine.json') ($facts | ConvertTo-Json -Depth 6)
  & (Join-Path $Sys32 'whoami.exe') /groups /fo csv |
    Out-File -LiteralPath (Join-Path $script:EvidenceDir 'whoami-groups.csv') -Encoding utf8
  & (Join-Path $Sys32 'w32tm.exe') /query /source |
    Out-File -LiteralPath (Join-Path $script:EvidenceDir 'w32tm-source.txt') -Encoding utf8
  return $facts
}

# The SHA-256 of each file of the simulator's folder (P5.7), as this run read them.
function Get-SimulatorFiles {
  $root = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
  $files = New-Object System.Collections.ArrayList
  foreach ($f in @(Get-ChildItem -LiteralPath $root -File -Recurse -Force | Sort-Object FullName)) {
    [void]$files.Add([ordered]@{
        path = $f.FullName.Substring($root.Length + 1); bytes = $f.Length; sha256 = (Get-Sha256 $f.FullName)
      })
  }
  return [ordered]@{ dir = $root; files = $files; removed = $null }
}

# The agent's id from its log, the last given: `enrollment response received`'s agent_id or
# `agent identity ready`'s agent.id (docs/operations/install.md:730-735). Select-String opens each
# file and closes it: a reader that holds agent.jsonl open stops its rotation (install.md:740).
# The verifier on S takes the id the dashboard lists for this endpoint (P5.3); this one fills the printed
# line, to be checked against it.
function Get-AgentIdFromLog {
  $dir = Join-Path $env:ProgramData 'CyberGuard\agent\logs'
  if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return $null }
  $id = $null
  $files = @(Get-ChildItem -LiteralPath $dir -File |
      Where-Object { $_.Name -match '^agent(\.[1-5])?\.jsonl$' } | Sort-Object LastWriteTimeUtc)
  foreach ($f in $files) {
    $patterns = @('enrollment response received', 'agent identity ready')
    $hits = @(Select-String -LiteralPath $f.FullName -SimpleMatch -Pattern $patterns)
    foreach ($h in $hits) {
      try { $o = $h.Line | ConvertFrom-Json } catch { continue }
      $v = $o.fields.'agent.id'
      if ($o.fields.message -eq 'enrollment response received') { $v = $o.fields.agent_id }
      if ($v -is [string]) { $id = $v }
    }
  }
  return $id
}

# The hour whose record has a start and no end, under the evidence root, or $null.
function Get-OpenHour {
  $root = Join-Path $script:EvidenceRoot 'e14'
  if (-not (Test-Path -LiteralPath $root -PathType Container)) { return $null }
  foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory)) {
    $f = Join-Path $d.FullName 'hour.json'
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
    try { $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json } catch { continue }
    if ($null -eq $j.window.end_ms) { return $d.Name }
  }
  return $null
}

function Save-Record($Record, [string]$Name) {
  if ($DryRun) { return }
  Write-Utf8 (Join-Path $script:EvidenceDir $Name) ($Record | ConvertTo-Json -Depth 8)
}

# The line to run on S (export-detections.sh, P5.3): the run's window widened by 300 s each side,
# to be read 120 s or more after the run's end (E14 step 3).
function Get-ExportCommand($Record) {
  $agentText = '<the agent''s id, as the dashboard lists it for ' + $env:COMPUTERNAME + '>'
  if ($Record.agent_id) { $agentText = $Record.agent_id }
  $from = [long]$Record.window.start_ms - $ExportMarginMs
  $to = [long]$Record.window.end_ms + $ExportMarginMs
  $notBefore = [long]$Record.window.end_ms + $SettleMs
  return ('sudo bash export-detections.sh --params ' + $script:ServerParams + ' --agent-id ' + $agentText +
    ' --run-id ' + $Record.run_id + ' --from ' + $from + ' --to ' + $to + ' --not-before ' + $notBefore)
}

function New-Record([string]$Kind) {
  $agentIdValue = $null
  $source = $null
  if ($AgentId) { $agentIdValue = $AgentId.ToLowerInvariant(); $source = 'parameter' }
  else {
    $agentIdValue = Get-AgentIdFromLog
    if ($agentIdValue) { $source = 'agent log' }
  }
  if ($agentIdValue) { Write-Log ('agent ' + $agentIdValue + ', from the ' + $source) }
  else { Write-Log 'the agent''s id is not in its log: give -AgentId, or read it on the dashboard''s agents page' }
  return [ordered]@{
    schema = $RecordSchema; mode = $Kind; run_id = $script:RunIdValue; role = $script:Role
    computer_name = $env:COMPUTERNAME; agent_id = $agentIdValue; agent_id_source = $source
    commit_sha = $script:CommitSha; release_version = $script:ReleaseVersion
    params_file = $script:ParamPath; params_sha256 = $script:ParamsSha
    simulator = $script:SimulatorFiles
    window = [ordered]@{ start_utc = $null; start_ms = $null; end_utc = $null; end_ms = $null }
    trace_error = $null; cleanup = $null; export_command = $null
  }
}

# ---- What every run shares.

function Assert-Preconditions([bool]$NeedAgent) {
  $why = @()
  if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $why += 'this is the 32-bit Windows PowerShell, which would copy SysWOW64''s binaries: run the 64-bit one'
  }
  if (-not (Test-Elevated)) { $why += 'not elevated: run it from an elevated Windows PowerShell' }
  if ($NeedAgent) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc -or $svc.Status -ne 'Running') { $why += ('the service ' + $ServiceName + ' is not running') }
  }
  foreach ($w in $why) {
    if ($DryRun) { Write-Dry ('the real run would refuse: ' + $w) } else { Exit-Refused $w }
  }
}

# P5.7: the simulator runs from its own folder on the endpoint, which its run removes after it, and which
# no account but Administrators and SYSTEM can change: a standard user who could would choose
# what this elevated script runs.
function Assert-SimulatorHome {
  $here = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
  $why = $null
  if ($here -ine $SimulatorHome) {
    $why = 'the simulator runs from ' + $SimulatorHome + ', the folder its run removes (P5.7), not from ' + $here
  } else {
    $problem = Get-OwnFolderProblem $SimulatorHome
    if ($problem) { $why = $SimulatorHome + ' ' + $problem + ': a standard user could change what this elevated run executes' }
  }
  if ($why) {
    if ($DryRun) { Write-Dry ('the real run would refuse: ' + $why) } else { Exit-Refused $why }
  }
}

# The run's evidence folder, <evidenceRoot>\e14\<run>, made for Administrators and SYSTEM alone,
# with the parameter file kept in it (P1.5) and an empty manifest. An existing evidence root is
# used only when no account but SYSTEM, Administrators and TrustedInstaller can change it, as
# ../endpoint/common.ps1 uses one (P1.6).
function Open-Evidence {
  $e14 = Join-Path $script:EvidenceRoot 'e14'
  $dir = Join-Path $e14 $script:RunIdValue
  $script:RunStart = [DateTime]::UtcNow
  if ($DryRun) {
    Write-Dry ('evidence would go to ' + $dir + ', made for Administrators and SYSTEM alone, in a root no other account can change')
    return
  }
  if (Test-Path -LiteralPath $script:EvidenceRoot) {
    $problem = Get-OwnFolderProblem $script:EvidenceRoot
    if ($problem) { Exit-Refused ('the evidence root ' + $script:EvidenceRoot + ' ' + $problem + ': it must be SYSTEM''s and Administrators'' alone') }
  } else {
    New-OwnFolder $script:EvidenceRoot
  }
  if (Test-Path -LiteralPath $e14) {
    $problem = Get-OwnFolderProblem $e14
    if ($problem) { Exit-Refused ($e14 + ' ' + $problem + ': the evidence and its manifests must be Administrators'' and SYSTEM''s alone') }
  } else {
    New-OwnFolder $e14
  }
  if (Test-Path -LiteralPath $dir) { Exit-Refused ($dir + ' exists already') }
  New-OwnFolder $dir
  $script:EvidenceDir = $dir
  Write-Utf8 (Join-Path $dir 'manifest.txt') ''
  $kept = Join-Path $dir 'parameters.json'
  Copy-Item -LiteralPath $script:ParamPath -Destination $kept
  $script:ParamsSha = Get-Sha256 $kept
}

# Removes every path the run made, records the cleanup and the export's command line; true when
# a path is left behind.
function Close-Run($Record, [string]$Name) {
  if ($DryRun) {
    Write-Dry 'remove every folder and copy the run made, each listed in manifest.txt first'
    Write-Dry 'then, on S, 120 s or more after the run''s end, export-detections.sh over its window'
    return $false
  }
  if (-not $Record.window.end_ms) {
    $end = Get-Now
    $Record.window.end_utc = Format-Utc $end
    $Record.window.end_ms = $end.ToUnixTimeMilliseconds()
  }
  $Record.cleanup = Remove-LabPaths $script:Created
  $lines = @('cleanup at ' + (Format-Utc (Get-Now)))
  $lines += @($Record.cleanup.removed | ForEach-Object { 'removed: ' + $_ })
  $lines += @($Record.cleanup.remaining | ForEach-Object { 'LEFT BEHIND: ' + $_ })
  Add-Content -LiteralPath (Join-Path $script:EvidenceDir 'cleanup.txt') -Value $lines -Encoding UTF8
  $command = Get-ExportCommand $Record
  $Record.export_command = $command
  Save-Record $Record $Name
  Write-Utf8 (Join-Path $script:EvidenceDir 'export-command.txt') ($command + "`n")
  $c = $Record.cleanup
  Write-Log ('removed ' + $c.removed.Count + ' paths, ' + $c.remaining.Count + ' left behind')
  Write-Log ('record: ' + (Join-Path $script:EvidenceDir $Name))
  Write-Log 'wait 2 minutes or more, so that ingest has delivered and detected, then run on S:'
  Write-Log ('  ' + $command)
  return ($Record.cleanup.remaining.Count -gt 0)
}

# P5.7: removes the simulator's folder after the run, unless -KeepSimulator or a path of the run
# is left behind (-Mode Cleanup then runs from it); true when the folder could not be removed.
function Remove-Simulator($Record, [string]$Name, [bool]$LeftBehind) {
  if ($DryRun) {
    Write-Dry ('remove the simulator''s folder ' + $SimulatorHome + ' (unless -KeepSimulator, or a path is left behind)')
    return $false
  }
  $why = $null
  if ($KeepSimulator) { $why = '-KeepSimulator' }
  elseif ($LeftBehind) { $why = 'a path of the run is left behind: run -Mode Cleanup from it' }
  if ($why) {
    Write-Log ('the simulator stays in ' + $SimulatorHome + ': ' + $why)
    if ($null -ne $Record) { $Record.simulator.removed = $false; Save-Record $Record $Name }
    return $false
  }
  Set-Location -LiteralPath $env:SystemRoot
  [Environment]::CurrentDirectory = $env:SystemRoot
  $err = $null
  try { Remove-Tree $SimulatorHome } catch { $err = $_.Exception.Message }
  $gone = -not (Test-Path -LiteralPath $SimulatorHome)
  $line = 'simulator ' + $SimulatorHome + ': removed'
  if (-not $gone) { $line = 'LEFT BEHIND: the simulator ' + $SimulatorHome + ': ' + $err }
  Add-Content -LiteralPath (Join-Path $script:EvidenceDir 'cleanup.txt') -Value $line -Encoding UTF8
  Write-Log $line
  if ($null -ne $Record) { $Record.simulator.removed = $gone; Save-Record $Record $Name }
  return (-not $gone)
}

# ---- Triggers.

function Select-Triggers {
  if ([string]::IsNullOrWhiteSpace($Select)) {
    $picked = @($Triggers | Where-Object { (Test-Primary $_) -or $Branches })
  } else {
    $toks = @($Select.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($tok in $toks) {
      if (@($Triggers | Where-Object { $_.Id -ieq $tok -or $_.Rule -ieq $tok }).Count -eq 0) {
        Exit-Usage ('-Select: no trigger or rule named ' + $tok)
      }
    }
    $picked = @($Triggers | Where-Object {
        $e = $_
        @($toks | Where-Object { $e.Id -ieq $_ -or ($e.Rule -ieq $_ -and ((Test-Primary $e) -or $Branches)) }).Count -gt 0
      })
  }
  return , (Get-OrderedTriggers $picked)
}

function Get-TriggerPlan($T) {
  $folder = 'Work'
  if ($T.Folder) { $folder = $T.Folder }
  $base = Get-Base $folder
  $root = Join-Path $base $T.Id
  $dir = $root
  if ($T.SubPath) { $dir = Join-Path $root $T.SubPath }
  $dirs = New-Object System.Collections.ArrayList
  [void]$dirs.Add(@{ Base = $base; Root = $root; Full = $dir })
  $copies = New-Object System.Collections.ArrayList
  $plan = @{ dirs = $dirs; copies = $copies; script = $null; file = $null; arguments = ''; expect = $null }
  switch ($T.Kind) {
    'direct' {
      $src = 'hostname.exe'
      if ($T.Copy) { $src = $T.Copy }
      $image = Join-Path $dir $T.Name
      [void]$copies.Add(@{ Source = (Join-Path $Sys32 $src); Target = $image })
      $plan.file = $image
      if ($T.Arguments) { $plan.arguments = $T.Arguments }
      $plan.expect = [ordered]@{ subject = 'self'; image_suffix = '\' + $T.Name; parent_image_suffix = $null }
    }
    'chain' {
      $parent = Join-Path $dir $T.Parent
      [void]$copies.Add(@{ Source = (Join-Path $Sys32 'cmd.exe'); Target = $parent })
      if ($T.Child) {
        $child = Expand-Tokens $T.Child
        if (-not (Test-Path -LiteralPath $child -PathType Leaf)) { throw ('absent on this machine: ' + $child) }
      } else {
        # The child's copy: in the parent's folder, or in a folder of its own in ChildFolder, and
        # in ChildSubPath below it, a folder of the trigger's, made after the trigger's root.
        $cdir = $dir
        if ($T.ChildFolder) {
          $cbase = Get-Base $T.ChildFolder
          $croot = Join-Path $cbase $T.Id
          [void]$dirs.Add(@{ Base = $cbase; Root = $croot; Full = $croot })
          $cdir = $croot
        }
        if ($T.ChildSubPath) {
          $cdir = Join-Path $cdir $T.ChildSubPath
          [void]$dirs.Add(@{ Base = $null; Root = $null; Full = $cdir; Nested = $true })
        }
        $csrc = 'hostname.exe'
        if ($T.ChildCopy) { $csrc = $T.ChildCopy }
        $child = Join-Path $cdir $T.ChildName
        [void]$copies.Add(@{ Source = (Join-Path $Sys32 $csrc); Target = $child })
      }
      $tail = ''
      if ($T.ChildArgs) { $tail = ' ' + $T.ChildArgs }
      $plan.file = $parent
      $plan.arguments = '/d /c ""' + $child + '"' + $tail + '"'
      $plan.expect = [ordered]@{
        subject = 'child'; image_suffix = '\' + (Split-Path -Leaf $child)
        parent_image_suffix = '\' + $T.Parent
      }
    }
    'script' {
      $child = Expand-Tokens $T.Child
      if (-not (Test-Path -LiteralPath $child -PathType Leaf)) { throw ('absent on this machine: ' + $child) }
      $line = '"' + $child + '"'
      if ($T.ChildArgs) { $line += ' ' + $T.ChildArgs }
      $js = Join-Path $dir 'cg-lab-sim.js'
      $text = 'var shell = new ActiveXObject("WScript.Shell");' + "`r`n" +
      "WScript.Quit(shell.Run('" + $line.Replace('\', '\\').Replace("'", "\'") + "', 0, true));" + "`r`n"
      $plan.script = @{ Path = $js; Text = $text }
      $plan.file = Join-Path $Sys32 'cscript.exe'
      $plan.arguments = '//Nologo //B //E:JScript "' + $js + '"'
      $plan.expect = [ordered]@{
        subject = 'child'; image_suffix = '\' + (Split-Path -Leaf $child)
        parent_image_suffix = '\cscript.exe'
      }
    }
    'run' {
      $file = Expand-Tokens $T.File
      if (-not $file.StartsWith($Sys32 + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw ('a run trigger runs a System32 binary alone, not ' + $file)
      }
      if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw ('absent on this machine: ' + $file) }
      $arguments = Expand-Tokens $T.Arguments
      if ($T.ScriptName) {
        $sp = Join-Path $dir $T.ScriptName
        $plan.script = @{ Path = $sp; Text = $T.ScriptText }
        $arguments = $arguments.Replace('{Script}', $sp)
      }
      $plan.file = $file
      $plan.arguments = $arguments
      $plan.expect = [ordered]@{
        subject = $T.Subject; image_suffix = '\' + (Split-Path -Leaf $file); parent_image_suffix = $null
        dst_port = $T.DstPort; logon_type_id = $T.LogonType; status_id = $T.StatusId
      }
    }
    default { throw ('unknown kind ' + $T.Kind) }
  }
  return $plan
}

function Invoke-Trigger($T) {
  $rec = [ordered]@{
    trigger_id = $T.Id; rule_id = $T.Rule; primary = (Test-Primary $T); kind = $T.Kind
    branch = $T.Branch; scenario = $T.Scenario
    status = 'pending'; error = $null
    start_utc = $null; start_ms = $null; end_utc = $null; end_ms = $null
    launched = $null; expect = $null; also = $null
    copies = (New-Object System.Collections.ArrayList)
    children = (New-Object System.Collections.ArrayList)
    connections = (New-Object System.Collections.ArrayList)
    logons = (New-Object System.Collections.ArrayList)
    defender = (New-Object System.Collections.ArrayList)
    removed = $null
  }
  $roots = New-Object System.Collections.ArrayList
  try {
    $plan = Get-TriggerPlan $T
    $rec.expect = $plan.expect
    # A line stands for {Line} at the start alone: the record and a dry run keep the token, and the
    # record's SHA-256 of lines.json says which line it was. `also` names the older rules the
    # trigger raises too, for verify.mjs.
    $arguments = $plan.arguments
    if (Test-HasLine $T) {
      $entry = (Get-Lines)[$T.Id]
      $rec.also = [string[]]@($entry.also)
      $arguments = ($plan.arguments -split '\{Line\}') -join $entry.arguments
    }
    foreach ($d in $plan.dirs) {
      # A folder below a root of the trigger's, made already and listed in the manifest: removing
      # that root removes it.
      if ($d.Nested) {
        if ($DryRun) { Write-Dry ('create ' + $d.Full) }
        else {
          if (Test-Path -LiteralPath $d.Full) { throw ('exists already: ' + $d.Full) }
          [void][System.IO.Directory]::CreateDirectory($d.Full)
        }
        continue
      }
      if ($DryRun) {
        if (-not $script:DryBases.ContainsKey($d.Base)) {
          $script:DryBases[$d.Base] = $true
          if ($d.Base -ne $script:WorkDir) {
            Write-Dry ('create ' + $d.Base + ', for Administrators and SYSTEM alone, and check it')
          }
        }
        Write-Dry ('create ' + $d.Full)
      } else {
        if (-not $script:MadeBases.ContainsKey($d.Base)) { New-ProtectedFolder $d.Base }
        Add-Manifest $d.Root
        if (Test-Path -LiteralPath $d.Root) { throw ('exists already: ' + $d.Root) }
        [void][System.IO.Directory]::CreateDirectory($d.Full)
      }
      [void]$roots.Add($d.Root)
    }
    foreach ($c in $plan.copies) {
      if ($DryRun) { Write-Dry ('copy ' + $c.Source + ' to ' + $c.Target + ', its SHA-256 checked') }
      else { [void]$rec.copies.Add((Copy-LabBinary $c.Source $c.Target)) }
    }
    if ($plan.script) {
      if ($DryRun) { Write-Dry ('write ' + $plan.script.Path + ': ' + $plan.script.Text.Replace("`r`n", ' ')) }
      else {
        Add-Manifest $plan.script.Path
        [IO.File]::WriteAllText($plan.script.Path, $plan.script.Text, [Text.Encoding]::ASCII)
      }
    }
    if ($DryRun) {
      Write-Dry ('run ' + $plan.file + ' ' + $plan.arguments + ', hidden, and wait for it (60 s at most)')
      Write-Dry ('remove ' + ($roots -join ', '))
      $rec.status = 'dry_run'
      return $rec
    }
    $start = Get-Now
    $rec.start_utc = Format-Utc $start
    $rec.start_ms = $start.ToUnixTimeMilliseconds()
    $r = Start-Hidden $plan.file $arguments 60
    $end = Get-Now
    $rec.end_utc = Format-Utc $end
    $rec.end_ms = $end.ToUnixTimeMilliseconds()
    $rec.launched = [ordered]@{
      pid = $r.pid; image = $plan.file; arguments = $plan.arguments; exit_code = $r.exit_code
      timed_out = $r.timed_out
    }
    # P5.2: the connection or the logon the trigger asked for, as the table states it; whether
    # Windows made it is read from the agent's events on S.
    if ($T.Subject -eq 'connection') {
      [void]$rec.connections.Add([ordered]@{
          protocol = 'tcp'; destination = $script:AdminPortPeer; port = $T.DstPort; pid = $r.pid
        })
    } elseif ($T.Subject -eq 'logon') {
      [void]$rec.logons.Add([ordered]@{
          logon_type = $T.LogonType; identity = 'CGLAB-E14\cg-lab-e14-nobody'; pid = $r.pid
          succeeded = ($r.exit_code -eq 0)
        })
    }
    $rec.children = Get-TracedTree $r.pid $rec.start_ms
    $rec.status = 'launched'
    $ids = @($rec.children | ForEach-Object { [string]$_.pid + ' ' + $_.name }) -join ', '
    Write-Log ('  pid ' + $r.pid + ', exit code ' + $r.exit_code + ', children: ' + $ids)
  } catch {
    $rec.status = 'failed'
    $rec.error = $_.Exception.Message
    Write-Log ('  not run: ' + $rec.error)
  } finally {
    if (-not $DryRun) { $rec.removed = Remove-LabPaths $roots }
  }
  return $rec
}

# The trigger with a line that a Defender detection is of, by its time and its program, or $null:
# Windows' own PowerShell and cmd.exe run from System32, and what Defender says of them names no
# folder of the run. The next trigger starts $PauseSeconds after this one's end or later.
function Get-LineTriggerAt($Triggered, [long]$Ms, [string]$Text) {
  foreach ($t in $Triggered) {
    if ($null -eq $t.also -or $null -eq $t.start_ms) { continue }
    if ($Ms -lt ($t.start_ms - 1000) -or $Ms -ge ($t.start_ms + 1000 * $PauseSeconds)) { continue }
    if ($Text.IndexOf($t.expect.image_suffix, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $t }
  }
  return $null
}

# E14 4.4: Microsoft Defender's detections since the run began whose resources or process name
# lie in this run's folders (cg-lab-sim-<run>), each given to the trigger whose folder it names,
# and those of a trigger with a line that name no such folder (Get-LineTriggerAt).
# Defender's own records, read as CIM objects; nothing of Defender is changed.
function Add-DefenderDetections($Record) {
  $read = [ordered]@{
    since_utc = (Format-Utc ([DateTimeOffset]$script:RunStart)); read_utc = $null; error = $null
    unassigned = (New-Object System.Collections.ArrayList)
  }
  $Record.defender = $read
  if ($DryRun) {
    Write-Dry ('wait ' + $DefenderSettleSeconds + ' s, then read Defender''s detections since the run began (Get-MpThreatDetection), each given to its trigger')
    return
  }
  Start-Sleep -Seconds $DefenderSettleSeconds
  $read.read_utc = Format-Utc (Get-Now)
  try {
    $names = @{}
    try { foreach ($th in @(Get-MpThreat)) { $names[[string]$th.ThreatID] = [string]$th.ThreatName } } catch { }
    foreach ($d in @(Get-MpThreatDetection)) {
      if ($null -eq $d -or $null -eq $d.InitialDetectionTime) { continue }
      $when = ([DateTime]$d.InitialDetectionTime).ToUniversalTime()
      if ($when -lt $script:RunStart.AddSeconds(-60)) { continue }
      $resources = @($d.Resources | ForEach-Object { [string]$_ })
      $text = (@($resources) + @([string]$d.ProcessName)) -join [string][char]10
      $owner = $null
      if ($text.IndexOf($script:SimName, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        $ms = ([DateTimeOffset]$when).ToUnixTimeMilliseconds()
        $owner = Get-LineTriggerAt $Record.triggers $ms $text
        if ($null -eq $owner) { continue }
      }
      $entry = [ordered]@{
        detection_id = [string]$d.DetectionID; threat_id = [string]$d.ThreatID
        threat_name = $names[[string]$d.ThreatID]
        initial_detection_utc = (Format-Utc ([DateTimeOffset]$when))
        action_success = $d.ActionSuccess; threat_status_id = $d.ThreatStatusID
        execution_status_id = $d.CurrentThreatExecutionStatusID
        process_name = [string]$d.ProcessName; resources = $resources
      }
      foreach ($t in $Record.triggers) {
        if ($null -ne $owner) { break }
        # Without a leading '\': Archive's folder is 7zOcg-lab-sim-<run>.
        $seg = $script:SimName + '\' + $t.trigger_id + '\'
        if ($text.IndexOf($seg, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $owner = $t; break }
      }
      if ($null -ne $owner) { [void]$owner.defender.Add($entry) } else { [void]$read.unassigned.Add($entry) }
      $who = 'no trigger'
      if ($null -ne $owner) { $who = $owner.trigger_id }
      Write-Log ('Defender detected ' + $entry.threat_name + ' (' + $entry.threat_id + ') for ' + $who)
    }
  } catch {
    $read.error = $_.Exception.Message
    Write-Log ('Defender''s detections could not be read: ' + $read.error)
  }
}

function Invoke-TriggersMode {
  $dir = Get-RulesDir
  if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
    Exit-Refused 'no rules folder: copy the build''s rules/windows/ beside the simulator as rules'
  }
  $ruleIds = Get-RuleIds $dir
  $mismatch = Get-TableMismatch $ruleIds
  if ($mismatch.Count -gt 0) {
    Exit-Refused ('the triggers do not match the build''s rules (' + $dir + '): ' + ($mismatch -join '; '))
  }
  $selected = Select-Triggers
  Assert-Preconditions $true
  $open = Get-OpenHour
  if ($open) { Exit-Refused ('the hour ' + $open + ' has begun and not ended: no trigger runs in it (E14 step 1); end it with -Mode HourEnd') }
  Open-Evidence
  Write-Log ('E14 triggers, run ' + $script:RunIdValue + ' on ' + $env:COMPUTERNAME + ', ' +
    $selected.Count + ' triggers, ' + $PauseSeconds + ' s apart, after ' + $QuietSeconds + ' quiet seconds')
  if (-not $DryRun) { [void](Save-MachineEvidence) }
  $record = New-Record 'triggers'
  $record.rules_dir = $dir
  $record.rules = @($ruleIds)
  # The build's rules no trigger exercises, each with its reason: verify.mjs reports them
  # NOT_SIMULATED.
  $record.not_simulated = Get-NotSimulatedRecord $ruleIds
  $record.branches = [bool]$Branches
  $record.select = $Select
  $record.pause_seconds = $PauseSeconds
  $record.quiet_seconds = $QuietSeconds
  $record.quiet_start_utc = $null
  $record.quiet_end_utc = $null
  $record.defender = $null
  $record.triggers = New-Object System.Collections.ArrayList
  Start-ProcessTrace
  $record.trace_error = $script:TraceError
  $failed = $false
  try {
    $record.quiet_start_utc = Format-Utc (Get-Now)
    Save-Record $record 'triggers.json'
    if ($DryRun) { Write-Dry ('wait ' + $QuietSeconds + ' quiet seconds before the first trigger (E14 step 2)') }
    else {
      Write-Log ('waiting ' + $QuietSeconds + ' quiet seconds before the first trigger (E14 step 2)')
      Start-Sleep -Seconds $QuietSeconds
    }
    $record.quiet_end_utc = Format-Utc (Get-Now)
    if ($DryRun) { Write-Dry ('create ' + $script:WorkDir + ', for Administrators and SYSTEM alone, and check it') }
    else { New-ProtectedFolder $script:WorkDir }
    $start = Get-Now
    $record.window.start_utc = Format-Utc $start
    $record.window.start_ms = $start.ToUnixTimeMilliseconds()
    $first = $true
    foreach ($t in $selected) {
      if (-not $first) {
        if ($DryRun) { Write-Dry ('pause ' + $PauseSeconds + ' s') } else { Start-Sleep -Seconds $PauseSeconds }
      }
      $first = $false
      Write-Log ('trigger ' + $t.Id + ' for ' + $t.Rule)
      $rec = Invoke-Trigger $t
      [void]$record.triggers.Add($rec)
      if ($rec.status -eq 'failed') { $failed = $true }
      if ($rec.removed -and $rec.removed.remaining.Count -gt 0) { $failed = $true }
      Save-Record $record 'triggers.json'
    }
    $end = Get-Now
    $record.window.end_utc = Format-Utc $end
    $record.window.end_ms = $end.ToUnixTimeMilliseconds()
    Add-DefenderDetections $record
  } finally {
    Stop-ProcessTrace
    $left = Close-Run $record 'triggers.json'
    $failed = $left -or $failed
  }
  $notRemoved = Remove-Simulator $record 'triggers.json' $left
  return [int]($failed -or $notRemoved)
}

# ---- The hour (P5.5): its window alone; the lab's standard user, a local one on PE and the
# domain's on V-11, spends it by hand.

function Invoke-HourStartMode {
  Assert-Preconditions $true
  $open = Get-OpenHour
  if ($open) { Exit-Refused ('the hour ' + $open + ' has begun and not ended: end it with -Mode HourEnd first') }
  Open-Evidence
  Write-Log ('E14 hour, run ' + $script:RunIdValue + ' on ' + $env:COMPUTERNAME)
  if (-not $DryRun) { [void](Save-MachineEvidence) }
  $record = New-Record 'hour'
  $record.minutes = $HourMinutes
  $record.activities = $HourActivities
  $record.elevated_user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $record.interactive_user_start = Get-InteractiveUser
  $record.interactive_user_end = $null
  $start = Get-Now
  $record.window.start_utc = Format-Utc $start
  $record.window.start_ms = $start.ToUnixTimeMilliseconds()
  Save-Record $record 'hour.json'
  $endAt = Format-Utc ($start.AddMinutes($HourMinutes))
  Write-Log ('the hour begins at ' + $record.window.start_utc + '; interactive user ' + $record.interactive_user_start)
  Write-Log ('for ' + $HourMinutes + ' minutes or more, as ' + $script:HourUser +
    ', with no trigger and no script of the lab:')
  foreach ($a in $HourActivities) { Write-Log ('  - ' + $a) }
  Write-Log ('then, at ' + $endAt + ' or later, in an elevated Windows PowerShell:')
  Write-Log ('  powershell -NoProfile -ExecutionPolicy Bypass -File ' + $SimulatorHome + '\simulate.ps1 -ParameterFile ' +
    $script:ParamPath + ' -Mode HourEnd -RunId ' + $script:RunIdValue)
  return 0
}

function Invoke-HourEndMode {
  $dir = Join-Path (Join-Path $script:EvidenceRoot 'e14') $RunId
  $file = Join-Path $dir 'hour.json'
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Exit-Refused ('no hour record ' + $file) }
  $problem = Get-OwnFolderProblem $dir
  if ($problem) { Exit-Refused ($dir + ' ' + $problem + ': its record cannot be trusted') }
  $record = [IO.File]::ReadAllText($file) | ConvertFrom-Json
  if ($record.schema -ne $RecordSchema -or $record.mode -ne 'hour') { Exit-Refused ($file + ' is not an hour''s record') }
  if ($null -ne $record.window.end_ms) { Exit-Refused ('the hour ' + $RunId + ' ended at ' + $record.window.end_utc) }
  $startMs = [long]$record.window.start_ms
  $elapsedMs = (Get-Now).ToUnixTimeMilliseconds() - $startMs
  if ($elapsedMs -lt ($HourMinutes * 60000)) {
    $endAt = Format-Utc ([DateTimeOffset]::FromUnixTimeMilliseconds($startMs + $HourMinutes * 60000))
    Exit-Refused ('the hour began ' + [Math]::Floor($elapsedMs / 60000) + ' min ago: end it at ' + $endAt + ' or later')
  }
  Assert-Preconditions $true
  if ($DryRun) {
    Write-Dry ('end the hour ' + $RunId + ' now, record the interactive user, and print the export''s line')
    return 0
  }
  $script:EvidenceDir = $dir
  $record.interactive_user_end = Get-InteractiveUser
  $record | Add-Member -NotePropertyName simulator_at_end -NotePropertyValue $script:SimulatorFiles
  $left = Close-Run $record 'hour.json'
  Write-Log ('the hour ended at ' + $record.window.end_utc + '; interactive user ' + $record.interactive_user_end)
  Write-Log ('the triggers follow after ' + $QuietSeconds + ' quiet seconds, which -Mode Triggers waits')
  return [int]$left
}

# ---- Cleanup.

# A path an interrupted run made: one of the run's folders or below one, written in full.
function Test-RunPath([string]$Path) {
  if ($Path.Contains('/') -or $Path -match '\\\.\.?(\\|$)') { return $false }
  try { if ([IO.Path]::GetFullPath($Path) -cne $Path) { return $false } } catch { return $false }
  return ($null -ne (Get-RunBase $Path))
}

function Invoke-CleanupMode {
  $dir = Join-Path (Join-Path $script:EvidenceRoot 'e14') $RunId
  if (-not (Test-Path -LiteralPath $dir -PathType Container)) { Exit-Refused ('no evidence folder ' + $dir) }
  $problem = Get-OwnFolderProblem $dir
  if ($problem) { Exit-Refused ($dir + ' ' + $problem + ': its manifest cannot be trusted') }
  $manifest = Join-Path $dir 'manifest.txt'
  if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { Exit-Refused ('no manifest ' + $manifest) }
  $paths = @(Get-Content -LiteralPath $manifest -Encoding UTF8 | Where-Object { $_ })
  foreach ($p in $paths) {
    if (-not (Test-RunPath $p)) { Exit-Refused ('the manifest names a path outside the run''s folders: ' + $p) }
  }
  Assert-Preconditions $false
  $present = @($paths | Where-Object { Test-Path -LiteralPath $_ })
  if ($DryRun) {
    foreach ($p in $present) { Write-Dry ('remove ' + $p + ', never following a link') }
    if ($present.Count -eq 0) { Write-Dry 'nothing of the run is left' }
    [void](Remove-Simulator $null '' $false)
    return 0
  }
  $script:EvidenceDir = $dir
  $result = Remove-LabPaths $paths
  $lines = @('cleanup (-Mode Cleanup) at ' + (Format-Utc (Get-Now)))
  $lines += @($result.removed | ForEach-Object { 'removed: ' + $_ })
  $lines += @($result.remaining | ForEach-Object { 'LEFT BEHIND: ' + $_ })
  Add-Content -LiteralPath (Join-Path $dir 'cleanup.txt') -Value $lines -Encoding UTF8
  Write-Log ('removed ' + $result.removed.Count + ' paths, ' + $result.remaining.Count + ' left behind')
  $left = $result.remaining.Count -gt 0
  $notRemoved = Remove-Simulator $null '' $left
  return [int]($left -or $notRemoved)
}

# ---- The run.

if ($List) { Show-List }

Assert-LabHost

if ($args.Count -gt 0) { Exit-Usage ('unknown arguments: ' + ($args -join ' ')) }
$ModeName = $Mode.ToLowerInvariant()
if (@('triggers', 'hourstart', 'hourend', 'cleanup') -notcontains $ModeName) {
  Exit-Usage ('-Mode is Triggers, HourStart, HourEnd or Cleanup, not ' + $Mode)
}
if ($ModeName -eq 'hourend' -or $ModeName -eq 'cleanup') {
  if ($RunId -cnotmatch '^e14-[0-9]{8}T[0-9]{6}Z$') {
    Exit-Usage '-RunId is the run''s id, e14-<yyyyMMdd>T<HHmmss>Z, its evidence folder''s name'
  }
} elseif ($RunId) {
  Exit-Usage '-RunId is HourEnd''s and Cleanup''s alone'
}
if (($Select -or $Branches) -and $ModeName -ne 'triggers') { Exit-Usage '-Select and -Branches are Triggers'' alone' }
if ($KeepSimulator -and @('triggers', 'cleanup') -notcontains $ModeName) {
  Exit-Usage '-KeepSimulator is Triggers'' and Cleanup''s alone'
}
if ($AgentId -and
  $AgentId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
  Exit-Usage '-AgentId is the agent''s UUID'
}

Assert-SimulatorHome
$script:SimulatorFiles = Get-SimulatorFiles

if ($ModeName -eq 'hourend' -or $ModeName -eq 'cleanup') { $script:RunIdValue = $RunId }
else {
  $script:RunIdValue = 'e14-' + [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'",
    [Globalization.CultureInfo]::InvariantCulture)
}
$script:SimName = 'cg-lab-sim-' + $script:RunIdValue
$script:WorkDir = Get-Base 'Work'

try {
  # The last value each mode returns is its code; anything a cmdlet wrote before it is not.
  switch ($ModeName) {
    'triggers' { $code = @(Invoke-TriggersMode)[-1] }
    'hourstart' { $code = @(Invoke-HourStartMode)[-1] }
    'hourend' { $code = @(Invoke-HourEndMode)[-1] }
    'cleanup' { $code = @(Invoke-CleanupMode)[-1] }
  }
  exit ([int]$code)
} catch {
  [Console]::Error.WriteLine('simulate.ps1: failed: ' + $_.Exception.Message)
  exit 1
}
