# E14: the detection simulator, its endpoint part (harness/lab/detection-sim/README.md). On a
# clean lab endpoint whose agent, installed by the setup, reports to S, it runs one benign trigger
# for each rule of rules/windows/, one at a time, a pause apart, and records each trigger's UTC
# times and process ids; export-detections.sh reads the alerts and incidents on S, and verify.mjs
# matches them to the triggers. Its benign mode runs an hour of ordinary use, a corpus for the
# rule set's false positives. Plan: docs/product/validation-plan.md, *The experiments* (:276),
# *The lab* (:52-80), *The build under test* (:231-251) and *The evidence* (:253-274). The
# triggers reproduce harness/scenarios/SC001 and SC011 to SC019 with real processes; a parent is a
# stand-in as the detect_ac_001 marquee builds it, a copy of cmd.exe renamed after the parent
# (services/ingest/test/detect-ac-001-marquee.test.ts:225-239), which starts the child and exits.
#
# In an elevated 64-bit Windows PowerShell 5.1, in the administrator's desktop session:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File simulate.ps1 -LabHost <this machine>
#     -CommitSha <full SHA> -ReleaseVersion <0.9.0 or 0.9.1> [-Mode Triggers] [-Select <ids>]
#     [-PauseSeconds 60] [-AgentId <id>] [-ServerLabHost <S>] [-BundleDir <dir on S>]
#     [-EvidenceRoot C:\cg-evidence] [-List] [-DryRun]
#   ... -Mode Benign [-Minutes 60] [-IntervalSeconds 30] [-DwellSeconds 15] [-Seed 14]
#   ... -Mode Cleanup -RunId <e14-yyyyMMddTHHmmssZ>
#
# What it never does: run an offensive tool or a payload (every executable it runs is Windows'
# own binary from System32, or a copy of hostname.exe or cmd.exe whose SHA-256 is checked against
# System32's before it runs), touch Microsoft Defender or its settings, install a service or a
# scheduled task, or change the agent. Its copies sit in folders of the run's own, named
# cg-lab-sim-<run>, whose DACL admits Administrators and SYSTEM alone; each trigger's are removed
# after it and the run's folders at its end, each path listed in manifest.txt before it is made,
# so that -Mode Cleanup removes what an interrupted run left.
#
# The guard: before anything else, -List and -DryRun included, it refuses (3) unless -LabHost
# equals this computer's name and the lab marker C:\cg-lab\lab-host.marker exists. -DryRun prints
# each action and changes nothing: it writes no evidence and waits for nothing.
#
# Evidence, under <EvidenceRoot>\e14\<run>\, times in UTC: machine.json, whoami-groups.csv,
# w32tm-source.txt, triggers.json or benign.json (the record verify.mjs reads), manifest.txt,
# simulate.log, cleanup.txt and export-command.txt. No output of a Windows command is parsed: the
# raw outputs are kept, and the facts come from CIM objects, the registry, .NET and exit codes.
#
# Exit codes: 0 done, 1 failed (a trigger not run, or a copy left behind, among it), 2 usage,
# 3 refused.

param(
  [string]$LabHost = '',
  [string]$Mode = 'Triggers',
  [string]$Select = '',
  [string]$CommitSha = '',
  [string]$ReleaseVersion = '',
  [string]$AgentId = '',
  [string]$PauseSeconds = '60',
  [string]$Minutes = '60',
  [string]$IntervalSeconds = '30',
  [string]$DwellSeconds = '15',
  [string]$Seed = '14',
  [string]$RunId = '',
  [string]$EvidenceRoot = 'C:\cg-evidence',
  [string]$ServerLabHost = '',
  [string]$BundleDir = '',
  [switch]$List,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

# The lab's marker, which every lab script checks, and the folder it sits in.
$LabMarker = 'C:\cg-lab\lab-host.marker'
$LabRoot = 'C:\cg-lab'
$ServiceName = 'CyberGuardAgent'
$Sys32 = Join-Path $env:SystemRoot 'System32'
# Ingest's alert dedup bucket (services/ingest/src/detect/alerts.ts:12): an alert of the same
# agent, rule and process name in the same 300 s bucket is not written again, so a run starts
# 300 s or more after the previous one's end.
$DedupSeconds = 300
# The printed export reads this much more each side of the run's window.
$ExportMarginMs = 300000

# The triggers, one entry each; a new rule takes one entry. Fields:
#   Id        the trigger's id; -Select takes it, or its Rule for all of the rule's entries.
#   Rule      the id the rule must fire, the `id` of its rules/windows/<name>.yml.
#   Branch    the part of the rule's condition the trigger meets.
#   Kind      direct: a copy of System32's Copy (hostname.exe by default) renamed Name, which this
#                     script runs with no argument; it prints the host's name and exits;
#             chain:  a stand-in parent, a copy of cmd.exe renamed Parent, run with
#                     `/d /c "<child>" <ChildArgs>`: it starts the child, waits for it and exits,
#                     so the parent's Terminate follows the child's Launch, as SPEC-016's
#                     termination check needs (docs/specs/SPEC-016-detection-rule-set-v1.md:378).
#                     The child is Child, a System32 binary, or a copy of ChildCopy (hostname.exe
#                     by default) renamed ChildName in ChildFolder;
#             script: System32's cscript.exe runs a two-line JScript of this script's own that
#                     starts Child with ChildArgs, hidden, waits for it and exits with its code.
#   Folder    where the copies go: Work (C:\cg-lab\cg-lab-sim-<run>, the default), Temp (the
#             user's %LOCALAPPDATA%\Temp), Public (%PUBLIC%) or Startup (the user's Start Menu
#             Startup folder), each in the run's own cg-lab-sim-<run> folder, in a subfolder per
#             trigger, and SubPath below it when given. In Startup, the copy sits in that
#             subfolder, not in the Startup folder itself, and is removed right after it ran.
#   Scenario  the harness scenario the trigger reproduces, when one does.
# Each trigger's process name is its own: the dedup key holds the process name, so two triggers
# of one rule in one 300 s bucket each write their alert.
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
)

# The benign hour's activities, one entry each, run in a shuffled order (Seed) IntervalSeconds
# apart until Minutes have passed. Console: hidden, its output discarded, waited for (180 s at
# most). Gui: shown for DwellSeconds, then closed: the processes it started (Close names those a
# program hands its window to), and the folder windows of Folders ('|' between them) through the
# shell. Tokens: {System32}, {SystemRoot}, {ProgramFiles}, {Work} (the run's folder), {Docs} (its
# documents) and {Stand:<name>}, an Office-like stand-in: a copy of cmd.exe named like an Office
# application, doing a document's ordinary work, with no script host and no listed child.
$Activities = @(
  @{ Id = 'admin.ipconfig'; Kind = 'Console'; File = '{System32}\ipconfig.exe'; Args = '/all' }
  @{ Id = 'admin.whoami'; Kind = 'Console'; File = '{System32}\whoami.exe'; Args = '/groups' }
  @{ Id = 'admin.hostname'; Kind = 'Console'; File = '{System32}\hostname.exe'; Args = '' }
  @{ Id = 'admin.systeminfo'; Kind = 'Console'; File = '{System32}\systeminfo.exe'; Args = '' }
  @{ Id = 'admin.tasklist'; Kind = 'Console'; File = '{System32}\tasklist.exe'; Args = '/v' }
  @{ Id = 'admin.netstat'; Kind = 'Console'; File = '{System32}\netstat.exe'; Args = '-ano' }
  @{ Id = 'admin.route'; Kind = 'Console'; File = '{System32}\route.exe'; Args = 'print' }
  @{ Id = 'admin.ping'; Kind = 'Console'; File = '{System32}\ping.exe'; Args = '-n 2 127.0.0.1' }
  @{ Id = 'admin.sc'; Kind = 'Console'; File = '{System32}\sc.exe'
    Args = 'query type= service state= all' }
  @{ Id = 'admin.schtasks'; Kind = 'Console'; File = '{System32}\schtasks.exe'
    Args = '/query /fo LIST' }
  @{ Id = 'admin.gpresult'; Kind = 'Console'; File = '{System32}\gpresult.exe'
    Args = '/r /scope computer' }
  @{ Id = 'admin.w32tm'; Kind = 'Console'; File = '{System32}\w32tm.exe'; Args = '/query /status' }
  @{ Id = 'admin.certutil-hash'; Kind = 'Console'; File = '{System32}\certutil.exe'
    Args = '-hashfile "{Docs}\quarterly-report.txt" SHA256' }
  @{ Id = 'admin.driverquery'; Kind = 'Console'; File = '{System32}\driverquery.exe'; Args = '' }
  @{ Id = 'admin.net-localgroup'; Kind = 'Console'; File = '{System32}\net.exe'
    Args = 'localgroup' }
  @{ Id = 'admin.reg-query'; Kind = 'Console'; File = '{System32}\reg.exe'
    Args = 'query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild' }
  @{ Id = 'admin.findstr'; Kind = 'Console'; File = '{System32}\findstr.exe'
    Args = '/i /c:quarter "{Docs}\quarterly-report.txt"' }
  @{ Id = 'admin.dir'; Kind = 'Console'; File = '{System32}\cmd.exe'
    Args = '/d /c dir "{ProgramFiles}"' }
  @{ Id = 'admin.powershell'; Kind = 'Console'
    File = '{System32}\WindowsPowerShell\v1.0\powershell.exe'
    Args = '-NoProfile -NonInteractive -Command "Get-Service | Out-Null; Get-Process | Out-Null"' }
  @{ Id = 'admin.batch'; Kind = 'Console'; File = '{System32}\cmd.exe'
    Args = '/d /c "{Work}\scripts\cg-lab-admin.cmd"' }
  @{ Id = 'admin.cscript'; Kind = 'Console'; File = '{System32}\cscript.exe'
    Args = '//Nologo //B "{Work}\scripts\cg-lab-inventory.vbs"' }
  @{ Id = 'admin.robocopy'; Kind = 'Console'; File = '{System32}\robocopy.exe'
    Args = '"{Docs}" "{Work}\docs-copy" /E /NJH /NJS /NP /R:0 /W:0' }
  @{ Id = 'admin.tar'; Kind = 'Console'; File = '{System32}\tar.exe'
    Args = '-cf "{Work}\docs.tar" -C "{Work}" docs' }
  @{ Id = 'admin.wevtutil'; Kind = 'Console'; File = '{System32}\wevtutil.exe'
    Args = 'qe System /c:5 /rd:true /f:text' }
  @{ Id = 'admin.fsutil'; Kind = 'Console'; File = '{System32}\fsutil.exe'
    Args = 'volume diskfree C:' }
  @{ Id = 'admin.icacls'; Kind = 'Console'; File = '{System32}\icacls.exe'; Args = '"{Docs}"' }
  @{ Id = 'office.winword-read'; Kind = 'Console'; File = '{Stand:winword.exe}'
    Args = '/d /c type "{Docs}\quarterly-report.txt" > nul' }
  @{ Id = 'office.excel-sort'; Kind = 'Console'; File = '{Stand:excel.exe}'
    Args = '/d /c ""{System32}\sort.exe" "{Docs}\data.csv" > nul"' }
  @{ Id = 'office.powerpnt-folder'; Kind = 'Gui'; File = '{Stand:powerpnt.exe}'
    Args = '/d /c ""{SystemRoot}\explorer.exe" "{Docs}""'; Folders = '{Docs}' }
  @{ Id = 'office.excel-notepad'; Kind = 'Gui'; File = '{Stand:excel.exe}'
    Args = '/d /c start "" "{System32}\notepad.exe" "{Docs}\data.csv"'; Close = 'notepad' }
  @{ Id = 'gui.explorer-docs'; Kind = 'Gui'; File = '{SystemRoot}\explorer.exe'
    Args = '"{Docs}"'; Folders = '{Docs}' }
  @{ Id = 'gui.explorer-programfiles'; Kind = 'Gui'; File = '{SystemRoot}\explorer.exe'
    Args = '"{ProgramFiles}"'; Folders = '{ProgramFiles}' }
  @{ Id = 'gui.explorer-system32'; Kind = 'Gui'; File = '{SystemRoot}\explorer.exe'
    Args = '"{System32}"'; Folders = '{System32}' }
  @{ Id = 'gui.notepad'; Kind = 'Gui'; File = '{System32}\notepad.exe'
    Args = '"{Docs}\quarterly-report.txt"'; Close = 'notepad' }
  @{ Id = 'gui.charmap'; Kind = 'Gui'; File = '{System32}\charmap.exe'; Args = '' }
  @{ Id = 'gui.services'; Kind = 'Gui'; File = '{System32}\mmc.exe'; Args = 'services.msc'
    Close = 'mmc' }
  @{ Id = 'gui.compmgmt'; Kind = 'Gui'; File = '{System32}\mmc.exe'; Args = 'compmgmt.msc'
    Close = 'mmc' }
  @{ Id = 'gui.eventvwr'; Kind = 'Gui'; File = '{System32}\eventvwr.exe'; Args = ''
    Close = 'mmc' }
  @{ Id = 'gui.taskmgr'; Kind = 'Gui'; File = '{System32}\taskmgr.exe'; Args = ''
    Close = 'taskmgr' }
  @{ Id = 'gui.timedate'; Kind = 'Gui'; File = '{System32}\control.exe'; Args = 'timedate.cpl'
    Close = 'rundll32' }
)

# ---- The guard, before anything else.

function Exit-Refused([string]$Why) {
  [Console]::Error.WriteLine('simulate.ps1: refused: ' + $Why)
  exit 3
}

if ([string]::IsNullOrEmpty($LabHost)) { Exit-Refused 'no -LabHost: give this lab machine''s name' }
if ($LabHost -ine $env:COMPUTERNAME) {
  Exit-Refused ('-LabHost ' + $LabHost + ' is not this machine, ' + $env:COMPUTERNAME)
}
if (-not (Test-Path -LiteralPath $LabMarker -PathType Leaf)) {
  Exit-Refused ('no lab marker ' + $LabMarker + ': this is not a lab machine')
}

# ---- The command line.

$Usage = @'
usage: simulate.ps1 -LabHost <name> -CommitSha <sha> -ReleaseVersion <x.y.z>
         [-Mode Triggers|Benign] [-Select <id>[,<id>...]] [-PauseSeconds <s>] [-AgentId <id>]
         [-Minutes <m>] [-IntervalSeconds <s>] [-DwellSeconds <s>] [-Seed <n>]
         [-ServerLabHost <name>] [-BundleDir <dir>] [-EvidenceRoot <dir>] [-List] [-DryRun]
       simulate.ps1 -LabHost <name> -Mode Cleanup -RunId <e14-...> [-EvidenceRoot <dir>] [-DryRun]
'@

function Exit-Usage([string]$Why) {
  [Console]::Error.WriteLine('simulate.ps1: ' + $Why)
  [Console]::Error.WriteLine($Usage)
  exit 2
}

function Read-Int([string]$Name, [string]$Value, [int]$Min, [int]$Max) {
  $n = 0
  $ok = [int]::TryParse($Value, [Globalization.NumberStyles]::None,
    [Globalization.CultureInfo]::InvariantCulture, [ref]$n)
  if (-not $ok -or $n -lt $Min -or $n -gt $Max) {
    Exit-Usage ('-' + $Name + ' is an integer from ' + $Min + ' to ' + $Max)
  }
  return $n
}

if ($args.Count -gt 0) { Exit-Usage ('unknown arguments: ' + ($args -join ' ')) }
$ModeName = $Mode.ToLowerInvariant()
if (@('triggers', 'benign', 'cleanup') -notcontains $ModeName) {
  Exit-Usage ('-Mode is Triggers, Benign or Cleanup, not ' + $Mode)
}
$Pause = Read-Int 'PauseSeconds' $PauseSeconds 0 3600
$MinutesN = Read-Int 'Minutes' $Minutes 1 240
$Interval = Read-Int 'IntervalSeconds' $IntervalSeconds 0 3600
$Dwell = Read-Int 'DwellSeconds' $DwellSeconds 1 600
$SeedN = Read-Int 'Seed' $Seed 0 2147483647
if ($ModeName -eq 'cleanup') {
  if ($RunId -cnotmatch '^e14-[0-9]{8}T[0-9]{6}Z$') {
    Exit-Usage '-RunId is the run''s id, e14-<yyyyMMdd>T<HHmmss>Z, its evidence folder''s name'
  }
} else {
  if ($CommitSha -cnotmatch '^[0-9a-f]{40}$') {
    Exit-Usage '-CommitSha is the build''s full commit SHA, 40 lowercase hex digits'
  }
  if ($ReleaseVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    Exit-Usage '-ReleaseVersion is the dry-run version installed, such as 0.9.1'
  }
  if ($RunId) { Exit-Usage '-RunId is Cleanup''s alone' }
}
if ($AgentId -and
  $AgentId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
  Exit-Usage '-AgentId is the agent''s UUID'
}

function Test-Selected($Entry, [string]$Token) {
  if ($Entry.Id -ieq $Token) { return $true }
  if ($Entry.Rule) { return ($Entry.Rule -ieq $Token) }
  return ($Entry.Id.Split('.')[0] -ieq $Token)
}

# The entries -Select names, in the table's order: an Id, a Rule (its triggers), or an activity's
# group (admin, office, gui).
function Select-Entries($Entries, [string]$Tokens, [string]$What) {
  if ([string]::IsNullOrWhiteSpace($Tokens)) { return , @($Entries) }
  $toks = @($Tokens.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  foreach ($tok in $toks) {
    $hit = @($Entries | Where-Object { Test-Selected $_ $tok })
    if ($hit.Count -eq 0) { Exit-Usage ('-Select: no ' + $What + ' named ' + $tok) }
  }
  $picked = @($Entries | Where-Object {
      $e = $_
      @($toks | Where-Object { Test-Selected $e $_ }).Count -gt 0
    })
  return , $picked
}

# ---- Helpers.

function Get-Now { return [DateTimeOffset]::UtcNow }

function Format-Utc([DateTimeOffset]$T) {
  return $T.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
    [Globalization.CultureInfo]::InvariantCulture)
}

$script:EvidenceDir = $null
$script:Created = New-Object System.Collections.ArrayList
$script:StandIns = @{}
$script:TraceId = $null
$script:TraceError = $null
$script:DryBases = @{}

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

function Expand-Tokens([string]$Text) {
  if ($null -eq $Text) { return '' }
  $out = $Text.Replace('{System32}', $Sys32).Replace('{SystemRoot}', $env:SystemRoot)
  $out = $out.Replace('{ProgramFiles}', $env:ProgramFiles)
  $out = $out.Replace('{Work}', $script:WorkDir).Replace('{Docs}', (Join-Path $script:WorkDir 'docs'))
  foreach ($k in $script:StandIns.Keys) { $out = $out.Replace('{Stand:' + $k + '}', $script:StandIns[$k]) }
  return $out
}

# The run's folder of each kind: cg-lab-sim-<run> under the lab's folder, the user's Temp, the
# public profile or the user's Startup folder.
function Get-Base([string]$Kind) {
  switch ($Kind) {
    'Work' { return (Join-Path $LabRoot $script:SimName) }
    'Temp' {
      $temp = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Temp'
      return (Join-Path $temp $script:SimName)
    }
    'Public' { return (Join-Path $env:PUBLIC $script:SimName) }
    'Startup' { return (Join-Path ([Environment]::GetFolderPath('Startup')) $script:SimName) }
  }
  throw ('unknown folder kind ' + $Kind)
}

# A folder of the run's own, made with a protected DACL that admits Administrators and SYSTEM
# alone (by SID), inherited by what it holds: no standard user can place or replace a file that
# this elevated script then runs.
function New-ProtectedFolder([string]$Path) {
  if (Test-Path -LiteralPath $Path) { throw ('exists already: ' + $Path) }
  $parent = Split-Path -Parent $Path
  if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw ('absent: ' + $parent) }
  Add-Manifest $Path
  $sec = New-Object System.Security.AccessControl.DirectorySecurity
  $sec.SetAccessRuleProtection($true, $false)
  $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {
    $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id,
      [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
      [System.Security.AccessControl.PropagationFlags]::None,
      [System.Security.AccessControl.AccessControlType]::Allow)
    $sec.AddAccessRule($rule)
  }
  [void][System.IO.Directory]::CreateDirectory($Path, $sec)
}

# A copy of a System32 binary, checked by its SHA-256 against the source before it runs.
function Copy-LabBinary([string]$Source, [string]$Target) {
  if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw ('absent on this machine: ' + $Source) }
  if (Test-Path -LiteralPath $Target) { throw ('exists already: ' + $Target) }
  Add-Manifest $Target
  Copy-Item -LiteralPath $Source -Destination $Target
  $hs = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash.ToLowerInvariant()
  $ht = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($hs -ne $ht) { throw ('the copy ' + $Target + ' differs from ' + $Source) }
  return [ordered]@{ source = $Source; target = $Target; sha256 = $ht }
}

# Removes the paths, the last made first, and says which are still there.
function Remove-LabPaths($Paths) {
  $removed = New-Object System.Collections.ArrayList
  $remaining = New-Object System.Collections.ArrayList
  $list = @($Paths)
  [array]::Reverse($list)
  foreach ($p in $list) {
    if (-not (Test-Path -LiteralPath $p)) { continue }
    try {
      Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
      [void]$removed.Add($p)
    } catch {
      Write-Log ('could not remove ' + $p + ': ' + $_.Exception.Message)
    }
    if (Test-Path -LiteralPath $p) { [void]$remaining.Add($p) }
  }
  return [ordered]@{ removed = $removed; remaining = $remaining }
}

# Stops the processes a run started under RootId, and the new ones named in Names in this
# session; never one that ran before (Before), this script, the shell or a system process.
function Stop-NewProcesses([int]$RootId, [hashtable]$Before, [string[]]$Names, [DateTime]$Since) {
  $stopped = New-Object System.Collections.ArrayList
  $deny = @('explorer', 'svchost', 'csrss', 'winlogon', 'services', 'lsass', 'smss', 'wininit',
    'dwm', 'sihost', 'fontdrvhost', 'cg-agent')
  $session = (Get-Process -Id $PID).SessionId
  $procs = @(Get-CimInstance Win32_Process)
  $ids = @{}
  $ids[$RootId] = $true
  $grew = $true
  while ($grew) {
    $grew = $false
    foreach ($p in $procs) {
      $id = [int]$p.ProcessId
      if ($ids.ContainsKey($id) -or $Before.ContainsKey($id)) { continue }
      if ($p.CreationDate -and $p.CreationDate.ToUniversalTime() -lt $Since.AddSeconds(-1)) { continue }
      if ($ids.ContainsKey([int]$p.ParentProcessId)) { $ids[$id] = $true; $grew = $true }
    }
  }
  foreach ($p in $procs) {
    $id = [int]$p.ProcessId
    if ($id -eq $PID) { continue }
    $base = [IO.Path]::GetFileNameWithoutExtension([string]$p.Name).ToLowerInvariant()
    if ($deny -contains $base) { continue }
    $byName = ($Names -contains $base) -and (-not $Before.ContainsKey($id)) -and
    ([int]$p.SessionId -eq $session)
    if (-not ($ids.ContainsKey($id) -or $byName)) { continue }
    try {
      Stop-Process -Id $id -Force -ErrorAction Stop
      [void]$stopped.Add([ordered]@{ pid = $id; name = [string]$p.Name })
    } catch {
      [void]$stopped.Add([ordered]@{ pid = $id; name = [string]$p.Name; error = $_.Exception.Message })
    }
  }
  return , $stopped
}

# Closes the shell's folder windows that show one of Folders; what the shell does not let this
# elevated process close stays open, and the record says which it closed.
function Close-FolderWindows([string[]]$Folders) {
  $closed = New-Object System.Collections.ArrayList
  try { $shell = New-Object -ComObject Shell.Application } catch { return , $closed }
  foreach ($w in @($shell.Windows())) {
    $path = $null
    try { $path = [string]$w.Document.Folder.Self.Path } catch { $path = $null }
    if (-not $path) { continue }
    foreach ($f in $Folders) {
      if ($path.TrimEnd('\') -ieq $f.TrimEnd('\')) {
        try { $w.Quit(); [void]$closed.Add($path) } catch { }
        break
      }
    }
  }
  return , $closed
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
    [void](Stop-NewProcesses $proc.Id @{} @() $since)
    [void]$proc.WaitForExit(5000)
  }
  $code = $null
  if ($proc.HasExited) { $code = $proc.ExitCode }
  return [ordered]@{ pid = $proc.Id; exit_code = $code; timed_out = (-not $exited) }
}

# The process ids of a run, from Win32_ProcessStartTrace: RootId's descendants started since
# FromMs. ProcessName there is the kernel's short name.
function Start-ProcessTrace {
  if ($DryRun) { Write-Dry 'subscribe to Win32_ProcessStartTrace, to record each run''s process ids'; return }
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

# The endpoint's facts for the evidence (validation-plan.md:257-260), from CIM, the registry and
# .NET; the raw outputs of whoami and w32tm are kept beside them, not parsed.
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
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
      $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    }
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

# The agent's id from its log, the last given: `enrollment response received`'s agent_id or
# `agent identity ready`'s agent.id (docs/operations/install.md:683-688). Select-String opens each
# file and closes it: a reader that holds agent.jsonl open stops its rotation (install.md:691).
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

# A run starts DedupSeconds after the end of the latest run recorded under the evidence root, so
# that ingest's dedup does not fold a trigger into an earlier run's alert.
function Wait-DedupBucket {
  $root = Join-Path $EvidenceRoot 'e14'
  if (-not (Test-Path -LiteralPath $root -PathType Container)) { return }
  $last = [long]0
  foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory)) {
    foreach ($n in @('triggers.json', 'benign.json')) {
      $f = Join-Path $d.FullName $n
      if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
      try {
        $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j.window.end_ms -and [long]$j.window.end_ms -gt $last) { $last = [long]$j.window.end_ms }
      } catch { }
    }
  }
  $waitMs = $last + ($DedupSeconds * 1000) - (Get-Now).ToUnixTimeMilliseconds()
  if ($waitMs -le 0) { return }
  $why = [string][Math]::Ceiling($waitMs / 1000) + ' s: the previous run ended less than 300 s ago'
  if ($DryRun) { Write-Dry ('wait ' + $why); return }
  Write-Log ('waiting ' + $why)
  Start-Sleep -Milliseconds $waitMs
}

function Save-Record($Record, [string]$Name) {
  if ($DryRun) { return }
  Write-Utf8 (Join-Path $script:EvidenceDir $Name) ($Record | ConvertTo-Json -Depth 8)
}

function Get-ExportCommand($Record) {
  $server = '<S''s host name>'
  if ($ServerLabHost) { $server = $ServerLabHost }
  $bundle = '<the bundle''s directory>'
  if ($BundleDir) { $bundle = $BundleDir }
  $agentText = '<the agent''s id>'
  if ($Record.agent_id) { $agentText = $Record.agent_id }
  $from = [long]$Record.window.start_ms - $ExportMarginMs
  $to = [long]$Record.window.end_ms + $ExportMarginMs
  return ('bash export-detections.sh --lab-host ' + $server + ' --project-dir ' + $bundle +
    ' --agent-id ' + $agentText + ' --from ' + $from + ' --to ' + $to +
    ' --evidence ~/cg-evidence/e14/' + $Record.run_id)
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
    schema = 'cg-lab-e14/1'; mode = $Kind; run_id = $script:RunIdValue; lab_host = $LabHost
    computer_name = $env:COMPUTERNAME; agent_id = $agentIdValue; agent_id_source = $source
    commit_sha = $CommitSha; release_version = $ReleaseVersion
    window = [ordered]@{ start_utc = $null; start_ms = $null; end_utc = $null; end_ms = $null }
    trace_error = $null; cleanup = $null
  }
}

# ---- Triggers.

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
      $plan.expect = [ordered]@{ subject = 'self'; image_suffix = '\' + $T.Name; parent_image_suffix = $null }
    }
    'chain' {
      $parent = Join-Path $dir $T.Parent
      [void]$copies.Add(@{ Source = (Join-Path $Sys32 'cmd.exe'); Target = $parent })
      if ($T.Child) {
        $child = Expand-Tokens $T.Child
        if (-not (Test-Path -LiteralPath $child -PathType Leaf)) { throw ('absent on this machine: ' + $child) }
      } else {
        $cbase = Get-Base $T.ChildFolder
        $croot = Join-Path $cbase $T.Id
        [void]$dirs.Add(@{ Base = $cbase; Root = $croot; Full = $croot })
        $csrc = 'hostname.exe'
        if ($T.ChildCopy) { $csrc = $T.ChildCopy }
        $child = Join-Path $croot $T.ChildName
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
    default { throw ('unknown kind ' + $T.Kind) }
  }
  return $plan
}

function Invoke-Trigger($T) {
  $rec = [ordered]@{
    trigger_id = $T.Id; rule_id = $T.Rule; kind = $T.Kind; branch = $T.Branch; scenario = $T.Scenario
    status = 'pending'; error = $null
    start_utc = $null; start_ms = $null; end_utc = $null; end_ms = $null
    launched = $null; expect = $null
    copies = (New-Object System.Collections.ArrayList)
    children = (New-Object System.Collections.ArrayList)
    removed = $null
  }
  $roots = New-Object System.Collections.ArrayList
  try {
    $plan = Get-TriggerPlan $T
    $rec.expect = $plan.expect
    foreach ($d in $plan.dirs) {
      if ($DryRun) {
        if (-not $script:DryBases.ContainsKey($d.Base)) {
          $script:DryBases[$d.Base] = $true
          if ($d.Base -ne $script:WorkDir) {
            Write-Dry ('create ' + $d.Base + ', for Administrators and SYSTEM alone')
          }
        }
        Write-Dry ('create ' + $d.Full)
      } else {
        if (-not (Test-Path -LiteralPath $d.Base)) { New-ProtectedFolder $d.Base }
        Add-Manifest $d.Root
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
    $r = Start-Hidden $plan.file $plan.arguments 60
    $end = Get-Now
    $rec.end_utc = Format-Utc $end
    $rec.end_ms = $end.ToUnixTimeMilliseconds()
    $rec.launched = [ordered]@{
      pid = $r.pid; image = $plan.file; arguments = $plan.arguments; exit_code = $r.exit_code
      timed_out = $r.timed_out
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

function Invoke-TriggersMode {
  $selected = Select-Entries $Triggers $Select 'trigger or rule'
  if ($List) {
    foreach ($t in $selected) {
      $image = $t.Name
      $childLeaf = $t.ChildName
      if ($t.Child) { $childLeaf = Split-Path -Leaf $t.Child }
      if ($t.Kind -eq 'chain') { $image = $t.Parent + ' > ' + $childLeaf }
      if ($t.Kind -eq 'script') { $image = 'cscript.exe > ' + $childLeaf }
      $folder = 'Work'
      if ($t.Folder) { $folder = $t.Folder }
      if ($t.ChildFolder) { $folder = $folder + ', child in ' + $t.ChildFolder }
      Write-Host ('{0,-42} {1,-34} {2,-6} {3} ({4})' -f $t.Id, $t.Rule, $t.Kind, $image, $folder)
    }
    return 0
  }
  Assert-Preconditions $true $false
  Wait-DedupBucket
  Open-Evidence
  Write-Log ('E14 triggers, run ' + $script:RunIdValue + ' on ' + $env:COMPUTERNAME + ', ' +
    $selected.Count + ' triggers, ' + $Pause + ' s apart')
  if (-not $DryRun) { [void](Save-MachineEvidence) }
  $record = New-Record 'triggers'
  $record.pause_seconds = $Pause
  $record.triggers = New-Object System.Collections.ArrayList
  Start-ProcessTrace
  $record.trace_error = $script:TraceError
  $failed = $false
  try {
    if ($DryRun) { Write-Dry ('create ' + $script:WorkDir + ', for Administrators and SYSTEM alone') }
    else { New-ProtectedFolder $script:WorkDir }
    $start = Get-Now
    $record.window.start_utc = Format-Utc $start
    $record.window.start_ms = $start.ToUnixTimeMilliseconds()
    $first = $true
    foreach ($t in $selected) {
      if (-not $first -and $Pause -gt 0) {
        if ($DryRun) { Write-Dry ('pause ' + $Pause + ' s') } else { Start-Sleep -Seconds $Pause }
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
  } finally {
    Stop-ProcessTrace
    $failed = (Close-Run $record 'triggers.json') -or $failed
  }
  return [int]$failed
}

# ---- The benign hour.

function Initialize-BenignFolder {
  $work = $script:WorkDir
  $office = Join-Path $work 'office'
  foreach ($n in @('winword.exe', 'excel.exe', 'powerpnt.exe')) { $script:StandIns[$n] = Join-Path $office $n }
  if ($DryRun) {
    Write-Dry ('create ' + $work + ', for Administrators and SYSTEM alone, with docs, scripts and office in it')
    foreach ($n in $script:StandIns.Keys) {
      Write-Dry ('copy ' + (Join-Path $Sys32 'cmd.exe') + ' to ' + $script:StandIns[$n] + ', its SHA-256 checked')
    }
    return
  }
  New-ProtectedFolder $work
  foreach ($d in @('docs', 'scripts', 'office')) {
    $p = Join-Path $work $d
    Add-Manifest $p
    [void][System.IO.Directory]::CreateDirectory($p)
  }
  $crlf = "`r`n"
  $files = [ordered]@{
    'docs\quarterly-report.txt' = (@('Quarterly report, a document of the lab''s detection simulator',
        'Revenue rose in the quarter and costs held.', 'Next review at the end of the quarter.') -join $crlf) + $crlf
    'docs\data.csv' = (@('region,quarter,amount', 'north,Q1,120', 'south,Q1,95', 'east,Q1,130',
        'west,Q1,80') -join $crlf) + $crlf
    'scripts\cg-lab-admin.cmd' = (@('@echo off', 'ver > nul', 'hostname > nul', 'ipconfig > nul',
        'exit /b 0') -join $crlf) + $crlf
    'scripts\cg-lab-inventory.vbs' = (@('Set wmi = GetObject("winmgmts:")',
        'Set items = wmi.ExecQuery("SELECT Caption FROM Win32_OperatingSystem")', 'n = 0',
        'For Each item In items', '  n = n + 1', 'Next', 'WScript.Quit 0') -join $crlf) + $crlf
  }
  foreach ($k in $files.Keys) {
    $p = Join-Path $work $k
    Add-Manifest $p
    [IO.File]::WriteAllText($p, $files[$k], [Text.Encoding]::ASCII)
  }
  $copies = New-Object System.Collections.ArrayList
  foreach ($n in @('winword.exe', 'excel.exe', 'powerpnt.exe')) {
    [void]$copies.Add((Copy-LabBinary (Join-Path $Sys32 'cmd.exe') $script:StandIns[$n]))
  }
  return , $copies
}

function Invoke-Activity($A) {
  $rec = [ordered]@{
    activity_id = $A.Id; kind = $A.Kind; status = 'pending'; error = $null
    start_utc = $null; start_ms = $null; end_utc = $null; end_ms = $null; launched = $null
    stopped = (New-Object System.Collections.ArrayList)
    windows_closed = (New-Object System.Collections.ArrayList)
    children = (New-Object System.Collections.ArrayList)
  }
  $file = Expand-Tokens $A.File
  $argText = Expand-Tokens $A.Args
  if ($DryRun) {
    $how = 'hidden, waited for'
    if ($A.Kind -eq 'Gui') { $how = 'shown ' + $Dwell + ' s, then closed' }
    Write-Dry ($A.Id + ': ' + $file + ' ' + $argText + ' (' + $how + ')')
    $rec.status = 'dry_run'
    return $rec
  }
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
    $rec.status = 'skipped'
    $rec.error = 'absent on this machine: ' + $file
    Write-Log ('activity ' + $A.Id + ' skipped: ' + $rec.error)
    return $rec
  }
  $start = Get-Now
  $rec.start_utc = Format-Utc $start
  $rec.start_ms = $start.ToUnixTimeMilliseconds()
  $rootId = 0
  try {
    if ($A.Kind -eq 'Console') {
      $r = Start-Hidden $file $argText 180
      $rootId = $r.pid
      $rec.launched = [ordered]@{
        pid = $r.pid; image = $file; arguments = $argText; exit_code = $r.exit_code; timed_out = $r.timed_out
      }
    } else {
      $before = @{}
      foreach ($p in @(Get-Process)) { $before[$p.Id] = $true }
      if ($argText) { $proc = Start-Process -FilePath $file -ArgumentList $argText -PassThru }
      else { $proc = Start-Process -FilePath $file -PassThru }
      $rootId = $proc.Id
      $rec.launched = [ordered]@{
        pid = $proc.Id; image = $file; arguments = $argText; exit_code = $null; timed_out = $false
      }
      Start-Sleep -Seconds $Dwell
      $names = @()
      if ($A.Close) { $names = @($A.Close.Split(',') | ForEach-Object { $_.Trim().ToLowerInvariant() }) }
      $rec.stopped = Stop-NewProcesses $rootId $before $names $start.UtcDateTime
      if ($A.Folders) { $rec.windows_closed = Close-FolderWindows @((Expand-Tokens $A.Folders).Split('|')) }
    }
    $rec.status = 'ran'
  } catch {
    $rec.status = 'failed'
    $rec.error = $_.Exception.Message
  }
  $end = Get-Now
  $rec.end_utc = Format-Utc $end
  $rec.end_ms = $end.ToUnixTimeMilliseconds()
  if ($rootId) { $rec.children = Get-TracedTree $rootId $rec.start_ms }
  $code = ''
  if ($rec.launched) { $code = ', pid ' + $rec.launched.pid + ', exit code ' + $rec.launched.exit_code }
  Write-Log ('activity ' + $A.Id + ': ' + $rec.status + $code)
  return $rec
}

function Get-Shuffled([int]$Count, [System.Random]$Rng) {
  $order = New-Object 'int[]' $Count
  for ($i = 0; $i -lt $Count; $i++) { $order[$i] = $i }
  for ($i = $Count - 1; $i -gt 0; $i--) {
    $j = $Rng.Next($i + 1)
    $tmp = $order[$i]
    $order[$i] = $order[$j]
    $order[$j] = $tmp
  }
  return , $order
}

function Invoke-BenignMode {
  $acts = Select-Entries $Activities $Select 'activity or group'
  if ($List) {
    foreach ($a in $acts) { Write-Host ('{0,-28} {1,-8} {2} {3}' -f $a.Id, $a.Kind, $a.File, $a.Args) }
    return 0
  }
  Assert-Preconditions $true $true
  Wait-DedupBucket
  Open-Evidence
  Write-Log ('E14 benign hour, run ' + $script:RunIdValue + ' on ' + $env:COMPUTERNAME + ', ' +
    $MinutesN + ' min, ' + $acts.Count + ' activities, ' + $Interval + ' s apart, seed ' + $SeedN)
  if (-not $DryRun) { [void](Save-MachineEvidence) }
  $record = New-Record 'benign'
  $record.minutes = $MinutesN
  $record.interval_seconds = $Interval
  $record.dwell_seconds = $Dwell
  $record.seed = $SeedN
  $record.stand_ins = $null
  $record.activities = New-Object System.Collections.ArrayList
  Start-ProcessTrace
  $record.trace_error = $script:TraceError
  $failed = $false
  try {
    $record.stand_ins = Initialize-BenignFolder
    $start = Get-Now
    $record.window.start_utc = Format-Utc $start
    $record.window.start_ms = $start.ToUnixTimeMilliseconds()
    if ($DryRun) {
      foreach ($a in $acts) { [void](Invoke-Activity $a) }
      Write-Dry ('repeat them in a shuffled order, ' + $Interval + ' s apart, until ' + $MinutesN + ' min have passed')
    } else {
      $deadline = $start.AddMinutes($MinutesN)
      $rng = New-Object System.Random($SeedN)
      $order = $null
      $i = 0
      while ((Get-Now) -lt $deadline) {
        if ($i % $acts.Count -eq 0) { $order = Get-Shuffled $acts.Count $rng }
        $rec = Invoke-Activity $acts[$order[$i % $acts.Count]]
        [void]$record.activities.Add($rec)
        Save-Record $record 'benign.json'
        $i++
        $left = ($deadline - (Get-Now)).TotalSeconds
        if ($left -le 0) { break }
        if ($Interval -gt 0) { Start-Sleep -Seconds ([int][Math]::Min($Interval, [Math]::Ceiling($left))) }
      }
    }
    $end = Get-Now
    $record.window.end_utc = Format-Utc $end
    $record.window.end_ms = $end.ToUnixTimeMilliseconds()
  } finally {
    Stop-ProcessTrace
    $failed = (Close-Run $record 'benign.json') -or $failed
  }
  return [int]$failed
}

# ---- What every run shares.

function Assert-Preconditions([bool]$NeedAgent, [bool]$NeedDesktop) {
  $why = @()
  if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $why += 'this is the 32-bit Windows PowerShell, which would copy SysWOW64''s binaries: run the 64-bit one'
  }
  if (-not (Test-Elevated)) { $why += 'not elevated: run it from an elevated Windows PowerShell' }
  if ($NeedAgent) {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc -or $svc.Status -ne 'Running') { $why += ('the service ' + $ServiceName + ' is not running') }
  }
  if ($NeedDesktop -and -not [Environment]::UserInteractive) {
    $why += 'the benign hour opens windows: run it in the administrator''s desktop session'
  }
  foreach ($w in $why) {
    if ($DryRun) { Write-Dry ('the real run would refuse: ' + $w) } else { Exit-Refused $w }
  }
}

function Open-Evidence {
  $dir = Join-Path (Join-Path $EvidenceRoot 'e14') $script:RunIdValue
  if ($DryRun) { Write-Dry ('evidence would go to ' + $dir); return }
  if (Test-Path -LiteralPath $dir) { Exit-Usage ($dir + ' exists already') }
  [void][System.IO.Directory]::CreateDirectory($dir)
  $script:EvidenceDir = $dir
}

# Removes every path the run made, records the cleanup and the export's command line; true when
# a path is left behind.
function Close-Run($Record, [string]$Name) {
  if ($DryRun) {
    Write-Dry 'remove every folder and copy the run made, each listed in manifest.txt first'
    Write-Dry 'then, on S, export-detections.sh over the run''s window, and verify.mjs'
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
  Save-Record $Record $Name
  $command = Get-ExportCommand $Record
  Write-Utf8 (Join-Path $script:EvidenceDir 'export-command.txt') ($command + "`n")
  $c = $Record.cleanup
  Write-Log ('removed ' + $c.removed.Count + ' paths, ' + $c.remaining.Count + ' left behind')
  Write-Log ('record: ' + (Join-Path $script:EvidenceDir $Name))
  Write-Log 'wait 2 minutes or more, so that ingest has delivered and detected, then run on S:'
  Write-Log ('  ' + $command)
  return ($Record.cleanup.remaining.Count -gt 0)
}

function Invoke-CleanupMode {
  $dir = Join-Path (Join-Path $EvidenceRoot 'e14') $RunId
  $manifest = Join-Path $dir 'manifest.txt'
  if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { Exit-Usage ('no manifest ' + $manifest) }
  $paths = @(Get-Content -LiteralPath $manifest -Encoding UTF8 | Where-Object { $_ })
  $mark = '\cg-lab-sim-' + $RunId
  foreach ($p in $paths) {
    if ($p.IndexOf($mark, [StringComparison]::OrdinalIgnoreCase) -lt 0 -or $p.Contains('\..')) {
      Exit-Refused ('the manifest names a path outside the run''s folders: ' + $p)
    }
  }
  Assert-Preconditions $false $false
  $present = @($paths | Where-Object { Test-Path -LiteralPath $_ })
  if ($DryRun) {
    foreach ($p in $present) { Write-Dry ('remove ' + $p) }
    if ($present.Count -eq 0) { Write-Dry 'nothing of the run is left' }
    return 0
  }
  $script:EvidenceDir = $dir
  $result = Remove-LabPaths $paths
  $lines = @('cleanup (-Mode Cleanup) at ' + (Format-Utc (Get-Now)))
  $lines += @($result.removed | ForEach-Object { 'removed: ' + $_ })
  $lines += @($result.remaining | ForEach-Object { 'LEFT BEHIND: ' + $_ })
  Add-Content -LiteralPath (Join-Path $dir 'cleanup.txt') -Value $lines -Encoding UTF8
  Write-Log ('removed ' + $result.removed.Count + ' paths, ' + $result.remaining.Count + ' left behind')
  return [int]($result.remaining.Count -gt 0)
}

# ---- The run.

if ($ModeName -eq 'cleanup') { $script:RunIdValue = $RunId }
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
    'benign' { $code = @(Invoke-BenignMode)[-1] }
    'cleanup' { $code = @(Invoke-CleanupMode)[-1] }
  }
  exit ([int]$code)
} catch {
  [Console]::Error.WriteLine('simulate.ps1: failed: ' + $_.Exception.Message)
  exit 1
}
