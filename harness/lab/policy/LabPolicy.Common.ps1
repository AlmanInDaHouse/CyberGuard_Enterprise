# Helpers of the step-7 lab scripts in harness/lab/policy: E7, E10, E11 and E13 of
# docs/product/validation-plan.md (:420-430, :462-487, :508-517), whose README.md lists them.
# Each script runs its own lab guard first, then dot-sources this file. Loading this file defines
# functions and constants and acts on nothing.
#
# The evidence (validation-plan.md:253-274): each run writes one folder under the machine's
# evidence root, C:\cg-evidence by default, named <experiment>-<machine>-<phase>-<UTC stamp>:
# - NN-<step>.log, each step's output as Tee-Object writes it (UTF-16 in Windows PowerShell 5.1);
# - steps.jsonl, one JSON line per step: its name and description, its start and end in UTC,
#   $LASTEXITCODE after it, and the error it threw, if any;
# - run.log, the script's own lines, each stamped in UTC;
# - summary.json, the readings the experiment asks for, and the commands that follow the run.
# With -DryRun a script prints each step, its description and its commands, and runs, reads and
# writes nothing.
#
# Language mode: the functions marked [CLM] use cmdlets, core types and property reads alone, so
# that they also run in ConstrainedLanguage mode, which an enforced App Control policy imposes on
# an unsigned script (e13-wdac.ps1 after its policy is enforced). The others need FullLanguage.
#
# No function parses a command's localized output: the readings are exit codes, CIM objects,
# events by id read with Get-WinEvent -FilterHashtable, SIDs, and the product's own ASCII lines.

$CgLabService = 'CyberGuardAgent'
$CgLabCustodyPrintsDirectory = 'Directory O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$CgLabCustodyPrintsExecutable = 'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA) True'

# [CLM] An object of named values. ConstrainedLanguage refuses the [pscustomobject] cast, and
# admits New-Object PSObject.
function New-LabObject {
  param([hashtable]$Property)
  New-Object -TypeName PSObject -Property $Property
}

# [CLM] The agent's data directory and executable, as install.md:746-750 gives them.
function Get-LabAgentDir { Join-Path $env:ProgramData 'CyberGuard\agent' }
function Get-LabAgentExe { Join-Path $env:ProgramFiles 'CyberGuard\Agent\cg-agent.exe' }

# [CLM] The current time in UTC, and a time written as ISO 8601 in UTC (round-trip format).
function Get-LabUtcNow { [datetime]::UtcNow }
function Format-LabUtc {
  param([datetime]$Time)
  $Time.ToUniversalTime().ToString('o')
}

# [CLM] Milliseconds since the Unix epoch, as lab-server-reading.sh and lab-export.sh take them.
function ConvertTo-LabUnixMs {
  param([datetime]$Time)
  $ticks = $Time.ToUniversalTime().Ticks - 621355968000000000
  $rest = $ticks % 10000
  [long](($ticks - $rest) / 10000)
}

# [CLM] Usage errors (2) and refusals (3), the exit codes of every lab script.
function Stop-LabUsage {
  param([string]$Message)
  Write-Host "usage: $Message"
  exit 2
}
function Stop-LabRefusal {
  param([string]$Message)
  Write-Host "refused: $Message"
  exit 3
}

# [CLM] Parameter checks shared by the scripts.
function Assert-LabSha {
  param([string]$Name, [string]$Value)
  if ($Value -cnotmatch '^[0-9a-f]{40}$') {
    Stop-LabUsage "-$Name is a full SHA, 40 lowercase hexadecimal digits"
  }
}
function Assert-LabLabel {
  param([string]$Name, [string]$Value)
  if ($Value -cnotmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,30}$') {
    Stop-LabUsage "-$Name is the plan's short name of the machine, such as V-10"
  }
}
function Assert-LabEvidenceRoot {
  param([string]$Value)
  # Start-Process joins its arguments with spaces and quotes none: Burn's log path, which lies
  # under this root, must hold no space.
  if ($Value -notmatch '^[A-Za-z]:\\[^ "]*$') {
    Stop-LabUsage '-EvidenceRoot is an absolute local path without spaces, such as C:\cg-evidence'
  }
}
function Assert-LabFile {
  param([string]$Name, [string]$Value, [bool]$DryRun)
  if ([string]::IsNullOrEmpty($Value)) { Stop-LabUsage "-$Name is required" }
  if ($Value -match ' ') { Stop-LabUsage "-$Name is a path without spaces" }
  if (-not $DryRun -and -not (Test-Path -LiteralPath $Value -PathType Leaf)) {
    Stop-LabUsage "-$Name names no file: $Value"
  }
}

# [CLM] The integrity level of this process, read from its token's mandatory label SID.
function Get-LabIntegrityLevel {
  $groups = @(& whoami.exe /groups /fo csv /nh 2> $null)
  if ($groups -match 'S-1-16-16384') { return 'system' }
  if ($groups -match 'S-1-16-12288') { return 'high' }
  if ($groups -match 'S-1-16-8192') { return 'medium' }
  if ($groups -match 'S-1-16-4096') { return 'low' }
  'unknown'
}

# [CLM] The experiments run elevated (validation-plan.md:669); a dry run need not be.
function Assert-LabElevated {
  param($Run)
  if ($Run.DryRun) { return }
  $level = Get-LabIntegrityLevel
  if ($level -ne 'high' -and $level -ne 'system') {
    Stop-LabRefusal "this PowerShell runs at $level integrity: open it with Run as administrator"
  }
}

# [CLM] A new run: its folder, its step counter and its summary.
function New-LabRun {
  param([string]$Experiment, [string]$Machine, [string]$Phase, [string]$EvidenceRoot,
    [bool]$DryRun)
  $stamp = (Get-LabUtcNow).ToString("yyyyMMdd'T'HHmmss'Z'")
  $dir = Join-Path $EvidenceRoot ('{0}-{1}-{2}-{3}' -f $Experiment, $Machine.ToLowerInvariant(),
    $Phase.ToLowerInvariant(), $stamp)
  $run = @{
    Experiment = $Experiment; Machine = $Machine; Phase = $Phase; Dir = $dir; DryRun = $DryRun
    Index = 0; Started = (Get-LabUtcNow); Summary = @{}
  }
  if ($DryRun) {
    Write-Host "[dry-run] the run's folder would be $dir; nothing is run, read or written"
  } else {
    if (Test-Path -LiteralPath $dir) { Stop-LabUsage "$dir exists" }
    $null = New-Item -ItemType Directory -Path $dir -Force
  }
  Write-LabNote $run ('{0} {1} on {2} ({3}), language mode {4}' -f $Experiment, $Phase, $Machine,
    $env:COMPUTERNAME, $ExecutionContext.SessionState.LanguageMode)
  $run.Summary.experiment = $Experiment
  $run.Summary.phase = $Phase
  $run.Summary.machine = $Machine
  $run.Summary.computer = $env:COMPUTERNAME
  $run.Summary.startedUtc = Format-LabUtc $run.Started
  $run.Summary.languageMode = "$($ExecutionContext.SessionState.LanguageMode)"
  $run
}

# [CLM] A line of the script's own, printed and kept in run.log.
function Write-LabNote {
  param($Run, [string]$Text)
  $line = '{0} {1}' -f (Format-LabUtc (Get-LabUtcNow)), $Text
  Write-Host $line
  if (-not $Run.DryRun) {
    $line | Out-File -FilePath (Join-Path $Run.Dir 'run.log') -Append -Encoding utf8
  }
}

# [CLM] One step: in a dry run its description and commands are printed and nothing runs;
# otherwise its output goes to the console and, through Tee-Object, to NN-<name>.log, and its
# record to steps.jsonl. It returns the step's raw output. Its own variables begin with cg so
# that the step's script block, which resolves variables through the callers' scopes, reads the
# script's own. The output shows when the step ends: a step that asks the operator to act also
# writes its request with Write-Host, which shows at once.
function Invoke-LabStep {
  param($Run, [string]$Name, [string]$Description, [scriptblock]$Script)
  $Run.Index = $Run.Index + 1
  $cgIndex = '{0:D2}' -f $Run.Index
  if ($Run.DryRun) {
    Write-Host ('[dry-run] {0} {1}: {2}' -f $cgIndex, $Name, $Description)
    foreach ($cgLine in ("$Script".Trim() -split "`r?`n")) {
      Write-Host ('            ' + $cgLine.TrimEnd())
    }
    return , @()
  }
  $cgLog = Join-Path $Run.Dir ('{0}-{1}.log' -f $cgIndex, $Name)
  $cgStart = Get-LabUtcNow
  Write-LabNote $Run ('step {0} {1}: {2}' -f $cgIndex, $Name, $Description)
  $global:LASTEXITCODE = 0
  $cgThrew = $null
  $cgRaw = @()
  $cgPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    $cgRaw = @(& $Script 2>&1)
  } catch {
    $cgThrew = "$($_.FullyQualifiedErrorId): $_"
  } finally {
    $ErrorActionPreference = $cgPreference
  }
  $cgCode = $global:LASTEXITCODE
  # The output is rendered whole and in order: Format-List's objects must reach Out-String as one
  # sequence. An error record, a native command's standard error among them, becomes one line.
  $cgText = @($cgRaw | ForEach-Object {
      if ($null -ne $_ -and $_.PSObject.TypeNames -contains 'System.Management.Automation.ErrorRecord') {
        "stderr: $_"
      } else {
        $_
      }
    } | Out-String -Stream -Width 4096)
  if ($null -ne $cgThrew) { $cgText += "threw: $cgThrew" }
  if ($cgText.Count -eq 0) { $cgText = @('(no output)') }
  $cgText | Tee-Object -FilePath $cgLog | Out-Host
  $cgRecord = New-LabObject @{
    index = $Run.Index; name = $Name; description = $Description
    startUtc = (Format-LabUtc $cgStart); endUtc = (Format-LabUtc (Get-LabUtcNow))
    lastExitCode = $cgCode; threw = $cgThrew; log = (Split-Path -Leaf $cgLog)
  }
  $cgRecord | ConvertTo-Json -Compress |
    Out-File -FilePath (Join-Path $Run.Dir 'steps.jsonl') -Append -Encoding utf8
  return , $cgRaw
}

# [CLM] A file of the run: JSON lines, or the summary.
function Add-LabJsonLine {
  param($Run, [string]$File, $Object)
  if ($Run.DryRun) { return }
  $Object | ConvertTo-Json -Compress -Depth 6 |
    Out-File -FilePath (Join-Path $Run.Dir $File) -Append -Encoding utf8
}
function Save-LabSummary {
  param($Run)
  $Run.Summary.endedUtc = Format-LabUtc (Get-LabUtcNow)
  if ($Run.DryRun) {
    Write-Host '[dry-run] summary.json would hold:'
    Write-Host ($Run.Summary | ConvertTo-Json -Depth 6)
    foreach ($line in @($Run.Summary['next'])) { if ($null -ne $line) { Write-Host "[dry-run] next: $line" } }
    return
  }
  $Run.Summary | ConvertTo-Json -Depth 6 |
    Out-File -FilePath (Join-Path $Run.Dir 'summary.json') -Encoding utf8
  Write-LabNote $Run "summary: $(Join-Path $Run.Dir 'summary.json')"
  # ConvertTo-Json writes < and > as escapes: the next commands also go to run.log as typed.
  if ($null -ne $Run.Summary['next']) {
    foreach ($line in @($Run.Summary.next)) { Write-LabNote $Run "next: $line" }
  }
}

# [CLM] The evidence's build and machine (validation-plan.md:257-260): the commit and tree, the
# SHA-256 of the setup and of the installed cg-agent.exe; the edition, build and UBR; Defender's
# product version and real-time protection; the elevation; the clock's source.
function Write-LabMachineRecord {
  param($Run, [string]$Commit, [string]$Tree, [string]$SetupPath)
  $Run.Summary.commit = $Commit
  $Run.Summary.tree = $Tree
  $null = Invoke-LabStep $Run 'build' 'the commit and tree; SHA-256 of the setup and cg-agent.exe' {
    "commit $Commit"
    "tree $Tree"
    if ([string]::IsNullOrEmpty($SetupPath)) {
      'setup: not given'
    } else {
      $h = Get-FileHash -Algorithm SHA256 -LiteralPath $SetupPath
      "setup $($h.Path) sha256 $($h.Hash.ToLowerInvariant())"
    }
    $exe = Get-LabAgentExe
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
      $h = Get-FileHash -Algorithm SHA256 -LiteralPath $exe
      "cg-agent.exe $($h.Path) sha256 $($h.Hash.ToLowerInvariant())"
    } else {
      "cg-agent.exe: not installed ($exe)"
    }
  }
  $null = Invoke-LabStep $Run 'machine' 'edition, build and UBR; Defender; the domain role' {
    Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
      Select-Object ProductName, EditionID, DisplayVersion, ReleaseId, CurrentBuild, UBR,
      InstallationType
    Get-CimInstance -ClassName Win32_OperatingSystem |
      Select-Object Caption, Version, BuildNumber, OSLanguage, LastBootUpTime
    Get-CimInstance -ClassName Win32_ComputerSystem |
      Select-Object Name, Domain, PartOfDomain, DomainRole, NumberOfLogicalProcessors,
      TotalPhysicalMemory
    Get-MpComputerStatus |
      Select-Object AMProductVersion, AMServiceVersion, AntivirusSignatureVersion,
      RealTimeProtectionEnabled, IsTamperProtected
  }
  $null = Invoke-LabStep $Run 'elevation' 'whoami /groups and /user; the mandatory level by its SID' {
    & whoami.exe /groups
    "whoami exit code: $LASTEXITCODE"
    & whoami.exe /user
    "integrity level (by the mandatory label's SID): $(Get-LabIntegrityLevel)"
  }
  $null = Invoke-LabStep $Run 'clock' 'w32tm /query /source, and the UTC time' {
    & w32tm.exe /query /source
    "w32tm exit code: $LASTEXITCODE"
    "utc now: $(Format-LabUtc (Get-LabUtcNow))"
  }
}

# [CLM] The last boot, in UTC.
function Get-LabBootUtc {
  (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
}

# [CLM] The service, as Win32_Service gives it: state, account, command line, process, and the
# Win32 and service-specific exit codes (install.md:781: 1066 and the agent's code).
function Get-LabServiceReading {
  param([string]$Name = 'CyberGuardAgent')
  $s = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
  if ($null -eq $s) {
    return New-LabObject @{
      name = $Name; present = $false; state = $null; startMode = $null; startName = $null
      pathName = $null; processId = $null; processStartUtc = $null; exitCode = $null
      serviceSpecificExitCode = $null
    }
  }
  $started = $null
  if ($s.ProcessId) {
    $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($s.ProcessId)"
    if ($null -ne $p) { $started = Format-LabUtc $p.CreationDate }
  }
  New-LabObject @{
    name = $s.Name; present = $true; state = $s.State; startMode = $s.StartMode
    startName = $s.StartName; pathName = $s.PathName; processId = $s.ProcessId
    processStartUtc = $started; exitCode = $s.ExitCode
    serviceSpecificExitCode = $s.ServiceSpecificExitCode
  }
}

# [CLM] Waits until the service is Running or Stopped, unchanged for StableSeconds, and prints
# each change of state or process.
function Wait-LabServiceSettled {
  param([string]$Name = 'CyberGuardAgent', [int]$TimeoutSeconds = 120, [int]$StableSeconds = 15)
  $deadline = (Get-LabUtcNow).AddSeconds($TimeoutSeconds)
  $last = $null
  $since = Get-LabUtcNow
  while ((Get-LabUtcNow) -lt $deadline) {
    $r = Get-LabServiceReading -Name $Name
    $key = '{0}/{1}' -f $r.state, $r.processId
    if ($key -ne $last) {
      $last = $key
      $since = Get-LabUtcNow
      '{0} {1}: state {2}, process {3}, exit codes {4}/{5}' -f (Format-LabUtc $since), $Name,
      $r.state, $r.processId, $r.exitCode, $r.serviceSpecificExitCode
    } elseif (($r.state -eq 'Running' -or $r.state -eq 'Stopped' -or -not $r.present) -and
      ((Get-LabUtcNow) - $since).TotalSeconds -ge $StableSeconds) {
      "settled: $Name $key for $StableSeconds s"
      return
    }
    Start-Sleep -Seconds 2
  }
  "not settled within $TimeoutSeconds s: $Name $last"
}

# [CLM] The agent's log files, oldest first: agent.5.jsonl to agent.1.jsonl, then agent.jsonl
# (install.md:781).
function Get-LabAgentLogFiles {
  $logs = Join-Path (Get-LabAgentDir) 'logs'
  foreach ($n in @('agent.5.jsonl', 'agent.4.jsonl', 'agent.3.jsonl', 'agent.2.jsonl',
      'agent.1.jsonl', 'agent.jsonl')) {
    $p = Join-Path $logs $n
    if (Test-Path -LiteralPath $p -PathType Leaf) { $p }
  }
}

# [CLM] The agent's log lines whose timestamp falls in the window, all of them with -All. Each
# file is read whole and closed at once: a reader that keeps agent.jsonl open stops its
# rotation (install.md:691).
function Get-LabAgentLogLines {
  param([datetime]$FromUtc, [datetime]$ToUtc, [switch]$All)
  $from = $FromUtc.ToUniversalTime()
  $to = $ToUtc.ToUniversalTime()
  foreach ($file in @(Get-LabAgentLogFiles)) {
    $lines = Get-Content -LiteralPath $file -Encoding UTF8 -ReadCount 0 -ErrorAction Stop
    foreach ($line in $lines) {
      if ($All) { $line; continue }
      if ($line -match '"timestamp":"([^"]+)"') {
        try { $t = ([datetime]$Matches[1]).ToUniversalTime() } catch { continue }
        if ($t -ge $from -and $t -le $to) { $line }
      }
    }
  }
}

# [CLM] The agent's identity lines, "agent identity ready" at each start of the service
# (install.md:688), with the id under fields."agent.id"; and its enrollment lines.
function Get-LabAgentIdentityLines {
  param([datetime]$FromUtc, [datetime]$ToUtc, [switch]$All)
  foreach ($line in @(Get-LabAgentLogLines -FromUtc $FromUtc -ToUtc $ToUtc -All:$All)) {
    if ($line -match '"agent identity ready"|"enrollment response received"') {
      try {
        $o = $line | ConvertFrom-Json
        $id = $null
        foreach ($p in $o.fields.PSObject.Properties) {
          if ($p.Name -eq 'agent.id' -or $p.Name -eq 'agent_id') { $id = "$($p.Value)" }
        }
        New-LabObject @{ timeUtc = "$($o.timestamp)"; message = "$($o.fields.message)"; agentId = $id }
      } catch {
        New-LabObject @{ timeUtc = $null; message = 'unparsed line'; agentId = $null }
      }
    }
  }
}

# [CLM] The agent's id: the last "agent identity ready" line of its log, or $null.
function Get-LabAgentId {
  $last = $null
  foreach ($l in @(Get-LabAgentIdentityLines -FromUtc (Get-LabUtcNow) -ToUtc (Get-LabUtcNow) -All)) {
    if ($l.message -eq 'agent identity ready' -and $l.agentId) { $last = $l.agentId }
  }
  $last
}

# [CLM] Events by log and id, in a window, each with its time in UTC, its id, its provider, its
# record id and its insertion strings (Properties), never its localized message. An empty
# result is no match; a query that failed otherwise returns one object whose error is set.
function Get-LabEvents {
  param([string]$LogName, [int[]]$Id, [string]$ProviderName, [datetime]$FromUtc,
    [datetime]$ToUtc)
  $filter = @{ LogName = $LogName; StartTime = $FromUtc; EndTime = $ToUtc }
  if ($null -ne $Id -and $Id.Count -gt 0) { $filter.Id = $Id }
  if (-not [string]::IsNullOrEmpty($ProviderName)) { $filter.ProviderName = $ProviderName }
  $events = @()
  try {
    $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
  } catch {
    if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { return }
    New-LabObject @{
      timeUtc = $null; id = $null; provider = $null; recordId = $null; values = $null
      error = "$($_.FullyQualifiedErrorId): $_"
    }
    return
  }
  foreach ($e in $events) {
    New-LabObject @{
      timeUtc = Format-LabUtc $e.TimeCreated; id = $e.Id; provider = $e.ProviderName
      recordId = $e.RecordId
      values = (@($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ')
      error = $null
    }
  }
}

# [CLM] The agent's Application-log entries (1000 to 1003, install.md:675, :781) and the
# service control manager's System-log entries that name the service, in a window.
function Get-LabServiceEvents {
  param([datetime]$FromUtc, [datetime]$ToUtc)
  'Application, source CyberGuardAgent:'
  Get-LabEvents -LogName 'Application' -ProviderName 'CyberGuardAgent' -FromUtc $FromUtc -ToUtc $ToUtc |
    Format-List | Out-String -Width 4096
  'System, Service Control Manager, entries naming CyberGuard:'
  Get-LabEvents -LogName 'System' -ProviderName 'Service Control Manager' -FromUtc $FromUtc -ToUtc $ToUtc |
    Where-Object { "$($_.values)" -match 'CyberGuard' -or $null -ne $_.error } |
    Format-List | Out-String -Width 4096
}

# [CLM] Whether a 4624's target is an account the agent leaves out, as the agent decides it
# (agent/cg-agent/src/logon/mod.rs:195-205, SPEC-020, Operational, item 2): a system or virtual
# account by SID, or a computer account by its trailing $.
function Test-LabExcludedTarget {
  param([string]$Sid, [string]$Name)
  if ($Sid -eq 'S-1-5-18' -or $Sid -eq 'S-1-5-19' -or $Sid -eq 'S-1-5-20') { return $true }
  foreach ($prefix in @('S-1-5-80-', 'S-1-5-82-', 'S-1-5-83-', 'S-1-5-84-', 'S-1-5-90-',
      'S-1-5-96-')) {
    if ($Sid.StartsWith($prefix)) { return $true }
  }
  if ([string]::IsNullOrEmpty($Name)) { return $false }
  $Name.EndsWith('$')
}

# FullLanguage. The Security log's 4624 and 4625 records of a window, the events the agent
# subscribes to (agent/cg-agent/src/logon/subscription.rs:56), each with what the agent makes
# of it: unusable without a TargetUserSid, excluded for a 4624 of an account not a person's
# (mod.rs:134-150). systemTime is the record's TimeCreated/@SystemTime, the agent's `time`.
function Get-LabLogonRecords {
  param([datetime]$FromUtc, [datetime]$ToUtc)
  $events = @()
  try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'; Id = 4624, 4625; StartTime = $FromUtc; EndTime = $ToUtc
      } -ErrorAction Stop)
  } catch {
    if ("$($_.FullyQualifiedErrorId)" -like 'NoMatchingEventsFound*') { return }
    New-LabObject @{
      systemTime = $null; eventId = $null; recordId = $null; logonType = $null
      targetUserSid = $null; targetUserName = $null; targetDomainName = $null
      unusable = $null; excluded = $null; error = "$($_.FullyQualifiedErrorId): $_"
    }
    return
  }
  foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in @($x.Event.EventData.Data)) { $data[$d.GetAttribute('Name')] = $d.InnerText }
    $sid = $data['TargetUserSid']
    $name = $data['TargetUserName']
    $type = $null
    if ($data['LogonType'] -match '^[0-9]+$') { $type = [int]$data['LogonType'] }
    $unusable = [string]::IsNullOrEmpty($sid)
    $excluded = $false
    if (-not $unusable -and $e.Id -eq 4624) { $excluded = Test-LabExcludedTarget $sid $name }
    New-LabObject @{
      systemTime = $x.Event.System.TimeCreated.GetAttribute('SystemTime'); eventId = $e.Id
      recordId = $e.RecordId; logonType = $type; targetUserSid = $sid; targetUserName = $name
      targetDomainName = $data['TargetDomainName']; unusable = $unusable; excluded = $excluded
      error = $null
    }
  }
}

# FullLanguage. Writes a window's logon records to logon-records.jsonl and prints their counts,
# before and after -SplitUtc when given; returns the counts.
function Save-LabLogonRecords {
  param($Run, [datetime]$FromUtc, [datetime]$ToUtc, $SplitUtc)
  $records = @(Get-LabLogonRecords -FromUtc $FromUtc -ToUtc $ToUtc)
  foreach ($r in $records) { Add-LabJsonLine $Run 'logon-records.jsonl' $r }
  $counts = @{ records = 0; unusable = 0; excluded = 0; expected = 0; errors = 0
    expectedBefore = 0; expectedAfter = 0 }
  foreach ($r in $records) {
    if ($null -ne $r.error) { $counts.errors++; "error: $($r.error)"; continue }
    $counts.records++
    if ($r.unusable) { $counts.unusable++; continue }
    if ($r.excluded) { $counts.excluded++; continue }
    $counts.expected++
    if ($null -ne $SplitUtc) {
      # SystemTime may carry 9 fractional digits; DateTime reads 7.
      $recordTime = ([datetime]($r.systemTime -replace '(\.[0-9]{7})[0-9]+', '$1')).ToUniversalTime()
      if ($recordTime -lt ([datetime]$SplitUtc).ToUniversalTime()) {
        $counts.expectedBefore++
      } else {
        $counts.expectedAfter++
      }
    }
    '{0} {1} type {2} {3}\{4} {5}' -f $r.systemTime, $r.eventId, $r.logonType,
    $r.targetDomainName, $r.targetUserName, $r.targetUserSid
  }
  'records {0}; unusable {1}; excluded by the agent''s rule {2}; expected on the server {3}' -f
  $counts.records, $counts.unusable, $counts.excluded, $counts.expected
  if ($null -ne $SplitUtc) {
    'expected before {0}: {1}; after it: {2}' -f (Format-LabUtc $SplitUtc), $counts.expectedBefore,
    $counts.expectedAfter
  }
  New-LabObject $counts
}

# [CLM] The allow entries of an SDDL's DACL whose trustee is neither SYSTEM nor Administrators
# and that are not inherit-only: the accounts the DACL opens the object to. The reading stops at
# a conditional entry, whose parentheses it does not follow; the full SDDL is kept beside it.
function Get-LabOtherTrustees {
  param([string]$Sddl)
  if ([string]::IsNullOrEmpty($Sddl)) { return }
  if ($Sddl -notmatch 'D:[A-Z]*((\([^()]*\))*)') { return }
  $entries = $Matches[1]
  if ([string]::IsNullOrEmpty($entries)) { return }
  foreach ($ace in ($entries.Trim('(', ')') -split '\)\(')) {
    $f = $ace -split ';'
    if ($f.Count -lt 6) { $ace; continue }
    $trustee = $f[5]
    if ($f[0] -ne 'A') { continue }
    if ($f[1] -match 'IO') { continue }
    if ($trustee -in @('SY', 'BA', 'S-1-5-18', 'S-1-5-32-544')) { continue }
    $ace
  }
}

# [CLM] The paths of the agent's custody whose owner and DACL the experiments read
# (install.md:746-750, :484), from %ProgramData% down.
function Get-LabCustodyPaths {
  $agent = Get-LabAgentDir
  @(
    $env:ProgramData,
    (Join-Path $env:ProgramData 'CyberGuard'),
    $agent,
    (Join-Path $agent 'agent.toml'),
    (Join-Path $agent 'agent.toml.setup'),
    (Join-Path $agent 'server-ca.pem'),
    (Join-Path $agent 'identity'),
    (Join-Path $agent 'identity\cert.pem'),
    (Join-Path $agent 'identity\key.dat'),
    (Join-Path $agent 'identity\identity.json'),
    (Join-Path $agent 'logs'),
    (Join-Path $agent 'logs\agent.jsonl')
  )
}

# [CLM] Each custody path's owner and DACL as Get-Acl reads them, and the entries that open it to
# another account. Get-Acl reads through MARTA, which can recompute a DACL against its parent;
# the custody verb's show reads the stored descriptor (install.md:571).
function Get-LabAclReading {
  foreach ($path in @(Get-LabCustodyPaths)) {
    $exists = Test-Path -LiteralPath $path
    if (-not $exists) {
      New-LabObject @{ path = $path; exists = $false; owner = $null; sddl = $null; others = $null; error = $null }
      continue
    }
    try {
      $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
      $others = @(Get-LabOtherTrustees $acl.Sddl) -join ' '
      New-LabObject @{ path = $path; exists = $true; owner = $acl.Owner; sddl = $acl.Sddl; others = $others; error = $null }
    } catch {
      New-LabObject @{ path = $path; exists = $true; owner = $null; sddl = $null; others = $null; error = "$($_.FullyQualifiedErrorId): $_" }
    }
  }
}

# [CLM] Runs the setup as install.md:422-426 does, with Start-Process -Wait -PassThru, Burn's log
# in the run's folder, then prints its exit code and the result lines of Burn's log
# (install.md:633-641). Returns the exit code, or $null when it did not run.
function Invoke-LabSetup {
  param($Run, [string]$SetupPath, [string[]]$Arguments, [string]$Label)
  $burnLog = Join-Path $Run.Dir ('burn-{0}.log' -f $Label)
  $setupArgs = @($Arguments) + @('-log', $burnLog)
  $raw = Invoke-LabStep $Run ('setup-' + $Label) ('{0} {1}' -f $SetupPath, ($setupArgs -join ' ')) {
    $p = Start-Process -FilePath $SetupPath -ArgumentList $setupArgs -Wait -PassThru
    'setup exit code: {0} (0x{0:x})' -f $p.ExitCode
    [int]$p.ExitCode
    if (Test-Path -LiteralPath $burnLog) {
      Select-String -LiteralPath $burnLog -Pattern 'Applied execute package', 'Apply complete', 'Exit code' |
        ForEach-Object { $_.Line }
    } else {
      "no Burn log at $burnLog"
    }
  }
  $code = $null
  foreach ($o in @($raw)) { if ($o -is [int]) { $code = $o } }
  $code
}

# FullLanguage. The custody verb's inputs' directory and its executable, as install.md:521-547
# creates and checks them, or the ones already there, checked the same way. True when both
# print what the runbook expects.
function Initialize-LabCustodyDirectory {
  param($Run, [string]$Dir, [string]$Asset, [string]$Sha256)
  $raw = Invoke-LabStep $Run 'custody-directory' "the custody verb's directory $Dir (install.md:521-547)" {
    if (Test-Path -LiteralPath $Dir) {
      "$Dir exists: read as it is"
    } else {
      $security = New-Object System.Security.AccessControl.DirectorySecurity
      $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
      $null = [System.IO.Directory]::CreateDirectory($Dir, $security)
    }
    $item = Get-Item -Force -LiteralPath $Dir
    '{0} {1} {2}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'),
    @(Get-ChildItem -Force -LiteralPath $Dir).Count
    $exe = Join-Path $Dir 'cg-setup.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
      if ([string]::IsNullOrEmpty($Asset)) { 'no cg-setup.exe in the directory, and no -CustodyAsset' }
      else {
        $fileSecurity = New-Object System.Security.AccessControl.FileSecurity
        $fileSecurity.SetSecurityDescriptorSddlForm('O:BA')
        $bytes = [System.IO.File]::ReadAllBytes($Asset)
        $file = New-Object System.IO.FileStream($exe, [System.IO.FileMode]::CreateNew,
          [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096,
          [System.IO.FileOptions]::None, $fileSecurity)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Close()
      }
    }
    if (Test-Path -LiteralPath $exe) {
      $exeItem = Get-Item -Force -LiteralPath $exe
      '{0} {1}' -f $exeItem.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access'),
      ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash -eq $Sha256)
    }
  }
  if ($Run.DryRun) { return $true }
  $dirOk = $false
  $exeOk = $false
  foreach ($line in @($raw)) {
    $s = "$line"
    if ($s.StartsWith($CgLabCustodyPrintsDirectory + ' ')) { $dirOk = $true }
    if ($s -ceq $CgLabCustodyPrintsExecutable) { $exeOk = $true }
  }
  if (-not ($dirOk -and $exeOk)) {
    Write-LabNote $Run ('the custody directory or its executable does not print what install.md:532 and ' +
      ':549 expect; the verb is not run')
  }
  $dirOk -and $exeOk
}

# [CLM] The custody verb (install.md:566-602): show without -Mode, a dry run with -Mode, the act
# with -Mode and -Plan. Returns its lines; its exit code is the step's last line.
function Invoke-LabCustody {
  param($Run, [string]$Exe, [string]$Mode, [string]$Plan, [string]$Label)
  $verbArgs = @('custody')
  if (-not [string]::IsNullOrEmpty($Mode)) { $verbArgs += "--mode=$Mode" }
  if (-not [string]::IsNullOrEmpty($Plan)) { $verbArgs += "--plan=$Plan" }
  $raw = Invoke-LabStep $Run ('custody-' + $Label) ('{0} {1}' -f $Exe, ($verbArgs -join ' ')) {
    & $Exe @verbArgs
    "custody exit code: $LASTEXITCODE"
  }
  , $raw
}

# [CLM] The word after a keyword at the start of one of the verb's lines: `mode` gives the
# endpoint's mode, `plan` the dry run's 32 digits (install.md:571, :590).
function Get-LabCustodyWord {
  param($Lines, [string]$Keyword)
  foreach ($line in @($Lines)) {
    $s = "$line"
    if ($s -match ('^' + $Keyword + ' ([^ ]+)')) { return $Matches[1] }
  }
  $null
}

# [CLM] The verb's lines that the runbook says to read before acting (install.md:592-593).
function Get-LabCustodyFlags {
  param($Lines)
  foreach ($line in @($Lines)) {
    $s = "$line"
    if ($s -match '^(not-repaired|identity|may-hold-identity|act) ') { $s }
  }
}
