<#
E7 of step 7's validation plan: the Event Log service restarted (debt #50).
docs/product/validation-plan.md:625-635 (E7), :123 (E7 on PE, in the lab of 2026-12-20) and
:450-476 (The evidence); the risk it reads is SPEC-020's
(docs/specs/SPEC-020-agent-logon-telemetry-windows-security-log.md:292): what EvtNext returns,
and what the agent does, after the Event Log service restarts.

On V-10 and V-2019 (V-11 where there is no V-10, validation-plan.md:365-366), domain members, and
on PE, the workgroup computer of the lab of 2026-12-20 whose user is a standard local user
(:67-71), each with the agent installed by the setup, enrolled and reporting, in an elevated
Windows PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e7-eventlog-restart.ps1 -ParameterFile <this
    machine's parameter file> [-FailedLogonProbe] [-SettleSeconds 30] [-LogonWaitSeconds 600]
    [-ObserveSeconds 120] [-DryRun]

The lab guard runs first (README.md): the mark names V-10, V-11, V-2019 or PE and this computer,
and the parameter file is this machine's; it refuses on DC. The restart leaves the endpoint
working, so PE takes it (validation-plan.md:166-167). The parameter file gives commit, tree,
evidenceRoot, setupSource and setupSha256, and e7LogonUser, the user whose logon the run causes:
on a domain member the lab domain user as DOMAIN\name; on PE, which has no domain, the lab's
standard local user as COMPUTERNAME\name, this computer's name before the backslash, as the
user's 4624 names it (TargetDomainName).

The plan's three steps, in one run:
1. The agent runs and reports logons: its service, its id and its subscription line are read,
   and with -FailedLogonProbe a failed network logon of a random name is made first, as
   auth_ac_013 makes one, so that the server's rows show the subscription working before.
2. Restart-Service EventLog -Force, with the Event Log service's process before and after.
3. An interactive logon (validation-plan.md:631), the domain user's on a member and the local
   user's on PE (:123): the operator signs e7LogonUser in at the machine's console while the
   script waits for its 4624. The script handles no password. With -FailedLogonProbe a second
   failed logon follows the restart.
The readings: the window's 4624 and 4625 records, each marked as the agent treats it
(logon-records.jsonl); the agent's log lines of the window (agent-log.jsonl), its subscription
lines counted; the System log's 6005 and 6006 and the Security log's 1100; the agent's service
and Application-log entries. Whether the logon reached the server is read on S with
lab-server-reading.sh's `logons` reading for the window this run prints, and compared with
compare-logons.mjs, split at the restart. A logon not delivered with nothing logged is #50's
defect (validation-plan.md:633-635). No reading needs a domain or DC: the logons are this
machine's Security log's, and the clock's source is recorded as w32tm prints it.

It changes the machine by the restart of the Event Log service alone, which also stops the
services that depend on it; their states before and after are recorded, and none is started
again by the script. A virtual machine goes back to its checkpoint after the experiment. PE has
none: a dependent running before the restart and not at the run's end is named in the summary
(eventLogDependentsNotRunning), and its next lines then ask for PE's restart before the next
experiment.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [switch]$FailedLogonProbe,
  [int]$SettleSeconds = 30,
  [int]$LogonWaitSeconds = 600,
  [int]$ObserveSeconds = 120,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869, P1.5 and P1.6): nothing runs before it.
$lab = Assert-LabHost -Roles @('V-10', 'V-11', 'V-2019', 'PE') -ParameterFile $ParameterFile
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup
$LogonUser = Get-LabParam $lab 'e7LogonUser'
$onPE = ($lab.Role -ceq 'PE')
if ($onPE) {
  # A workgroup computer's local account: its 4624's TargetDomainName is the computer's name.
  if ($LogonUser -notmatch '^([A-Za-z0-9-]+)\\[^\\ ]+$' -or $Matches[1] -ne $env:COMPUTERNAME) {
    Stop-LabUsage ("e7LogonUser is, on PE, the lab's standard local user as $env:COMPUTERNAME\name, " +
      'this computer''s name before the backslash')
  }
} elseif ($LogonUser -notmatch '^[A-Za-z0-9-]+\\[^\\ ]+$') {
  Stop-LabUsage 'e7LogonUser is the lab domain user as DOMAIN\name, with the NetBIOS domain name'
}
if ($SettleSeconds -lt 0 -or $LogonWaitSeconds -lt 30 -or $ObserveSeconds -lt 35) {
  Stop-LabUsage ('-SettleSeconds is 0 or more, -LogonWaitSeconds 30 or more, -ObserveSeconds 35 ' +
    'or more (a heartbeat goes at least every 30 s, install.md:737)')
}

Assert-LabElevated $dry
$run = New-LabRun -Experiment 'e7' -Machine $lab.Role -Phase 'run' -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab

# The values the steps read; a dry run keeps the placeholders.
$state = @{
  agentId = '<agent id>'; agentPidBefore = $null; agentPidAfter = $null
  eventLogPidBefore = $null; eventLogPidAfter = $null; causedLogon = $null; counts = $null
  subscriptionOpened = 0; subscriptionFailed = @(); logonTargetLines = 0
  dependentsRunningBefore = @(); dependentsNotRunning = @()
}

# The Event Log service's dependents that are running, by name.
function Get-E7RunningDependents {
  @(Get-Service -Name 'EventLog' -DependentServices |
      Where-Object { "$($_.Status)" -eq 'Running' } | ForEach-Object { $_.Name })
}

# A failed network logon of a random name, as auth_ac_013 makes one (SPEC-020): net use exits 2.
# The password is a random throwaway of no account, so that the logon fails.
function Invoke-E7FailedLogon {
  $user = 'cglab' + (Get-Random -Minimum 100000 -Maximum 999999)
  $password = 'x' + (Get-Random) + 'Z!'
  $null = & net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1
  $null = & net.exe use '\\127.0.0.1\IPC$' "/user:$user" $password 2>&1
  "net use exit code: $LASTEXITCODE (2 is the failed logon expected)"
  $null = & net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1
  "random user name: $user, at $(Format-LabUtc (Get-LabUtcNow))"
}

Write-LabMachineRecord $run $values.Commit $values.Tree $values.SetupPath

$null = Invoke-LabStep $run 'agent-before' 'the agent service, its id and its subscription lines' {
  $s = Get-LabServiceReading
  $s | Format-List
  $state.agentPidBefore = $s.processId
  $state.agentId = Get-LabAgentId
  "agent id: $($state.agentId)"
  Get-LabAgentLogLines -FromUtc (Get-LabUtcNow) -ToUtc (Get-LabUtcNow) -All |
    Where-Object { $_ -match '"Security log subscription (opened|failed)' } |
    Select-Object -Last 5
}
$null = Invoke-LabStep $run 'eventlog-before' 'the Event Log service, its process and dependents' {
  $e = Get-LabServiceReading -Name 'EventLog'
  $e | Format-List
  $state.eventLogPidBefore = $e.processId
  $state.dependentsRunningBefore = @(Get-E7RunningDependents)
  Get-Service -Name 'EventLog' -DependentServices | Select-Object Name, Status | Format-Table -AutoSize
}
$null = Invoke-LabStep $run 'audit-policy' 'the Logon and Account Lockout audit policy (install.md:759-764)' {
  & auditpol.exe /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030},{0CCE9217-69AE-11D9-BED3-505054503030}" /r
  "auditpol exit code: $LASTEXITCODE"
  $perUser = @(& auditpol.exe /list /user /v /r | Select-String 'S-1-')
  "auditpol exit code: $LASTEXITCODE; accounts with a per-user audit policy: $($perUser.Count)"
}

$windowStart = Get-LabUtcNow
if ($FailedLogonProbe) {
  $null = Invoke-LabStep $run 'failed-logon-before' 'a failed network logon of a random name, before the restart' {
    Invoke-E7FailedLogon
    Start-Sleep -Seconds 15
  }
}

$restartStart = Get-LabUtcNow
$null = Invoke-LabStep $run 'restart-eventlog' 'Restart-Service EventLog -Force (validation-plan.md:630)' {
  "begin: $(Format-LabUtc (Get-LabUtcNow))"
  Restart-Service -Name 'EventLog' -Force
  "end: $(Format-LabUtc (Get-LabUtcNow))"
}
$restartEnd = Get-LabUtcNow
$null = Invoke-LabStep $run 'eventlog-after' 'the Event Log service, its dependents, and the agent, after the restart' {
  $e = Get-LabServiceReading -Name 'EventLog'
  $e | Format-List
  $state.eventLogPidAfter = $e.processId
  Get-Service -Name 'EventLog' -DependentServices | Select-Object Name, Status | Format-Table -AutoSize
  $s = Get-LabServiceReading
  $s | Format-List
  $state.agentPidAfter = $s.processId
}
$null = Invoke-LabStep $run 'settle' "wait $SettleSeconds s after the restart" {
  Start-Sleep -Seconds $SettleSeconds
  "waited until $(Format-LabUtc (Get-LabUtcNow))"
}
if ($FailedLogonProbe) {
  $null = Invoke-LabStep $run 'failed-logon-after' 'a failed network logon of a random name, after the restart' {
    Invoke-E7FailedLogon
  }
}

# PE is a physical computer, whose keyboard gives Ctrl+Alt+Del; a virtual machine's viewer sends it.
$secureKeys = "the VM viewer's Send key menu"
if ($onPE) { $secureKeys = "this computer's keyboard" }
$logonStep = 'domain-logon'
if ($onPE) { $logonStep = 'local-logon' }
$logonDescription = ("wait up to $LogonWaitSeconds s for $LogonUser's interactive logon at the " +
  'console (validation-plan.md:631, :123)')
$null = Invoke-LabStep $run $logonStep $logonDescription {
  # Write-Host shows the request at once; the step's output is shown when the step ends.
  $request = ("Sign in $LogonUser at this machine's console now (Switch user, from Ctrl+Alt+Del: " +
    "$secureKeys), then sign it out and come back to this session.")
  Write-Host $request
  $request
  $deadline = (Get-LabUtcNow).AddSeconds($LogonWaitSeconds)
  # A reading of the Security log can outlast the wait's end (one run of the lab of 2026-12-20 took
  # twice its limit), so the readings are timed.
  $readings = 0
  $longest = 0.0
  while ((Get-LabUtcNow) -lt $deadline) {
    $readFrom = Get-LabUtcNow
    $found = @(Get-LabLogonRecords -FromUtc $restartEnd -ToUtc (Get-LabUtcNow) | Where-Object {
        $_.eventId -eq 4624 -and -not $_.excluded -and
        ('{0}\{1}' -f $_.targetDomainName, $_.targetUserName) -eq $LogonUser
      })
    $took = ((Get-LabUtcNow) - $readFrom).TotalSeconds
    $readings++
    if ($took -gt $longest) { $longest = $took }
    if ($found.Count -gt 0) {
      # Its logon type is recorded with it: 2 at the console, 11 with cached credentials.
      $state.causedLogon = $found[0]
      $found[0] | Format-List
      break
    }
    Start-Sleep -Seconds 5
  }
  'readings of the Security log: {0}; the longest took {1:n1} s' -f $readings, $longest
  if ($null -eq $state.causedLogon) { "no 4624 of $LogonUser within $LogonWaitSeconds s" }
}

$null = Invoke-LabStep $run 'observe' "wait $ObserveSeconds s for the agent to deliver" {
  Start-Sleep -Seconds $ObserveSeconds
  "waited until $(Format-LabUtc (Get-LabUtcNow))"
}
$windowEnd = Get-LabUtcNow

$null = Invoke-LabStep $run 'logon-records' 'the window''s 4624 and 4625 records, as the agent treats each' {
  $c = @(Save-LabLogonRecords $run $windowStart $windowEnd $restartStart)
  $c
  $state.counts = $c[-1]
}
$null = Invoke-LabStep $run 'eventlog-events' 'System 6005 and 6006 (EventLog), Security 1100, in the window' {
  Get-LabEvents -LogName 'System' -ProviderName 'EventLog' -Id 6005, 6006 -FromUtc $windowStart -ToUtc $windowEnd |
    Format-List
  Get-LabEvents -LogName 'Security' -Id 1100 -FromUtc $windowStart -ToUtc $windowEnd | Format-List
}
$null = Invoke-LabStep $run 'agent-log' 'the agent''s log lines of the window, and its logon lines' {
  $lines = @(Get-LabAgentLogLines -FromUtc $windowStart -ToUtc $windowEnd)
  foreach ($line in $lines) {
    if (-not $run.DryRun) {
      $line | Out-File -FilePath (Join-Path $run.Dir 'agent-log.jsonl') -Append -Encoding utf8
    }
    if ($line -match '"target":"cg_agent::logon"') {
      $state.logonTargetLines++
      $line
      if ($line -match '"Security log subscription opened"') { $state.subscriptionOpened++ }
      if ($line -match '"Security log subscription failed') {
        try {
          $o = $line | ConvertFrom-Json
          $state.subscriptionFailed += ('{0} {1} {2}' -f $o.timestamp, $o.fields.operation, $o.fields.win32_code)
        } catch {
          $state.subscriptionFailed += "unparsed: $line"
        }
      }
    }
  }
  "agent log lines in the window: $($lines.Count); logon lines: $($state.logonTargetLines)"
}
$null = Invoke-LabStep $run 'agent-after' 'the agent service and its Application-log entries' {
  Get-LabServiceReading | Format-List
  Get-LabServiceEvents -FromUtc $windowStart -ToUtc (Get-LabUtcNow)
}
$dependentsDescription = 'the Event Log service''s dependents running before the restart and not now'
$null = Invoke-LabStep $run 'dependents-after' $dependentsDescription {
  Get-Service -Name 'EventLog' -DependentServices | Select-Object Name, Status | Format-Table -AutoSize
  $running = @(Get-E7RunningDependents)
  $state.dependentsNotRunning = @($state.dependentsRunningBefore | Where-Object { $running -notcontains $_ })
  "running before the restart: $($state.dependentsRunningBefore -join ', '); not running now: " +
  "$($state.dependentsNotRunning -join ', ')"
}

$fromMs = ConvertTo-LabUnixMs $windowStart
$toMs = ConvertTo-LabUnixMs $windowEnd
$splitMs = ConvertTo-LabUnixMs $restartStart
$run.Summary.agentId = $state.agentId
$run.Summary.window = @{ fromUtc = (Format-LabUtc $windowStart); toUtc = (Format-LabUtc $windowEnd)
  fromMs = $fromMs; toMs = $toMs }
$run.Summary.restart = @{ startUtc = (Format-LabUtc $restartStart); endUtc = (Format-LabUtc $restartEnd)
  startMs = $splitMs }
$run.Summary.eventLogProcess = @{ before = $state.eventLogPidBefore; after = $state.eventLogPidAfter }
$run.Summary.agentProcess = @{ before = $state.agentPidBefore; after = $state.agentPidAfter }
$run.Summary.causedLogon = $state.causedLogon
$run.Summary.logonCounts = $state.counts
$run.Summary.agentLogonLines = $state.logonTargetLines
$run.Summary.subscriptionOpenedLines = $state.subscriptionOpened
$run.Summary.subscriptionFailedLines = $state.subscriptionFailed
$run.Summary.eventLogDependentsRunningBefore = $state.dependentsRunningBefore
$run.Summary.eventLogDependentsNotRunning = $state.dependentsNotRunning
$run.Summary.next = @(
  ('on S: sudo bash lab-server-reading.sh --params <S''s parameter file> ' +
    "logons --agent-id $($state.agentId) --from $fromMs --to $toMs"),
  ('on the development host: node harness/lab/policy/compare-logons.mjs --endpoint ' +
    "<this run>\logon-records.jsonl --server <the logons reading's .jsonl> --split $splitMs")
)
if ($onPE -and $state.dependentsNotRunning.Count -gt 0) {
  # PE has no checkpoint to go back to: its restart gives its services their state at startup.
  $run.Summary.next += ('on PE: restart it before the next experiment; not running since the ' +
    "restart: $($state.dependentsNotRunning -join ', ')")
}
Save-LabSummary $run
exit 0
