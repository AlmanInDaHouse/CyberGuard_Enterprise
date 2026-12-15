<#
E7 of step 7's validation plan: the Event Log service restarted (debt #50).
docs/product/validation-plan.md:420-430 (E7) and :253-274 (The evidence); the risk it reads is
SPEC-020's (docs/specs/SPEC-020-agent-logon-telemetry-windows-security-log.md:292): what EvtNext
returns, and what the agent does, after the Event Log service restarts.

On V-10 and V-2019 (V-11 where there is no V-10, validation-plan.md:181-182), domain members with
the agent installed by the setup, enrolled and reporting, in an elevated Windows PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e7-eventlog-restart.ps1 -LabHost <name>
    -Machine V-10 -Commit <sha> -Tree <sha> -LogonUser <DOMAIN>\<user>
    [-LogonMethod Console|LogonUser] [-FailedLogonProbe] [-SettleSeconds 30]
    [-LogonWaitSeconds 600] [-ObserveSeconds 120] [-SetupPath <setup>]
    [-EvidenceRoot C:\cg-evidence] [-DryRun]

The plan's three steps, in one run:
1. The agent runs and reports logons: its service, its id and its subscription line are read,
   and with -FailedLogonProbe a failed network logon of a random name is made first, as
   auth_ac_013 makes one, so that the server's rows show the subscription working before.
2. Restart-Service EventLog -Force, with the Event Log service's process before and after.
3. A domain user's interactive logon: with -LogonMethod Console (the default) the operator signs
   in -LogonUser at the machine's console while the script waits for its 4624; with LogonUser
   the script asks for that user's lab password and makes a type 2 logon with LogonUserW, and
   closes its token. With -FailedLogonProbe a second failed logon follows the restart.
The readings: the window's 4624 and 4625 records, each marked as the agent treats it
(logon-records.jsonl); the agent's log lines of the window (agent-log.jsonl), its subscription
lines counted; the System log's 6005 and 6006 and the Security log's 1100; the agent's service
and Application-log entries. Whether the logon reached the server is read on S with
lab-server-reading.sh's `logons` reading for the window this run prints, and compared with
compare-logons.mjs, split at the restart. A logon not delivered with nothing logged is #50's
defect (validation-plan.md:428-430).

It changes the machine by the restart of the Event Log service alone, which also stops the
services that depend on it; their states before and after are recorded.

Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
#>
[CmdletBinding()]
param(
  [string]$LabHost,
  [string]$Machine,
  [string]$Commit,
  [string]$Tree,
  [string]$LogonUser,
  [string]$LogonMethod = 'Console',
  [switch]$FailedLogonProbe,
  [int]$SettleSeconds = 30,
  [int]$LogonWaitSeconds = 600,
  [int]$ObserveSeconds = 120,
  [string]$SetupPath,
  [string]$EvidenceRoot = 'C:\cg-evidence',
  [switch]$DryRun
)

# The lab guard (README.md): -LabHost names this computer and the lab marker exists, or nothing
# runs, so that the script never acts on the development host.
$labMarker = 'C:\cg-lab\lab-host.marker'
if ([string]::IsNullOrEmpty($LabHost) -or ($LabHost -ne $env:COMPUTERNAME) -or
  -not (Test-Path -LiteralPath $labMarker -PathType Leaf)) {
  Write-Host (('refused: -LabHost must name this computer ({0}) and {1} must exist; the lab''s ' +
      'scripts run on a lab machine alone') -f $env:COMPUTERNAME, $labMarker)
  exit 3
}

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

Assert-LabLabel 'Machine' $Machine
Assert-LabSha 'Commit' $Commit
Assert-LabSha 'Tree' $Tree
Assert-LabEvidenceRoot $EvidenceRoot
if ($LogonUser -notmatch '^[A-Za-z0-9-]+\\[^\\ ]+$') {
  Stop-LabUsage '-LogonUser is the lab domain user as DOMAIN\name, with the NetBIOS domain name'
}
if ($LogonMethod -ne 'Console' -and $LogonMethod -ne 'LogonUser') {
  Stop-LabUsage '-LogonMethod is Console or LogonUser'
}
if ($SettleSeconds -lt 0 -or $LogonWaitSeconds -lt 30 -or $ObserveSeconds -lt 35) {
  Stop-LabUsage ('-SettleSeconds is 0 or more, -LogonWaitSeconds 30 or more, -ObserveSeconds 35 ' +
    'or more (a heartbeat goes at least every 30 s, install.md:689)')
}
if (-not [string]::IsNullOrEmpty($SetupPath)) { Assert-LabFile 'SetupPath' $SetupPath $DryRun.IsPresent }

$run = New-LabRun -Experiment 'e7' -Machine $Machine -Phase 'run' -EvidenceRoot $EvidenceRoot `
  -DryRun $DryRun.IsPresent
Assert-LabElevated $run

# The values the steps read; a dry run keeps the placeholders.
$state = @{
  agentId = '<agent id>'; agentPidBefore = $null; agentPidAfter = $null
  eventLogPidBefore = $null; eventLogPidAfter = $null; causedLogon = $null; counts = $null
  subscriptionOpened = 0; subscriptionFailed = @(); logonTargetLines = 0
}

# A failed network logon of a random name, as auth_ac_013 makes one (SPEC-020): net use exits 2.
function Invoke-E7FailedLogon {
  $user = 'cglab' + (Get-Random -Minimum 100000 -Maximum 999999)
  $password = 'x' + (Get-Random) + 'Z!'
  $null = & net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1
  $null = & net.exe use '\\127.0.0.1\IPC$' "/user:$user" $password 2>&1
  "net use exit code: $LASTEXITCODE (2 is the failed logon expected)"
  $null = & net.exe use '\\127.0.0.1\IPC$' /delete /y 2>&1
  "random user name: $user, at $(Format-LabUtc (Get-LabUtcNow))"
}

# LogonUserW with LOGON32_LOGON_INTERACTIVE (2) for the lab domain user; the token is closed at
# once. The password stays a SecureString until the call, and its unmanaged copy is zeroed.
$e7LogonSource = @'
using System;
using System.Runtime.InteropServices;
public static class CgLabE7Logon {
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  private static extern bool LogonUserW(string user, string domain, IntPtr password, int type,
    int provider, out IntPtr token);
  [DllImport("kernel32.dll", SetLastError = true)]
  private static extern bool CloseHandle(IntPtr handle);
  public static int Interactive(string user, string domain, IntPtr password) {
    IntPtr token;
    if (!LogonUserW(user, domain, password, 2, 0, out token)) {
      return Marshal.GetLastWin32Error();
    }
    CloseHandle(token);
    return 0;
  }
}
'@
function Invoke-E7LogonUser {
  param([string]$User)
  $parts = $User -split '\\', 2
  $credential = Get-Credential -UserName $User -Message 'E7: the lab domain user to log on (type 2)'
  if ($null -eq $credential) { 'no credential given: no logon made'; return }
  if (-not ('CgLabE7Logon' -as [type])) { Add-Type -TypeDefinition $e7LogonSource }
  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($credential.Password)
  try {
    $code = [CgLabE7Logon]::Interactive($parts[1], $parts[0], $pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer)
  }
  "LogonUserW at $(Format-LabUtc (Get-LabUtcNow)): $code (0: a logon made and its token closed; " +
  'otherwise the Win32 error)'
}

Write-LabMachineRecord $run $Commit $Tree $SetupPath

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
  Get-Service -Name 'EventLog' -DependentServices | Select-Object Name, Status | Format-Table -AutoSize
}
$null = Invoke-LabStep $run 'audit-policy' 'the Logon and Account Lockout audit policy (install.md:711-716)' {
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
$null = Invoke-LabStep $run 'restart-eventlog' 'Restart-Service EventLog -Force (validation-plan.md:425)' {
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

if ($LogonMethod -eq 'Console') {
  $null = Invoke-LabStep $run 'domain-logon' "wait up to $LogonWaitSeconds s for $LogonUser's logon at the console" {
    # Write-Host shows the request at once; the step's output is shown when the step ends.
    $request = ("Sign in $LogonUser at this machine's console now (Switch user, from Ctrl+Alt+Del: " +
      "the VM viewer's Send key menu), then sign it out and come back to this session.")
    Write-Host $request
    $request
    $deadline = (Get-LabUtcNow).AddSeconds($LogonWaitSeconds)
    while ((Get-LabUtcNow) -lt $deadline) {
      $found = @(Get-LabLogonRecords -FromUtc $restartEnd -ToUtc (Get-LabUtcNow) | Where-Object {
          $_.eventId -eq 4624 -and -not $_.excluded -and
          ('{0}\{1}' -f $_.targetDomainName, $_.targetUserName) -eq $LogonUser
        })
      if ($found.Count -gt 0) {
        $state.causedLogon = $found[0]
        $found[0] | Format-List
        break
      }
      Start-Sleep -Seconds 5
    }
    if ($null -eq $state.causedLogon) { "no 4624 of $LogonUser within $LogonWaitSeconds s" }
  }
} else {
  $null = Invoke-LabStep $run 'domain-logon' "$LogonUser's interactive logon by LogonUserW (type 2)" {
    Invoke-E7LogonUser $LogonUser
    Start-Sleep -Seconds 5
    $found = @(Get-LabLogonRecords -FromUtc $restartEnd -ToUtc (Get-LabUtcNow) | Where-Object {
        $_.eventId -eq 4624 -and ('{0}\{1}' -f $_.targetDomainName, $_.targetUserName) -eq $LogonUser
      })
    if ($found.Count -gt 0) { $state.causedLogon = $found[0]; $found[0] | Format-List }
    else { "no 4624 of $LogonUser after the restart" }
  }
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
$run.Summary.next = @(
  ('on S: lab-server-reading.sh --lab-host <S> --project-dir <bundle dir> --evidence <folder> ' +
    "logons --agent-id $($state.agentId) --from $fromMs --to $toMs"),
  ('on the development host: node harness/lab/policy/compare-logons.mjs --endpoint ' +
    "<this run>\logon-records.jsonl --server <the logons reading's .jsonl> --split $splitMs")
)
Save-LabSummary $run
exit 0
