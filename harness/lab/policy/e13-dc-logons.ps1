<#
E13 of step 7's validation plan, its first reading: the agent on the domain controller, and its
capture of the domain's logons. docs/product/validation-plan.md:715-716 (E13, the agent on DC),
:230 (DC's role), :1043-1044 (Manuel's D6) and :450-476 (The evidence).

E2's installation and E3's timing on DC run from their own scripts, from a checkpoint of DC
(validation-plan.md:715-716); this script reads what follows them, in an elevated Windows
PowerShell 5.1 on DC with the agent installed and enrolled:

  powershell -NoProfile -ExecutionPolicy Bypass -File e13-dc-logons.ps1 -ParameterFile <DC's
    parameter file> [-WindowSeconds 600] [-SettleSeconds 60] [-DryRun]

The lab guard runs first (README.md): the mark names DC and this computer, and the parameter
file is DC's. The parameter file gives commit, tree, evidenceRoot, setupSource and setupSha256.

It records the computer's domain role and its local accounts as CIM lists them (a controller has
none of its own), the effective audit policy of the Logon and Account Lockout subcategories
(install.md:760-765) and of the account-logon ones a controller writes, the agent's service and
id; then it opens a window of -WindowSeconds during which the operator signs domain users in and
out on the members (a wrong password once among them), waits -SettleSeconds for the agent to
deliver, and reads: DC's 4624 and 4625 records of the window, each marked as the agent treats it
(logon-records.jsonl), the counts of the domain's Kerberos and NTLM events that the agent does
not subscribe to (4768, 4769, 4771, 4776), the agent's log lines and its Application-log
entries. The server's side is lab-server-reading.sh's `logons` reading of the window, compared
with compare-logons.mjs. It changes nothing.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [int]$WindowSeconds = 600,
  [int]$SettleSeconds = 60,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869): nothing runs before it.
$lab = Assert-LabHost -Roles @('DC') -ParameterFile $ParameterFile
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup
if ($WindowSeconds -lt 60 -or $SettleSeconds -lt 35) {
  Stop-LabUsage '-WindowSeconds is 60 or more, -SettleSeconds 35 or more'
}

Assert-LabElevated $dry
if (-not $dry) {
  $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
  if ($role -ne 4 -and $role -ne 5) { Stop-LabRefusal "this computer's domain role is $role, not a domain controller (4 or 5)" }
}
$run = New-LabRun -Experiment 'e13' -Machine $lab.Role -Phase 'dc-logons' -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$state = @{ agentId = '<agent id>'; counts = $null; accountLogons = @() }

Write-LabMachineRecord $run $values.Commit $values.Tree $values.SetupPath

$null = Invoke-LabStep $run 'controller' 'the domain role, and the local accounts CIM lists' {
  Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name, Domain, DomainRole | Format-List
  $local = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')
  "accounts with LocalAccount=True: $($local.Count)"
}
$null = Invoke-LabStep $run 'audit-policy' 'the effective audit policy: Logon, Account Lockout (install.md:760-765), and the account-logon subcategories' {
  & auditpol.exe /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030},{0CCE9217-69AE-11D9-BED3-505054503030}" /r
  "auditpol exit code: $LASTEXITCODE"
  & auditpol.exe /get /subcategory:"{0CCE923F-69AE-11D9-BED3-505054503030},{0CCE9242-69AE-11D9-BED3-505054503030},{0CCE9240-69AE-11D9-BED3-505054503030}" /r
  "auditpol exit code: $LASTEXITCODE (Credential Validation, Kerberos Authentication Service, Kerberos Service Ticket Operations)"
  $perUser = @(& auditpol.exe /list /user /v /r | Select-String 'S-1-')
  "auditpol exit code: $LASTEXITCODE; accounts with a per-user audit policy: $($perUser.Count)"
}
$null = Invoke-LabStep $run 'agent' 'the agent service, its id and its subscription lines' {
  Get-LabServiceReading | Format-List
  $state.agentId = Get-LabAgentId
  "agent id: $($state.agentId)"
  Get-LabAgentLogLines -FromUtc (Get-LabUtcNow) -ToUtc (Get-LabUtcNow) -All |
    Where-Object { $_ -match '"Security log subscription (opened|failed)' } | Select-Object -Last 5
}

$windowStart = Get-LabUtcNow
$null = Invoke-LabStep $run 'window' "a window of $WindowSeconds s for domain logons on the members" {
  # Write-Host shows the request at once; the step's output is shown when the step ends.
  $request = ("From now until $(Format-LabUtc ((Get-LabUtcNow).AddSeconds($WindowSeconds))): sign " +
    'domain users in and out on the members (V-10, V-11, V-2019, PE), one of them once with a ' +
    'wrong password.')
  Write-Host $request
  $request
  Start-Sleep -Seconds $WindowSeconds
  "window closed at $(Format-LabUtc (Get-LabUtcNow))"
}
$null = Invoke-LabStep $run 'settle' "wait $SettleSeconds s for the agent to deliver" {
  Start-Sleep -Seconds $SettleSeconds
}
$windowEnd = Get-LabUtcNow

$null = Invoke-LabStep $run 'logon-records' 'DC''s 4624 and 4625 records of the window, as the agent treats each' {
  $c = @(Save-LabLogonRecords $run $windowStart $windowEnd $null)
  $c
  $state.counts = $c[-1]
}
$null = Invoke-LabStep $run 'account-logons' 'the counts of 4768, 4769, 4771 and 4776, which the agent does not subscribe to' {
  foreach ($id in @(4768, 4769, 4771, 4776)) {
    $events = @(Get-LabEvents -LogName 'Security' -Id $id -FromUtc $windowStart -ToUtc $windowEnd)
    $failed = @($events | Where-Object { $null -ne $_.error })
    $line = "event $id`: $($events.Count - $failed.Count)"
    if ($failed.Count -gt 0) { $line += "; query error: $($failed[0].error)" }
    $state.accountLogons += $line
    $line
  }
}
$null = Invoke-LabStep $run 'agent-log' 'the agent''s log lines of the window' {
  $lines = @(Get-LabAgentLogLines -FromUtc $windowStart -ToUtc $windowEnd)
  foreach ($line in $lines) {
    if (-not $run.DryRun) {
      $line | Out-File -FilePath (Join-Path $run.Dir 'agent-log.jsonl') -Append -Encoding utf8
    }
  }
  "agent log lines in the window: $($lines.Count)"
  $lines | Where-Object { $_ -match '"target":"cg_agent::logon"|"level":"(WARN|ERROR)"' }
}
$null = Invoke-LabStep $run 'agent-after' 'the agent service and its Application-log entries' {
  Get-LabServiceReading | Format-List
  Get-LabServiceEvents -FromUtc $windowStart -ToUtc (Get-LabUtcNow)
}

$fromMs = ConvertTo-LabUnixMs $windowStart
$toMs = ConvertTo-LabUnixMs $windowEnd
$run.Summary.agentId = $state.agentId
$run.Summary.window = @{ fromUtc = (Format-LabUtc $windowStart); toUtc = (Format-LabUtc $windowEnd)
  fromMs = $fromMs; toMs = $toMs }
$run.Summary.logonCounts = $state.counts
$run.Summary.accountLogonCounts = $state.accountLogons
$run.Summary.next = @(
  ('on S: sudo bash lab-server-reading.sh --params <H3''s parameter file> ' +
    "logons --agent-id $($state.agentId) --from $fromMs --to $toMs"),
  ('on the development host: node harness/lab/policy/compare-logons.mjs --endpoint ' +
    '<this run>\logon-records.jsonl --server <the logons reading''s .jsonl>')
)
Save-LabSummary $run
exit 0
