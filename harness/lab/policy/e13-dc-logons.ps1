<#
E13 of step 7's validation plan, its first reading: the agent on the domain controller, and its
capture of the domain's logons. docs/product/validation-plan.md:510-511 (E13, the agent on DC),
:57 (DC's role), :650-651 (Manuel's D6) and :253-274 (The evidence).

E2's installation and E3's timing on DC run from their own scripts, from a checkpoint of DC
(validation-plan.md:510-511); this script reads what follows them, in an elevated Windows
PowerShell 5.1 on DC with the agent installed and enrolled:

  powershell -NoProfile -ExecutionPolicy Bypass -File e13-dc-logons.ps1 -LabHost <name>
    -Machine DC -Commit <sha> -Tree <sha> [-SetupPath <setup>] [-WindowSeconds 600]
    [-SettleSeconds 60] [-EvidenceRoot C:\cg-evidence] [-DryRun]

It records the computer's domain role and its local accounts as CIM lists them (a controller has
none of its own), the effective audit policy of the Logon and Account Lockout subcategories
(install.md:711-716) and of the account-logon ones a controller writes, the agent's service and
id; then it opens a window of -WindowSeconds during which the operator signs domain users in and
out on the members (a wrong password once among them), waits -SettleSeconds for the agent to
deliver, and reads: DC's 4624 and 4625 records of the window, each marked as the agent treats it
(logon-records.jsonl), the counts of the domain's Kerberos and NTLM events that the agent does
not subscribe to (4768, 4769, 4771, 4776), the agent's log lines and its Application-log
entries. The server's side is lab-server-reading.sh's `logons` reading of the window, compared
with compare-logons.mjs. It changes nothing.

Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
#>
[CmdletBinding()]
param(
  [string]$LabHost,
  [string]$Machine = 'DC',
  [string]$Commit,
  [string]$Tree,
  [string]$SetupPath,
  [int]$WindowSeconds = 600,
  [int]$SettleSeconds = 60,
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
$dry = $DryRun.IsPresent
if (-not [string]::IsNullOrEmpty($SetupPath)) { Assert-LabFile 'SetupPath' $SetupPath $dry }
if ($WindowSeconds -lt 60 -or $SettleSeconds -lt 35) {
  Stop-LabUsage '-WindowSeconds is 60 or more, -SettleSeconds 35 or more'
}

$run = New-LabRun -Experiment 'e13' -Machine $Machine -Phase 'dc-logons' -EvidenceRoot $EvidenceRoot -DryRun $dry
Assert-LabElevated $run
if (-not $dry) {
  $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
  if ($role -ne 4 -and $role -ne 5) { Stop-LabRefusal "this computer's domain role is $role, not a domain controller (4 or 5)" }
}
$state = @{ agentId = '<agent id>'; counts = $null; accountLogons = @() }

Write-LabMachineRecord $run $Commit $Tree $SetupPath

$null = Invoke-LabStep $run 'controller' 'the domain role, and the local accounts CIM lists' {
  Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name, Domain, DomainRole | Format-List
  $local = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')
  "accounts with LocalAccount=True: $($local.Count)"
}
$null = Invoke-LabStep $run 'audit-policy' 'the effective audit policy: Logon, Account Lockout (install.md:711-716), and the account-logon subcategories' {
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
  ('on S: lab-server-reading.sh --lab-host <S> --project-dir <bundle dir> --evidence <folder> ' +
    "logons --agent-id $($state.agentId) --from $fromMs --to $toMs"),
  ('on the development host: node harness/lab/policy/compare-logons.mjs --endpoint ' +
    '<this run>\logon-records.jsonl --server <the logons reading''s .jsonl>')
)
Save-LabSummary $run
exit 0
