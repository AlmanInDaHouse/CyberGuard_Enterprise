<#
E13 of step 7's validation plan, its second reading: sleep and resume, on the physical endpoint.
docs/product/validation-plan.md:717-718 (E13, sleep and resume), :234 and :239 (PE carries it),
:129 (in the lab of 2026-12-20), :1043-1045 (Manuel's D6) and :450-476 (The evidence); the
server's rule it reads is SPEC-025's
(docs/specs/SPEC-025-agent-certificate-renewal-revocation.md:167-169): a sleep moves the agent's
computed process start once, and raises no copy signal.

On PE, with the agent installed by the setup, enrolled and reporting, in an elevated Windows
PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e13-sleep-resume.ps1 -ParameterFile <PE's
    parameter file> [-MinSleepSeconds 300] [-MaxWaitSeconds 3600] [-ObserveSeconds 300] [-DryRun]

The lab guard runs first (README.md): the mark names PE and this computer, and the parameter file
is PE's. The parameter file gives commit, tree, evidenceRoot, setupSource and setupSha256.

It records the sleep states the machine offers (powercfg /a, recorded as it prints, not read)
and the requests that keep it awake, the agent's service, process and id; then the operator puts
PE to sleep from the Start menu (Power, Sleep), leaves it asleep at least -MinSleepSeconds (more
than SPEC-025's 120 s, so that the computed start moves) and wakes it. The script waits for the
resume's events, Power-Troubleshooter 1 or Kernel-Power 107 or 507, up to -MaxWaitSeconds, then
-ObserveSeconds more, and reads: the power events of the run (Kernel-Power 42, 107, 506, 507 and
Power-Troubleshooter 1, whose insertion strings give the sleep's and the wake's times), the
agent's log lines of the run (agent-log.jsonl: its heartbeats after the resume, refusals and
dropped batches), whether the service's process is the same, and its Application-log entries.
The server's side is lab-server-reading.sh's `heartbeats`, `events`, `agents` and `ingest-log`
readings, whose commands the summary gives: the heartbeats after the resume and their computed
start, the events of the gap and when they arrived, and no copy signal. It changes nothing.
It needs no domain and no DC: every reading is PE's own or S's, and PE's clock source, Windows'
default in the lab of 2026-12-20 (validation-plan.md:99-102), is recorded as w32tm prints it.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [int]$MinSleepSeconds = 300,
  [int]$MaxWaitSeconds = 3600,
  [int]$ObserveSeconds = 300,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869, P1.5 and P1.6): nothing runs before it.
$lab = Assert-LabHost -Roles @('PE') -ParameterFile $ParameterFile
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup
if ($MinSleepSeconds -lt 150 -or $MaxWaitSeconds -lt $MinSleepSeconds -or $ObserveSeconds -lt 60) {
  Stop-LabUsage ('-MinSleepSeconds is 150 or more (above SPEC-025''s 120 s), -MaxWaitSeconds at ' +
    'least that, -ObserveSeconds 60 or more')
}

Assert-LabElevated $dry
$run = New-LabRun -Experiment 'e13' -Machine $lab.Role -Phase 'sleep-resume' -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$state = @{ agentId = '<agent id>'; pidBefore = $null; pidAfter = $null; resume = $null
  heartbeatsAfter = 0; rejected = 0; dropped = 0 }

Write-LabMachineRecord $run $values.Commit $values.Tree $values.SetupPath

$null = Invoke-LabStep $run 'power' 'powercfg /a and /requests, recorded as printed' {
  & powercfg.exe /a
  "powercfg /a exit code: $LASTEXITCODE"
  & powercfg.exe /requests
  "powercfg /requests exit code: $LASTEXITCODE"
}
$null = Invoke-LabStep $run 'agent-before' 'the agent service, its process and its id' {
  $s = Get-LabServiceReading
  $s | Format-List
  $state.pidBefore = $s.processId
  $state.agentId = Get-LabAgentId
  "agent id: $($state.agentId)"
}

$runStart = Get-LabUtcNow
$null = Invoke-LabStep $run 'sleep' "the operator puts PE to sleep for at least $MinSleepSeconds s, then wakes it" {
  # Write-Host shows the request at once; the step's output is shown when the step ends.
  $request = ("Put this computer to sleep now (Start, Power, Sleep), leave it asleep at least " +
    "$MinSleepSeconds s, then wake it. The script waits up to $MaxWaitSeconds s for the resume.")
  Write-Host $request
  $request
  $deadline = (Get-LabUtcNow).AddSeconds($MaxWaitSeconds)
  while ((Get-LabUtcNow) -lt $deadline) {
    $resumed = @(Get-LabEvents -LogName 'System' -ProviderName 'Microsoft-Windows-Power-Troubleshooter' -Id 1 `
        -FromUtc $runStart -ToUtc (Get-LabUtcNow)) +
    @(Get-LabEvents -LogName 'System' -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 107, 507 `
        -FromUtc $runStart -ToUtc (Get-LabUtcNow))
    $resumed = @($resumed | Where-Object { $null -eq $_.error })
    if ($resumed.Count -gt 0) {
      $state.resume = $resumed[0]
      $resumed | Format-List
      break
    }
    Start-Sleep -Seconds 5
  }
  if ($null -eq $state.resume) { "no resume event within $MaxWaitSeconds s" }
  "resumed reading at $(Format-LabUtc (Get-LabUtcNow))"
}
$null = Invoke-LabStep $run 'observe' "wait $ObserveSeconds s after the resume" {
  Start-Sleep -Seconds $ObserveSeconds
}
$runEnd = Get-LabUtcNow

$null = Invoke-LabStep $run 'power-events' 'Kernel-Power 42, 107, 506, 507 and Power-Troubleshooter 1 of the run' {
  Get-LabEvents -LogName 'System' -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 42, 107, 506, 507 `
    -FromUtc $runStart -ToUtc $runEnd | Format-List
  Get-LabEvents -LogName 'System' -ProviderName 'Microsoft-Windows-Power-Troubleshooter' -Id 1 `
    -FromUtc $runStart -ToUtc $runEnd | Format-List
}
$null = Invoke-LabStep $run 'agent-log' 'the agent''s log lines of the run: heartbeats, refusals, dropped batches' {
  $lines = @(Get-LabAgentLogLines -FromUtc $runStart -ToUtc $runEnd)
  $resumeAt = $runEnd
  if ($null -ne $state.resume) { $resumeAt = ([datetime]$state.resume.timeUtc).ToUniversalTime() }
  foreach ($line in $lines) {
    if (-not $run.DryRun) {
      $line | Out-File -FilePath (Join-Path $run.Dir 'agent-log.jsonl') -Append -Encoding utf8
    }
    $t = $null
    if ($line -match '"timestamp":"([^"]+)"') { $t = ([datetime]$Matches[1]).ToUniversalTime() }
    if ($line -match '"signed heartbeat sent"' -and $null -ne $t -and $t -ge $resumeAt) { $state.heartbeatsAfter++ }
    if ($line -match '"signed envelope rejected by server"') { $state.rejected++; $line }
    if ($line -match '"batch dropped after repeated rejections"') { $state.dropped++; $line }
    if ($line -match '"level":"(WARN|ERROR)"') { $line }
  }
  "agent log lines in the run: $($lines.Count); heartbeats sent after the resume: $($state.heartbeatsAfter); " +
  "rejected: $($state.rejected); batches dropped: $($state.dropped)"
}
$null = Invoke-LabStep $run 'agent-after' 'the agent service, its process, and its Application-log entries' {
  $s = Get-LabServiceReading
  $s | Format-List
  $state.pidAfter = $s.processId
  "same process: $($state.pidBefore -eq $state.pidAfter)"
  Get-LabServiceEvents -FromUtc $runStart -ToUtc (Get-LabUtcNow)
}

$fromMs = ConvertTo-LabUnixMs $runStart
$toMs = ConvertTo-LabUnixMs $runEnd
$sinceUtc = $runStart.ToString("yyyy-MM-dd'T'HH':'mm':'ss'Z'")
$run.Summary.agentId = $state.agentId
$run.Summary.window = @{ fromUtc = (Format-LabUtc $runStart); toUtc = (Format-LabUtc $runEnd)
  fromMs = $fromMs; toMs = $toMs }
$run.Summary.resume = $state.resume
$run.Summary.agentProcess = @{ before = $state.pidBefore; after = $state.pidAfter }
$run.Summary.heartbeatsSentAfterResume = $state.heartbeatsAfter
$run.Summary.rejectedEnvelopes = $state.rejected
$run.Summary.droppedBatches = $state.dropped
$common = 'sudo bash lab-server-reading.sh --params <S''s parameter file>'
$run.Summary.next = @(
  "on S: $common heartbeats --agent-id $($state.agentId) --from $fromMs --to $toMs",
  "on S: $common events --agent-id $($state.agentId) --from $fromMs --to $toMs",
  "on S: $common agents --hostname $env:COMPUTERNAME",
  "on S: $common ingest-log --agent-id $($state.agentId) --since $sinceUtc"
)
Save-LabSummary $run
exit 0
