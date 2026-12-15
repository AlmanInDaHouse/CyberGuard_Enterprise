<#
E11 of step 7's validation plan: a changed service account.
docs/product/validation-plan.md:476-487 (E11) and :253-274 (The evidence); the host state comes
from docs/handoff-session-85.md:50-51 and roadmap step 7 (docs/product/roadmap.md:789).

On V-10 (V-11 where there is no V-10, validation-plan.md:181-182), a domain member with the agent
installed by the setup and enrolled, from a checkpoint, in an elevated Windows PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e11-service-account.ps1 -LabHost <name>
    -Machine V-10 -Commit <sha> -Tree <sha> -Phase Before|Change|Back -SetupPath <setup>
    [-Account <account>] [-EvidenceRoot C:\cg-evidence] [-DryRun]

- Before: the service's configuration (sc.exe qc, and Win32_Service), the agent's id and its
  identity lines.
- Change (the plan's step 1 and its first two readings): `sc.exe config CyberGuardAgent obj=`
  -Account, then the service stopped and started again with sc.exe; the service's codes and its
  log (Application- and System-log entries, the agent's log lines); then the setup run again
  without CG_BOOTSTRAP, whose result install.md:483 gives as 26.
- Back (the plan's last two readings): the runbook's ways back, each read: the installed
  version's setup with -repair (upgrade.md:280-292), before and after an administrator's
  `sc.exe config CyberGuardAgent obj= LocalSystem`, which no runbook gives (install.md:483 says
  to read the configuration); then the service, and whether the identity, sealed in machine scope
  (docs/specs/SPEC-002-agent-enrollment.md:260), is used again without a new enrollment: the
  agent's id after equals its id before, and no "enrollment response received" line follows.
  The server's side is lab-server-reading.sh's `agents` reading for the host.

-Account is NT AUTHORITY\LocalService, NT AUTHORITY\NetworkService, or a group managed service
account DOMAIN\name$, which the computer must be allowed to use (Install-ADServiceAccount) and
which sc.exe does not grant "Log on as a service": its refusal is then the reading. No account
with a password is taken: none is typed on a command line.

Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
#>
[CmdletBinding()]
param(
  [string]$LabHost,
  [string]$Machine,
  [string]$Commit,
  [string]$Tree,
  [string]$Phase,
  [string]$SetupPath,
  [string]$Account,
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

$phases = @('Before', 'Change', 'Back')
if ($phases -notcontains $Phase) { Stop-LabUsage ('-Phase is one of ' + ($phases -join ', ')) }
Assert-LabLabel 'Machine' $Machine
Assert-LabSha 'Commit' $Commit
Assert-LabSha 'Tree' $Tree
Assert-LabEvidenceRoot $EvidenceRoot
$dry = $DryRun.IsPresent
if ($Phase -ne 'Before') { Assert-LabFile 'SetupPath' $SetupPath $dry }
$managed = $false
if ($Phase -eq 'Change') {
  if ($Account -eq 'NT AUTHORITY\LocalService' -or $Account -eq 'NT AUTHORITY\NetworkService') {
    $managed = $false
  } elseif ($Account -match '^[A-Za-z0-9-]+\\[A-Za-z0-9_.-]+\$$') {
    $managed = $true
  } else {
    Stop-LabUsage ('-Account is NT AUTHORITY\LocalService, NT AUTHORITY\NetworkService or a group ' +
      'managed service account DOMAIN\name$')
  }
}

$run = New-LabRun -Experiment 'e11' -Machine $Machine -Phase $Phase -EvidenceRoot $EvidenceRoot -DryRun $dry
Assert-LabElevated $run
$phaseStart = $run.Started
$state = @{ agentId = '<agent id>'; service = $null; setupExitCode = $null; repairBefore = $null
  repairAfter = $null; identityBefore = @(); identityAfter = @() }

Write-LabMachineRecord $run $Commit $Tree $SetupPath

function Read-E11Configuration {
  param([string]$Label)
  $null = Invoke-LabStep $run "config-$Label" 'sc.exe qc CyberGuardAgent and Win32_Service' {
    & sc.exe qc CyberGuardAgent
    "sc.exe qc exit code: $LASTEXITCODE"
    $s = Get-LabServiceReading
    $s | Format-List
    $state.service = $s
  }
}

function Read-E11Log {
  param([string]$Label)
  $null = Invoke-LabStep $run "log-$Label" 'the service''s Application- and System-log entries, and the agent''s log lines, in this phase' {
    Get-LabServiceEvents -FromUtc $phaseStart -ToUtc (Get-LabUtcNow)
    $lines = @(Get-LabAgentLogLines -FromUtc $phaseStart -ToUtc (Get-LabUtcNow))
    "agent log lines in this phase: $($lines.Count)"
    $lines | Select-Object -Last 30
  }
}

switch ($Phase) {
  'Before' {
    Read-E11Configuration 'before'
    $null = Invoke-LabStep $run 'identity' 'the agent''s id and its identity and enrollment lines' {
      $state.agentId = Get-LabAgentId
      "agent id: $($state.agentId)"
      Get-LabAgentIdentityLines -FromUtc $phaseStart -ToUtc $phaseStart -All | Format-Table -AutoSize
    }
    $run.Summary.agentId = $state.agentId
    $run.Summary.service = $state.service
    $run.Summary.next = @('e11-service-account.ps1 -Phase Change -Account <account> -SetupPath <setup>')
  }
  'Change' {
    $obj = $Account
    $null = Invoke-LabStep $run 'config' "sc.exe config CyberGuardAgent obj= $obj (validation-plan.md:480-481)" {
      if ($managed) {
        # A managed service account takes no password (ChangeServiceConfig's lpPassword NULL).
        & sc.exe config CyberGuardAgent obj= $obj
      } else {
        # A built-in account takes an empty password; '""' reaches sc.exe as an empty argument.
        & sc.exe config CyberGuardAgent obj= $obj password= '""'
      }
      "sc.exe config exit code: $LASTEXITCODE"
    }
    Read-E11Configuration 'changed'
    $null = Invoke-LabStep $run 'restart' 'sc.exe stop, then sc.exe start, CyberGuardAgent' {
      & sc.exe stop CyberGuardAgent
      "sc.exe stop exit code: $LASTEXITCODE"
      Wait-LabServiceSettled -TimeoutSeconds 90 -StableSeconds 5
      & sc.exe start CyberGuardAgent
      "sc.exe start exit code: $LASTEXITCODE (1069: the account's logon refused)"
      Wait-LabServiceSettled -TimeoutSeconds 180 -StableSeconds 20
    }
    Read-E11Configuration 'restarted'
    Read-E11Log 'restarted'
    $state.setupExitCode = Invoke-LabSetup $run $SetupPath @('-quiet', '-norestart') 'rerun'
    Read-E11Configuration 'after-setup'
    $run.Summary.account = $Account
    $run.Summary.service = $state.service
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.next = @('e11-service-account.ps1 -Phase Back -SetupPath <the installed version''s setup>')
  }
  'Back' {
    $state.repairBefore = Invoke-LabSetup $run $SetupPath @('-repair', '-quiet', '-norestart') 'repair-before'
    Read-E11Configuration 'after-repair'
    $null = Invoke-LabStep $run 'config-localsystem' 'sc.exe config CyberGuardAgent obj= LocalSystem, an administrator''s change back' {
      & sc.exe config CyberGuardAgent obj= LocalSystem
      "sc.exe config exit code: $LASTEXITCODE"
    }
    Read-E11Configuration 'localsystem'
    $state.repairAfter = Invoke-LabSetup $run $SetupPath @('-repair', '-quiet', '-norestart') 'repair-after'
    $null = Invoke-LabStep $run 'service-settle' 'the service, settled' {
      Wait-LabServiceSettled -TimeoutSeconds 120 -StableSeconds 15
    }
    Read-E11Configuration 'back'
    Read-E11Log 'back'
    $null = Invoke-LabStep $run 'identity' 'the agent''s identity and enrollment lines, before this phase and in it' {
      foreach ($l in @(Get-LabAgentIdentityLines -FromUtc $phaseStart -ToUtc $phaseStart -All)) {
        $t = ([datetime]$l.timeUtc).ToUniversalTime()
        if ($t -lt $phaseStart) { $state.identityBefore += $l } else { $state.identityAfter += $l }
      }
      'before this phase (last 3):'
      $state.identityBefore | Select-Object -Last 3 | Format-Table -AutoSize
      'in this phase:'
      $state.identityAfter | Format-Table -AutoSize
      $enrolled = @($state.identityAfter | Where-Object { $_.message -eq 'enrollment response received' })
      "enrollment lines in this phase: $($enrolled.Count) (0: no new enrollment)"
    }
    $run.Summary.repairBeforeExitCode = $state.repairBefore
    $run.Summary.repairAfterExitCode = $state.repairAfter
    $run.Summary.service = $state.service
    $run.Summary.identityBefore = @($state.identityBefore | Select-Object -Last 1)
    $run.Summary.identityAfter = $state.identityAfter
    $run.Summary.next = @('on S: lab-server-reading.sh ... agents --hostname ' + $env:COMPUTERNAME +
        ' (one agent row, the same id, no new enrollment)')
  }
}

Save-LabSummary $run
exit 0
