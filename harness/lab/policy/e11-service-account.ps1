<#
E11 of step 7's validation plan: a changed service account.
docs/product/validation-plan.md:681-692 (E11) and :450-476 (The evidence); the host state comes
from docs/handoff-session-85.md:50-51 and roadmap step 7 (docs/product/roadmap.md:789).

On V-10 (V-11 where there is no V-10, validation-plan.md:365-366), a domain member with the agent
installed by the setup and enrolled, from a checkpoint, in an elevated Windows PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e11-service-account.ps1 -ParameterFile <this
    machine's parameter file> -Phase Before|Change|Back [-DryRun]

The lab guard runs first (README.md): the mark names V-10 or V-11 and this computer, and the
parameter file is this machine's. The script breaks the machine's state, so it also refuses on
PE and DC (validation-plan.md:858-859). The parameter file gives commit, tree, evidenceRoot,
setupSource and setupSha256 (the installed version's setup) and, for Change, e11Account.

- Before: the service's configuration (sc.exe qc, and Win32_Service), the agent's id and its
  identity lines.
- Change (the plan's step 1 and its first two readings): `sc.exe config CyberGuardAgent obj=`
  e11Account, then the service stopped and started again with sc.exe; the service's codes and
  its log (Application- and System-log entries, the agent's log lines); then the setup run again
  without CG_BOOTSTRAP, whose result install.md:483 gives as 26.
- Back (the plan's last two readings): the runbook's ways back, each read: the installed
  version's setup with -repair (upgrade.md:280-292), before and after an administrator's
  `sc.exe config CyberGuardAgent obj= LocalSystem`, which no runbook gives (install.md:483 says
  to read the configuration); then the service, and whether the identity, sealed in machine scope
  (docs/specs/SPEC-002-agent-enrollment.md:260), is used again without a new enrollment: the
  agent's id after equals its id before, no "enrollment response received" line follows, and on
  S the heartbeats of this phase arrive under that id (lab-server-reading.sh's `heartbeats`
  reading, which the summary gives) and the host has one agent row (`agents`).

e11Account is NT AUTHORITY\LocalService, NT AUTHORITY\NetworkService, or a group managed service
account DOMAIN\name$, which the computer must be allowed to use (Install-ADServiceAccount) and
which sc.exe does not grant "Log on as a service": its refusal is then the reading. No account
with a password is taken: none is typed on a command line.

The state it leaves: after Change, the service under e11Account until Back, and the setup's logs
beside the setup, where Burn writes them outside the evidence (Invoke-LabSetup,
LabPolicy.Common.ps1); V-10 goes back to its checkpoint after the experiment.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [string]$Phase,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869): nothing runs before it.
$lab = Assert-LabHost -Roles @('V-10', 'V-11') -ParameterFile $ParameterFile -Disposable
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup

$phases = @('Before', 'Change', 'Back')
if ($phases -notcontains $Phase) { Stop-LabUsage ('-Phase is one of ' + ($phases -join ', ')) }
$SetupPath = $values.SetupPath
$Account = $null
$managed = $false
if ($Phase -eq 'Change') {
  $Account = Get-LabParam $lab 'e11Account'
  if ($Account -eq 'NT AUTHORITY\LocalService' -or $Account -eq 'NT AUTHORITY\NetworkService') {
    $managed = $false
  } elseif ($Account -match '^[A-Za-z0-9-]+\\[A-Za-z0-9_.-]+\$$') {
    $managed = $true
  } else {
    Stop-LabUsage ('e11Account is NT AUTHORITY\LocalService, NT AUTHORITY\NetworkService or a group ' +
      'managed service account DOMAIN\name$')
  }
}

Assert-LabElevated $dry
$run = New-LabRun -Experiment 'e11' -Machine $lab.Role -Phase $Phase -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$phaseStart = $run.Started
$state = @{ agentId = '<agent id>'; service = $null; setupExitCode = $null; repairBefore = $null
  repairAfter = $null; identityBefore = @(); identityAfter = @(); idBefore = '<agent id>'
  idsAfter = @(); enrolled = 0 }

Write-LabMachineRecord $run $values.Commit $values.Tree $SetupPath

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
    $run.Summary.next = @('e11-service-account.ps1 -ParameterFile <this machine''s parameter file> -Phase Change')
  }
  'Change' {
    $obj = $Account
    $null = Invoke-LabStep $run 'config' "sc.exe config CyberGuardAgent obj= $obj (validation-plan.md:685-686)" {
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
    $run.Summary.next = @('e11-service-account.ps1 -ParameterFile <this machine''s parameter file> -Phase Back')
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
      foreach ($l in $state.identityBefore) {
        if ($l.message -eq 'agent identity ready' -and $l.agentId) { $state.idBefore = $l.agentId }
      }
      $state.idsAfter = @($state.identityAfter | Where-Object { $_.message -eq 'agent identity ready' } |
          ForEach-Object { "$($_.agentId)" } | Select-Object -Unique)
      $state.enrolled = @($state.identityAfter | Where-Object { $_.message -eq 'enrollment response received' }).Count
      "agent id before this phase: $($state.idBefore); ids of this phase's starts: $($state.idsAfter -join ', ')"
      "the same identity: $($state.idsAfter.Count -eq 1 -and $state.idsAfter[0] -eq $state.idBefore)"
      "enrollment lines in this phase: $($state.enrolled) (0: no new enrollment)"
    }
    $phaseEnd = Get-LabUtcNow
    $run.Summary.repairBeforeExitCode = $state.repairBefore
    $run.Summary.repairAfterExitCode = $state.repairAfter
    $run.Summary.service = $state.service
    $run.Summary.identityBefore = @($state.identityBefore | Select-Object -Last 1)
    $run.Summary.identityAfter = $state.identityAfter
    $run.Summary.agentIdBefore = $state.idBefore
    $run.Summary.agentIdsAfter = $state.idsAfter
    $run.Summary.enrollmentLinesAfter = $state.enrolled
    $run.Summary.window = @{ fromUtc = (Format-LabUtc $phaseStart); toUtc = (Format-LabUtc $phaseEnd)
      fromMs = (ConvertTo-LabUnixMs $phaseStart); toMs = (ConvertTo-LabUnixMs $phaseEnd) }
    $common = 'sudo bash lab-server-reading.sh --params <H3''s parameter file>'
    $run.Summary.next = @(
      ("on S: $common heartbeats --agent-id $($state.idBefore) --from $(ConvertTo-LabUnixMs $phaseStart) " +
        "--to $(ConvertTo-LabUnixMs $phaseEnd) (heartbeats accepted under the same identity after the way back)"),
      "on S: $common agents --hostname $env:COMPUTERNAME (one agent row, the same id, no new enrollment)"
    )
  }
}

Save-LabSummary $run
exit 0
