<#
E10 of step 7's validation plan: a policy that re-applies %ProgramData%'s ACLs, on the endpoint.
docs/product/validation-plan.md:484-496 (E10) and :270-296 (The evidence); the host state comes
from docs/handoff-session-85.md:50-51 and roadmap step 7 (docs/product/roadmap.md:788).

On V-10 (V-11 where there is no V-10, validation-plan.md:188-189), a domain member with the agent
installed by the setup and enrolled, from a checkpoint (the policy's permissions stay on the disk
after the policy is removed), in an elevated Windows PowerShell 5.1:

  powershell -NoProfile -ExecutionPolicy Bypass -File e10-endpoint.ps1 -ParameterFile <this
    machine's parameter file> -Phase <phase> [options] [-DryRun]

The lab guard runs first (README.md): the mark names V-10 or V-11 and this computer, and the
parameter file is this machine's. The script breaks the machine's state, so it also refuses on
PE and DC (validation-plan.md:667-668). The parameter file gives commit, tree, evidenceRoot,
setupSource and setupSha256 (the installed version's setup), cgSetupSource and cgSetupSha256
(the cg-setup asset and its line in SHA256SUMS), and bootstrapPath for Recover -WithBootstrap.

The phases, in order (README.md gives the commands of each, and e10-dc-gpo.ps1's between them):
- Before: the service, the agent's id and the custody's owners and DACLs; gpresult; the security
  template e10-programdata-replace.inf filled with %ProgramData%'s own DACL, which the run
  writes to its folder for e10-dc-gpo.ps1 -Action Create on DC (the plan's step 1).
- Apply, once DC's GPO is linked: gpupdate /force, the security extension's events, the owners
  and DACLs after the policy, then a restart (the plan's step 2); -NoRestart leaves it out.
- Readings, after the restart (the plan's step 3): the owners and DACLs; the service's start and
  its code; the setup's result on a rerun (without CG_BOOTSTRAP); the custody verb's show and
  dry run (install.md:502-612), in C:\CyberGuardCustodyE10, created as install.md:521-547 gives
  it, the asset copied there only when its SHA-256 is its SHA256SUMS line.
- Act: the runbook's repair (install.md:553-612): the service stopped (:557-562), show and the
  mode's dry run again, the act on -Plan only when that dry run prints the plan the operator
  read (-Mode, -Plan, from the Readings run's dry run), then the dry run once more, which names
  any act left (:606).
- Recover: the setup run again as install.md:611 says (-WithBootstrap when the dry run named an
  identity), then the service, the agent's identity lines and the owners and DACLs: whether the
  runbook brings the endpoint back.
Apply then Readings again, after Recover, read the repair against the policy still linked.

The state it leaves: %ProgramData%'s permissions as the policy wrote them, the custody directory
C:\CyberGuardCustodyE10 with cg-setup.exe, the bootstrap file when the setup did not exit 0, and
the setup's logs beside the bootstrap file or the setup, where Burn writes them outside the
evidence (Invoke-LabSetup, LabPolicy.Common.ps1); V-10 goes back to its checkpoint after the
experiment.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [string]$Phase,
  [string]$Mode,
  [string]$Plan,
  [switch]$WithBootstrap,
  [switch]$NoRestart,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:652-669): nothing runs before it.
$lab = Assert-LabHost -Roles @('V-10', 'V-11') -ParameterFile $ParameterFile -Disposable
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup

$phases = @('Before', 'Apply', 'Readings', 'Act', 'Recover')
if ($phases -notcontains $Phase) { Stop-LabUsage ('-Phase is one of ' + ($phases -join ', ')) }
$SetupPath = $values.SetupPath
$CustodyDir = 'C:\CyberGuardCustodyE10'
$CustodyAsset = $null
$CustodySha256 = $null
if ($Phase -eq 'Readings' -or $Phase -eq 'Act') {
  $CustodyAsset = Get-LabParam $lab 'cgSetupSource'
  $CustodySha256 = Get-LabParam $lab 'cgSetupSha256'
  Assert-LabFile 'cgSetupSource' $CustodyAsset $dry
  Assert-LabSha256 'cgSetupSha256' $CustodySha256
}
if ($Phase -eq 'Act') {
  if ($Mode -ne 'in-place' -and $Mode -ne 'aside') { Stop-LabUsage '-Mode is the dry run''s mode, in-place or aside' }
  if ($Plan -cnotmatch '^[0-9a-f]{32}$') { Stop-LabUsage '-Plan is the 32 digits of the dry run''s plan line' }
}
$BootstrapPath = $null
if ($Phase -eq 'Recover' -and $WithBootstrap) {
  $BootstrapPath = Get-LabParam $lab 'bootstrapPath'
  Assert-LabFile 'bootstrapPath' $BootstrapPath $dry
}

Assert-LabElevated $dry
$run = New-LabRun -Experiment 'e10' -Machine $lab.Role -Phase $Phase -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$phaseStart = $run.Started
$state = @{ agentId = '<agent id>'; templatePath = '<the filled template>'; setupExitCode = $null
  service = $null; mode = '<mode>'; plan = '<plan>'; flags = @(); custodyReady = $false
  identityBefore = @(); identityAfter = @() }

Write-LabMachineRecord $run $values.Commit $values.Tree $SetupPath

function Read-E10Custody {
  param([string]$Label)
  $null = Invoke-LabStep $run "acl-$Label" 'owners and DACLs from %ProgramData% down (Get-Acl), and the entries open to another account' {
    Get-LabAclReading | Format-List
  }
}

function Read-E10Service {
  param([datetime]$SinceUtc)
  $null = Invoke-LabStep $run 'service' 'the service''s state and codes, its Application- and System-log entries' {
    $s = Get-LabServiceReading
    $s | Format-List
    $state.service = $s
    Get-LabServiceEvents -FromUtc $SinceUtc -ToUtc (Get-LabUtcNow)
  }
}

function Read-E10GroupPolicy {
  $null = Invoke-LabStep $run 'gpresult' 'gpresult /scope computer /x, the policy the computer applied' {
    $xml = Join-Path $run.Dir 'gpresult-computer.xml'
    & gpresult.exe /scope computer /x $xml /f
    "gpresult exit code: $LASTEXITCODE; report: $xml"
  }
}

function Invoke-E10CustodyReadings {
  $state.custodyReady = Initialize-LabCustodyDirectory $run $CustodyDir $CustodyAsset $CustodySha256
  if (-not $state.custodyReady) { return }
  $exe = Join-Path $CustodyDir 'cg-setup.exe'
  $show = Invoke-LabCustody $run $exe '' '' 'show'
  $null = Invoke-LabStep $run 'custody-operator' 'whether the operator''s SID is among the owners show printed (install.md:571)' {
    $sid = $null
    foreach ($line in @(& whoami.exe /user /fo csv /nh)) {
      if ($line -match '"(S-1-[0-9-]+)"') { $sid = $Matches[1] }
    }
    "operator SID: $sid"
    $owned = @($show | Where-Object { "$_" -match [regex]::Escape("$sid") })
    "show's lines naming it: $($owned.Count) (0 expected: sign in as another administrator otherwise)"
  }
  if (-not $run.DryRun) { $state.mode = Get-LabCustodyWord $show 'mode' }
  if ($run.DryRun -or $state.mode -eq 'in-place' -or $state.mode -eq 'aside') {
    $dryRunLines = Invoke-LabCustody $run $exe $state.mode '' 'dry-run'
    if (-not $run.DryRun) {
      $state.plan = Get-LabCustodyWord $dryRunLines 'plan'
      $state.flags = @(Get-LabCustodyFlags $dryRunLines)
    }
  }
}

switch ($Phase) {
  'Before' {
    $null = Invoke-LabStep $run 'agent' 'the agent service and its id' {
      Get-LabServiceReading | Format-List
      $state.agentId = Get-LabAgentId
      "agent id: $($state.agentId)"
    }
    Read-E10Custody 'before'
    Read-E10GroupPolicy
    $null = Invoke-LabStep $run 'template' 'e10-programdata-replace.inf filled with %ProgramData%''s own DACL' {
      $dacl = (Get-Acl -LiteralPath $env:ProgramData).GetSecurityDescriptorSddlForm('Access')
      if ($dacl -notmatch '^D:[A-Z]*\(' -or $dacl -match '"') { throw "unexpected DACL: $dacl" }
      "%ProgramData% DACL: $dacl"
      $template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'e10-programdata-replace.inf') -Encoding UTF8
      $filled = @($template | ForEach-Object { $_.Replace('@PROGRAMDATA_DACL@', $dacl) })
      $path = Join-Path $run.Dir 'e10-programdata-replace.inf'
      $filled | Set-Content -LiteralPath $path -Encoding Unicode
      $state.templatePath = $path
      "template: $path sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant())"
      $filled | Where-Object { $_ -notmatch '^;' }
    }
    $run.Summary.agentId = $state.agentId
    $run.Summary.template = $state.templatePath
    $run.Summary.next = @(
      ('on DC, with e10TargetComputer ' + $env:COMPUTERNAME + ' in its parameter file: e10-dc-gpo.ps1 ' +
        "-ParameterFile <DC's parameter file> -Action Create -TemplatePath <a copy of $($state.templatePath)>"),
      'here: e10-endpoint.ps1 -ParameterFile <this machine''s parameter file> -Phase Apply'
    )
  }
  'Apply' {
    $null = Invoke-LabStep $run 'gpupdate' 'gpupdate /target:computer /force (validation-plan.md:490)' {
      & gpupdate.exe /target:computer /force /wait:600
      "gpupdate exit code: $LASTEXITCODE"
    }
    Read-E10GroupPolicy
    $null = Invoke-LabStep $run 'policy-events' 'the security extension''s Group Policy events, and SceCli''s' {
      Get-LabEvents -LogName 'Microsoft-Windows-GroupPolicy/Operational' -Id 4016, 5016, 6016, 7016 `
        -FromUtc $phaseStart -ToUtc (Get-LabUtcNow) |
        Where-Object { "$($_.values)" -match '827D319E' -or $null -ne $_.error } | Format-List
      Get-LabEvents -LogName 'Application' -ProviderName 'SceCli' -FromUtc $phaseStart -ToUtc (Get-LabUtcNow) |
        Format-List
    }
    Read-E10Custody 'after-policy'
    Read-E10Service $phaseStart
    if (-not $NoRestart) {
      $run.Summary.next = @('after the restart: e10-endpoint.ps1 -ParameterFile <this machine''s parameter file> ' +
          '-Phase Readings')
      Save-LabSummary $run
      $null = Invoke-LabStep $run 'restart' 'Restart-Computer -Force (validation-plan.md:490)' {
        Restart-Computer -Force
      }
      exit 0
    }
    $run.Summary.next = @('restart the computer, then e10-endpoint.ps1 -Phase Readings')
  }
  'Readings' {
    $boot = $phaseStart
    if (-not $dry) { $boot = Get-LabBootUtc }
    $run.Summary.bootUtc = Format-LabUtc $boot
    Read-E10Custody 'after-restart'
    Read-E10Service $boot
    $null = Invoke-LabStep $run 'agent-log' 'the agent''s log lines since the boot' {
      $lines = @(Get-LabAgentLogLines -FromUtc $boot -ToUtc (Get-LabUtcNow))
      "lines since the boot: $($lines.Count)"
      $lines | Select-Object -Last 30
    }
    $state.setupExitCode = Invoke-LabSetup $run $SetupPath @('-quiet', '-norestart') 'rerun'
    Invoke-E10CustodyReadings
    $run.Summary.service = $state.service
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.custody = @{ ready = $state.custodyReady; mode = $state.mode; plan = $state.plan
      flags = $state.flags }
    $run.Summary.next = @("e10-endpoint.ps1 -ParameterFile <this machine's parameter file> -Phase Act -Mode $($state.mode) " +
        "-Plan $($state.plan) (read the dry run first: install.md:590-593), after a restart and a sign-in " +
        'as another administrator (install.md:553)')
  }
  'Act' {
    $state.custodyReady = Initialize-LabCustodyDirectory $run $CustodyDir $CustodyAsset $CustodySha256
    if (-not $dry -and -not $state.custodyReady) { Save-LabSummary $run; exit 1 }
    $null = Invoke-LabStep $run 'service-stop' 'sc.exe stop CyberGuardAgent; the verb acts with it stopped (install.md:557-562)' {
      & sc.exe stop CyberGuardAgent
      "sc.exe stop exit code: $LASTEXITCODE (1062: already stopped; 1060: absent)"
      Wait-LabServiceSettled -TimeoutSeconds 90 -StableSeconds 5
      $state.service = Get-LabServiceReading
      $state.service | Format-List
    }
    if (-not $dry -and ($null -eq $state.service -or
        ($state.service.present -and $state.service.state -ne 'Stopped'))) {
      Write-LabNote $run 'the service is not read as stopped or absent: the verb is not run'
      Save-LabSummary $run
      exit 1
    }
    $null = Invoke-LabStep $run 'room' 'free space on the custody directory''s volume (install.md:578)' {
      '{0:N1} GiB free' -f ((Get-PSDrive -Name $CustodyDir.Substring(0, 1)).Free / 1GB)
    }
    $exe = Join-Path $CustodyDir 'cg-setup.exe'
    # The runbook's order (install.md:566-602): show, the dry run, then the act on its plan. The
    # act runs only on the plan the operator read, which this dry run must print again.
    $null = Invoke-LabCustody $run $exe '' '' 'show'
    $fresh = Invoke-LabCustody $run $exe $Mode '' 'dry-run'
    if (-not $dry) {
      $freshPlan = Get-LabCustodyWord $fresh 'plan'
      if ($freshPlan -cne $Plan) {
        Write-LabNote $run ("the dry run's plan is now $freshPlan, not -Plan ${Plan}: read this run's " +
          "dry run, then run -Phase Act -Plan $freshPlan")
        $run.Summary.dryRunNow = @{ plan = $freshPlan; flags = @(Get-LabCustodyFlags $fresh) }
        Save-LabSummary $run
        exit 1
      }
    }
    $act = Invoke-LabCustody $run $exe $Mode $Plan 'act'
    $again = Invoke-LabCustody $run $exe $Mode '' 'dry-run-after'
    Read-E10Custody 'after-act'
    if (-not $dry) {
      $state.plan = Get-LabCustodyWord $again 'plan'
      $state.flags = @(Get-LabCustodyFlags $again)
      $run.Summary.made = @($act | Where-Object { "$_" -match '^made ' } | ForEach-Object { "$_" })
    }
    $run.Summary.dryRunAfter = @{ plan = $state.plan; flags = $state.flags }
    $remaining = @($state.flags | Where-Object { "$_" -match '^act ' })
    if ($remaining.Count -gt 0) {
      $run.Summary.next = @("e10-endpoint.ps1 -ParameterFile <this machine's parameter file> -Phase Act -Mode $Mode " +
          "-Plan $($state.plan) (install.md:606)")
    } else {
      $run.Summary.next = @('e10-endpoint.ps1 -ParameterFile <this machine''s parameter file> -Phase Recover ' +
          '[-WithBootstrap, with a new bootstrap file at bootstrapPath, where the dry run printed identity ' +
          'lines] (install.md:609-611)')
    }
  }
  'Recover' {
    $setupArgs = @('-quiet', '-norestart')
    if ($null -ne $BootstrapPath) { $setupArgs += "CG_BOOTSTRAP=$BootstrapPath" }
    $state.setupExitCode = Invoke-LabSetup $run $SetupPath $setupArgs 'recover'
    if ($null -ne $BootstrapPath) {
      if ($state.setupExitCode -eq 0) {
        $null = Invoke-LabStep $run 'bootstrap-delete' 'delete the bootstrap file once the setup exited 0 (install.md:430-436)' {
          Remove-Item -LiteralPath $BootstrapPath
          "removed: $BootstrapPath"
        }
      } else {
        Write-LabNote $run ("the bootstrap file stays: $BootstrapPath, whose token may still be usable " +
          '(install.md:430: delete it once its token can no longer be used)')
      }
    }
    $null = Invoke-LabStep $run 'service-settle' 'the service, settled' {
      Wait-LabServiceSettled -TimeoutSeconds 120 -StableSeconds 15
    }
    Read-E10Service $phaseStart
    $null = Invoke-LabStep $run 'identity' 'the agent''s identity and enrollment lines, before this phase and in it' {
      foreach ($l in @(Get-LabAgentIdentityLines -FromUtc $phaseStart -ToUtc $phaseStart -All)) {
        $t = ([datetime]$l.timeUtc).ToUniversalTime()
        if ($t -lt $phaseStart) { $state.identityBefore += $l } else { $state.identityAfter += $l }
      }
      'before this phase (last 3):'
      $state.identityBefore | Select-Object -Last 3 | Format-Table -AutoSize
      'in this phase:'
      $state.identityAfter | Format-Table -AutoSize
    }
    Read-E10Custody 'recovered'
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.service = $state.service
    $run.Summary.identityBefore = @($state.identityBefore | Select-Object -Last 1)
    $run.Summary.identityAfter = $state.identityAfter
    $run.Summary.next = @("on S: sudo bash lab-server-reading.sh --params <H3's parameter file> agents --hostname $env:COMPUTERNAME",
      'then, with the GPO still linked: e10-endpoint.ps1 -Phase Apply, then -Phase Readings')
  }
}

Save-LabSummary $run
exit 0
