<#
E13 of step 7's validation plan, its third reading: App Control for Business (WDAC), first in
audit mode, then enforced, with the unsigned setup and agent. docs/product/validation-plan.md:514-516
(E13, WDAC), :535-536 (again with the signed setup, at the campaign's last step), :652-653
(Manuel's D6) and :253-274 (The evidence).

On V-11, from a checkpoint taken before the policy (validation-plan.md:73-80), in an elevated
Windows PowerShell 5.1. The phases, in order (README.md gives each command):

  powershell -NoProfile -ExecutionPolicy Bypass -File e13-wdac.ps1 -LabHost <name> -Machine V-11
    -Commit <sha> -Tree <sha> -Phase <phase> [options] [-EvidenceRoot C:\cg-evidence] [-DryRun]

- Build: the policy, from the example base policy Windows ships beside it,
  %windir%\schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml, which admits
  Windows' own binaries, given an ID and a name of its own (Set-CIPolicyIdInfo -ResetPolicyID),
  with options 9, 10 and 16 set (the advanced boot menu; audit at a boot failure, so that a
  blocked boot driver does not stop the machine; an update without a restart);
  policy-audit.xml keeps option 3, audit mode,
  and policy-enforced.xml drops it. Both are compiled (ConvertFrom-CIPolicy) to <PolicyID>.cip
  under audit\ and enforced\ in the run's folder, each with its SHA-256. The XML files of the
  run are the policy's record.
- Deploy -PolicyMode Audit|Enforced -PolicyDir <the Build run's folder>: CiTool.exe
  --update-policy with that mode's binary, the policies CiTool lists before and after, and Code
  Integrity's events; Enforced then restarts the machine (-NoRestart leaves it out), so that the
  service starts at boot under the enforced policy.
- Install -SetupPath -BootstrapPath: the setup run with a bootstrap file as install.md:422-426
  runs it (the operator writes the file as install.md:384-406 does; this script never reads the
  token), then the bootstrap file deleted once the setup exits 0 (install.md:430-436), the
  service, the agent's identity lines, and what the policy reported in the phase.
- Read [-SetupPath] [-CustodyExe]: what the policy blocks and what the product reports, since
  the last boot: the language mode this script runs in, the service and its entries, Code
  Integrity's events (3033, 3034, 3076, 3077, 3089, 3099) and the MSI and Script ones of
  AppLocker's channel (8028, 8029, 8036 to 8040); with -SetupPath, the setup run again without
  CG_BOOTSTRAP, its start refused or its exit code; with -CustodyExe, the custody verb's show.
- Remove -PolicyDir: CiTool.exe --remove-policy with the policy's ID in braces, the list after,
  then a restart (-NoRestart leaves it out). Going back to the checkpoint is the cleanup.

After the policy is enforced, Windows PowerShell runs this unsigned script in ConstrainedLanguage
mode; the Read, Install and Remove phases use the helpers that run there ([CLM] in
LabPolicy.Common.ps1), and Read records the mode.

Exit codes: 0 done, 1 failed, 2 usage, 3 refused.
#>
[CmdletBinding()]
param(
  [string]$LabHost,
  [string]$Machine = 'V-11',
  [string]$Commit,
  [string]$Tree,
  [string]$Phase,
  [string]$PolicyMode,
  [string]$PolicyDir,
  [string]$SetupPath,
  [string]$BootstrapPath,
  [string]$CustodyExe,
  [switch]$NoRestart,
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

$phases = @('Build', 'Deploy', 'Install', 'Read', 'Remove')
if ($phases -notcontains $Phase) { Stop-LabUsage ('-Phase is one of ' + ($phases -join ', ')) }
Assert-LabLabel 'Machine' $Machine
Assert-LabSha 'Commit' $Commit
Assert-LabSha 'Tree' $Tree
Assert-LabEvidenceRoot $EvidenceRoot
$dry = $DryRun.IsPresent
if ($Phase -eq 'Deploy' -and $PolicyMode -ne 'Audit' -and $PolicyMode -ne 'Enforced') {
  Stop-LabUsage '-PolicyMode is Audit or Enforced'
}
if ($Phase -eq 'Deploy' -or $Phase -eq 'Remove') {
  if ([string]::IsNullOrEmpty($PolicyDir) -or (-not $dry -and -not (Test-Path -LiteralPath (Join-Path $PolicyDir 'policy.json')))) {
    Stop-LabUsage '-PolicyDir is the Build run''s folder, which holds policy.json'
  }
}
if ($Phase -eq 'Install') {
  Assert-LabFile 'SetupPath' $SetupPath $dry
  Assert-LabFile 'BootstrapPath' $BootstrapPath $dry
}
if ($Phase -eq 'Read') {
  if (-not [string]::IsNullOrEmpty($SetupPath)) { Assert-LabFile 'SetupPath' $SetupPath $dry }
  if (-not [string]::IsNullOrEmpty($CustodyExe)) { Assert-LabFile 'CustodyExe' $CustodyExe $dry }
}

$run = New-LabRun -Experiment 'e13' -Machine $Machine -Phase ('wdac-' + $Phase) -EvidenceRoot $EvidenceRoot -DryRun $dry
Assert-LabElevated $run
$phaseStart = $run.Started
$state = @{ policyId = '<PolicyID>'; setupExitCode = $null; service = $null; blocked = $null }

Write-LabMachineRecord $run $Commit $Tree $SetupPath

# [CLM] The policy's ID, from the Build run's policy.json.
function Get-E13PolicyId {
  if ($run.DryRun) { return $state.policyId }
  (Get-Content -LiteralPath (Join-Path $PolicyDir 'policy.json') -Raw | ConvertFrom-Json).policyId
}

function Read-E13Policies {
  param([string]$Label)
  $null = Invoke-LabStep $run "citool-list-$Label" 'CiTool.exe --list-policies -json' {
    $json = Join-Path $run.Dir "citool-list-$Label.json"
    & CiTool.exe --list-policies -json | Out-File -FilePath $json -Encoding utf8
    "CiTool --list-policies exit code: $LASTEXITCODE; output: $json"
    Get-Content -LiteralPath $json
  }
}

function Read-E13Events {
  param([string]$Label, [datetime]$SinceUtc)
  $null = Invoke-LabStep $run "policy-events-$Label" 'Code Integrity''s events and AppLocker''s MSI and Script events' {
    'Microsoft-Windows-CodeIntegrity/Operational:'
    Get-LabEvents -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -Id 3033, 3034, 3076, 3077, 3089, 3099 `
      -FromUtc $SinceUtc -ToUtc (Get-LabUtcNow) | Format-List
    'Microsoft-Windows-AppLocker/MSI and Script:'
    Get-LabEvents -LogName 'Microsoft-Windows-AppLocker/MSI and Script' -Id 8028, 8029, 8036, 8037, 8038, 8039, 8040 `
      -FromUtc $SinceUtc -ToUtc (Get-LabUtcNow) | Format-List
  }
}

switch ($Phase) {
  'Build' {
    $null = Invoke-LabStep $run 'citool-help' 'CiTool.exe -h, the commands this build of Windows offers' {
      & CiTool.exe -h
      "CiTool -h exit code: $LASTEXITCODE"
    }
    $null = Invoke-LabStep $run 'policy' 'the audit and enforced policies from DefaultWindows_Audit.xml, and their binaries' {
      $example = Join-Path $env:windir 'schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml'
      if (-not (Test-Path -LiteralPath $example)) { throw "no example policy at $example" }
      "example: $example sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $example).Hash.ToLowerInvariant())"
      $audit = Join-Path $run.Dir 'policy-audit.xml'
      $enforced = Join-Path $run.Dir 'policy-enforced.xml'
      Copy-Item -LiteralPath $example -Destination $audit
      Set-CIPolicyIdInfo -FilePath $audit -PolicyName 'CyberGuard lab E13 DefaultWindows' -ResetPolicyID
      Set-RuleOption -FilePath $audit -Option 3
      Set-RuleOption -FilePath $audit -Option 9
      Set-RuleOption -FilePath $audit -Option 10
      Set-RuleOption -FilePath $audit -Option 16
      Copy-Item -LiteralPath $audit -Destination $enforced
      Set-RuleOption -FilePath $enforced -Option 3 -Delete
      $policy = [xml](Get-Content -LiteralPath $audit -Raw)
      $id = "$($policy.SiPolicy.PolicyID)".Trim('{', '}')
      if ($id -notmatch '^[0-9A-Fa-f-]{36}$') { throw "unexpected PolicyID: $($policy.SiPolicy.PolicyID)" }
      $state.policyId = $id
      "PolicyID: {$id}"
      foreach ($mode in @('audit', 'enforced')) {
        $folder = Join-Path $run.Dir $mode
        $null = New-Item -ItemType Directory -Path $folder
        $xml = Join-Path $run.Dir "policy-$mode.xml"
        $bin = Join-Path $folder "{$id}.cip"
        $null = ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $bin
        "$mode binary: $bin sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash.ToLowerInvariant())"
        "$mode xml: $xml sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $xml).Hash.ToLowerInvariant())"
        "$mode options: " + (@(([xml](Get-Content -LiteralPath $xml -Raw)).SiPolicy.Rules.Rule | ForEach-Object { $_.Option }) -join '; ')
      }
      @{ policyId = $id; audit = "audit\{$id}.cip"; enforced = "enforced\{$id}.cip" } |
        ConvertTo-Json | Out-File -FilePath (Join-Path $run.Dir 'policy.json') -Encoding utf8
    }
    Read-E13Policies 'before'
    $run.Summary.policyId = $state.policyId
    $run.Summary.next = @("e13-wdac.ps1 -Phase Deploy -PolicyMode Audit -PolicyDir $($run.Dir)")
  }
  'Deploy' {
    $state.policyId = Get-E13PolicyId
    $binary = Join-Path $PolicyDir ('{0}\{{{1}}}.cip' -f $PolicyMode.ToLowerInvariant(), $state.policyId)
    Read-E13Policies 'before'
    $null = Invoke-LabStep $run 'citool-update' "CiTool.exe --update-policy $binary -json ($PolicyMode)" {
      "sha256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash.ToLowerInvariant())"
      & CiTool.exe --update-policy $binary -json
      "CiTool --update-policy exit code: $LASTEXITCODE"
    }
    Read-E13Policies 'after'
    Read-E13Events 'deploy' $phaseStart
    $run.Summary.policyId = $state.policyId
    $run.Summary.policyMode = $PolicyMode
    if ($PolicyMode -eq 'Audit') {
      $run.Summary.next = @('e13-wdac.ps1 -Phase Install -SetupPath <setup> -BootstrapPath <bootstrap file>')
    } else {
      $run.Summary.next = @('after the restart: e13-wdac.ps1 -Phase Read -SetupPath <setup> -CustodyExe <cg-setup.exe>')
      if (-not $NoRestart) {
        Save-LabSummary $run
        $null = Invoke-LabStep $run 'restart' 'Restart-Computer -Force: the service starts at boot under the enforced policy' {
          Restart-Computer -Force
        }
        exit 0
      }
    }
  }
  'Install' {
    $state.setupExitCode = Invoke-LabSetup $run $SetupPath @('-quiet', '-norestart', "CG_BOOTSTRAP=$BootstrapPath") 'install'
    if ($state.setupExitCode -eq 0) {
      $null = Invoke-LabStep $run 'bootstrap-delete' 'delete the bootstrap file once the setup exited 0 (install.md:430-436)' {
        Remove-Item -LiteralPath $BootstrapPath
        "removed: $BootstrapPath"
      }
    } else {
      Write-LabNote $run "the bootstrap file stays: $BootstrapPath (install.md:430: delete it once its token can no longer be used)"
    }
    $null = Invoke-LabStep $run 'service' 'the service, settled, its entries, and the agent''s identity lines' {
      Wait-LabServiceSettled -TimeoutSeconds 120 -StableSeconds 15
      $state.service = Get-LabServiceReading
      $state.service | Format-List
      Get-LabServiceEvents -FromUtc $phaseStart -ToUtc (Get-LabUtcNow)
      Get-LabAgentIdentityLines -FromUtc $phaseStart -ToUtc (Get-LabUtcNow) | Format-Table -AutoSize
    }
    Read-E13Events 'install' $phaseStart
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.service = $state.service
    $run.Summary.next = @('e13-wdac.ps1 -Phase Read, then -Phase Deploy -PolicyMode Enforced')
  }
  'Read' {
    $boot = $phaseStart
    if (-not $dry) { $boot = Get-LabBootUtc }
    $run.Summary.bootUtc = Format-LabUtc $boot
    Read-E13Policies 'now'
    $null = Invoke-LabStep $run 'service' 'the service and its entries since the boot' {
      $state.service = Get-LabServiceReading
      $state.service | Format-List
      Get-LabServiceEvents -FromUtc $boot -ToUtc (Get-LabUtcNow)
    }
    Read-E13Events 'boot' $boot
    if (-not [string]::IsNullOrEmpty($SetupPath)) {
      $null = Invoke-LabStep $run 'setup-attempt' "the setup run again without CG_BOOTSTRAP: $SetupPath" {
        $burnLog = Join-Path $run.Dir 'burn-attempt.log'
        try {
          $p = Start-Process -FilePath $SetupPath -ArgumentList @('-quiet', '-norestart', '-log', $burnLog) -Wait -PassThru
          $state.setupExitCode = $p.ExitCode
          'setup exit code: {0} (0x{0:x})' -f $p.ExitCode
          if (Test-Path -LiteralPath $burnLog) {
            Select-String -LiteralPath $burnLog -Pattern 'Applied execute package', 'Apply complete', 'Exit code' |
              ForEach-Object { $_.Line }
          } else {
            "no Burn log at $burnLog"
          }
        } catch {
          $state.blocked = "$($_.FullyQualifiedErrorId); HResult $($_.Exception.HResult)"
          "the setup did not start: $($state.blocked)"
          "$_"
        }
      }
      Read-E13Events 'setup-attempt' $phaseStart
    }
    if (-not [string]::IsNullOrEmpty($CustodyExe)) {
      $null = Invoke-LabStep $run 'custody-show' "the custody verb's show: $CustodyExe custody" {
        try {
          & $CustodyExe custody
          "custody exit code: $LASTEXITCODE"
        } catch {
          "the verb did not start: $($_.FullyQualifiedErrorId)"
          "$_"
        }
      }
    }
    $run.Summary.service = $state.service
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.setupNotStarted = $state.blocked
  }
  'Remove' {
    $state.policyId = Get-E13PolicyId
    Read-E13Policies 'before'
    $null = Invoke-LabStep $run 'citool-remove' "CiTool.exe --remove-policy {$($state.policyId)} -json" {
      $braced = '{' + $state.policyId + '}'
      & CiTool.exe --remove-policy $braced -json
      "CiTool --remove-policy exit code: $LASTEXITCODE"
    }
    Read-E13Policies 'after'
    $run.Summary.policyId = $state.policyId
    $run.Summary.next = @('after the restart: e13-wdac.ps1 -Phase Read; then V-11 back to its checkpoint')
    if (-not $NoRestart) {
      Save-LabSummary $run
      $null = Invoke-LabStep $run 'restart' 'Restart-Computer -Force: the removal takes effect at the boot' {
        Restart-Computer -Force
      }
      exit 0
    }
  }
}

Save-LabSummary $run
exit 0
