<#
E13 of step 7's validation plan, its third reading: App Control for Business (WDAC), first in
audit mode, then enforced, with the unsigned setup and agent. docs/product/validation-plan.md:719-721
(E13, WDAC), :783-784 (again with the signed setup, at the campaign's last step), :1046 (Manuel's
D6), :839-841 (P1.4: E13's App Control policies, each created and removed by a script) and
:450-476 (The evidence).

On V-11, from a checkpoint taken before the policy (validation-plan.md:246-253), in an elevated
Windows PowerShell 5.1. The phases, in order (README.md gives each command):

  powershell -NoProfile -ExecutionPolicy Bypass -File e13-wdac.ps1 -ParameterFile <V-11's parameter
    file> -Phase <phase> [options] [-DryRun]

The lab guard runs first (README.md): the mark names V-11 and this computer, and the parameter
file is V-11's. An enforced policy can stop a machine from working, so the script also refuses
on PE and DC. The parameter file gives commit, tree, evidenceRoot, setupSource and
setupSha256, bootstrapPath for Install, and cgSetupSource and cgSetupSha256 (the cg-setup asset
and its line in SHA256SUMS) for Install and Read -CustodyShow.

The policy is applied on V-11 with CiTool, not by a Group Policy object from DC: E13 puts it on
V-11 alone, and Group Policy's App Control setting deploys a policy of the single-policy format,
which this base policy, given an ID of its own, is not.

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
- Install: the setup run with the bootstrap file as install.md:458-462 runs it (the operator
  writes the file as install.md:420-442 does; this script never reads the token), then the
  bootstrap file deleted once the setup exits 0 (install.md:476-482), the service, the agent's
  identity lines, and what the policy reported in the phase; then the custody verb's directory,
  C:\CyberGuardCustodyE13, created as install.md:568-594 gives it while the policy only audits,
  the asset copied there only when its SHA-256 is its SHA256SUMS line.
- Read [-SetupRerun] [-CustodyShow]: what the policy blocks and what the product reports, since
  the last boot: the language mode this script runs in, the service and its entries, Code
  Integrity's events (3033, 3034, 3076, 3077, 3089, 3099) and the MSI and Script ones of
  AppLocker's channel (8028, 8029, 8036 to 8040); with -SetupRerun, the setup run again without
  CG_BOOTSTRAP, its start refused or its exit code; with -CustodyShow, the custody verb's show,
  run only when the executable's SHA-256 is still cgSetupSha256.
- Remove -PolicyDir: CiTool.exe --remove-policy with the policy's ID in braces, the list after,
  then a restart (-NoRestart leaves it out). It removes only the policy the Build run made: its
  ID is a GUID, the folder's policy-audit.xml carries that ID and the lab's policy name, and
  CiTool lists it. Going back to the checkpoint is the cleanup.

After the policy is enforced, Windows PowerShell runs this unsigned script in ConstrainedLanguage
mode; the Read, Install and Remove phases use the helpers that run there ([CLM] in
LabPolicy.Common.ps1), and Read records the mode.

The state it leaves: the policy in force until Remove, the custody directory, the bootstrap file
when the setup did not exit 0, and the setup's logs beside the bootstrap file or the setup, where
Burn writes them outside the evidence (Invoke-LabSetup, LabPolicy.Common.ps1); V-11 goes back to
its checkpoint after the experiment.

Exit codes: 0 done, 1 failed, 2 refused or a usage error, before any action.
#>
[CmdletBinding()]
param(
  [string]$ParameterFile,
  [string]$Phase,
  [string]$PolicyMode,
  [string]$PolicyDir,
  [switch]$SetupRerun,
  [switch]$CustodyShow,
  [switch]$NoRestart,
  [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabPolicy.Common.ps1')

# The lab guard (validation-plan.md:843-869): nothing runs before it.
$lab = Assert-LabHost -Roles @('V-11') -ParameterFile $ParameterFile -Disposable
$dry = $DryRun.IsPresent
$values = Get-LabRunParams $lab $dry -Setup

$PolicyName = 'CyberGuard lab E13 DefaultWindows'
$CustodyDir = 'C:\CyberGuardCustodyE13'
$phases = @('Build', 'Deploy', 'Install', 'Read', 'Remove')
if ($phases -notcontains $Phase) { Stop-LabUsage ('-Phase is one of ' + ($phases -join ', ')) }
$SetupPath = $values.SetupPath
if ($Phase -eq 'Deploy' -and $PolicyMode -ne 'Audit' -and $PolicyMode -ne 'Enforced') {
  Stop-LabUsage '-PolicyMode is Audit or Enforced'
}
if ($Phase -eq 'Deploy' -or $Phase -eq 'Remove') {
  if ([string]::IsNullOrEmpty($PolicyDir) -or (-not $dry -and -not (Test-Path -LiteralPath (Join-Path $PolicyDir 'policy.json')))) {
    Stop-LabUsage '-PolicyDir is the Build run''s folder, which holds policy.json'
  }
}
$BootstrapPath = $null
$CustodyAsset = $null
$CustodySha256 = $null
if ($Phase -eq 'Install') {
  $BootstrapPath = Get-LabParam $lab 'bootstrapPath'
  Assert-LabFile 'bootstrapPath' $BootstrapPath $dry
}
if ($Phase -eq 'Install' -or ($Phase -eq 'Read' -and $CustodyShow)) {
  $CustodySha256 = Get-LabParam $lab 'cgSetupSha256'
  Assert-LabSha256 'cgSetupSha256' $CustodySha256
}
if ($Phase -eq 'Install') {
  $CustodyAsset = Get-LabParam $lab 'cgSetupSource'
  Assert-LabFile 'cgSetupSource' $CustodyAsset $dry
}

# [CLM] The policy's ID, from the Build run's policy.json: a GUID, which the folder's
# policy-audit.xml also carries beside the lab's policy name. Anything else stops the script
# before it acts: no other App Control policy is deployed or removed by a wrong folder.
function Get-E13PolicyId {
  if ($dry) { return '<PolicyID>' }
  $json = Get-Content -LiteralPath (Join-Path $PolicyDir 'policy.json') -Raw | ConvertFrom-Json
  $id = "$($json.policyId)"
  if ($id -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') {
    Stop-LabUsage "the policyId of $PolicyDir\policy.json is not a GUID: $id"
  }
  $xmlPath = Join-Path $PolicyDir 'policy-audit.xml'
  $xml = ''
  if (Test-Path -LiteralPath $xmlPath -PathType Leaf) { $xml = Get-Content -LiteralPath $xmlPath -Raw }
  if (-not ($xml -like "*<PolicyID>{$id}</PolicyID>*") -or -not ($xml -like "*$PolicyName*")) {
    Stop-LabUsage ('{0} does not carry the PolicyID {{{1}}} and the name {2}: not this script''s Build' -f
      $xmlPath, $id, $PolicyName)
  }
  $id
}
$policyId = '<PolicyID>'
if ($Phase -eq 'Deploy' -or $Phase -eq 'Remove') { $policyId = Get-E13PolicyId }

Assert-LabElevated $dry
$run = New-LabRun -Experiment 'e13' -Machine $lab.Role -Phase ('wdac-' + $Phase) -EvidenceRoot $values.EvidenceRoot -DryRun $dry
Save-LabParameterFile $run $lab
$phaseStart = $run.Started
$state = @{ policyId = $policyId; setupExitCode = $null; service = $null; blocked = $null
  listed = $false; custodyReady = $false; custodyRan = $false }

Write-LabMachineRecord $run $values.Commit $values.Tree $SetupPath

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
      Set-CIPolicyIdInfo -FilePath $audit -PolicyName $PolicyName -ResetPolicyID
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
    $run.Summary.next = @("e13-wdac.ps1 -ParameterFile <V-11's parameter file> -Phase Deploy -PolicyMode Audit -PolicyDir $($run.Dir)")
  }
  'Deploy' {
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
      $run.Summary.next = @('e13-wdac.ps1 -ParameterFile <V-11''s parameter file> -Phase Install')
    } else {
      $run.Summary.next = @('after the restart: e13-wdac.ps1 -ParameterFile <V-11''s parameter file> -Phase Read -SetupRerun -CustodyShow')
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
      $null = Invoke-LabStep $run 'bootstrap-delete' 'delete the bootstrap file once the setup exited 0 (install.md:476-482)' {
        Remove-Item -LiteralPath $BootstrapPath
        "removed: $BootstrapPath"
      }
    } else {
      Write-LabNote $run ("the bootstrap file stays: $BootstrapPath, whose token may still be usable " +
        '(install.md:476: delete it once its token can no longer be used)')
    }
    $null = Invoke-LabStep $run 'service' 'the service, settled, its entries, and the agent''s identity lines' {
      Wait-LabServiceSettled -TimeoutSeconds 120 -StableSeconds 15
      $state.service = Get-LabServiceReading
      $state.service | Format-List
      Get-LabServiceEvents -FromUtc $phaseStart -ToUtc (Get-LabUtcNow)
      Get-LabAgentIdentityLines -FromUtc $phaseStart -ToUtc (Get-LabUtcNow) | Format-Table -AutoSize
    }
    Read-E13Events 'install' $phaseStart
    $state.custodyReady = Initialize-LabCustodyDirectory $run $CustodyDir $CustodyAsset $CustodySha256
    $run.Summary.setupExitCode = $state.setupExitCode
    $run.Summary.service = $state.service
    $run.Summary.custodyReady = $state.custodyReady
    $run.Summary.next = @('e13-wdac.ps1 -ParameterFile <V-11''s parameter file> -Phase Read -CustodyShow, then -Phase Deploy -PolicyMode Enforced')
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
    if ($SetupRerun) {
      # Burn's log outside the evidence, then copied into burn\, as Invoke-LabSetup writes it
      # (LabPolicy.Common.ps1): this run gives no bootstrap file, so no token is read for.
      $attemptLog = Get-LabSetupLogPath $run $SetupPath $null 'attempt'
      $null = Invoke-LabStep $run 'setup-attempt' "the setup run again without CG_BOOTSTRAP: $SetupPath -quiet -norestart -log $attemptLog; its logs copied into burn\" {
        if ($null -eq $attemptLog) {
          "not run: Burn's log would lie in the evidence root $($run.EvidenceRoot), or its path holds a space"
          return
        }
        try {
          $p = Start-Process -FilePath $SetupPath -ArgumentList @('-quiet', '-norestart', '-log', $attemptLog) -Wait -PassThru -ErrorAction Stop
          $state.setupExitCode = $p.ExitCode
          'setup exit code: {0} (0x{0:x})' -f $p.ExitCode
        } catch {
          $state.blocked = "$($_.FullyQualifiedErrorId); HResult $($_.Exception.HResult)"
          "the setup did not start: $($state.blocked)"
          "$_"
        }
        Save-LabSetupLogs $run $attemptLog $null 'attempt'
      }
      Read-E13Events 'setup-attempt' $phaseStart
    }
    if ($CustodyShow) {
      $custodyExe = Join-Path $CustodyDir 'cg-setup.exe'
      $null = Invoke-LabStep $run 'custody-show' "the custody verb's show: $custodyExe custody" {
        if (-not (Test-LabFileSha256 -Path $custodyExe -Sha256 $CustodySha256)) {
          "not run: $custodyExe is absent, or its SHA-256 is not cgSetupSha256 or cannot be read (Install prepares it)"
          return
        }
        $state.custodyRan = $true
        try {
          & $custodyExe custody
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
    $run.Summary.custodyShowRan = $state.custodyRan
  }
  'Remove' {
    Read-E13Policies 'before'
    $null = Invoke-LabStep $run 'policy-check' "CiTool lists the policy {$($state.policyId)} before its removal" {
      $listed = (@(& CiTool.exe --list-policies -json) -join ' ')
      "CiTool --list-policies exit code: $LASTEXITCODE"
      $state.listed = ($listed -like "*$($state.policyId)*")
      "listed: $($state.listed)"
    }
    if (-not $dry -and -not $state.listed) {
      Write-LabNote $run "CiTool does not list {$($state.policyId)}: nothing removed"
      Save-LabSummary $run
      exit 1
    }
    $null = Invoke-LabStep $run 'citool-remove' "CiTool.exe --remove-policy {$($state.policyId)} -json" {
      $braced = '{' + $state.policyId + '}'
      & CiTool.exe --remove-policy $braced -json
      "CiTool --remove-policy exit code: $LASTEXITCODE"
    }
    Read-E13Policies 'after'
    $run.Summary.policyId = $state.policyId
    $run.Summary.next = @('after the restart: e13-wdac.ps1 -ParameterFile <V-11''s parameter file> -Phase Read; then V-11 back to its checkpoint')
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
