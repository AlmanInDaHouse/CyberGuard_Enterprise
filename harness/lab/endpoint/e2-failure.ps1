# E2's failure paths (docs/product/validation-plan.md :328-338), each before any enrollment, on
# an endpoint where the agent never enrolled, from a clean state (a checkpoint on the virtual
# machines): install_ac_002's refusals and the setup's table (install.md :464-497; SPEC-024
# :334), the pre-created C:\CyberGuardSetup (install.md :338-353; E13 :517), the token another
# endpoint used, and #167's subject (docs/debts.md #167): a hand-made C:\ProgramData\CyberGuard
# whose DACL is changed, read against the setup's 27.
#
#   -Case anchor          a fingerprint that is not the anchor's (its last digit changed): 25.
#   -Case http            server.url http://: 24.
#   -Case bootstrap-acl   bootstrap.toml with an entry for BUILTIN\Users: 23.
#   -Case used-token      a token another endpoint has used, typed at the prompt: the server
#                         refuses it at the enrollment, the service stops with 3, the setup 42.
#   -Case precreated-dir  -Phase create, from the lab's standard user, unelevated: makes
#                         C:\CyberGuardSetup (-Variant directory) or a junction there to a folder
#                         of the user's (-Variant junction). -Phase check, elevated: runs the
#                         runbook's directory block, which must print something other than its
#                         line, the runbook's stop. -Phase cleanup, elevated: removes the junction
#                         or the empty directory alone, never recursively (PE has no checkpoint).
#   -Case programdata-dacl  #167: makes C:\ProgramData\CyberGuard by hand (-Variant inherited:
#                         ProgramData's inherited DACL; protected: owner Administrators, a
#                         protected DACL for SYSTEM and Administrators; user-ace: protected, with
#                         a read entry for BUILTIN\Users), runs the setup with a valid input, and
#                         records its code and what the directory holds, read as SYSTEM, and the
#                         custody verb's show when -CgSetupSha256 is given.
#
# Every case but used-token writes a token that is no token (common.ps1's CgDummyToken): none of
# these reaches the server, and a setup that went on would stop at the enrollment (42) without
# using a real one. -RealToken prompts for a real one instead. Each records the state before and
# after: the service, C:\ProgramData\CyberGuard, the registered setups.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e2-failure.ps1 -LabHost <name>
#     -Case <case> [-Phase create|check|cleanup] [-Variant <variant>] -Version 0.9.0
#     -SetupSource <path> -SetupSha256 <hex> -AnchorSource <server-ca.pem> -Server <name>
#     -Fingerprint sha256:<hex> [-RealToken] [-CustodyDir C:\CyberGuardCustody]
#     [-CgSetupSource <path> -CgSetupSha256 <hex>] [-Commit <sha>] [-Tree <sha>]
#     [-Dir C:\CyberGuardSetup] [-EvidenceRoot C:\cg-evidence] [-DryRun]
#
# Exit codes: 0 done (the code observed is a result), 1 failed, 2 usage, 3 refused.
[CmdletBinding()]
param(
    [string]$LabHost,
    [ValidateSet('anchor', 'http', 'bootstrap-acl', 'used-token', 'precreated-dir', 'programdata-dacl')]
    [string]$Case,
    [ValidateSet('run', 'create', 'check', 'cleanup')]
    [string]$Phase = 'run',
    [string]$Variant,
    [string]$Dir = 'C:\CyberGuardSetup',
    [string]$Version,
    [string]$SetupSource,
    [string]$SetupSha256,
    [string]$AnchorSource,
    [string]$Server,
    [string[]]$Fingerprint,
    [switch]$RealToken,
    [string]$CustodyDir = 'C:\CyberGuardCustody',
    [string]$CgSetupSource,
    [string]$CgSetupSha256,
    [string]$Commit,
    [string]$Tree,
    [string]$EvidenceRoot = 'C:\cg-evidence',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$unelevated = ($Case -eq 'precreated-dir' -and $Phase -eq 'create')
$root = $EvidenceRoot
if ($unelevated -and -not $PSBoundParameters.ContainsKey('EvidenceRoot')) { $root = Join-Path $env:TEMP 'cg-evidence' }
Enter-Lab -Experiment 'e2' -Step "failure-$Case-$Phase" -LabHost $LabHost -EvidenceRoot $root -DryRun:$DryRun -AllowUnelevated:$unelevated -UserRoot:$unelevated -Parameters $PSBoundParameters

if (-not $Case) { Exit-Lab -Code 2 -Message '-Case is required' }

function Get-Snapshot {
    param([string]$Name)
    if (Test-LabDry) { Write-LabLog "DRY-RUN: record the service, C:\ProgramData\CyberGuard and the registered setups ($Name)"; return $null }
    $service = Get-LabService
    $snapshot = [ordered]@{
        service  = if ($service.Exists) { $service.State } else { 'absent' }
        dataRoot = [System.IO.Directory]::Exists($script:CgData)
        products = @(Get-LabInstalledProducts).Count
    }
    Save-LabJson -Name "snapshot-$Name" -Object $snapshot
    Write-LabLog ('{0}: service {1}, data root {2}, registered {3}' -f $Name, $snapshot.service, $snapshot.dataRoot, $snapshot.products)
    return $snapshot
}

function Initialize-Inputs {
    foreach ($name in 'Version', 'SetupSha256', 'Server', 'Fingerprint') {
        if (-not (Get-Variable -Name $name -ValueOnly -Scope Script)) { Exit-Lab -Code 2 -Message "-$name is required by -Case $Case" }
    }
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { Exit-Lab -Code 2 -Message '-Version is X.Y.Z' }
    foreach ($line in $Fingerprint) {
        if ($line -notmatch '^sha256:[0-9a-f]{64}$') { Exit-Lab -Code 2 -Message "-Fingerprint is sha256: and 64 lowercase hexadecimal digits: $line" }
    }
    Save-LabMachine
    Initialize-LabInputs -Path $Dir
    $setup = Join-Path $Dir "cyberguard-agent-$Version-x64-setup.exe"
    $anchor = Join-Path $Dir 'server-ca.pem'
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Copy-LabInput -Source $AnchorSource -Destination $anchor
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)
    return @($setup, $anchor)
}

# A bootstrap file for the case, the setup run with it, the file removed; returns the run.
function Invoke-FailureSetup {
    param([string]$Setup, [string]$Anchor, [string]$Scheme = 'https', [string[]]$Prints = $Fingerprint, [string]$Sddl = $script:CgFileSddl, [switch]$Real)
    $bootstrap = Join-Path $Dir "bootstrap-$Case.toml"
    $token = $null
    if ($Real) { $token = Read-LabToken } else { $token = New-LabDummyToken }
    New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $Anchor -Fingerprints $Prints -Token $token -Scheme $Scheme -Sddl $Sddl
    $token = $null
    try {
        return (Start-LabSetup -Setup $Setup -Bootstrap $bootstrap -LogDir $Dir -Label "failure-$Case")
    } finally {
        Remove-LabBootstrap -Path $bootstrap
    }
}

function Invoke-Refusal {
    param([int]$Expected, [string]$Scheme = 'https', [string[]]$Prints = $Fingerprint, [string]$Sddl = $script:CgFileSddl)
    $inputs = Initialize-Inputs
    $before = Get-Snapshot -Name 'before'
    $run = Invoke-FailureSetup -Setup $inputs[0] -Anchor $inputs[1] -Scheme $Scheme -Prints $Prints -Sddl $Sddl -Real:$RealToken
    if (-not $run) { return }
    Add-LabResult -Name "$Case exit code" -Observed $run.ExitCode -Expected $Expected -Note $run.Hex
    $after = Get-Snapshot -Name 'after'
    Add-LabResult -Name "$Case endpoint unchanged (service, data root, registered)" -Observed ('{0},{1},{2}' -f $after.service, $after.dataRoot, $after.products) -Expected ('{0},{1},{2}' -f $before.service, $before.dataRoot, $before.products)
}

function Invoke-UsedToken {
    $inputs = Initialize-Inputs
    [void](Get-Snapshot -Name 'before')
    Add-LabNote -Text 'type at the prompt a token another endpoint has already used to enroll'
    $since = [DateTime]::UtcNow
    $run = Invoke-FailureSetup -Setup $inputs[0] -Anchor $inputs[1] -Real
    if (-not $run) { return }
    Add-LabResult -Name 'used token: setup exit code' -Observed $run.ExitCode -Expected 42 -Note $run.Hex
    $service = Get-LabService
    Add-LabResult -Name 'used token: service state, service-specific code' -Observed ('{0},{1}' -f $service.State, $service.ServiceSpecificExitCode) -Expected 'Stopped,3'
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1002 -SinceUtc $since
    Save-LabJson -Name 'events-1002' -Object $events
    $entry = Get-LabLast @($events.events)
    Add-LabResult -Name 'used token: entry 1002 begins cg-agent: enrollment failed:' -Observed ("$(Get-LabProp $entry 'message')" -match 'cg-agent: enrollment failed:') -Expected $true -Note "$(Get-LabProp $entry 'message')"
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-used-token'
    Add-LabResult -Name 'used token: identity ready lines' -Observed @(Select-LabAgentLine -Lines $lines -Message 'agent identity ready').Count -Expected 0
    [void](Save-LabState -Label 'after-used-token' -SinceUtc $since)
    Add-LabNote -Text 'the product stays installed with a configuration that never enrolled: revert the checkpoint, or purge, before the next case'
}

function Invoke-PrecreatedDir {
    switch ($Phase) {
        'create' {
            if ($script:Lab.Token.IsElevatedAdmin -or $script:Lab.Token.IsSystem) { Exit-Lab -Code 2 -Message 'the create phase runs as the lab''s standard user, unelevated: another account than the administrator makes the directory' }
            if ($Variant -ne 'directory' -and $Variant -ne 'junction') { Exit-Lab -Code 2 -Message '-Variant is directory or junction' }
            $made = Invoke-LabAction -Describe "make $Dir as $($script:Lab.Token.UserName) ($Variant)" -Action {
                if ([System.IO.Directory]::Exists($Dir)) { Exit-Lab -Code 1 -Message "$Dir exists already" }
                if ($Variant -eq 'directory') {
                    [void][System.IO.Directory]::CreateDirectory($Dir)
                } else {
                    $target = Join-Path $env:USERPROFILE 'cg-lab-junction-target'
                    [void][System.IO.Directory]::CreateDirectory($target)
                    $link = Invoke-LabNative -Name 'mklink' -FilePath 'cmd.exe' -Arguments "/c mklink /J `"$Dir`" `"$target`""
                    Add-LabResult -Name 'mklink /J exit code' -Observed $link.ExitCode -Expected 0
                }
                $item = Get-Item -Force -LiteralPath $Dir
                '{0} {1}' -f $item.Attributes, $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
            }
            if ($made) { Add-LabResult -Name "pre-created $Dir (attributes, owner and DACL)" -Observed $made }
        }
        'check' {
            # The runbook's block, unchanged: CreateDirectory keeps what exists.
            $line = New-LabProtectedDirectory -Path $Dir
            if (Test-LabDry) { return }
            Add-LabResult -Name 'the runbook''s directory block printed' -Observed $line
            Add-LabResult -Name 'the runbook stops (the line differs from its own)' -Observed ($line -ne "Directory $($script:CgDirectorySddl) 0") -Expected $true -Note 'install.md :353: stop, do not remove it, use another new path'
        }
        'cleanup' {
            Invoke-LabAction -Describe "remove $Dir alone: a junction, or a directory with no entry; never recursively" -Action {
                if (-not [System.IO.Directory]::Exists($Dir)) { Add-LabResult -Name "$Dir present" -Observed $false; return }
                $item = Get-Item -Force -LiteralPath $Dir
                $isLink = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
                if (-not $isLink -and @(Get-ChildItem -Force -LiteralPath $Dir).Count -ne 0) { Exit-Lab -Code 1 -Message "$Dir holds entries: left as it is" }
                [System.IO.Directory]::Delete($Dir, $false)
                Add-LabResult -Name "$Dir removed (junction $isLink)" -Observed (-not [System.IO.Directory]::Exists($Dir)) -Expected $true
            }
        }
        default { Exit-Lab -Code 2 -Message '-Phase is create, check or cleanup for precreated-dir' }
    }
}

function Invoke-ProgramDataDacl {
    $sddl = switch ($Variant) {
        'inherited' { $null }
        'protected' { 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' }
        'user-ace' { 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)' }
        default { Exit-Lab -Code 2 -Message '-Variant is inherited, protected or user-ace' }
    }
    $inputs = Initialize-Inputs
    $before = Get-Snapshot -Name 'before'
    if ($before -and ($before.dataRoot -or $before.service -ne 'absent')) { Exit-Lab -Code 1 -Message 'not an endpoint where the agent never ran: revert the clean checkpoint first' }
    $made = Invoke-LabAction -Describe "make $($script:CgData) by hand ($Variant)" -Action {
        if ($sddl) {
            $security = New-Object System.Security.AccessControl.DirectorySecurity
            $security.SetSecurityDescriptorSddlForm($sddl)
            [void][System.IO.Directory]::CreateDirectory($script:CgData, $security)
        } else {
            [void][System.IO.Directory]::CreateDirectory($script:CgData)
        }
        $item = Get-Item -Force -LiteralPath $script:CgData
        $item.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
    }
    if ($made) { Add-LabResult -Name "hand-made data directory ($Variant)" -Observed $made }
    $since = [DateTime]::UtcNow
    $run = Invoke-FailureSetup -Setup $inputs[0] -Anchor $inputs[1] -Real:$RealToken
    if ($run) {
        $expected = @{ inherited = 27; 'user-ace' = 27 }
        if ($expected.ContainsKey($Variant)) {
            Add-LabResult -Name "#167 $Variant setup exit code" -Observed $run.ExitCode -Expected $expected[$Variant] -Note $run.Hex
        } else {
            Add-LabResult -Name "#167 $Variant setup exit code (the reading #167 asks for)" -Observed $run.ExitCode -Note "$($run.Hex); with a token that is no token, a setup that went on ends 42"
        }
    }
    [void](Save-LabState -Label "after-167-$Variant" -SinceUtc $since)
    if ($CgSetupSha256) {
        $exe = Install-LabCustodyVerb -Directory $CustodyDir -Source $CgSetupSource -Sha256 $CgSetupSha256
        [void](Invoke-LabCustodyRead -Exe $exe)
    }
}

try {
    switch ($Case) {
        'anchor' {
            $wrong = @($Fingerprint)
            if ($wrong.Count -gt 0) {
                $first = $wrong[0]
                $last = $first.Substring($first.Length - 1)
                $swap = if ($last -eq '0') { '1' } else { '0' }
                $wrong[0] = $first.Substring(0, $first.Length - 1) + $swap
            }
            Invoke-Refusal -Expected 25 -Prints $wrong
        }
        'http' { Invoke-Refusal -Expected 24 -Scheme 'http' }
        'bootstrap-acl' { Invoke-Refusal -Expected 23 -Sddl 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)' }
        'used-token' { Invoke-UsedToken }
        'precreated-dir' { Invoke-PrecreatedDir }
        'programdata-dacl' { Invoke-ProgramDataDacl }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
