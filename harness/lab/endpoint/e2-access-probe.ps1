# E2: an unelevated token's effective access to what the setup installed (docs/product/
# validation-plan.md :545-548): install_ac_001's "an ordinary user cannot change its control/
# configuration or binary" and install_ac_004's "a different standard user and the enrolling
# administrator's filtered token cannot read/decrypt, replace, delete, take ownership through
# owner rights, or change the ACL of identity/config/staging files ... Check effective access"
# (SPEC-024 :333, :336). That reading is the run that confirms #87's evidence (SPEC-024
# :4318-4322).
#
# Run it twice, from an unelevated Windows PowerShell, after E2's install: signed in as the lab's
# standard user, and as the administrator who ran the setup (his filtered token):
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e2-access-probe.ps1 -ParameterFile <file>
#     [-DryRun]
#
# For each path it opens a handle with one access right at a time (CreateFileW, sharing
# everything, no reparse point followed) and closes it at once, and for the service it opens a
# handle with one service right at a time: it reads, writes, deletes and changes nothing, and
# records each Win32 result (0 granted; 5 denied; 32, a sharing conflict after the access check
# passed, counts as granted; 2 and 3 absent). The inputs' and the verb's directories are the
# parameter file's inputsDir and custodyDir. It writes access-probe.json under its own evidence
# folder in the user's profile (%TEMP%\cg-evidence) and prints its path; an elevated
# `e2-runbook.ps1 -Step import-probe -ProbeFile <path>` copies it into the endpoint's evidence and
# records the verdicts.
#
# Roles: V-2019, V-10, V-11, PE, and DC as E13's endpoint.
# Exit codes: 0 done, 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

Enter-Lab -Experiment 'e2' -Step 'access-probe' -Roles 'V-2019', 'V-10', 'V-11', 'PE', 'DC' -ParameterFile $ParameterFile -Require 'inputsDir', 'custodyDir' -DryRun:$DryRun -AllowUnelevated -UserRoot -Parameters $PSBoundParameters

# Access rights (winnt.h): the file and directory rights, and the standard rights.
$read = [uint32]1          # FILE_READ_DATA, FILE_LIST_DIRECTORY
$write = [uint32]2         # FILE_WRITE_DATA, FILE_ADD_FILE
$append = [uint32]4        # FILE_APPEND_DATA, FILE_ADD_SUBDIRECTORY
$deleteChild = [uint32]64  # FILE_DELETE_CHILD
$delete = [uint32]65536    # DELETE
$readControl = [uint32]131072
$writeDac = [uint32]262144
$writeOwner = [uint32]524288

$fileForbidden = [ordered]@{ readData = $read; writeData = $write; appendData = $append; delete = $delete; writeDac = $writeDac; writeOwner = $writeOwner }
$directoryForbidden = [ordered]@{ listDirectory = $read; addFile = $write; addSubdirectory = $append; deleteChild = $deleteChild; delete = $delete; writeDac = $writeDac; writeOwner = $writeOwner }
$binaryForbidden = [ordered]@{ writeData = $write; appendData = $append; delete = $delete; writeDac = $writeDac; writeOwner = $writeOwner }
$programDirForbidden = [ordered]@{ addFile = $write; addSubdirectory = $append; deleteChild = $deleteChild; delete = $delete; writeDac = $writeDac; writeOwner = $writeOwner }
$recordedToo = [ordered]@{ readControl = $readControl }

$agent = $script:CgAgentDir
$identity = Join-Path $agent 'identity'
$targets = @(
    @($script:CgData, $directoryForbidden, 'install_ac_004: the data directory, SYSTEM and Administrators alone (install.md :62)'),
    @($agent, $directoryForbidden, 'install_ac_004'),
    @($identity, $directoryForbidden, 'install_ac_004: identity, SYSTEM alone (install.md :749)'),
    @((Join-Path $agent 'logs'), $directoryForbidden, 'install.md :750: SYSTEM writes, elevated Administrators read')
)
foreach ($name in 'agent.toml', 'server-ca.pem', 'agent.toml.setup', 'server-ca.pem.setup', 'setup-attempt.json', 'agent.toml.hygiene-tmp') {
    $targets += , @((Join-Path $agent $name), $fileForbidden, 'install_ac_004: configuration and staging')
}
foreach ($name in 'cert.pem', 'key.dat', 'identity.json', 'cert.pem.next', 'key.dat.next', 'identity.json.next') {
    $targets += , @((Join-Path $identity $name), $fileForbidden, 'install_ac_004: identity')
}
$targets += , @((Join-Path $agent 'logs\agent.jsonl'), $fileForbidden, 'install.md :750')
$targets += , @($script:CgAgentExe, $binaryForbidden, 'install_ac_001: the binary')
$targets += , @((Split-Path -Parent $script:CgAgentExe), $programDirForbidden, 'install_ac_001: the binary''s directory')
$targets += , @((Split-Path -Parent (Split-Path -Parent $script:CgAgentExe)), $programDirForbidden, 'install_ac_001')
$targets += , @((Get-LabParam 'inputsDir'), $directoryForbidden, 'install.md :340: the inputs'' directory, SYSTEM and Administrators alone')
$targets += , @((Get-LabParam 'custodyDir'), $directoryForbidden, 'install.md :517: the verb''s inputs'' directory')

# Service rights (winsvc.h).
$serviceForbidden = [ordered]@{ changeConfig = [uint32]2; start = [uint32]16; stop = [uint32]32; pauseContinue = [uint32]64; delete = $delete; writeDac = $writeDac; writeOwner = $writeOwner }
$serviceRecorded = [ordered]@{ queryConfig = [uint32]1; queryStatus = [uint32]4; interrogate = [uint32]128 }

if (Test-LabDry) {
    Write-LabLog "DRY-RUN: open each of $($targets.Count) paths with one right at a time and close it, then the service $($script:CgService) with one right at a time; write access-probe.json"
    Exit-Lab -Code 0
}

try {
    Initialize-LabNative
    $token = $script:Lab.Token
    $result = [ordered]@{
        token   = [ordered]@{
            userName        = $token.UserName
            userSid         = $token.UserSid
            integrityLevel  = $token.IntegrityLevel
            isElevatedAdmin = $token.IsElevatedAdmin
            groupSids       = $token.GroupSids
        }
        atUtc   = Format-LabUtc ([DateTime]::UtcNow)
        targets = @()
        service = $null
    }
    if ($token.IsElevatedAdmin -or $token.IsSystem) { Add-LabNote -Text 'this token is elevated: its access is not the reading install_ac_004 asks for' }
    foreach ($target in $targets) {
        $path = $target[0]
        $presence = [CgLab.Native]::TryOpen($path, [uint32]0)
        $entry = [ordered]@{ path = $path; criterion = $target[2]; presence = $presence; exists = ($presence -ne 2 -and $presence -ne 3); results = [ordered]@{}; grantedForbidden = @() }
        if ($entry.exists) {
            foreach ($right in $target[1].Keys) {
                $code = [CgLab.Native]::TryOpen($path, $target[1][$right])
                $entry.results[$right] = $code
                if ($code -eq 0 -or $code -eq 32) { $entry.grantedForbidden += $right }
            }
            foreach ($right in $recordedToo.Keys) { $entry.results[$right] = [CgLab.Native]::TryOpen($path, $recordedToo[$right]) }
        }
        $result.targets += , $entry
        Write-LabLog ('{0}: presence {1}; forbidden granted: {2}' -f $path, $presence, ($entry.grantedForbidden -join ','))
    }
    $service = [ordered]@{ name = $script:CgService; results = [ordered]@{}; grantedForbidden = @() }
    foreach ($right in $serviceForbidden.Keys) {
        $code = [CgLab.Native]::TryOpenService($script:CgService, $serviceForbidden[$right])
        $service.results[$right] = $code
        if ($code -eq 0) { $service.grantedForbidden += $right }
    }
    foreach ($right in $serviceRecorded.Keys) { $service.results[$right] = [CgLab.Native]::TryOpenService($script:CgService, $serviceRecorded[$right]) }
    $result.service = $service
    Write-LabLog ('service {0}: forbidden granted: {1}' -f $script:CgService, ($service.grantedForbidden -join ','))
    Save-LabJson -Name 'access-probe' -Object $result
    Write-LabLog "written: $(Join-Path $script:Lab.Evidence 'access-probe.json'); import it with e2-runbook.ps1 -Step import-probe -ProbeFile <that path>, elevated"
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
