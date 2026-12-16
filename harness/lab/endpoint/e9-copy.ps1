# E9: an enrolled endpoint copied (R18, #170; docs/product/validation-plan.md, E9), its readings on
# the endpoint. H3's side, the clone and the read-only attachment, is ../h3/lab-e9-clone.sh; the
# server's copy signal is ../server/lab-evaluate.sh's; the revocation is the dashboard's, and the
# purge and the new installation are e2-runbook.ps1's purge and install steps, which follow
# agent-identity.md's *A copied identity* to its end.
#
#   -Step read       on each copy, elevated, labelled -Label original or copy: the machine (its
#                    computer name, which the copy keeps, and its network adapters' MAC addresses,
#                    which libvirt gives the copy anew), the identity read as SYSTEM (agent_id, the
#                    key's fingerprint, cert.pem's SHA-256: the same on both copies), the service,
#                    and the agent's log over -SinceMinutes: its heartbeats by the server's answer
#                    and the envelopes the server refused, with the events and the state. The copy
#                    carries V-11's lab mark and parameter file, with V-11's computer name: it is
#                    the same lab machine, copied.
#   -Step bitlocker  on PE (or on V-11 with its virtual TPM, recorded as such, where PE has no
#                    BitLocker with a TPM), elevated: the system volume's encryption and protection
#                    and its key protectors' types, the TPM's presence and readiness, and
#                    manage-bde -status's output saved raw. No recovery password is read or
#                    recorded. The boot from external media, which shows the volume unreadable,
#                    is the operator's, recorded with -Step note.
#   -Step note       the operator's reading (-Text): the dashboard's copy signal, the boot from
#                    external media.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e9-copy.ps1 -ParameterFile <file>
#     -Step read|bitlocker|note [-Label original|copy] [-SinceMinutes 60] [-Text <text>] [-DryRun]
#
# The parameter file gives commit, tree and timeServer.
#
# Roles: V-11 (and its copy) and PE.
# Exit codes: 0 done (each reading is a result), 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('read', 'bitlocker', 'note')]
    [string]$Step = 'read',
    [ValidateSet('original', 'copy')]
    [string]$Label = 'original',
    [int]$SinceMinutes = 60,
    [string]$Text,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$require = @()
if ($Step -eq 'read') { $require = @('commit', 'tree') }
$stepLabel = $Step
if ($Step -eq 'read') { $stepLabel = "read-$Label" }
Enter-Lab -Experiment 'e9' -Step $stepLabel -Roles 'V-11', 'PE' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    if ($script:Step -eq 'note' -and -not $Text) { '-Text is the operator''s reading' }
}

function Invoke-Read {
    $since = [DateTime]::UtcNow.AddMinutes(-$SinceMinutes)
    Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
    Save-LabBuild -Commit (Get-LabParam 'commit') -Tree (Get-LabParam 'tree') -Files @()
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: record the network adapters' MAC addresses, the identity as SYSTEM, the service, and the agent's heartbeats and refused envelopes since $(Format-LabUtc $since)"
        [void](Save-LabState -Label $Label -SinceUtc $since)
        return
    }
    $adapters = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' | ForEach-Object { [ordered]@{ description = $_.Description; mac = $_.MACAddress; addresses = @($_.IPAddress) } })
    Save-LabJson -Name "adapters-$Label" -Object $adapters
    Add-LabResult -Name "$Label computer name; MAC addresses" -Observed ('{0}; {1}' -f [Environment]::MachineName, (@($adapters | ForEach-Object { $_['mac'] }) -join ','))
    $state = Save-LabState -Label $Label -SinceUtc $since
    $reading = Read-LabIdentity -Label "$Label-facts"
    $identity = Get-LabProp $reading 'identity'
    $cert = Get-LabFirst (@(Get-LabProp $reading 'items') | Where-Object { (Get-LabProp $_ 'path') -like '*\identity\cert.pem' })
    Add-LabResult -Name "$Label identity: agent_id, key fingerprint, cert.pem SHA-256" -Observed ('{0}; {1}; {2}' -f (Get-LabProp $identity 'agent_id'), (Get-LabProp $identity 'agent_pubkey_fingerprint'), (Get-LabProp $cert 'sha256')) -Note 'the same on both copies'
    Add-LabResult -Name "$Label service" -Observed (Get-LabProp (Get-LabProp $state 'service') 'State')
    $lines = Read-LabAgentLog -SinceUtc $since -Label "agent-log-$Label-since"
    $beats = @(Select-LabAgentLine -Lines $lines -Message 'signed heartbeat sent')
    $byStatus = @($beats | Group-Object { "$(Get-LabField $_ 'response_status')" } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }) -join ','
    Add-LabResult -Name "$Label heartbeats by the server's answer since $(Format-LabUtc $since)" -Observed $byStatus
    $refused = @(Select-LabAgentLine -Lines $lines -Message 'signed envelope rejected by server')
    $refusedBy = @($refused | Group-Object { "$(Get-LabField $_ 'response_status')" } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }) -join ','
    Add-LabResult -Name "$Label envelopes the server refused, by status" -Observed $refusedBy -Note "$($refused.Count) lines"
}

function Invoke-BitLocker {
    Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
    [void](Invoke-LabNative -Name 'manage-bde-status' -FilePath 'manage-bde.exe' -Arguments "-status $env:SystemDrive")
    if (Test-LabDry) { Write-LabLog "DRY-RUN: read Get-BitLockerVolume $env:SystemDrive (status, protection, method, the key protectors' types) and Get-Tpm"; return }
    $volume = $null
    try { $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop } catch { Add-LabNote -Text "Get-BitLockerVolume: $($_.Exception.GetType().Name)" }
    $tpm = $null
    try { $tpm = Get-Tpm -ErrorAction Stop } catch { Add-LabNote -Text "Get-Tpm: $($_.Exception.GetType().Name)" }
    # The protectors' types alone: a recovery password is never read into the evidence.
    $types = @()
    if ($volume) { $types = @($volume.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" }) }
    $record = [ordered]@{
        role                 = $script:Lab.Role
        volumeStatus         = if ($volume) { "$($volume.VolumeStatus)" } else { $null }
        protectionStatus     = if ($volume) { "$($volume.ProtectionStatus)" } else { $null }
        encryptionMethod     = if ($volume) { "$($volume.EncryptionMethod)" } else { $null }
        encryptionPercentage = if ($volume) { $volume.EncryptionPercentage } else { $null }
        keyProtectorTypes    = $types
        tpmPresent           = if ($tpm) { $tpm.TpmPresent } else { $null }
        tpmReady             = if ($tpm) { $tpm.TpmReady } else { $null }
    }
    Save-LabJson -Name 'bitlocker' -Object $record
    Add-LabResult -Name 'system volume: status, protection' -Observed ('{0}, {1}' -f $record.volumeStatus, $record.protectionStatus) -Expected 'FullyEncrypted, On'
    Add-LabResult -Name 'a TPM key protector' -Observed (@($types | Where-Object { $_ -like 'Tpm*' }).Count -gt 0) -Expected $true -Note ($types -join ',')
    if ($script:Lab.Role -eq 'V-11') { Add-LabNote -Text 'read on V-11 with its virtual TPM, in PE''s place' }
}

try {
    switch ($Step) {
        'read' { Invoke-Read }
        'bitlocker' { Invoke-BitLocker }
        'note' { Add-LabNote -Text $Text }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
