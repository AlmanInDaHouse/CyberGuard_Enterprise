# E8: interrupted installations, rollback and disk failure (docs/product/validation-plan.md
# :432-442; SPEC-024's *Disposable Windows VM* line, :364-367, for install_ac_005 and
# install_ac_011's interrupted and injected failures, :337, :343). On V-10 and V-11, each case
# from a checkpoint, in an elevated Windows PowerShell. Each case runs in three phases:
#
#   -Phase run      the interruption:
#     install-poweroff  a fresh installation (a clean checkpoint), the virtual machine powered off
#                       during the MSI's transaction: once the transaction writes the agent's
#                       executable (-Trigger agent-exe) or Windows Installer's rollback folder
#                       C:\Config.Msi holds an entry (-Trigger config-msi), the transaction's
#                       msiexec.exe processes are suspended, which holds it where it is, the state
#                       is recorded and written through to the disk, and the run says to power
#                       the machine off: on H3, `virsh destroy <vm>`, then `virsh start <vm>`.
#                       Without a power-off in -PowerOffWaitSeconds, it resumes them and says so.
#                       The transaction's processes are Windows Installer's service process
#                       (msiserver) and the msiexec.exe processes it or the setup started; any
#                       other msiexec.exe is recorded and left alone.
#     install-kill      the same installation, the transaction's msiexec.exe processes killed
#                       (taskkill /F) at the same point; the setup's exit code read.
#     upgrade-poweroff  an upgrade from -OlderVersion (installed, enrolled) to -Version, powered
#                       off the same way, once the transaction removes or replaces the executable
#                       (its length or time changes) or C:\Config.Msi holds an entry.
#     upgrade-kill      that upgrade, msiexec killed.
#     low-disk          the setup run with less free space than its payload: the volume filled
#                       (under C:\cg-lab-fill, -Disposable) to -LeaveFreeBytes (by default half the
#                       setup's size), the setup's code read, the fillers removed.
#   -Phase state    after the boot or the kill: the state the next setup or the custody verb's
#                   show reads (common.ps1's Save-LabState: the service, the registered setups,
#                   Windows Installer's InProgress key and C:\Config.Msi, pending renames, Burn's
#                   cache, the data directory read as SYSTEM, the events), and the verb's show when
#                   -CgSetupSha256 is given.
#   -Phase recover  the runbook's way back: the setup run again, with a new bootstrap file and the
#                   token read before the phase's first action for an installation (install.md
#                   :489-494, :498), or the newer setup without input for an upgrade (upgrade.md
#                   :237-260), then the agent read as e2-runbook.ps1's check reads it.
#
# The interrupted runs write a bootstrap file with a token that is no token (common.ps1): an
# interruption that came too late ends at the enrollment (42), and no real token is spent. The
# setup is started without waiting (Start-Process -PassThru), and the trigger is polled every
# 25 ms from file metadata alone, never opening the executable the transaction writes.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e8-interrupt.ps1 -ParameterFile <file>
#     -Case <case> -Phase run|state|recover [-Trigger agent-exe|config-msi]
#     [-TriggerTimeoutSeconds 600] [-PowerOffWaitSeconds 900] [-LeaveFreeBytes <n>] [-Disposable]
#     [-DryRun]
#
# The parameter file gives inputsDir, version, setupSource, setupSha256, commit, tree and
# timeServer; for an installation's case anchorSource, server, enrollPort, heartbeatPort and
# fingerprints; for an upgrade's olderVersion; custodyDir, cgSetupSource and cgSetupSha256 for the
# verb's show in the state phase, when given. -Disposable is the operator's word that low-disk
# starts from a checkpoint taken for it, beside the role.
#
# Roles: V-10 and V-11, each from a checkpoint; never PE or DC (P1.6).
# Exit codes: 0 done (each reading is a result), 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('install-poweroff', 'install-kill', 'upgrade-poweroff', 'upgrade-kill', 'low-disk')]
    [string]$Case,
    [ValidateSet('run', 'state', 'recover')]
    [string]$Phase = 'run',
    [ValidateSet('agent-exe', 'config-msi')]
    [string]$Trigger = 'agent-exe',
    [int]$TriggerTimeoutSeconds = 600,
    [int]$PowerOffWaitSeconds = 900,
    [int64]$LeaveFreeBytes = -1,
    [switch]$Disposable,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$isUpgrade = $Case -like 'upgrade-*'
$installKeys = @('anchorSource', 'server', 'enrollPort', 'heartbeatPort', 'fingerprints')
$require = @('inputsDir', 'version')
switch ($Phase) {
    'run' {
        $require += @('setupSource', 'setupSha256', 'commit', 'tree')
        if ($isUpgrade) { $require += 'olderVersion' } else { $require += $installKeys }
    }
    'recover' {
        $require += 'setupSha256'
        if (-not $isUpgrade) { $require += @('server', 'enrollPort', 'heartbeatPort', 'fingerprints') }
    }
}
$readsToken = ($Phase -eq 'recover' -and $Case -and -not $isUpgrade)
Enter-Lab -Experiment 'e8' -Step "$Case-$Phase" -Roles 'V-10', 'V-11' -ParameterFile $ParameterFile -Require $require -ReadToken:$readsToken -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    if (-not $Case) { '-Case is required' }
    elseif ($Case -eq 'low-disk' -and $Phase -eq 'run' -and -not $Disposable) { 'filling the system volume is for a checkpoint taken for it: pass -Disposable on one' }
}

$Dir = Get-LabParam 'inputsDir'
$Version = Get-LabParam 'version'
$OlderVersion = Get-LabParam 'olderVersion'
$SetupSource = Get-LabParam 'setupSource'
$SetupSha256 = Get-LabParam 'setupSha256'
$AnchorSource = Get-LabParam 'anchorSource'
$Server = Get-LabParam 'server'
$Fingerprint = Get-LabParam 'fingerprints'
$CustodyDir = Get-LabParam 'custodyDir'
$CgSetupSource = Get-LabParam 'cgSetupSource'
$CgSetupSha256 = Get-LabParam 'cgSetupSha256'
$TimeServer = Get-LabParam 'timeServer'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'
$setup = Join-Path $Dir "cyberguard-agent-$Version-x64-setup.exe"
$anchor = Join-Path $Dir 'server-ca.pem'
$bootstrap = Join-Path $Dir 'bootstrap.toml'
$configMsi = Join-Path $env:SystemDrive 'Config.Msi'
# The interrupted runs' token that is no token, and the setup's process once it runs.
$script:Dummy = New-LabDummyToken
$script:SetupPid = 0

function Assert-Clean {
    if (Test-LabDry) { return }
    $service = Get-LabService
    $products = @(Get-LabInstalledProducts).Count
    Add-LabResult -Name 'clean endpoint: service, data directory, registered setups' -Observed ('{0},{1},{2}' -f $service.Exists, [System.IO.Directory]::Exists($script:CgData), $products) -Expected 'False,False,0'
    if ($service.Exists -or [System.IO.Directory]::Exists($script:CgData) -or $products -gt 0) { Exit-Lab -Code 1 -Message 'this case starts from a clean checkpoint: revert it' }
}

# The executable's metadata alone (no handle on its data): absent, or its length and time.
function Get-ExeMark {
    if (-not [System.IO.File]::Exists($script:CgAgentExe)) { return 'absent' }
    $info = New-Object System.IO.FileInfo($script:CgAgentExe)
    return ('{0} {1}' -f $info.Length, $info.LastWriteTimeUtc.Ticks)
}

function Test-ConfigMsiEntry {
    try {
        if (-not [System.IO.Directory]::Exists($configMsi)) { return $false }
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($configMsi)) { return $true }
    } catch { }
    return $false
}

# Polls until the transaction reaches the trigger, or the setup ends first; returns what was seen.
function Wait-Trigger {
    param($Run, [string]$Baseline)
    if (Test-LabDry) { Write-LabLog "DRY-RUN: poll every 25 ms until $Trigger (the executable's mark changing from $Baseline, or C:\Config.Msi holding an entry)"; return $null }
    $deadline = [DateTime]::UtcNow.AddSeconds($TriggerTimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Run.Process.HasExited) { return $null }
        $hit = $null
        if ($Trigger -eq 'config-msi') {
            if (Test-ConfigMsiEntry) { $hit = 'C:\Config.Msi holds an entry' }
        } else {
            $mark = Get-ExeMark
            if ($mark -ne $Baseline) { $hit = "the executable's mark changed from '$Baseline' to '$mark'" }
        }
        if ($hit) {
            $at = [DateTime]::UtcNow
            Write-LabLog "trigger: $hit"
            return [pscustomobject]@{ Hit = $hit; AtUtc = $at; SecondsAfterStart = [math]::Round(($at - $Run.StartUtc).TotalSeconds, 3) }
        }
        Start-Sleep -Milliseconds 25
    }
    return $null
}

# The transaction's msiexec.exe processes: Windows Installer's service process (msiserver) and
# every msiexec.exe whose chain of parents reaches it or the setup's process (SetupPid). The
# others are returned apart, recorded and never touched.
function Get-Msiexec {
    param([int]$SetupPid = 0)
    $all = @(Get-CimInstance -ClassName Win32_Process)
    $parents = @{}
    foreach ($process in $all) { $parents[[int]$process.ProcessId] = [int]$process.ParentProcessId }
    $roots = @()
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='msiserver'" -ErrorAction SilentlyContinue
    if ($service -and [int]$service.ProcessId -gt 0) { $roots += [int]$service.ProcessId }
    if ($SetupPid -gt 0) { $roots += $SetupPid }
    $ours = @()
    $others = @()
    foreach ($process in @($all | Where-Object { $_.Name -eq 'msiexec.exe' })) {
        $id = [int]$process.ProcessId
        $entry = [ordered]@{ pid = $id; parent = [int]$process.ParentProcessId; commandLine = $process.CommandLine }
        $walk = $id
        $found = $false
        for ($depth = 0; $depth -lt 16 -and $walk -gt 0; $depth++) {
            if ($roots -contains $walk) { $found = $true; break }
            if (-not $parents.ContainsKey($walk) -or $parents[$walk] -eq $walk) { break }
            $walk = $parents[$walk]
        }
        if ($found) { $ours += , $entry } else { $others += , $entry }
    }
    return [pscustomobject]@{ Ours = $ours; Others = $others }
}

# A short record written through to the disk before a power-off.
function Save-FrozenState {
    param([string]$Label)
    $frozen = [ordered]@{
        atUtc               = Format-LabUtc ([DateTime]::UtcNow)
        exeMark             = Get-ExeMark
        configMsiEntry      = Test-ConfigMsiEntry
        installerInProgress = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress'
        service             = Get-LabService
        dataRoot            = [System.IO.Directory]::Exists($script:CgData)
        msiexec             = Get-Msiexec -SetupPid $script:SetupPid
    }
    Save-LabJson -Name "frozen-$Label" -Object $frozen -Durable
    try { Write-VolumeCache -DriveLetter ($env:SystemDrive.Substring(0, 1)) } catch { Write-LabLog "Write-VolumeCache: $($_.Exception.Message)" }
}

function Invoke-Interruption {
    param($Run, $Seen)
    $found = Get-Msiexec -SetupPid $Run.Process.Id
    Save-LabJson -Name 'msiexec-at-trigger' -Object $found
    $processes = @($found.Ours)
    Add-LabResult -Name 'msiexec.exe processes of the transaction; others, left alone' -Observed ('{0}; {1}' -f $processes.Count, @($found.Others).Count) -Note "others: $(@($found.Others | ForEach-Object { $_['pid'] }) -join ',')"
    Initialize-LabNative
    Add-LabResult -Name 'SeDebugPrivilege enabled (Win32)' -Observed ([CgLab.Native]::EnablePrivilege('SeDebugPrivilege')) -Expected 0
    if ($Case -like '*-kill') {
        foreach ($process in $processes) {
            $kill = Invoke-LabNative -Name "taskkill-msiexec-$($process['pid'])" -FilePath 'taskkill.exe' -Arguments "/F /PID $($process['pid'])"
            Add-LabResult -Name "msiexec $($process['pid']) killed (taskkill exit)" -Observed $kill.ExitCode -Expected 0, 128
        }
        $done = Complete-LabSetup -Run $Run
        Add-LabResult -Name "$Case setup exit code after msiexec was killed" -Observed $done.ExitCode -Note $done.Hex
        return
    }
    $suspended = @()
    foreach ($process in $processes) {
        $code = [CgLab.Native]::SuspendProcess($process['pid'], $false)
        if ($code -eq 0) { $suspended += $process['pid'] }
        Add-LabResult -Name "msiexec $($process['pid']) suspended" -Observed $code -Expected 0
    }
    Save-FrozenState -Label 'before-power-off'
    $start = [DateTime]::UtcNow
    while (([DateTime]::UtcNow - $start).TotalSeconds -lt $PowerOffWaitSeconds) {
        Write-LabLog "POWER OFF THIS MACHINE NOW: on H3, virsh destroy <vm>; then virsh start <vm> and run -Phase state (the transaction is held since $(Format-LabUtc $Seen.AtUtc))"
        Start-Sleep -Seconds 30
    }
    foreach ($id in $suspended) { [void][CgLab.Native]::SuspendProcess($id, $true) }
    Add-LabResult -Name "$Case powered off within $PowerOffWaitSeconds s" -Observed $false -Expected $true -Note 'msiexec resumed; the run is not the reading asked for'
    $done = Complete-LabSetup -Run $Run
    Add-LabResult -Name "$Case setup exit code after the resume" -Observed $done.ExitCode -Note $done.Hex
}

function Invoke-Run {
    if ($isUpgrade) {
        if (-not (Test-LabDry)) {
            $service = Get-LabService
            Add-LabResult -Name 'upgrade from an installed, running agent' -Observed ('{0}; {1}' -f $service.State, (@(Get-LabInstalledProducts | ForEach-Object { $_['displayVersion'] }) -join ',')) -Note "expected Running and $OlderVersion"
            if ($service.State -ne 'Running') { Exit-Lab -Code 1 -Message 'the upgrade cases start from an enrolled, reporting endpoint at -OlderVersion' }
        }
        if (-not (Test-LabDry) -and -not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
        Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
        Remove-LabBootstrap -Path $bootstrap
    } else {
        Assert-Clean
        Initialize-LabInputs -Path $Dir
        Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
        Copy-LabInput -Source $AnchorSource -Destination $anchor
        New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $anchor -Fingerprints $Fingerprint -Token $script:Dummy
    }
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)
    $since = [DateTime]::UtcNow
    $bootstrapArg = $null
    if (-not $isUpgrade) { $bootstrapArg = $bootstrap }

    if ($Case -eq 'low-disk') {
        $fillers = @()
        $folder = Join-Path (Split-Path -Qualifier $env:ProgramData) 'cg-lab-fill'
        try {
            $leave = $LeaveFreeBytes
            if ($leave -lt 0 -and -not (Test-LabDry)) { $leave = [int64][math]::Floor((Get-Item -LiteralPath $setup).Length / 2) }
            Add-LabResult -Name 'low-disk: bytes left free, the setup''s size' -Observed $leave -Note $(if (Test-LabDry) { '' } else { "$((Get-Item -LiteralPath $setup).Length)" })
            $fillers = New-LabFiller -Folder $folder -LeaveBytes $leave
            $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrapArg -Secret $script:Dummy -LogDir $Dir -Label "e8-$Case"
            if ($run) { Add-LabResult -Name 'low-disk setup exit code' -Observed $run.ExitCode -Note $run.Hex }
        } finally {
            Remove-LabFiller -Files $fillers -Folder $folder
        }
        Remove-LabBootstrap -Path $bootstrap
        [void](Save-LabState -Label 'after-low-disk' -SinceUtc $since)
        return
    }

    $baseline = 'absent'
    if (-not (Test-LabDry)) { $baseline = Get-ExeMark }
    $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrapArg -Secret $script:Dummy -LogDir $Dir -Label "e8-$Case" -NoWait
    if ($run) { $script:SetupPid = $run.Process.Id }
    $seen = Wait-Trigger -Run $run -Baseline $baseline
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: at the trigger, $(if ($Case -like '*-kill') { 'taskkill /F the transaction''s msiexec.exe processes' } else { 'suspend the transaction''s msiexec.exe processes, write the state through to the disk and ask for the power-off' })"
        return
    }
    if ($null -eq $seen) {
        $done = Complete-LabSetup -Run $run
        Add-LabResult -Name "$Case trigger reached before the setup ended" -Observed $false -Expected $true -Note "setup exit $($done.ExitCode) ($($done.Hex)): revert the checkpoint and try -Trigger config-msi"
        return
    }
    Add-LabResult -Name "$Case trigger" -Observed $seen.Hit -Note "$($seen.SecondsAfterStart) s after the setup started"
    Invoke-Interruption -Run $run -Seen $seen
    if ($Case -like '*-kill') {
        if (-not $isUpgrade) { Remove-LabBootstrap -Path $bootstrap }
        [void](Save-LabState -Label 'after-kill' -SinceUtc $since)
    }
}

function Invoke-State {
    $since = [DateTime]::UtcNow.AddHours(-3)
    Save-LabMachine -TimeServer $TimeServer
    if (-not $isUpgrade) { Remove-LabBootstrap -Path $bootstrap }
    [void](Save-LabState -Label 'state' -SinceUtc $since)
    if ($CgSetupSha256) {
        $exe = Install-LabCustodyVerb -Directory $CustodyDir -Source $CgSetupSource -Sha256 $CgSetupSha256
        Add-LabNote -Text 'show reads and changes nothing, with the service in any state; the runbook stops the service first only before the verb acts (install.md :555-562)'
        [void](Invoke-LabCustodyRead -Exe $exe)
    }
}

function Invoke-Recover {
    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabDry) -and -not (Test-LabInputsDirectory -Path $Dir)) { Exit-Lab -Code 1 -Message "the runbook stops: $Dir is not the directory the installation created" }
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    $since = [DateTime]::UtcNow
    if ($isUpgrade) {
        $run = Start-LabSetup -Setup $setup -LogDir $Dir -Label "e8-$Case-recover"
    } else {
        Remove-LabBootstrap -Path $bootstrap
        $token = Get-LabEnrollmentToken
        New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $anchor -Fingerprints $Fingerprint -Token $token
        try { $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrap -Secret $token -LogDir $Dir -Label "e8-$Case-recover" } finally { Remove-LabBootstrap -Path $bootstrap; $token = $null }
    }
    if ($run) { Add-LabResult -Name "$Case recovery setup exit code" -Observed $run.ExitCode -Expected 0, 3010 -Note $run.Hex }
    if (-not (Test-LabDry)) {
        $service = Get-LabService
        Add-LabResult -Name "$Case after the recovery: service state" -Observed $service.State -Expected 'Running'
        $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-recover'
        $ready = Get-LabLast (Select-LabAgentLine -Lines $lines -Message 'agent identity ready')
        $enrolled = @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received')
        Add-LabResult -Name "$Case after the recovery: agent, enrollments since" -Observed ('{0}; {1}' -f (Get-LabField $ready 'agent.id'), $enrolled.Count) -Note $(if ($isUpgrade) { 'an upgrade enrolls nothing (0)' } else { 'a fresh installation enrolls once (1)' })
        Add-LabResult -Name "$Case after the recovery: registered setups" -Observed (@(Get-LabInstalledProducts | Where-Object { "$($_['systemComponent'])" -ne '1' } | ForEach-Object { $_['displayVersion'] }) -join ',') -Expected $Version
    }
    [void](Save-LabState -Label 'after-recover' -SinceUtc $since)
}

try {
    switch ($Phase) {
        'run' { Save-LabMachine -TimeServer $TimeServer; Invoke-Run }
        'state' { Invoke-State }
        'recover' { Invoke-Recover }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
