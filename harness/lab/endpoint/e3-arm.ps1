# E3: the first heartbeat within 60 s (install_ac_003; docs/product/validation-plan.md, E3), its
# preparation on the endpoint. On V-11, V-10 and V-2019 from a clean checkpoint, on PE as its
# first installation (from which E2 goes on), and on DC as E13's endpoint, the setup runs as
# SYSTEM with no user signed in, as a deployment tool runs it (SPEC-024 :2434; install.md :326):
# by a computer-startup script a Group Policy object assigns (-Trigger gpo, the domain members),
# or by a startup task that runs as SYSTEM (-Trigger task, a workgroup PE: the plan's *Licences*).
#
# It prepares what install.md :338-407 prepares, as an administrator, elevated: the inputs'
# directory, the setup and the anchor checked, bootstrap.toml with the token, which it reads
# before its first action at the runbook's prompt. It copies e3-system-run.ps1, common.ps1 and the
# parameter file (as e3-params.json) into that directory, which SYSTEM and Administrators alone
# can change, and writes e3-armed.json there, which e3-system-run.ps1 reads once at the next
# startup and renames, so that it runs once. Then:
#   -Trigger task  registers the startup task CG-Lab-E3-Startup (SYSTEM, at startup), which
#                  e3-system-run.ps1 removes after its run;
#   -Trigger gpo   expects the GPO that ../policy/e3-dc-gpo.ps1 made on DC first, runs gpupdate for the
#                  computer and records gpresult's XML, in which that GPO must appear.
# When the trigger is not confirmed (the task not registered, the GPO not in gpresult's report),
# it disarms at once, the bootstrap file removed, and exits 1. Otherwise it restarts the endpoint
# 30 s later, so that the token stays on the disk for the boot alone. Nobody signs in to the
# endpoint until the run's evidence folder holds end.json: e3-system-run.ps1 waits -WaitSeconds
# after the setup before it reads the agent. -Disarm removes the task, the armed file and a
# bootstrap file left (a run that never fired).
#
# The token must still be valid at the startup: a token for one use lasts 15 minutes from its
# issue (install.md :316); a token for several uses from the dashboard lasts the hours chosen
# (:318). -BurnLog default runs the setup without -log, so that Burn writes its log where it
# does when started as SYSTEM: V-2019's reading (SPEC-024 :2438-2441).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-arm.ps1 -ParameterFile <file>
#     -Trigger task|gpo [-BurnLog explicit|default] [-WaitSeconds 150] [-DryRun]
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-arm.ps1 -ParameterFile <file> -Disarm
#
# The parameter file gives inputsDir, version, setupSource, setupSha256, anchorSource, server,
# enrollPort, heartbeatPort, fingerprints, commit, tree and timeServer. Then, where the evidence
# is read: e3-evaluate.ps1.
#
# Roles: V-2019, V-10, V-11, PE, and DC as E13's endpoint.
# Exit codes: 0 done, 1 failed or the runbook said to stop, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('task', 'gpo')]
    [string]$Trigger = 'task',
    [ValidateSet('explicit', 'default')]
    [string]$BurnLog = 'explicit',
    [int]$WaitSeconds = 150,
    [switch]$Disarm,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$step = 'arm'
$require = @('inputsDir', 'version', 'setupSource', 'setupSha256', 'anchorSource', 'server', 'enrollPort', 'heartbeatPort', 'fingerprints', 'commit', 'tree')
if ($Disarm) { $step = 'disarm'; $require = @('inputsDir') }
Enter-Lab -Experiment 'e3' -Step $step -Roles 'V-2019', 'V-10', 'V-11', 'PE', 'DC' -ParameterFile $ParameterFile -Require $require -ReadToken:(-not $Disarm) -DryRun:$DryRun -Parameters $PSBoundParameters

$Dir = Get-LabParam 'inputsDir'
$Version = Get-LabParam 'version'
$SetupSource = Get-LabParam 'setupSource'
$SetupSha256 = Get-LabParam 'setupSha256'
$AnchorSource = Get-LabParam 'anchorSource'
$Server = Get-LabParam 'server'
$Fingerprint = Get-LabParam 'fingerprints'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'
$TimeServer = Get-LabParam 'timeServer'

$taskName = 'CG-Lab-E3-Startup'
$armed = Join-Path $Dir 'e3-armed.json'
$bootstrap = Join-Path $Dir 'bootstrap.toml'

# The task, the armed file and the bootstrap file removed, each where it exists.
function Invoke-Disarm {
    param([string]$Why)
    Invoke-LabAction -Describe "remove the task $taskName, $armed and $bootstrap where they exist ($Why)" -Action {
        if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
        foreach ($file in $armed, $bootstrap) { if ([System.IO.File]::Exists($file)) { Remove-Item -LiteralPath $file } }
        Add-LabResult -Name 'disarmed (task, armed file, bootstrap file present)' -Observed ('{0},{1},{2}' -f [bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue), [System.IO.File]::Exists($armed), [System.IO.File]::Exists($bootstrap)) -Expected 'False,False,False'
    }
}

try {
    if ($Disarm) {
        Invoke-Disarm -Why 'asked'
        Exit-Lab -Code 0
    }

    Save-LabMachine -TimeServer $TimeServer
    if (-not (Test-LabDry)) {
        $service = Get-LabService
        Add-LabResult -Name 'clean endpoint: service, data directory' -Observed ('{0},{1}' -f $service.Exists, [System.IO.Directory]::Exists($script:CgData)) -Expected 'False,False'
        if ($service.Exists -or [System.IO.Directory]::Exists($script:CgData)) { Exit-Lab -Code 1 -Message 'E3 is a fresh installation: revert the clean checkpoint first' }
    }
    Initialize-LabInputs -Path $Dir
    $setup = Join-Path $Dir "cyberguard-agent-$Version-x64-setup.exe"
    $anchor = Join-Path $Dir 'server-ca.pem'
    Copy-LabInput -Source $SetupSource -Destination $setup -Sha256 $SetupSha256
    Copy-LabInput -Source $AnchorSource -Destination $anchor
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @($setup)

    # The startup run's own copies, in the directory only SYSTEM and Administrators can change.
    Invoke-LabAction -Describe "copy e3-system-run.ps1, common.ps1 and the parameter file (as e3-params.json) into $Dir" -Action {
        $copies = [ordered]@{
            'e3-system-run.ps1' = (Join-Path $PSScriptRoot 'e3-system-run.ps1')
            'common.ps1'        = (Join-Path $PSScriptRoot 'common.ps1')
            'e3-params.json'    = $script:Lab.ParameterFile
        }
        foreach ($name in $copies.Keys) {
            $destination = Join-Path $Dir $name
            Copy-Item -LiteralPath $copies[$name] -Destination $destination -Force
            Add-LabResult -Name "copied $name (SHA-256)" -Observed (Get-LabSha256 -Path $destination)
            $why = Get-LabWriterRefusal -Path $destination
            if ($why) { Exit-Lab -Code 1 -Message "the copy SYSTEM runs can be changed by another account: $why" }
        }
    }

    $token = Get-LabEnrollmentToken
    New-LabBootstrap -Path $bootstrap -Server $Server -AnchorPath $anchor -Fingerprints $Fingerprint -Token $token
    $token = $null

    $config = [ordered]@{
        labHost     = [Environment]::MachineName
        role        = $script:Lab.Role
        trigger     = $Trigger
        setup       = $setup
        bootstrap   = $bootstrap
        burnLog     = $BurnLog
        waitSeconds = $WaitSeconds
        armedAtUtc  = Format-LabUtc ([DateTime]::UtcNow)
        armEvidence = $script:Lab.Evidence
    }
    Invoke-LabAction -Describe "write $armed" -Action {
        Write-LabFile -Path $armed -Text (ConvertTo-Json -InputObject $config)
        Save-LabJson -Name 'armed' -Object $config
    }

    $runner = Join-Path $Dir 'e3-system-run.ps1'
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $runner"
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $confirmed = $true
    if ($Trigger -eq 'task') {
        Invoke-LabAction -Describe "register the startup task $taskName as SYSTEM: $powershell $arguments" -Action {
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Invoke-Disarm -Why 'a task was left'; Exit-Lab -Code 1 -Message "the task $taskName existed: removed; arm again" }
            $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
            $atStartup = New-ScheduledTaskTrigger -AtStartup
            $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
            [void](Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $atStartup -Principal $principal -Settings $settings)
        }
        if (-not (Test-LabDry)) {
            $confirmed = [bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)
            Add-LabResult -Name "startup task $taskName registered" -Observed $confirmed -Expected $true
        }
    } else {
        Write-LabLog "the GPO's startup script must be: $powershell, with the parameters: $arguments (../policy/e3-dc-gpo.ps1 writes them)"
        [void](Invoke-LabNative -Name 'gpupdate' -FilePath 'gpupdate.exe' -Arguments '/target:computer /force' -TimeoutSeconds 600)
        $xml = 'gpresult.xml'
        if ($script:Lab.Evidence) { $xml = Join-Path $script:Lab.Evidence 'gpresult.xml' }
        $result = Invoke-LabNative -Name 'gpresult' -FilePath 'gpresult.exe' -Arguments "/scope computer /x `"$xml`" /f" -TimeoutSeconds 600
        if ($result) {
            $confirmed = ([System.IO.File]::Exists($xml) -and ([System.IO.File]::ReadAllText($xml)).Contains("CG-Lab-E3-Startup-$([Environment]::MachineName)"))
            Add-LabResult -Name 'the E3 GPO appears in gpresult''s computer report' -Observed $confirmed -Expected $true -Note 'gpresult names it as applied or denied: read the XML when in doubt'
        }
    }
    if (-not $confirmed) {
        Invoke-Disarm -Why 'the trigger is not confirmed'
        Exit-Lab -Code 1 -Message 'the trigger is not confirmed: disarmed, the token removed with the bootstrap file'
    }
    Write-LabLog 'armed: the endpoint restarts in 30 s (by hand, if it has not after two minutes); sign in to nothing until the run''s evidence folder (<evidenceRoot>\e3\<stamp>-system-run) holds end.json'
    $restart = Invoke-LabNative -Name 'shutdown-restart' -FilePath 'shutdown.exe' -Arguments '/r /t 30 /d p:4:1 /c "cg-lab E3: the setup runs as SYSTEM at the next startup"'
    if ($restart) { Add-LabResult -Name 'shutdown.exe exit code' -Observed $restart.ExitCode -Expected 0 }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    if (-not $Disarm -and -not (Test-LabDry)) {
        # No token stays on the disk after a run that did not arm.
        try { Invoke-Disarm -Why 'the arming failed' } catch { Write-LabLog "disarm failed: $($_.Exception.Message); run -Disarm" }
    }
    Exit-Lab -Code 1
}
