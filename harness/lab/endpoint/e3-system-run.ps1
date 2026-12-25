# E3's run (docs/product/validation-plan.md, E3; install_ac_003, SPEC-024 :335): the setup started
# as SYSTEM, with no user signed in, by the endpoint's startup task or the GPO's startup script
# that e3-arm.ps1 prepared. It runs from the copy e3-arm.ps1 put in the inputs' directory, with
# common.ps1 and the parameter file (e3-params.json) beside it, and acts only once: after the
# guard, it reads e3-armed.json there and renames it to e3-fired.json before anything else, so
# that a later startup finds nothing to do.
#
# It records, in <evidenceRoot>\e3\<UTC stamp>-system-run\: the machine and its clock's offset to
# the parameter file's timeServer (DC; on a workgroup PE, the source it shares with S's host) by
# SNTP; who is signed in (no one, before and after); the setup's command, start, end and exit
# code; Burn's log, from -log or, with -BurnLog default, wherever Burn wrote it (SystemTemp,
# Windows\Temp or SYSTEM's TEMP, each candidate's path, owner and DACL recorded: V-2019's
# reading, SPEC-024 :2438-2441), each log read for the bootstrap file's token before it is
# copied; then, after waitSeconds, the agent's log since the start, the Application and System
# entries, the service, the ETW session and the data directory read as SYSTEM. Whatever happens
# after the armed file is renamed, it removes bootstrap.toml (install.md :476-482) and the
# startup task. e3-evaluate.ps1 reads this folder beside ingest's log from S.
#
#   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File e3-system-run.ps1
#     [-ParameterFile <file>] [-DryRun]
#
# -ParameterFile defaults to e3-params.json beside the script, which e3-arm.ps1 copied.
#
# Roles: V-2019, V-10, V-11, PE, and DC as E13's endpoint.
# Exit codes: 0 done or nothing armed, 1 failed, 2 refused before the first action (the mark, the
# parameter file, not SYSTEM).
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$roles = @('V-2019', 'V-10', 'V-11', 'PE', 'DC')
if (-not $ParameterFile) { $ParameterFile = Join-Path $PSScriptRoot 'e3-params.json' }
# The guard first; a startup with nothing armed then ends without evidence.
[void](Assert-LabHost -Name 'e3 system-run' -Roles $roles -ParameterFile $ParameterFile)
$armed = Join-Path $PSScriptRoot 'e3-armed.json'
if (-not $DryRun -and -not [System.IO.File]::Exists($armed)) { exit 0 }

Enter-Lab -Experiment 'e3' -Step 'system-run' -Roles $roles -ParameterFile $ParameterFile -DryRun:$DryRun -RequireSystem:(-not $DryRun) -Parameters $PSBoundParameters

$taskName = 'CG-Lab-E3-Startup'
$bootstrap = $null
try {
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: read and rename $armed; record the machine, the clock's offset and the sessions; run the setup with CG_BOOTSTRAP as SYSTEM; find Burn's log, read for the token; remove bootstrap.toml; wait; read the agent's log, the events, the service and the identity; remove the task $taskName"
        Exit-Lab -Code 0
    }
    $fired = Join-Path $PSScriptRoot 'e3-fired.json'
    Move-Item -LiteralPath $armed -Destination $fired -Force
    $config = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($fired))
    Write-LabLog "fired: $fired"
    Save-LabJson -Name 'armed' -Object $config
    $bootstrap = Get-LabProp $config 'bootstrap'
    if ((Get-LabProp $config 'labHost') -ne [Environment]::MachineName) { Exit-Lab -Code 1 -Message 'e3-armed.json was written for another machine' }

    $timeServer = Get-LabParam 'timeServer'
    Save-LabMachine -TimeServer $timeServer
    $sessions = Get-LabSessionState
    Save-LabJson -Name 'session-before' -Object $sessions
    Add-LabResult -Name 'no one signed in at the setup''s start (console user; explorer processes)' -Observed ('{0}; {1}' -f $sessions['consoleUser'], @($sessions['explorerOwnerSids']).Count) -Expected '; 0'

    $setup = Get-LabProp $config 'setup'
    $defaultLog = ((Get-LabProp $config 'burnLog') -eq 'default')
    # The token, to read Burn's and the MSI's logs for it before they are copied.
    $secret = Read-LabBootstrapToken -Path $bootstrap
    # Before the setup, since the file is removed after it: a setup that refuses it exits 24 and
    # says why on a console no one reads here.
    Save-LabJson -Name 'bootstrap-shape' -Object (Get-LabBootstrapShape -Path $bootstrap)
    $since = [DateTime]::UtcNow
    try {
        $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrap -Secret $secret -LogDir $PSScriptRoot -Label 'e3' -DefaultLog:$defaultLog
    } finally {
        Remove-LabBootstrap -Path $bootstrap
    }
    Add-LabResult -Name 'setup exit code as SYSTEM' -Observed $run.ExitCode -Expected 0 -Note "$($run.Hex); 24 is a refused input: bootstrap-shape.json says which keys the file held, not whether its syntax is right"

    if ($defaultLog) {
        # Where Burn wrote its log, started as SYSTEM without -log.
        $candidates = @((Join-Path $env:SystemRoot 'SystemTemp'), (Join-Path $env:SystemRoot 'Temp'), $env:TEMP) | Select-Object -Unique
        $found = @()
        $logs = @()
        foreach ($candidate in $candidates) {
            $exists = [System.IO.Directory]::Exists($candidate)
            $entry = [ordered]@{ folder = $candidate; exists = $exists; sddl = $null; logs = @() }
            if ($exists) {
                $entry.sddl = (Get-Item -Force -LiteralPath $candidate).GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
                foreach ($file in @(Get-ChildItem -Force -LiteralPath $candidate -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $since.AddSeconds(-5) })) {
                    $entry.logs += , [ordered]@{ path = $file.FullName; length = $file.Length; sddl = $file.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access') }
                    if ($file.Name -like 'CyberGuard*') { $logs += $file }
                }
            }
            $found += , $entry
        }
        Save-LabJson -Name 'burn-default-log' -Object $found
        $copied = @(Copy-LabSetupLogs -Files $logs -Secret $secret)
        Add-LabResult -Name 'Burn''s own log as SYSTEM, found in' -Observed ((@($found | ForEach-Object { $_['logs'] } | Where-Object { $_ } | ForEach-Object { Split-Path -Parent $_['path'] }) | Select-Object -Unique) -join ', ') -Note "$($copied.Count) CyberGuard log(s) copied"
        foreach ($name in $copied) { foreach ($line in Get-LabBurnLines -Path (Join-Path (Join-Path $script:Lab.Evidence 'burn') $name)) { Write-LabLog "burn: $line" } }
    }
    $secret = $null

    $wait = [int](Get-LabProp $config 'waitSeconds')
    if ($wait -gt 0) {
        Write-LabLog "waiting $wait s for the agent's first heartbeats"
        Start-Sleep -Seconds $wait
    }
    $after = Get-LabSessionState
    Save-LabJson -Name 'session-after' -Object $after
    Add-LabResult -Name 'no one signed in after the wait (console user; explorer processes)' -Observed ('{0}; {1}' -f $after['consoleUser'], @($after['explorerOwnerSids']).Count) -Expected '; 0'
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log'
    Add-LabResult -Name 'enrollment response lines' -Observed @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received').Count -Expected 1
    $reading = Read-LabIdentity -Label 'e3'
    Add-LabCustodyResults -Reading $reading -Label 'e3'
    [void](Save-LabServiceRecord -Label 'e3')
    [void](Save-LabEvents -Label 'e3' -SinceUtc $since.AddMinutes(-5))
    Save-LabJson -Name 'etw-session' -Object (Test-LabEtwSession)
    if ($timeServer) { Save-LabJson -Name 'clock-offset-after' -Object (Measure-LabNtpOffset -Server $timeServer) }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
} finally {
    # Runs on every exit, Exit-Lab's included: no token and no startup task stay after the run.
    if (-not (Test-LabDry)) {
        if ($bootstrap -and [System.IO.File]::Exists($bootstrap)) { Remove-Item -LiteralPath $bootstrap -ErrorAction SilentlyContinue }
        if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            Write-LabLog "the startup task $taskName removed"
        }
    }
}
