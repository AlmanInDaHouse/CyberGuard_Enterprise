# E3's run (docs/product/validation-plan.md :345-360; install_ac_003, SPEC-024 :335): the setup
# started as SYSTEM, with no user signed in, by the endpoint's startup task or the GPO's startup
# script that e3-arm.ps1 prepared. It runs from the copy e3-arm.ps1 put in the inputs' directory,
# with common.ps1 beside it, and acts only once: it reads e3-armed.json there and renames it to
# e3-fired.json before anything else, so that a later startup finds nothing to do.
#
# It records, in C:\cg-evidence\e3\<UTC stamp>-system-run\: the machine and its clock's offset to
# -TimeServer (DC) by SNTP; who is signed in (no one, before and after); the setup's command,
# start, end and exit code; Burn's log, from -log or, with -BurnLog default, wherever Burn wrote
# it (SystemTemp, Windows\Temp or SYSTEM's TEMP, each candidate's path, owner and DACL recorded:
# V-2019's reading, SPEC-024 :2438-2441); then, after waitSeconds, the agent's log since the start,
# the Application and System entries, the service, the ETW session and the data directory read as
# SYSTEM. It removes bootstrap.toml after the setup (install.md :430-436) and the startup task.
# e3-evaluate.ps1 reads this folder beside ingest's log from S.
#
#   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File e3-system-run.ps1
#     -LabHost <name> [-EvidenceRoot C:\cg-evidence] [-DryRun]
#
# Exit codes: 0 done or nothing armed, 1 failed, 2 usage, 3 refused (not this lab machine, or
# not SYSTEM).
[CmdletBinding()]
param(
    [string]$LabHost,
    [string]$EvidenceRoot = 'C:\cg-evidence',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$refusal = Get-LabGuardRefusal -LabHost $LabHost
if ($refusal) { [Console]::Error.WriteLine("e3 system-run: refused: $refusal"); exit 3 }
$armed = Join-Path $PSScriptRoot 'e3-armed.json'
if (-not $DryRun -and -not [System.IO.File]::Exists($armed)) { exit 0 }

Enter-Lab -Experiment 'e3' -Step 'system-run' -LabHost $LabHost -EvidenceRoot $EvidenceRoot -DryRun:$DryRun -RequireSystem:(-not $DryRun) -Parameters $PSBoundParameters

$taskName = 'CG-Lab-E3-Startup'
try {
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: read and rename $armed; record the machine, the clock's offset and the sessions; run the setup with CG_BOOTSTRAP as SYSTEM; find Burn's log; remove bootstrap.toml; wait; read the agent's log, the events, the service and the identity; remove the task $taskName"
        Exit-Lab -Code 0
    }
    $fired = Join-Path $PSScriptRoot 'e3-fired.json'
    Move-Item -LiteralPath $armed -Destination $fired -Force
    $config = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($fired))
    Write-LabLog "fired: $fired"
    Save-LabJson -Name 'armed' -Object $config
    if ((Get-LabProp $config 'labHost') -ne [Environment]::MachineName) { Exit-Lab -Code 3 -Message 'e3-armed.json was written for another machine' }

    $timeServer = Get-LabProp $config 'timeServer'
    Save-LabMachine -TimeServer $timeServer
    $sessions = Get-LabSessionState
    Save-LabJson -Name 'session-before' -Object $sessions
    Add-LabResult -Name 'no one signed in at the setup''s start (console user; explorer processes)' -Observed ('{0}; {1}' -f $sessions['consoleUser'], @($sessions['explorerOwnerSids']).Count) -Expected '; 0'

    $setup = Get-LabProp $config 'setup'
    $bootstrap = Get-LabProp $config 'bootstrap'
    $defaultLog = ((Get-LabProp $config 'burnLog') -eq 'default')
    $since = [DateTime]::UtcNow
    try {
        $run = Start-LabSetup -Setup $setup -Bootstrap $bootstrap -LogDir $PSScriptRoot -Label 'e3' -DefaultLog:$defaultLog
    } finally {
        Remove-LabBootstrap -Path $bootstrap
    }
    Add-LabResult -Name 'setup exit code as SYSTEM' -Observed $run.ExitCode -Expected 0 -Note $run.Hex

    if ($defaultLog) {
        # Where Burn wrote its log, started as SYSTEM without -log.
        $candidates = @((Join-Path $env:SystemRoot 'SystemTemp'), (Join-Path $env:SystemRoot 'Temp'), $env:TEMP) | Select-Object -Unique
        $found = @()
        $folder = Join-Path $script:Lab.Evidence 'burn'
        [void][System.IO.Directory]::CreateDirectory($folder)
        foreach ($candidate in $candidates) {
            $exists = [System.IO.Directory]::Exists($candidate)
            $entry = [ordered]@{ folder = $candidate; exists = $exists; sddl = $null; logs = @() }
            if ($exists) {
                $entry.sddl = (Get-Item -Force -LiteralPath $candidate).GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access')
                foreach ($file in @(Get-ChildItem -Force -LiteralPath $candidate -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $since.AddSeconds(-5) })) {
                    $entry.logs += , [ordered]@{ path = $file.FullName; length = $file.Length; sddl = $file.GetAccessControl().GetSecurityDescriptorSddlForm('Owner, Access') }
                    if ($file.Name -like 'CyberGuard*') { Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $folder $file.Name) }
                }
            }
            $found += , $entry
        }
        Save-LabJson -Name 'burn-default-log' -Object $found
        $copied = @(Get-ChildItem -LiteralPath $folder -Filter '*.log')
        Add-LabResult -Name 'Burn''s own log as SYSTEM, found in' -Observed ((@($found | ForEach-Object { $_['logs'] } | Where-Object { $_ } | ForEach-Object { Split-Path -Parent $_['path'] }) | Select-Object -Unique) -join ', ') -Note "$($copied.Count) CyberGuard log(s) copied"
        foreach ($file in $copied) { foreach ($line in Get-LabBurnLines -Path $file.FullName) { Write-LabLog "burn: $line" } }
    }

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

    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-LabLog "the startup task $taskName removed"
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
