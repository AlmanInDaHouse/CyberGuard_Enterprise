# E6: reboot and shutdown, a ladder driven by a startup task that resumes after each restart
# (docs/product/validation-plan.md :606-623; install_ac_006 and install_ac_007, SPEC-024 :338-339;
# #145's real SHUTDOWN, docs/debts.md #145). On V-10, V-11 and V-2019 from a checkpoint, and the
# same reboot and shutdown with a power loss on PE (:622-623).
#
# The steps, in the order -Steps gives them:
#   reboot               a restart: the agent's ID and key fingerprint kept (identity.json read as
#                        SYSTEM before and after, cert.pem's SHA-256 beside them), the service
#                        running and reporting after it with no one signed in.
#   shutdown-delivery    an OS shutdown during normal delivery (an acknowledged heartbeat in the
#                        last interval before it).
#   shutdown-enrollment  during the initial enrollment: ingest stopped on S, on an endpoint the
#                        setup installed while it was (the setup ended 44); the agent enrolling,
#                        no identity. It waits for the operator (-Mode Continue).
#   shutdown-retry       during a retry wait: the agents' two ports dropped on S by a DOCKER-USER
#                        rule, the agent retrying (no acknowledged heartbeat in the last 90 s, a
#                        retry line). It waits for the operator.
#   power-loss           PE: its power cut (a laptop's battery removed too) when this run says so;
#                        then the identity and the buffered events' outcome read.
# Each shutdown is shutdown.exe /r (a restart, -ShutdownAs restart) or /s (a full shutdown, not
# the hybrid one of the Start menu, which on Windows 10 and 11 keeps the services' session; the
# operator starts the machine again: virsh start on H3). After each, the startup task reads the
# previous boot's stop from the agent's log, the Application entries 1001 to 1003 and the System
# entries 1074, 6006, 6008 and 41: the stop within the 60 s deadline, the capture teardown (the
# last `ETW session closed`, one for each of the two sessions) before the final send, and
# `agent stopping` last (SPEC-024 :234-242).
# A line the log does not hold is recorded as 'no data', which fails, with the log's last line
# before the boot. An agent stopped while it enrolls logs no signal line: that step is timed from
# entry 1074 to the service's own. The service's entry itself is not always there: in the lab of
# 2026-12-20 four of five shutdowns left none, the event log being gone first.
#
# The ladder lives in <evidenceRoot>\e6\ladder\, which SYSTEM and Administrators alone can change
# (the guard refuses an evidence root that another account can change, and Arm checks the folder
# and each copy again): -Mode Arm copies this script, common.ps1 and the parameter file (as
# e6-params.json) there, writes state.json, registers the startup task CG-Lab-E6-Resume (SYSTEM)
# and starts the first step. Each startup runs -Mode Resume from there, under the same guard,
# which checks that state.json names this machine, records the step just done and starts the
# next, or stops at a step that waits for the operator: sign in, do what it names on S, and run
# -Mode Continue (elevated). After the last step the task removes itself. -Mode Status prints the
# state; -Mode Disarm removes the task and ends the ladder.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e6-ladder.ps1 -ParameterFile <file>
#     -Mode Arm -Steps reboot,shutdown-delivery,shutdown-retry [-ShutdownAs restart|poweroff]
#     (under -File, Windows PowerShell 5.1 passes the list as one string: the script splits it
#     on commas and checks each name against the five steps itself)
#     [-SettleSeconds 120] [-BootWaitSeconds 600] [-DryRun]
#   ... -ParameterFile <file> -Mode Continue | Status | Disarm
#
# The parameter file gives evidenceRoot, timeServer, commit and tree. A step that needs the agent
# enrolling (shutdown-enrollment) and the others start from different checkpoints: run them as
# two ladders.
#
# Roles: V-2019, V-10, V-11 and PE (E6's machines; the power loss is PE's).
# Exit codes: 0 done or waiting, 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('Arm', 'Resume', 'Continue', 'Status', 'Disarm')]
    [string]$Mode = 'Status',
    [string[]]$Steps,
    [ValidateSet('restart', 'poweroff')]
    [string]$ShutdownAs = 'restart',
    [int]$SettleSeconds = 120,
    [int]$BootWaitSeconds = 600,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# -Steps as one comma-separated string (-File) or as a list: one name per element, each checked.
$KnownSteps = @('reboot', 'shutdown-delivery', 'shutdown-enrollment', 'shutdown-retry', 'power-loss')
$Steps = @(@($Steps) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$UnknownSteps = @($Steps | Where-Object { $KnownSteps -notcontains $_ })

$require = @()
if ($Mode -eq 'Arm') { $require = @('commit', 'tree') }
Enter-Lab -Experiment 'e6' -Step ('ladder-' + $Mode.ToLowerInvariant()) -Roles 'V-2019', 'V-10', 'V-11', 'PE' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -RequireSystem:($Mode -eq 'Resume' -and -not $DryRun) -Parameters $PSBoundParameters -Usage {
    if ($Mode -eq 'Arm' -and -not $Steps) { '-Steps is required to arm the ladder' }
    if ($UnknownSteps) { "-Steps names no such step: $($UnknownSteps -join ', ') (the steps: $($KnownSteps -join ', '))" }
}

$EvidenceRoot = Get-LabParam 'evidenceRoot'
$TimeServer = Get-LabParam 'timeServer'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'
$home_ = Join-Path $EvidenceRoot 'e6\ladder'
$statePath = Join-Path $home_ 'state.json'
$taskName = 'CG-Lab-E6-Resume'
$operatorNeeds = @{
    'shutdown-enrollment' = 'stop ingest on S (docker compose stop ingest), install this endpoint with e2-runbook.ps1 -Step install while it is stopped (the setup ends 44), and leave the agent enrolling'
    'shutdown-retry'      = 'drop the agents'' two ports on S with a DOCKER-USER rule (lab-network on H3), and wait until the agent retries'
    'power-loss'          = 'be ready to cut the power (the battery removed too, on a laptop) when this run says so'
}

function Read-State {
    if (-not [System.IO.File]::Exists($statePath)) { return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($statePath)))
}

function Save-State {
    param($State)
    Write-LabFile -Path $statePath -Text (ConvertTo-Json -InputObject $State -Depth 6) -Durable
}

function Add-Run {
    param($State)
    $State.runs = @(@($State.runs) + @("$Mode $($script:Lab.Evidence)"))
}

# The identity, read as SYSTEM: agent_id, the key's fingerprint, cert.pem's SHA-256.
function Get-IdentityFacts {
    param([string]$Label)
    $reading = Read-LabIdentity -Label $Label
    $identity = Get-LabProp $reading 'identity'
    $cert = Get-LabFirst (@(Get-LabProp $reading 'items') | Where-Object { (Get-LabProp $_ 'path') -like '*\identity\cert.pem' })
    return [ordered]@{
        agentId     = Get-LabProp $identity 'agent_id'
        fingerprint = Get-LabProp $identity 'agent_pubkey_fingerprint'
        certSha256  = Get-LabProp $cert 'sha256'
    }
}

function Get-BootUtc {
    return ((Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime).ToUniversalTime()
}

# The previous boot's stop, from the agent's log between the action and the boot.
function Get-StopSequence {
    param($Lines, [DateTime]$After, [DateTime]$Before)
    $window = @(@($Lines) | Where-Object { $_ -and $_.Time -ge $After.AddSeconds(-5) -and $_.Time -le $Before } | Sort-Object Time)
    $signal = Get-LabFirst ($window | Where-Object { $_.Message -eq 'shutdown signal received' })
    $later = @()
    if ($signal) { $later = @($window | Where-Object { $_.Time -ge $signal.Time }) }
    # The agent closes its two sessions one after the other: the teardown ends with the last.
    $etwClosed = Get-LabLast ($later | Where-Object { $_.Message -eq 'ETW session closed' })
    $final = Get-LabFirst ($later | Where-Object { $_.Message -eq 'signed heartbeat sent' -and "$(Get-LabField $_ 'status')" -match 'offline' })
    $lost = Get-LabFirst ($later | Where-Object { $_.Message -eq 'events not delivered before shutdown are lost' })
    $expired = Get-LabFirst ($later | Where-Object { $_.Message -eq 'the stop deadline expired' })
    $stopping = Get-LabFirst ($later | Where-Object { $_.Message -eq 'agent stopping' })
    # "agent stopping" alone ends the stop: a log that ends before it does not say how long it took.
    $duration = $null
    if ($signal -and $stopping) { $duration = [math]::Round(($stopping.Time - $signal.Time).TotalSeconds, 3) }
    $shown = $later
    if (-not $signal) { $shown = $window }
    # Of every line given, not of the window's: an idle agent's last line may be older than it.
    $last = Get-LabLast (@($Lines) | Where-Object { $_ -and $_.Time -le $Before } | Sort-Object Time)
    $ordered = $null
    if ($etwClosed -and $stopping) {
        $ordered = ($etwClosed.Time -le $stopping.Time)
        if ($final) { $ordered = $ordered -and ($etwClosed.Time -le $final.Time) -and ($final.Time -le $stopping.Time) }
    }
    return [ordered]@{
        signalUtc       = Format-LabUtc (Get-LabProp $signal 'Time')
        etwClosedUtc    = Format-LabUtc (Get-LabProp $etwClosed 'Time')
        finalSendUtc    = Format-LabUtc (Get-LabProp $final 'Time')
        finalSendStatus = Get-LabField $final 'response_status'
        undelivered     = Get-LabField $lost 'events_undelivered'
        deadlineExpired = ($null -ne $expired)
        stoppingUtc     = Format-LabUtc (Get-LabProp $stopping 'Time')
        durationSeconds = $duration
        ordered         = $ordered
        lastLineUtc     = Format-LabUtc (Get-LabProp $last 'Time')
        lastLineMessage = Get-LabProp $last 'Message'
        lines           = @($shown | ForEach-Object { '{0} {1}' -f (Format-LabUtc $_.Time), $_.Message })
    }
}

# Readings before a step's action; false when its precondition does not hold.
function Test-StepReady {
    param([string]$StepName)
    if (Test-LabDry) { Write-LabLog "DRY-RUN: check $StepName's precondition"; return $true }
    $service = Get-LabService
    $lines = Read-LabAgentLog -SinceUtc ([DateTime]::UtcNow.AddMinutes(-10)) -Label "agent-log-pre-$StepName"
    $recent = [DateTime]::UtcNow.AddSeconds(-90)
    $acknowledged = @(Select-LabAgentLine -Lines $lines -Message 'signed heartbeat sent' | Where-Object { $_.Time -ge $recent -and "$(Get-LabField $_ 'response_status')" -eq '200' })
    $ready = $true
    switch ($StepName) {
        'shutdown-enrollment' {
            $identity = Get-IdentityFacts -Label "pre-$StepName"
            $enrolling = @($lines | Where-Object { $_.Message -eq 'enrollment request sent' -or $_.Message -eq 'enrollment starting' })
            $ready = ($service.State -eq 'Running' -and -not $identity.agentId -and $enrolling.Count -gt 0)
            Add-LabResult -Name "$StepName precondition: running, no identity, enrolling" -Observed ('{0},{1},{2}' -f $service.State, [bool]$identity.agentId, $enrolling.Count) -Note 'expected Running,False and one line or more'
        }
        'shutdown-retry' {
            $retrying = @($lines | Where-Object { $_.Time -ge $recent -and ($_.Message -eq 'secure heartbeat retry' -or $_.Message -eq 'secure heartbeat failed after retries') })
            $ready = ($service.State -eq 'Running' -and $acknowledged.Count -eq 0 -and $retrying.Count -gt 0)
            Add-LabResult -Name "$StepName precondition: running, no acknowledged heartbeat in 90 s, retrying" -Observed ('{0},{1},{2}' -f $service.State, $acknowledged.Count, $retrying.Count) -Note 'expected Running,0 and one line or more'
        }
        default {
            $ready = ($service.State -eq 'Running' -and $acknowledged.Count -gt 0)
            Add-LabResult -Name "$StepName precondition: running, an acknowledged heartbeat in the last 90 s" -Observed ('{0},{1}' -f $service.State, $acknowledged.Count) -Note 'expected Running and one line or more'
        }
    }
    return $ready
}

# The step's action: the identity recorded, the state saved to the disk, then the shutdown.
function Invoke-StepAction {
    param($State, [string]$StepName)
    $facts = $null
    if (-not (Test-LabDry)) { $facts = Get-IdentityFacts -Label "before-$StepName" }
    $State.identityBefore = $facts
    $State.phase = 'acted'
    $State.actedUtc = Format-LabUtc ([DateTime]::UtcNow)
    Add-Run $State
    if (-not (Test-LabDry)) {
        Save-State $State
        Save-LabJson -Name "acted-$StepName" -Object $State -Durable
        try { Write-VolumeCache -DriveLetter ($env:SystemDrive.Substring(0, 1)) } catch { Write-LabLog "Write-VolumeCache: $($_.Exception.Message)" }
    }
    if ($StepName -eq 'power-loss') {
        Write-LabLog 'CUT THE POWER NOW (the battery removed too, on a laptop); then power the machine on'
        return
    }
    $kind = '/r'
    if ($StepName -ne 'reboot' -and $State.shutdownAs -eq 'poweroff') { $kind = '/s' }
    [void](Invoke-LabNative -Name "shutdown-$StepName" -FilePath 'shutdown.exe' -Arguments "$kind /t 0 /d p:4:1 /c `"cg-lab E6 $StepName`"")
}

# Readings after the step's restart, run at startup as SYSTEM.
function Complete-Step {
    param($State, [string]$StepName)
    $acted = ConvertFrom-LabUtc $State.actedUtc
    $boot = Get-BootUtc
    Save-LabMachine -TimeServer $State.timeServer
    $sessions = Get-LabSessionState
    Save-LabJson -Name "session-$StepName" -Object $sessions
    Add-LabResult -Name "$StepName after the restart: no one signed in (console user; explorer processes)" -Observed ('{0}; {1}' -f $sessions['consoleUser'], @($sessions['explorerOwnerSids']).Count) -Expected '; 0'
    $expectBeat = ($StepName -eq 'reboot' -or $StepName -eq 'shutdown-delivery' -or $StepName -eq 'power-loss')
    $running = Wait-LabCondition -Describe 'the service runs after the boot' -TimeoutSeconds $State.bootWaitSeconds -Condition { (Get-LabService).State -eq 'Running' }
    Add-LabResult -Name "$StepName the service runs after the boot with no one signed in" -Observed ($null -ne $running) -Expected $true -Note "boot $(Format-LabUtc $boot)"
    if ($expectBeat) {
        $beat = Wait-LabCondition -Describe 'an acknowledged heartbeat after the boot' -TimeoutSeconds $State.bootWaitSeconds -IntervalSeconds 5 -Condition {
            $now = Read-LabAgentLog -SinceUtc $boot -Label 'agent-log-poll'
            @(Select-LabAgentLine -Lines $now -Message 'signed heartbeat sent' | Where-Object { "$(Get-LabField $_ 'response_status')" -eq '200' }).Count -gt 0
        }
        Add-LabResult -Name "$StepName an acknowledged heartbeat after the boot" -Observed ($null -ne $beat) -Expected $true
    }
    $lines = Read-LabAgentLog -SinceUtc $acted.AddMinutes(-2) -Label "agent-log-$StepName"
    $stop = Get-StopSequence -Lines $lines -After $acted -Before $boot
    Save-LabJson -Name "stop-$StepName" -Object $stop
    $events = Save-LabEvents -Label $StepName -SinceUtc $acted.AddMinutes(-1)
    $stopEntries = @(@($events.agent.events) | Where-Object { $_ -and @(1001, 1002, 1003) -contains $_['id'] -and (ConvertFrom-LabUtc $_['timeUtc']) -le $boot })
    if ($StepName -eq 'power-loss') {
        Add-LabResult -Name 'power loss: a stop sequence in the agent''s log (none expected)' -Observed ($null -ne $stop.signalUtc) -Expected $false
        Add-LabResult -Name 'power loss: the agent''s last line before the cut' -Observed (Get-LabLast (@($lines | Where-Object { $_.Time -le $boot }) | ForEach-Object { '{0} {1}' -f (Format-LabUtc $_.Time), $_.Message }))
    } else {
        $span = 'signal to agent stopping'
        $seconds = $stop.durationSeconds
        if ($StepName -eq 'shutdown-enrollment') {
            $span = 'entry 1074 to the service''s entry'
            $seconds = $null
            $asked = Get-LabLast (@($events.shutdown.events) | Where-Object { $_ -and (ConvertFrom-LabUtc $_['timeUtc']) -le $boot })
            # An entry older than the shutdown's is of another stop.
            $entry = $null
            if ($asked) {
                $stopEntries = @($stopEntries | Where-Object { (ConvertFrom-LabUtc $_['timeUtc']) -ge (ConvertFrom-LabUtc $asked['timeUtc']) })
                $entry = Get-LabFirst $stopEntries
            }
            if ($entry) { $seconds = [math]::Round(((ConvertFrom-LabUtc $entry['timeUtc']) - (ConvertFrom-LabUtc $asked['timeUtc'])).TotalSeconds, 3) }
        }
        $lastLine = "the log's last line before the boot: $($stop.lastLineUtc) $($stop.lastLineMessage)"
        $within = 'no data'
        if ($null -ne $seconds) { $within = ($seconds -le 60) }
        Add-LabResult -Name "$StepName stop seconds ($span)" -Observed $(if ($null -ne $seconds) { $seconds } else { 'no data' }) -Note "the deadline is 60 s; $lastLine"
        Add-LabResult -Name "$StepName stop within 60 s" -Observed $within -Expected $true -Note $lastLine
        if ($StepName -ne 'shutdown-enrollment') {
            Add-LabResult -Name "$StepName capture teardown, final send, agent stopping in order" -Observed $(if ($null -ne $stop.ordered) { $stop.ordered } else { 'no data' }) -Expected $true -Note "final send status $($stop.finalSendStatus); undelivered $($stop.undelivered); deadline expired $($stop.deadlineExpired); $lastLine"
        }
    }
    $entryIds = (@($stopEntries | ForEach-Object { $_['id'] }) -join ',')
    if ($StepName -eq 'power-loss') {
        Add-LabResult -Name 'power loss: Kernel-Power 41 and EventLog 6008 after the boot' -Observed ('{0},{1}' -f @($events.power.events | Where-Object { $_ -and $_['id'] -eq 41 }).Count, @($events.eventLog.events | Where-Object { $_ -and $_['id'] -eq 6008 }).Count)
    } else {
        Add-LabResult -Name "$StepName the service's stop entry (1001 clean, 1002 failed, 1003 deadline expired, none)" -Observed $entryIds -Expected '1001', '' -Note "none is what most shutdowns left in the lab of 2026-12-20; the agent's log says how the stop went; the reading's error: $($events.agent.error)"
    }
    if ($StepName -ne 'shutdown-enrollment') {
        $after = Get-IdentityFacts -Label "after-$StepName"
        $before = $State.identityBefore
        Add-LabResult -Name "$StepName agent ID and key fingerprint kept" -Observed ('{0},{1}' -f (Test-LabSame $after.agentId (Get-LabProp $before 'agentId')), (Test-LabSame $after.fingerprint (Get-LabProp $before 'fingerprint'))) -Expected 'True,True' -Note "agent $($after.agentId); certificate SHA-256 equal $(Test-LabSame $after.certSha256 (Get-LabProp $before 'certSha256'))"
    } else {
        $after = Get-IdentityFacts -Label "after-$StepName"
        Add-LabResult -Name 'shutdown-enrollment identity after the boot (none while ingest is stopped)' -Observed $after.agentId
        $enrolled = @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received')
        Add-LabResult -Name 'shutdown-enrollment enrollment responses so far' -Observed $enrolled.Count -Note 'start ingest on S again; one enrollment follows (e2-runbook.ps1 -Step check)'
    }
}

# From the state's current step on: its precondition, its action, or the wait for the operator.
function Start-NextStep {
    param($State, [switch]$Confirmed)
    $steps = @($State.steps)
    if ($State.index -ge $steps.Count) {
        $State.phase = 'done'
        Add-Run $State
        Invoke-LabAction -Describe "save the ladder as done and remove the task $taskName" -Action {
            Save-State $State
            if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
            Write-LabLog 'the ladder is done; the startup task is removed'
        }
        return
    }
    $stepName = $steps[$State.index]
    if ($operatorNeeds.ContainsKey($stepName) -and -not $Confirmed) {
        $State.phase = 'waiting'
        Add-Run $State
        if (-not (Test-LabDry)) { Save-State $State }
        Write-LabLog "waiting for the operator before $stepName`: $($operatorNeeds[$stepName]); then run e6-ladder.ps1 -Mode Continue, elevated"
        return
    }
    if (-not $operatorNeeds.ContainsKey($stepName) -and $State.settleSeconds -gt 0 -and -not (Test-LabDry)) {
        Write-LabLog "settling $($State.settleSeconds) s of normal delivery before $stepName"
        Start-Sleep -Seconds $State.settleSeconds
    }
    if (-not (Test-StepReady -StepName $stepName)) {
        $State.phase = 'waiting'
        Add-Run $State
        if (-not (Test-LabDry)) { Save-State $State }
        Write-LabLog "the precondition of $stepName does not hold: the ladder waits; correct it, then -Mode Continue"
        return
    }
    Invoke-StepAction -State $State -StepName $stepName
}

try {
    if ((Test-LabDry) -and ($Mode -eq 'Resume' -or $Mode -eq 'Continue')) {
        Write-LabLog "DRY-RUN: $Mode reads $statePath; Resume records the step just done (the service, a heartbeat after the boot, the stop sequence, the entries, the identity as SYSTEM) and starts the next; Continue starts the step that waits for the operator"
        Exit-Lab -Code 0
    }
    switch ($Mode) {
        'Arm' {
            $existing = Read-State
            if ($existing -and $existing.phase -ne 'done' -and $existing.phase -ne 'abandoned') { Exit-Lab -Code 1 -Message "a ladder is armed ($statePath, phase $($existing.phase)): -Mode Disarm first" }
            Save-LabMachine -TimeServer $TimeServer
            Save-LabBuild -Commit $Commit -Tree $Tree -Files @()
            Invoke-LabAction -Describe "create $home_ and copy e6-ladder.ps1, common.ps1 and the parameter file (as e6-params.json) into it, each checked as SYSTEM's and Administrators' alone" -Action {
                [void][System.IO.Directory]::CreateDirectory($home_)
                $copies = [ordered]@{
                    'e6-ladder.ps1'  = (Join-Path $PSScriptRoot 'e6-ladder.ps1')
                    'common.ps1'     = (Join-Path $PSScriptRoot 'common.ps1')
                    'e6-params.json' = $script:Lab.ParameterFile
                }
                foreach ($name in $copies.Keys) { Copy-Item -LiteralPath $copies[$name] -Destination (Join-Path $home_ $name) -Force }
                # SYSTEM runs these at every startup: no other account may change them.
                foreach ($path in @($home_) + @($copies.Keys | ForEach-Object { Join-Path $home_ $_ })) {
                    $why = Get-LabWriterRefusal -Path $path
                    if ($why) { Exit-Lab -Code 1 -Message "the ladder's copy can be changed by another account: $why" }
                }
                Add-LabResult -Name 'the ladder''s copies, SYSTEM''s and Administrators'' alone' -Observed $true -Expected $true
            }
            $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $home_ 'e6-ladder.ps1')`" -Mode Resume -ParameterFile `"$(Join-Path $home_ 'e6-params.json')`""
            Invoke-LabAction -Describe "register the startup task $taskName as SYSTEM: $powershell $arguments" -Action {
                if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
                $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
                $trigger = New-ScheduledTaskTrigger -AtStartup
                $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
                $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
                [void](Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings)
            }
            $state = [pscustomobject]@{
                labHost         = [Environment]::MachineName
                role            = $script:Lab.Role
                steps           = @($Steps)
                index           = 0
                phase           = 'pre'
                shutdownAs      = $ShutdownAs
                settleSeconds   = $SettleSeconds
                bootWaitSeconds = $BootWaitSeconds
                timeServer      = $TimeServer
                armedUtc        = Format-LabUtc ([DateTime]::UtcNow)
                actedUtc        = $null
                identityBefore  = $null
                runs            = @()
            }
            Start-NextStep -State $state
        }
        'Resume' {
            $state = Read-State
            if (-not $state -or $state.phase -ne 'acted') { Write-LabLog "nothing to resume (phase $(Get-LabProp $state 'phase'))"; Exit-Lab -Code 0 }
            if ((Get-LabProp $state 'labHost') -ne [Environment]::MachineName) {
                # A state written on another machine (a copied disk): no step runs, the task goes.
                if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
                Exit-Lab -Code 1 -Message "$statePath names $(Get-LabProp $state 'labHost'), not this machine: the ladder stops and its task is removed"
            }
            $stepName = @($state.steps)[$state.index]
            Complete-Step -State $state -StepName $stepName
            $state.index = $state.index + 1
            $state.phase = 'pre'
            Save-State $state
            Start-NextStep -State $state
        }
        'Continue' {
            $state = Read-State
            if (-not $state -or $state.phase -ne 'waiting') { Exit-Lab -Code 1 -Message "the ladder does not wait for the operator (phase $(Get-LabProp $state 'phase'))" }
            if ((Get-LabProp $state 'labHost') -ne [Environment]::MachineName) { Exit-Lab -Code 1 -Message "$statePath names $(Get-LabProp $state 'labHost'), not this machine: -Mode Disarm" }
            $stepName = @($state.steps)[$state.index]
            Add-LabNote -Text "the operator continued before $stepName ($($operatorNeeds[$stepName]))"
            Start-NextStep -State $state -Confirmed
        }
        'Status' {
            $state = Read-State
            if ($state) { Write-Host (ConvertTo-Json -InputObject $state -Depth 6) } else { Write-Host "no ladder ($statePath)" }
        }
        'Disarm' {
            Invoke-LabAction -Describe "remove the task $taskName and end the ladder" -Action {
                if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
                $state = Read-State
                if ($state) { $state.phase = 'abandoned'; Add-Run $state; Save-State $state }
                Add-LabResult -Name "task $taskName present" -Observed ([bool](Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) -Expected $false
            }
        }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
