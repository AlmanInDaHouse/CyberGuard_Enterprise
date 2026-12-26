# E16, and E6 again for debt #207, on PE: what the agent says, and how long it takes, each time the
# computer or the agent goes away (SPEC-036 Amendment 2026-12-25, section 6, E16; SPEC-024
# Amendment 2026-12-25, install_ac_020). One run arms a ladder of leavings, which a startup task
# (SYSTEM) carries across restarts, power cuts and sleeps. A window that opens at each sign-in
# says, one line at a time, what the operator does by hand: the rest is read from the machine.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e16-goodbyes.ps1 -ParameterFile <file>
#     [-Leavings <names, comma separated>] [-DryRun]
#   ... -ParameterFile <file> -Mode Restore
#
# The leavings are $Known's, in its order; -Leavings runs some of them, to repeat what failed.
# upgrade needs olderVersion installed (e2-runbook.ps1 -Step install -Older) and leaves the newer one,
# which E15 and E17 then use. The offline ones, for #207, need the agents' ports dropped
# on S (../server/lab-server-fault.sh drop-agent-ports) and admitted again after them: the ladder
# says when, and reads it from the agent's log. Before each other leaving the agent had an answer
# in the last 90 s, the baseline of what it says next.
#
# For each leaving it writes one JSON object, <evidenceRoot>\e16\ladder\leavings.jsonl and the
# run's leaving-<name>.json, every time in UTC, to join with S's readings by time: the agent before
# it (process, last sequence), the order Windows took (User32 1074; Kernel-Power 187 or 42), what
# the service was told, its last request and the answer, its last line, the end of Windows'
# shutdown (Kernel-General 13; 42 when the services are hibernated), the seconds between them, and
# the return: how Windows started (Kernel-Boot 27), what woke it (Power-Troubleshooter 1), the
# process, and its first answered request. What no contract decides is recorded with no verdict.
#
# It changes, and puts back at its end, at a failure and with -Mode Restore: fast startup
# (HiberbootEnabled), the power plan (a copy that allows wake timers and never sleeps by itself),
# the network adapters it disables, and its tasks, all named CG-Lab-E16-*. A task of its own enables
# the adapters again, whatever happens to the ladder. The window's task ends by itself after 12 h.
#
# Role: PE. Exit codes: 0 done, 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('Arm', 'Run', 'Restore')]
    [string]$Mode = 'Arm',
    [string[]]$Leavings,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# told: what the log says the service was told, '' for nothing, absent where no contract says.
# same: whether the agent's process goes on. boot: Kernel-Boot 27's type, 0 full, 1 fast startup,
# 2 hibernation. away: S reads a return only after 5 minutes. hand: it waits for a person signed in.
# In say, {0} is when the script brings it back and {1} three minutes later, local times.
$ByHand = 'START > POWER > SHUT DOWN.'
$Off5 = 'Leave it off 5 minutes. Then press the power button, sign in and wait for the next line.'
$Off0 = 'Once it is off, press the power button, sign in and wait for the next line.'
$Alone = 'Hands off: it shuts down by itself in 20 s.'
$Wakes = 'Hands off: in 20 s it {2}, and wakes by itself at {0}. Still off at {1}: press the power button.'
$Known = [ordered]@{
    'upgrade'            = @{ told = 'stop'; same = $false; say = 'Hands off: the agent is upgraded.' }
    'start-fast'         = @{ same = $true; boot = 1; fast = 1; away = $true; hand = $true; say = "$ByHand $Off5" }
    'start-full'         = @{ told = 'preshutdown'; same = $false; boot = 0; fast = 0; away = $true; hand = $true; say = "$ByHand $Off5" }
    'shutdown-s'         = @{ told = 'preshutdown'; same = $false; boot = 0; hand = $true; say = "$Alone $Off0" }
    'power-cut'          = @{ told = ''; same = $false; boot = 0; away = $true; hand = $true; say = 'PULL THE PLUG NOW. After 5 minutes plug it in, press the power button, sign in and wait for the next line.' }
    'offline-restart'    = @{ told = 'preshutdown'; same = $false; boot = 0; say = 'Hands off: it restarts by itself in 20 s. Then sign in and wait for the next line.' }
    'offline-shutdown-s' = @{ told = 'preshutdown'; same = $false; boot = 0; hand = $true; say = "$Alone $Off0" }
    'offline-start-fast' = @{ same = $true; boot = 1; fast = 1; hand = $true; say = "$ByHand $Off0" }
    'offline-start-full' = @{ told = 'preshutdown'; same = $false; boot = 0; fast = 0; hand = $true; say = "$ByHand $Off0" }
    'hibernate'          = @{ told = 'suspend'; same = $true; boot = 2; away = $true; say = ($Wakes -replace '\{2\}', 'hibernates') }
    'sleep'              = @{ told = 'suspend'; same = $true; away = $true; say = ($Wakes -replace '\{2\}', 'sleeps') }
    'restart'            = @{ told = 'preshutdown'; same = $false; boot = 0; say = 'Hands off: it restarts by itself in 20 s. Nothing is left to do by hand.' }
    'network'            = @{ told = ''; same = $true; away = $true; say = 'Hands off: the network is cut until {0}.' }
    'sc-stop'            = @{ told = 'stop'; same = $false; away = $true; say = 'Hands off: the agent is stopped until {0}.' }
    'kill'               = @{ told = ''; same = $false; say = 'Hands off: the agent is killed, and Windows starts it again.' }
}
$Leavings = @(@($Leavings) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $Leavings) { $Leavings = @($Known.Keys) }

$require = @()
if ($Mode -eq 'Arm') { $require = @('commit', 'tree') }
if ($Mode -eq 'Arm' -and $Leavings -contains 'upgrade') { $require += @('inputsDir', 'version', 'setupSource', 'setupSha256', 'olderVersion') }
Enter-Lab -Experiment 'e16' -Step $Mode.ToLowerInvariant() -Roles 'PE' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -RequireSystem:($Mode -eq 'Run' -and -not $DryRun) -Parameters $PSBoundParameters -Usage {
    param($Values)
    $unknown = @($Leavings | Where-Object { @($Known.Keys) -notcontains $_ })
    if ($unknown) { return "-Leavings names no such leaving: $($unknown -join ', ') (they are: $(@($Known.Keys) -join ', '))" }
    if ($Mode -ne 'Arm') { return }
    $why = Get-LabConsoleRefusal
    if ($why) { return $why }
    if ($Leavings -contains 'upgrade') {
        $why = Get-LabVersionRefusal $Values.olderVersion
        if ($why) { return "$why. Install it first (e2-runbook.ps1 -Step install -Older), or leave upgrade out of -Leavings" }
    }
}

$Ladder = Join-Path (Get-LabParam 'evidenceRoot') 'e16\ladder'
$StatePath = Join-Path $Ladder 'state.json'
$NowPath = Join-Path $Ladder 'now.txt'
$RunTask = 'CG-Lab-E16-Run'
$WindowTask = 'CG-Lab-E16-Window'
$WakeTask = 'CG-Lab-E16-Wake'
$NetworkTask = 'CG-Lab-E16-Network'
$FastStartupKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
$Failures = @('secure heartbeat retry', 'secure heartbeat failed after retries', 'signed envelope rejected by server')
$SettleSeconds = 45

function Read-State {
    if (-not [System.IO.File]::Exists($StatePath)) { return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($StatePath)))
}

function Save-State {
    param($State)
    Write-LabFile -Path $StatePath -Text (ConvertTo-Json -InputObject $State -Depth 6) -Durable
}

function Show-Line {
    param([string]$Text)
    Show-LabLine -Path $NowPath -Text $Text
}

function Test-Answered {
    param($Line)
    return ($Line.Message -eq 'signed heartbeat sent' -and "$(Get-LabField $Line 'response_status')" -eq '200')
}

# ---------------------------------------------------------------------------------------------
# The reading of a leaving
# ---------------------------------------------------------------------------------------------

# System's entries of the shutdowns, the starts, the sleeps and the power losses.
function Get-WindowsEntries {
    param([DateTime]$SinceUtc)
    $wanted = [ordered]@{
        'User32'                                 = @(1074)
        'EventLog'                               = @(6005, 6006, 6008)
        'Microsoft-Windows-Kernel-Power'         = @(41, 42, 107, 109, 187, 506, 507)
        'Microsoft-Windows-Kernel-Boot'          = @(27)
        'Microsoft-Windows-Kernel-General'       = @(12, 13)
        'Microsoft-Windows-Power-Troubleshooter' = @(1)
    }
    foreach ($provider in $wanted.Keys) { (Get-LabEvents -LogName 'System' -ProviderName $provider -Id $wanted[$provider] -SinceUtc $SinceUtc).events }
}

# The service and its process now.
function Get-AgentNow {
    $service = Get-LabService
    $process = $null
    if ($service.ProcessId) { $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($service.ProcessId)" }
    return [ordered]@{ atUtc = Format-LabUtc ([DateTime]::UtcNow); state = $service.State; processId = $service.ProcessId; processStartUtc = Format-LabUtc (Get-LabProp $process 'CreationDate') }
}

# The leaving's JSON object, from what was read and nothing else. The agent's lines stay in the
# log's order, not in their times': after a sleep the first ones can still carry the time before it.
function Get-Leaving {
    param([string]$Name, $State, $Lines, $Windows, $Entries, $Agent)
    $acted = ConvertFrom-LabUtc $State.actedUtc
    $span = { param($From, $To) if ($From -and $To) { [math]::Round(($To - $From).TotalSeconds, 3) } else { $null } }
    $time = { param($Entry) ConvertFrom-LabUtc (Get-LabProp $Entry 'timeUtc') }
    $seen = @($Windows | Where-Object { $_ -and (& $time $_) -ge $acted } | Sort-Object { & $time $_ })
    $find = { param([string]$Provider, [int]$Id) $seen | Where-Object { (Get-LabProp $_ 'provider') -eq $Provider -and (Get-LabProp $_ 'id') -eq $Id } }

    # The return: the wake's time, or the start's, or when the network or the service came back.
    $boot = Get-LabLast (& $find 'Microsoft-Windows-Kernel-Boot' 27)
    $wake = Get-LabLast (& $find 'Microsoft-Windows-Power-Troubleshooter' 1)
    $due = ConvertFrom-LabUtc $State.dueUtc
    $back = ConvertFrom-LabUtc $State.returnUtc
    if ($Name -eq 'network') { $back = $due }
    if ($boot) { $back = & $time $boot }
    $woken = @()
    if ($wake) {
        # Its values: 1 the wake's local time, 12 the source's type, 14 its text, 19 the timer's.
        $woken = @(Get-LabProp $wake 'properties')
        $back = [DateTime]::Parse($woken[1], $script:CgInvariant, [System.Globalization.DateTimeStyles]::AssumeLocal).ToUniversalTime()
    }

    # The lines before the leaving, those of it, and those after the return.
    $all = @($Lines | Where-Object { $_ })
    $from = 0
    while ($from -lt $all.Count -and $all[$from].Time -lt $acted) { $from++ }
    $cut = -1
    foreach ($first in 'agent starting', 'the computer is awake', $null) {
        for ($i = $from; $cut -lt 0 -and $i -lt $all.Count; $i++) {
            if (($first -and $all[$i].Message -eq $first) -or (-not $first -and $back -and $all[$i].Time -ge $back)) { $cut = $i }
        }
    }
    if ($cut -lt 0) { $cut = $all.Count }
    $before = @($all | Select-Object -First $cut)
    $leaving = @($before | Select-Object -Skip $from)
    $after = @($all | Select-Object -Skip $cut)

    $told = @($leaving | Where-Object { $_.Message -eq 'service stop requested' -or $_.Message -eq 'the computer is going to sleep' })
    $what = @($told | ForEach-Object { if ($_.Message -eq 'service stop requested') { "$(Get-LabField $_ 'control')" } else { 'suspend' } })

    # A stop's last request has lines of its own. A suspend's is the first one after its line: sent
    # before the sleep, though its answer can come after the return. One sent later is another.
    $final = $null
    $attempt = $null
    if ($told) {
        $rest = @($all | Select-Object -Skip ([Array]::IndexOf($all, $told[0]) + 1))
        if ($what[0] -eq 'suspend') {
            $final = Get-LabFirst ($rest | Where-Object { $_.Message -eq 'signed heartbeat sent' -or $Failures -contains $_.Message })
            $sent = ConvertFrom-LabUtc (Get-LabField $final 'sent_at')
            if ($sent -and $sent -gt $told[0].Time.AddSeconds(3)) { $final = $null }
        } else {
            $attempt = Get-LabFirst ($leaving | Where-Object { $_.Message -eq 'final request' })
            $final = Get-LabFirst ($leaving | Where-Object { $_.Message -eq 'final request not delivered' -or ($_.Message -eq 'signed heartbeat sent' -and (Get-LabField $_ 'status') -eq 'GoingOffline') })
        }
    }
    # A suspend's request that failed after the return may be a later one: S's reading says.
    $made = ($null -ne $attempt -or ($final -and ((Test-Answered $final) -or [Array]::IndexOf($leaving, $final) -ge 0)))
    if ($final -and -not $made) { $made = $null }
    $sentUtc = Get-LabField $final 'sent_at'
    if (-not $sentUtc -and $attempt) { $sentUtc = Format-LabUtc $attempt.Time }
    $lastLine = $null
    if ($told) { $lastLine = Get-LabLast $before }

    $order = Get-LabFirst (@(& $find 'User32' 1074) + @(& $find 'Microsoft-Windows-Kernel-Power' 187) + @(& $find 'Microsoft-Windows-Kernel-Power' 42))
    $ordered = $acted
    $orderBy = 'the script'
    if ($order) { $ordered = & $time $order; $orderBy = "$(Get-LabProp $order 'provider') $(Get-LabProp $order 'id'): $(@(Get-LabProp $order 'properties')[[int]((Get-LabProp $order 'id') -eq 187)])" }
    $end = Get-LabLast (@(& $find 'Microsoft-Windows-Kernel-Power' 42) + @(& $find 'Microsoft-Windows-Kernel-General' 13))

    $answered = Get-LabFirst ($after | Where-Object { (Test-Answered $_) -and -not [object]::ReferenceEquals($_, $final) })
    $failed = @($after | Where-Object { $Failures -contains $_.Message -and -not [object]::ReferenceEquals($_, $final) -and (-not $answered -or $_.Time -le $answered.Time) })
    $lastAnswered = Get-LabLast (@($before) + @($final) | Where-Object { $_ -and (Test-Answered $_) })
    $byTimer = $null
    if ($wake -and @('hibernate', 'sleep') -contains $Name) { $byTimer = ($woken[12] -eq '6' -or "$($woken[14]) $($woken[19])" -like "*$WakeTask*" -or ($back -ge $due.AddSeconds(-5) -and $back -le $due.AddMinutes(2))) }

    return [ordered]@{
        leaving         = $Name
        server          = if ($Name -like 'offline-*') { 'unreachable' } else { 'up' }
        before          = $State.before
        actedUtc        = $State.actedUtc
        order           = [ordered]@{ atUtc = Format-LabUtc $ordered; by = $orderBy }
        told            = @(for ($i = 0; $i -lt $told.Count; $i++) { [ordered]@{ what = $what[$i]; atUtc = Format-LabUtc $told[$i].Time } })
        finalRequest    = [ordered]@{
            left     = $made
            answered = ($null -ne $final -and (Test-Answered $final))
            sentUtc  = $sentUtc
            endUtc   = Format-LabUtc (Get-LabProp $final 'Time')
            sequence = Get-LabField $final 'sequence_number'
            events   = Get-LabField $final 'events_count'
            status   = Get-LabField $final 'response_status'
            error    = Get-LabField $final 'error'
        }
        deadlineExpired = (@($leaving | Where-Object { $_.Message -eq 'the stop deadline expired' }).Count -gt 0)
        agentLastLine   = [ordered]@{ atUtc = Format-LabUtc (Get-LabProp $lastLine 'Time'); text = Get-LabProp $lastLine 'Message' }
        windowsEnd      = [ordered]@{ atUtc = Get-LabProp $end 'timeUtc'; from = if ($end) { "$(Get-LabProp $end 'provider') $(Get-LabProp $end 'id')" } else { $null } }
        seconds         = [ordered]@{
            orderToAgentLastLine = & $span $ordered (Get-LabProp $lastLine 'Time')
            toldToAgentLastLine  = & $span (Get-LabProp (Get-LabFirst $told) 'Time') (Get-LabProp $lastLine 'Time')
            orderToWindowsEnd    = if ($end) { & $span $ordered (& $time $end) } else { $null }
        }
        entries         = @($Entries | Where-Object { $_ -and (& $time $_) -ge $acted } | ForEach-Object { '{0} {1}' -f (Get-LabProp $_ 'timeUtc'), (Get-LabProp $_ 'id') })
        return          = [ordered]@{
            atUtc           = Format-LabUtc $back
            bootType        = if ($boot) { "$(@(Get-LabProp $boot 'properties')[0])" } else { $null }
            wakeSource      = if ($wake) { "type $($woken[12]) $($woken[14]) $($woken[19])".Trim() } else { $null }
            wokeByTimer     = $byTimer
            agent           = $Agent
            sameProcess     = ((Test-LabSame $Agent.processId $State.before.processId) -and (Test-LabSame $Agent.processStartUtc $State.before.processStartUtc))
            failedBefore    = $failed.Count
            firstError      = Get-LabField (Get-LabFirst $failed) 'error'
            firstAnswered   = if ($answered) { [ordered]@{ sentUtc = Get-LabField $answered 'sent_at'; sequence = Get-LabField $answered 'sequence_number'; said = Get-LabField $answered 'status'; events = Get-LabField $answered 'events_count'; status = Get-LabField $answered 'response_status' } } else { $null }
        }
        awaySeconds     = & $span (ConvertFrom-LabUtc (Get-LabField $lastAnswered 'sent_at')) (ConvertFrom-LabUtc (Get-LabField $answered 'sent_at'))
    }
}

# Each reading a contract decides, against it; the others as they were read.
function Add-LeavingResults {
    param($Record, $Plan)
    $name = $Record.leaving
    $offline = ($Record.server -ne 'up')
    $final = $Record.finalRequest
    $seconds = $Record.seconds
    $what = @($Record.told | ForEach-Object { $_.what }) -join ','
    $answer = "left $($final.left); answered $($final.answered); status $($final.status); $($final.error)"
    if ($Plan.ContainsKey('told')) {
        Add-LabResult -Name "$name the service was told" -Observed $what -Expected $Plan.told -Note 'SPEC-036 Amendment 2026-12-25, section 1; SPEC-024 Amendment 2026-12-25, point 4'
        if ($Plan.told) { Add-LabResult -Name "$name its last request was answered" -Observed $final.answered -Expected (-not $offline) -Note "SPEC-036 Amendment 2026-12-25, section 1; $answer" }
    } else {
        Add-LabResult -Name "$name the service was told (no contract says)" -Observed $what -Note $answer
    }
    if ($Plan['told'] -eq 'preshutdown') {
        $within = 'no data'
        if ($null -ne $seconds.toldToAgentLastLine) { $within = ($seconds.toldToAgentLastLine -le 9) }
        Add-LabResult -Name "$name the stop ended within 9 s" -Observed $within -Expected $true -Note "$($seconds.toldToAgentLastLine) s to '$($Record.agentLastLine.text)'; SPEC-024 Amendment 2026-12-25, point 2"
        if ($offline) { Add-LabResult -Name "$name the stop's deadline expired" -Observed $Record.deadlineExpired -Expected $true -Note 'install_ac_020: a server that never answers' }
    }
    if ($Plan.ContainsKey('boot')) {
        Add-LabResult -Name "$name Windows started as this leaving asks (0 full, 1 fast startup, 2 hibernation)" -Observed $(if ($null -ne $Record.return.bootType) { $Record.return.bootType } else { 'no data' }) -Expected $Plan.boot -Note $Record.order.by
    }
    if ($Plan.ContainsKey('boot') -and $name -ne 'power-cut') {
        Add-LabResult -Name "$name the time it took was read" -Observed ($null -ne $seconds.orderToWindowsEnd) -Expected $true -Note "from the order, $($seconds.orderToAgentLastLine) s to the agent's last line and $($seconds.orderToWindowsEnd) s to Windows' end ($($Record.windowsEnd.from)); install_ac_020"
    }
    Add-LabResult -Name "$name the same process after the return" -Observed $Record.return.sameProcess -Expected $Plan.same -Note 'SPEC-036 Amendment 2026-12-25, section 3; SPEC-024 Amendment 2026-12-25 for fast startup'
    if (-not $offline) { Add-LabResult -Name "$name a request answered after the return" -Observed ($null -ne $Record.return.firstAnswered) -Expected $true -Note "$($Record.return.failedBefore) failed before it: $($Record.return.firstError)" }
    if ($Plan['away']) { Add-LabResult -Name "$name away for the 5 minutes S needs to read a return" -Observed ("$($Record.awaySeconds)" -ne '' -and $Record.awaySeconds -ge 300) -Expected $true -Note "$($Record.awaySeconds) s; SPEC-036 Amendment 2026-12-25, section 3" }
    if ($null -ne $Record.return.wokeByTimer) { Add-LabResult -Name "$name the timer woke the computer" -Observed $Record.return.wokeByTimer -Note $Record.return.wakeSource }
}

# ---------------------------------------------------------------------------------------------
# The ladder
# ---------------------------------------------------------------------------------------------

function Remove-Task {
    param([string]$Name)
    if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $Name -Confirm:$false }
}

function Enable-Adapters {
    param([string[]]$Guids)
    if ($Guids) { Get-NetAdapter | Where-Object { $Guids -contains $_.InterfaceGuid } | Enable-NetAdapter -Confirm:$false }
}

# A leaving's line, with its place in the ladder.
function Show-Leaving {
    param($State, [string]$Name, [string]$Text)
    Show-Line ('[{0}/{1} {2}] {3}' -f ($State.index + 1), @($State.leavings).Count, $Name, $Text)
}

# Whether the agent is answered (or, with -Unreachable, tries and is not), waited for, with one
# line that says whose turn it is. False when it never comes.
function Wait-Server {
    param([switch]$Unreachable, [int]$TimeoutSeconds = 14400)
    $ready = {
        $lines = Read-LabAgentLog -SinceUtc ([DateTime]::UtcNow.AddSeconds(-90)) -Label 'agent-log-ready'
        $answers = @($lines | Where-Object { Test-Answered $_ }).Count
        if ($Unreachable) { $answers -eq 0 -and @($lines | Where-Object { $Failures -contains $_.Message }).Count -gt 0 } else { $answers -gt 0 }
    }
    if (& $ready) { return $true }
    if ($Unreachable) {
        Show-Line 'WAIT. Say it in the chat: S drops the agents'' ports (lab-server-fault.sh drop-agent-ports). This goes on by itself.'
    } else {
        Show-Line 'WAIT. Say it in the chat: S admits the agents'' ports again (lab-server-fault.sh admit-agent-ports). This goes on by itself.'
    }
    return ($null -ne (Wait-LabCondition -Describe 'the agent''s requests are as the next leaving needs' -TimeoutSeconds $TimeoutSeconds -IntervalSeconds 10 -Condition $ready))
}

# What takes the computer or the agent away. No test runs it.
function Invoke-Act {
    param($State, [string]$Act)
    $due = (ConvertFrom-LabUtc $State.dueUtc).ToLocalTime()
    $shutdown = {
        param([string]$Arguments)
        $run = Invoke-LabNative -Name $Act -FilePath 'shutdown.exe' -Arguments $Arguments -TimeoutSeconds 3600
        if ($run.ExitCode -ne 0) { throw "shutdown.exe $Arguments ended $($run.ExitCode)" }
    }
    switch ($Act) {
        'upgrade' {
            $run = Start-LabSetup -Setup $State.setup -LogDir (Split-Path -Parent $State.setup) -Label 'upgrade'
            if (@(0, 3010) -notcontains $run.ExitCode) { throw "the newer setup ended $($run.ExitCode)" }
        }
        'shutdown-s' { & $shutdown '/s /t 0 /d p:4:1 /c "cg-lab E16"' }
        'restart' { & $shutdown '/r /t 0 /d p:4:1 /c "cg-lab E16"' }
        { $_ -eq 'hibernate' -or $_ -eq 'sleep' } {
            Register-LabSystemTask -Name $WakeTask -Wake -Arguments '-Command exit' -Trigger (New-ScheduledTaskTrigger -Once -At $due)
            [void](Invoke-LabNative -Name 'waketimers' -FilePath 'powercfg.exe' -Arguments '/waketimers')
        }
        'hibernate' { & $shutdown '/h' }
        'sleep' {
            Add-Type -AssemblyName System.Windows.Forms
            [void][CgLab.Native]::EnablePrivilege('SeShutdownPrivilege')
            if (-not [System.Windows.Forms.Application]::SetSuspendState('Suspend', $false, $false)) { throw 'Windows refused to sleep' }
        }
        'network' {
            $adapters = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
            if (-not $adapters) { throw 'no network adapter is up' }
            $State.adapters = @($adapters | ForEach-Object { $_.InterfaceGuid })
            Save-State $State
            $list = @($State.adapters | ForEach-Object { "'$_'" }) -join ','
            Register-LabSystemTask -Name $NetworkTask -Trigger @((New-ScheduledTaskTrigger -Once -At $due), (New-ScheduledTaskTrigger -AtStartup)) -Arguments "-Command `"Get-NetAdapter | Where-Object { $list -contains `$_.InterfaceGuid } | Enable-NetAdapter -Confirm:`$false`""
            $adapters | Disable-NetAdapter -Confirm:$false
        }
        'sc-stop' { [void](Stop-LabService) }
        'kill' { Stop-Process -Id $State.before.processId -Force }
    }
}

# Whether what left is back.
function Test-Returned {
    param($State, [string]$Act)
    $acted = ConvertFrom-LabUtc $State.actedUtc
    if (@('network', 'sc-stop') -contains $Act -and [DateTime]::UtcNow -lt (ConvertFrom-LabUtc $State.dueUtc)) { return $false }
    if ($Act -eq 'network') {
        # The task enabled them already; this is for the one that did not.
        Start-Sleep -Seconds 15
        Enable-Adapters $State.adapters
        return $true
    }
    if ($Act -eq 'sc-stop' -and (Get-LabService).State -eq 'Stopped') { [void](Start-LabService) }
    if (@('sc-stop', 'kill', 'upgrade') -contains $Act) {
        $agent = Get-AgentNow
        return ($agent.state -eq 'Running' -and $agent.processId -ne 0 -and $agent.processId -ne $State.before.processId)
    }
    # Any entry of a start or a resume: Windows does not write them all after each kind.
    return (@(Get-WindowsEntries -SinceUtc $acted | Where-Object { @(1, 12, 27, 107) -contains $_['id'] }).Count -gt 0)
}

function Start-Leaving {
    param($State, [string]$Name)
    $plan = $Known[$Name]
    $act = $Name -replace '^offline-', ''
    if ($plan['hand']) { [void](Wait-LabCondition -Describe 'someone is signed in' -TimeoutSeconds 86400 -IntervalSeconds 3 -Condition { $null -ne (Get-Process -Name explorer -ErrorAction SilentlyContinue) }) }
    if (-not (Wait-Server -Unreachable:($Name -like 'offline-*'))) { throw 'the agent''s requests never were as this leaving needs' }
    if ($plan.ContainsKey('fast')) { Set-ItemProperty -LiteralPath $FastStartupKey -Name HiberbootEnabled -Type DWord -Value $plan.fast }
    $lines = Read-LabAgentLog -SinceUtc ([DateTime]::UtcNow.AddMinutes(-10)) -Label "agent-log-before-$Name"
    $last = Get-LabLast ($lines | Where-Object { Get-LabField $_ 'sequence_number' })
    $State.before = Get-AgentNow
    $State.before['lastSequence'] = Get-LabField $last 'sequence_number'
    $State.before['lastSequenceUtc'] = Format-LabUtc (Get-LabProp $last 'Time')
    $power = @('shutdown-s', 'restart', 'hibernate', 'sleep') -contains $act
    $minutes = 6
    if ($act -eq 'network') { $minutes = 8 }
    $now = [DateTime]::UtcNow
    $due = $now.AddMinutes($minutes)
    if ($power) { $due = $due.AddSeconds(20) }
    $State.dueUtc = Format-LabUtc $due
    $State.actedUtc = Format-LabUtc $now
    $State.returnUtc = $null
    $State.phase = 'left'
    Save-State $State
    try { Write-VolumeCache -DriveLetter ($env:SystemDrive.Substring(0, 1)) } catch { Write-LabLog "Write-VolumeCache: $($_.Exception.Message)" }
    Show-Leaving -State $State -Name $Name -Text ($plan.say -f $due.ToLocalTime().ToString('HH:mm'), $due.AddMinutes(3).ToLocalTime().ToString('HH:mm'))
    if ($power) { Start-Sleep -Seconds 20 }
    Invoke-Act -State $State -Act $act
}

function Read-Leaving {
    param($State, [string]$Name)
    $acted = ConvertFrom-LabUtc $State.actedUtc
    $lines = Read-LabAgentLog -SinceUtc $acted.AddMinutes(-3) -Label "agent-log-$Name"
    $windows = @(Get-WindowsEntries -SinceUtc $acted)
    $entries = @((Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1000, 1001, 1002, 1003 -SinceUtc $acted).events)
    Save-LabJson -Name "windows-$Name" -Object $windows
    return (Get-Leaving -Name $Name -State $State -Lines $lines -Windows $windows -Entries $entries -Agent (Get-AgentNow))
}

function Complete-Leaving {
    param($State, [string]$Name)
    $act = $Name -replace '^offline-', ''
    if ($null -eq (Wait-LabCondition -Describe "the return from $Name" -TimeoutSeconds 86400 -IntervalSeconds 5 -Condition { Test-Returned -State $State -Act $act })) { throw 'no return in a day' }
    $State.returnUtc = Format-LabUtc ([DateTime]::UtcNow)
    Show-Leaving -State $State -Name $Name -Text 'It is back, and is being read: wait for the next line.'
    [void](Wait-LabCondition -Describe 'a request after the return' -TimeoutSeconds 600 -IntervalSeconds 5 -Condition {
            $back = (Read-Leaving -State $State -Name $Name).return
            $null -ne $back.firstAnswered -or ($Name -like 'offline-*' -and $back.failedBefore -gt 0)
        })
    # Time for the entries Windows writes late, and for the agent's requests to be regular again.
    Start-Sleep -Seconds $SettleSeconds
    $record = Read-Leaving -State $State -Name $Name
    Save-LabJson -Name "leaving-$Name" -Object $record
    [void](Save-LabEvents -Label $Name -SinceUtc (ConvertFrom-LabUtc $State.actedUtc))
    Add-LabText -Path (Join-Path $Ladder 'leavings.jsonl') -Text ((ConvertTo-Json -InputObject $record -Compress -Depth 8) + "`r`n")
    Add-LeavingResults -Record $record -Plan $Known[$Name]
}

function Invoke-Ladder {
    param($State)
    while ($State.index -lt @($State.leavings).Count) {
        $name = @($State.leavings)[$State.index]
        if ($State.phase -eq 'next') { Start-Leaving -State $State -Name $name }
        Complete-Leaving -State $State -Name $name
        $State.index = $State.index + 1
        $State.phase = 'next'
        Save-State $State
    }
    if (-not (Wait-Server)) { throw 'the agent is not answered at the end' }
    $State.phase = 'done'
}

# Puts back what the ladder changed; what fails is named, and the rest goes on.
function Restore-Machine {
    param($State)
    $undo = [ordered]@{
        'the network adapters'          = { Enable-Adapters $State.adapters; Remove-Task $NetworkTask }
        'the wake timer'                = { Remove-Task $WakeTask }
        'fast startup'                  = { if ($null -eq $State.fastStartup) { Remove-ItemProperty -LiteralPath $FastStartupKey -Name HiberbootEnabled -ErrorAction SilentlyContinue } else { Set-ItemProperty -LiteralPath $FastStartupKey -Name HiberbootEnabled -Type DWord -Value $State.fastStartup } }
        'the power plan'                = { Restore-LabPlan -Plan $State.plan -Copy $State.planCopy }
        'the agent''s service, running' = { if ((Get-LabService).State -eq 'Stopped') { [void](Start-LabService) } }
        'the startup task'              = { Remove-Task $RunTask }
    }
    foreach ($what in $undo.Keys) {
        $failure = ''
        try { & $undo[$what] } catch { $failure = $_.Exception.Message }
        Add-LabResult -Name "put back: $what" -Observed ($failure -eq '') -Expected $true -Note $failure
    }
}

$state = $null
try {
    if ((Test-LabDry) -and $Mode -ne 'Arm') { Write-LabLog "DRY-RUN: $Mode reads $StatePath and acts on it"; Exit-Lab -Code 0 }
    $state = Read-State
    $armed = ($state -and @('next', 'left') -contains $state.phase)
    switch ($Mode) {
        'Arm' {
            if ($armed) { Exit-Lab -Code 1 -Message "a ladder is armed ($StatePath): -Mode Restore first" }
            Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
            [void](Invoke-LabNative -Name 'powercfg-a' -FilePath 'powercfg.exe' -Arguments '/a')
            $setup = $null
            if ($Leavings -contains 'upgrade') {
                $inputs = Get-LabParam 'inputsDir'
                $setup = Join-Path $inputs "cyberguard-agent-$(Get-LabParam 'version')-x64-setup.exe"
                Initialize-LabInputs -Path $inputs
                Copy-LabInput -Source (Get-LabParam 'setupSource') -Destination $setup -Sha256 (Get-LabParam 'setupSha256')
            }
            Save-LabBuild -Commit (Get-LabParam 'commit') -Tree (Get-LabParam 'tree') -Files @($setup)
            foreach ($name in $Leavings) { Write-LabLog "leaving $name`: $($Known[$name].say)" }
            Invoke-LabAction -Describe "copy the scripts to $Ladder, set a power plan that allows wake timers and never sleeps by itself, register $RunTask (SYSTEM, at startup and every minute) and $WindowTask, and start both" -Action {
                [void][System.IO.Directory]::CreateDirectory($Ladder)
                $copies = [ordered]@{ 'e16-goodbyes.ps1' = $PSCommandPath; 'common.ps1' = (Join-Path $PSScriptRoot 'common.ps1'); 'e16-params.json' = $script:Lab.ParameterFile }
                foreach ($name in $copies.Keys) { Copy-Item -LiteralPath $copies[$name] -Destination (Join-Path $Ladder $name) -Force }
                # SYSTEM runs these: no other account may change them.
                foreach ($path in @($Ladder) + @($copies.Keys | ForEach-Object { Join-Path $Ladder $_ })) {
                    $why = Get-LabWriterRefusal -Path $path
                    if ($why) { Exit-Lab -Code 1 -Message "the ladder's copy can be changed by another account: $why" }
                }
                $script:state = [pscustomobject]@{
                    labHost     = [Environment]::MachineName
                    leavings    = @($Leavings)
                    index       = 0
                    phase       = 'next'
                    armedUtc    = Format-LabUtc ([DateTime]::UtcNow)
                    setup       = $setup
                    fastStartup = Get-LabProp (Get-ItemProperty -LiteralPath $FastStartupKey) 'HiberbootEnabled'
                    plan        = Get-LabPlan
                    planCopy    = [guid]::NewGuid().ToString()
                    adapters    = @()
                    before      = $null
                    actedUtc    = $null
                    dueUtc      = $null
                    returnUtc   = $null
                }
                Save-State $script:state
                Set-LabAwakePlan -Plan $script:state.plan -Copy $script:state.planCopy
                Write-LabFile -Path $NowPath -Text ''
                Show-Line "The ladder starts: $(@($Leavings).Count) leavings. This window opens again each time you sign in as $env:USERNAME."
                # A start after a fast-startup shutdown fires no startup trigger: hence every minute.
                $every = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
                Register-LabSystemTask -Name $RunTask -Trigger @((New-ScheduledTaskTrigger -AtStartup), $every) -Arguments "-File `"$(Join-Path $Ladder 'e16-goodbyes.ps1')`" -Mode Run -ParameterFile `"$(Join-Path $Ladder 'e16-params.json')`""
                Register-LabWindow -Name $WindowTask -Path $NowPath
                Start-ScheduledTask -TaskName $RunTask
            }
        }
        'Run' {
            if (-not $armed -or $state.labHost -ne [Environment]::MachineName) {
                Remove-Task $RunTask
                Exit-Lab -Code 0 -Message 'no ladder of this machine is armed: the startup task is removed'
            }
            Invoke-Ladder -State $state
            Save-State $state
            Restore-Machine -State $state
            $all = @(Get-LabReadingsSince -Folder (Split-Path -Parent $Ladder) -SinceUtc $state.armedUtc)
            $off = @($all | Where-Object { $_.match -eq $false })
            foreach ($reading in $off) { Show-Line "NOT AS EXPECTED: $($reading.name): '$($reading.observed)'" }
            Show-Line "DONE. $($all.Count) readings, $($off.Count) not as expected. Say it in the chat, close this window, and take $(Split-Path -Parent $Ladder) with you."
        }
        'Restore' {
            if (-not $state) { Exit-Lab -Code 0 -Message "no ladder ($StatePath)" }
            if (Get-ScheduledTask -TaskName $RunTask -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $RunTask }
            Restore-Machine -State $state
            Remove-Task $WindowTask
            if ($armed) { $state.phase = 'stopped'; Save-State $state }
            Add-LabResult -Name 'the agent is answered' -Observed (Wait-Server -TimeoutSeconds 300) -Expected $true
        }
    }
    Exit-Lab -Code 0
} catch {
    $failure = $_.Exception.Message
    Write-LabLog "failed: $failure $($_.InvocationInfo.PositionMessage)"
    if ($state -and -not (Test-LabDry) -and $Mode -ne 'Restore' -and @('next', 'left') -contains $state.phase) {
        $left = @($state.leavings | Select-Object -Skip $state.index) -join ','
        $state.phase = 'stopped'
        Save-State $state
        Restore-Machine -State $state
        Show-Line "STOPPED: $failure Say it in the chat. What is left runs with -Leavings $left"
    }
    Exit-Lab -Code 1
}
