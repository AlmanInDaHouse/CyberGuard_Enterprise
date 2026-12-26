# E17: what the agent's two ETW sessions lose with the installed service, under load, across a sleep
# and across a restart, on PE (docs/specs/SPEC-021-agent-process-command-line-and-user.md, *Risks*:
# the second session was never measured so). One run, some 35 minutes, all of them with nobody there:
# a startup task (SYSTEM) carries it across the restart, and a window says how it goes.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e17-sessions.ps1 -ParameterFile <file>
#     [-AfterE16] [-Parts <names, comma separated>] [-FilesDir C:\cg-lab\e17] [-DryRun]
#   ... -ParameterFile <file> -Mode Restore
#
# The parts, in this order; -Parts runs some of them, to repeat what failed:
#   ladder   the sizing note's ladder, by its own instrument (services/ingest/bench/measure/
#            lab-endpoint.mjs 61), 19 minutes: up to 200 process starts and 4000 connections a second.
#   sleep    the ladder's generators at its rung both_50_500, for 90 s; the computer sleeps for 3
#            minutes with them at work, a timer wakes it, and they go on for 2 minutes.
#   restart  the same load for 90 s, counted; a restart with it at work again; and, with nobody
#            signed in, the same load for 2 minutes more once the agent is back.
#
# -AfterE16: arm this one first and e16-goodbyes.ps1 after it. It then waits until E16's ladder has
# ended and put the computer back, and begins by itself, so that nobody has to come for it. An E16
# that stopped, or was given up, stops this one too, before it changes anything: whoever repeats
# E16's leavings would have the computer sleep and restart under them. Arm it again, first.
#
# Its last line says how many readings are not as expected, with a line for each before it, and which
# -Parts repeat them: before E15, whose WSL brings a hypervisor, and before the agent is removed.
#
# FilesDir holds what the operator brings, changeable by Administrators alone: node.exe, and the
# folder measure\ with lab-endpoint.mjs, ladder.json and generators\ (services/ingest/bench/measure/).
#
# What is read of each session before and after each part, as Windows counts it since the session
# was opened: the events lost (ControlTraceW), which logman does not print, and the buffers lost,
# by both. Beside them, the agent's own lines of a loss (its poll of the same counter each minute, the
# starts it sent without their record, what it dropped). The contract gives no figure, so what was
# lost has no verdict; a count that was not read is a failure. What a session loses between its last
# reading and the end of the agent, at the restart, nobody can read: the session is gone.
#
# <evidenceRoot>\e17\live\windows.jsonl has one line per window, the ladder's rungs among them, with
# its limits in milliseconds, PE's clock, as ../server/lab-server-response.sh capture --from --to
# takes them: S counts there the starts whose command line arrived unknown. The run's log ends with
# those commands.
#
# It changes, and puts back at its end, at a failure and with -Mode Restore: the power plan (a copy
# that allows wake timers and never sleeps by itself), its generators, and its tasks, all named
# CG-Lab-E17-*. The window's task ends by itself after 12 h. cg-e17-done.exe tells the server that
# the run has ended, well or not (lab-server-response.sh starts --image).
#
# Role: PE. Exit codes: 0 done, 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('Arm', 'Run', 'Restore')]
    [string]$Mode = 'Arm',
    [string[]]$Parts,
    [string]$FilesDir = 'C:\cg-lab\e17',
    [switch]$AfterE16,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# Each part's minutes, and its line for the operator: {0} is when it wakes by itself and {1} when to
# press the button if it did not.
$Known = [ordered]@{
    'ladder'  = @{ minutes = 19; say = 'Hands off for some 19 minutes: the load goes up step by step.' }
    'sleep'   = @{ minutes = 8; say = 'Hands off: it sleeps now, with the load at work, and wakes by itself at {0}. Still asleep at {1}: press the power button.' }
    'restart' = @{ minutes = 8; say = 'Hands off: it restarts by itself, with the load at work. Nobody has to sign in.' }
}
$Rung = 'both_50_500'
$BeforeSeconds = 90
$AfterSeconds = 120
$AtWorkSeconds = 15
$SleepMinutes = 3
# The agent polls its sessions each 60 s (HYGIENE_INTERVAL): its lines of a loss come within this.
$PollSeconds = 75
$LossLines = @('ETW reported lost events', 'ETW events_lost decreased between polls', 'events_lost query failed', 'process starts not joined to their kernel record', 'captured events dropped', 'network records discarded', 'events not delivered before shutdown are lost')
$Brought = @('node.exe', 'measure\lab-endpoint.mjs', 'measure\ladder.json', 'measure\generators\proc-worker.cjs', 'measure\generators\tcp-server.cjs', 'measure\generators\tcp-worker.cjs')

$Parts = @(@($Parts) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $Parts) { $Parts = @($Known.Keys) }

$require = @()
if ($Mode -eq 'Arm') { $require = @('commit', 'tree') }
Enter-Lab -Experiment 'e17' -Step $Mode.ToLowerInvariant() -Roles 'PE' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -RequireSystem:($Mode -eq 'Run' -and -not $DryRun) -Parameters $PSBoundParameters -Usage {
    $unknown = @($Parts | Where-Object { @($Known.Keys) -notcontains $_ })
    if ($unknown) { return "-Parts names no such part: $($unknown -join ', ') (they are: $(@($Known.Keys) -join ', '))" }
    if ("$FilesDir" -notmatch '^[A-Za-z]:(\\[A-Za-z0-9._-]+)+$') { return '-FilesDir is not a local folder with a plain name' }
    if ($Mode -eq 'Restore') { return }
    # SYSTEM runs them: they are there, and no other account may change them.
    foreach ($path in @($FilesDir, "$FilesDir\measure", "$FilesDir\measure\generators") + @($Brought | ForEach-Object { "$FilesDir\$_" })) {
        if (-not (Test-Path -LiteralPath $path)) { return "$path is not there: bring node.exe and services/ingest/bench/measure/" }
        $why = Get-LabWriterRefusal -Path $path
        if ($why) { return $why }
    }
    if ($Mode -eq 'Arm') { return (Get-LabConsoleRefusal) }
}

$Live = Join-Path (Get-LabParam 'evidenceRoot') 'e17\live'
$StatePath = Join-Path $Live 'state.json'
$NowPath = Join-Path $Live 'now.txt'
$WindowsPath = Join-Path $Live 'windows.jsonl'
$RunTask = 'CG-Lab-E17-Run'
$WindowTask = 'CG-Lab-E17-Window'
$WakeTask = 'CG-Lab-E17-Wake'
$Node = Join-Path $FilesDir 'node.exe'
$Measure = Join-Path $FilesDir 'measure'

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

# A part's line, with its place in the run.
function Show-Part {
    param($State, [string]$Text)
    Show-Line ('[{0}/{1} {2}] {3}' -f ($State.index + 1), @($State.parts).Count, @($State.parts)[$State.index], $Text)
}

function Remove-Task {
    param([string]$Name)
    if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $Name -Confirm:$false }
}

function ConvertTo-Ms {
    param([DateTime]$Time)
    return ([DateTimeOffset]$Time.ToUniversalTime()).ToUnixTimeMilliseconds()
}

# ---------------------------------------------------------------------------------------------
# The load: the ladder's generators, at one of its rungs
# ---------------------------------------------------------------------------------------------

# This process's priority, which the generators and what they start take from it. Below the agent's,
# the agent would be served before the load, and a loss would not show.
function Get-RunPriority { return "$([System.Diagnostics.Process]::GetCurrentProcess().PriorityClass)" }

# A generator's JSON lines so far.
function Read-Said {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return }
    foreach ($raw in ($script:CgUtf8.GetString((Read-LabSharedBytes -Path $Path)) -split "`n")) {
        if ($raw.StartsWith('{')) { try { ConvertFrom-Json -InputObject $raw } catch { continue } }
    }
}

# Starts the rung's generators for Seconds, split among processes as the ladder splits them.
function Start-Load {
    param([string]$Label, [int]$Seconds)
    $ladder = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText("$Measure\ladder.json"))
    $step = Get-LabFirst ($ladder.steps | Where-Object { $_.name -eq $Rung })
    if (-not $step) { throw "ladder.json has no rung $Rung" }
    $empty = Join-Path $script:Lab.Evidence 'empty.txt'
    # The load before this one may still hold it as its generators' input.
    if (-not [System.IO.File]::Exists($empty)) { [System.IO.File]::WriteAllText($empty, '') }
    $start = {
        param([string]$Name, [string]$Script, [string]$Arguments)
        $said = Join-Path $script:Lab.Evidence "load-$Label-$Name.txt"
        $process = Start-Process -FilePath $Node -ArgumentList "$Measure\generators\$Script $Arguments" -WindowStyle Hidden -PassThru -RedirectStandardInput $empty -RedirectStandardOutput $said -RedirectStandardError "$said.err"
        $null = $process.Handle
        [pscustomobject]@{ Process = $process; Said = $said }
    }
    $server = & $start 'server' 'tcp-server.cjs' ''
    [void](Wait-LabCondition -Describe 'the loopback server listens' -TimeoutSeconds 30 -Condition { $null -ne (Get-LabProp (Get-LabFirst (Read-Said $server.Said)) 'port') })
    $port = Get-LabProp (Get-LabFirst (Read-Said $server.Said)) 'port'
    if (-not $port) { throw 'the loopback server did not start' }
    $workers = @()
    for ($left = $step.proc; $left -gt 0; $left -= $ladder.perWorker.proc) {
        $workers += & $start "proc-$left" 'proc-worker.cjs' "$([math]::Min($left, $ladder.perWorker.proc)) $(1000 * $Seconds)"
    }
    for ($left = $step.tcp; $left -gt 0; $left -= $ladder.perWorker.tcp) {
        $workers += & $start "tcp-$left" 'tcp-worker.cjs' "$port $([math]::Min($left, $ladder.perWorker.tcp)) $(1000 * $Seconds)"
    }
    Write-LabLog "load $Label`: $($step.proc) process starts and $($step.tcp) connections a second for $Seconds s, by $($workers.Count) generators"
    return [pscustomobject]@{ Server = $server; Workers = $workers }
}

# Whether every generator of a load, and its server, is still at work.
function Test-LoadRuns {
    param($Load)
    return (@(@($Load.Workers) + @($Load.Server) | Where-Object { $_.Process.HasExited }).Count -eq 0)
}

# Waits until the generators ended, and returns what they say they made. A server that ended before
# them left their connections to fail, and counts as one without its count.
function Complete-Load {
    param($Load, [int]$TimeoutSeconds = 900)
    [void](Wait-LabCondition -Describe 'the generators ended' -TimeoutSeconds $TimeoutSeconds -Condition { @($Load.Workers | Where-Object { -not $_.Process.HasExited }).Count -eq 0 })
    $made = [ordered]@{ processes = 0; connections = 0; failed = 0; generatorsWithoutCount = [int]$Load.Server.Process.HasExited }
    foreach ($one in @($Load.Workers) + @($Load.Server)) { if (-not $one.Process.HasExited) { $one.Process.Kill(); [void]$one.Process.WaitForExit(10000) } }
    foreach ($worker in $Load.Workers) {
        $done = Get-LabLast (Read-Said $worker.Said | Where-Object { Get-LabProp $_ 'done' })
        if (-not $done) { $made.generatorsWithoutCount += 1; continue }
        $made.processes += [int](Get-LabProp $done 'exited')
        $made.connections += [int](Get-LabProp $done 'connected')
        $made.failed += [int](Get-LabProp $done 'failed')
    }
    return $made
}

# Whatever is left of a load, by the program the operator brought.
function Stop-Load {
    Get-Process -Name 'node' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Node } | Stop-Process -Force
}

# ---------------------------------------------------------------------------------------------
# The readings
# ---------------------------------------------------------------------------------------------

# The first count of a loss in logman's text, which it writes in Windows' language: buffers.
function Get-LogmanLost {
    param([string[]]$Lines)
    $line = Get-LabFirst ($Lines | Where-Object { $_ -match 'lost|perdid' })
    if ("$line" -match '(\d+)\s*$') { return [int64]$Matches[1] }
    return $null
}

function Get-TraceCounts {
    param([string]$Name)
    Initialize-LabNative
    return , [CgLab.Native]::QueryTrace($Name)
}

# Both sessions' counts since each was opened, and the agent's process.
function Read-Sessions {
    param([string]$Label)
    $read = [ordered]@{ atUtc = Format-LabUtc ([DateTime]::UtcNow); processId = (Get-LabService).ProcessId }
    foreach ($name in $script:CgSession) {
        $logman = Invoke-LabNative -Name "logman-$Label-$name" -FilePath 'logman.exe' -Arguments "query $name -ets"
        $counts = Get-TraceCounts $name
        $session = [ordered]@{ code = $counts[0]; eventsLost = $null; buffersLost = $null; buffersWritten = $null; logmanBuffersLost = Get-LogmanLost $logman.Stdout }
        if ($counts[0] -eq 0) { $session.eventsLost = $counts[1]; $session.buffersLost = $counts[2] + $counts[3]; $session.buffersWritten = $counts[4] }
        $read[$name] = $session
    }
    return $read
}

# What a session lost between two readings, $null when one of them was not read. Without Before the
# session was opened in between, and its count began at 0.
function Get-Lost {
    param($Before, $After, [string]$Session, [string]$Count)
    $end = Get-LabProp (Get-LabProp $After $Session) $Count
    if ($null -eq $end) { return $null }
    if ($null -eq $Before) { return [int64]$end }
    $start = Get-LabProp (Get-LabProp $Before $Session) $Count
    if ($null -eq $start) { return $null }
    return ([int64]$end - [int64]$start)
}

# One window: what each session lost in it, what the agent said, what was made, and its limits as
# S's capture takes them. Lines are the agent's, from the window's begin to its last poll. With no
# load a session loses nothing, so a load that made nothing, or did not say, is not as expected.
function Save-Window {
    param([string]$Name, [DateTime]$From, [DateTime]$To, $Before, $After, $Lines, $Made)
    $lines = @($Lines | Where-Object { $_ })
    $said = @($lines | Where-Object { $LossLines -contains $_.Message })
    $beats = @($lines | Where-Object { $_.Message -eq 'signed heartbeat sent' -and "$(Get-LabField $_ 'response_status')" -eq '200' }).Count
    $unjoined = 0
    foreach ($line in $said) { $unjoined += [int64](Get-LabField $line 'launches_without_record_since_last_pass') }
    $record = [ordered]@{
        window              = $Name
        fromUtc             = Format-LabUtc $From
        toUtc               = Format-LabUtc $To
        fromMs              = ConvertTo-Ms $From
        toMs                = ConvertTo-Ms $To
        made                = $Made
        sessions            = [ordered]@{}
        answeredRequests    = $beats
        startsWithoutRecord = $unjoined
        agentLinesOfALoss   = @($said | ForEach-Object { $_.Raw })
    }
    foreach ($session in $script:CgSession) {
        $lost = [ordered]@{}
        foreach ($count in 'eventsLost', 'buffersLost', 'logmanBuffersLost') { $lost[$count] = Get-Lost -Before $Before -After $After -Session $session -Count $count }
        $record.sessions[$session] = $lost
        Add-LabResult -Name "$Name`: $session was read before and after" -Observed ($null -ne $lost.eventsLost -and $lost.eventsLost -ge 0) -Expected $true
        Add-LabResult -Name "$Name`: events $session lost" -Observed $(if ($null -ne $lost.eventsLost) { $lost.eventsLost } else { 'no data' }) -Note "buffers lost $($lost.buffersLost), by logman $($lost.logmanBuffersLost); SPEC-021 Risks: read, not decided"
    }
    foreach ($count in 'processes', 'connections') { Add-LabResult -Name "$Name`: the load made $count" -Observed ([int64](Get-LabProp $Made $count) -gt 0) -Expected $true -Note "$([int64](Get-LabProp $Made $count)) made" }
    Add-LabResult -Name "$Name`: generators that did not say what they made" -Observed (Get-LabProp $Made 'generatorsWithoutCount') -Expected 0 -Note "$([int64](Get-LabProp $Made 'failed')) processes and connections failed"
    Add-LabResult -Name "$Name`: the agent was answered" -Observed ($beats -gt 0) -Expected $true -Note "$beats requests"
    Add-LabResult -Name "$Name`: starts the agent sent without their record, by its own lines" -Observed $(if ($lines.Count -gt 0) { $unjoined } else { 'no data' }) -Note "$($said.Count) lines of a loss; SPEC-021 Risks: read, not decided"
    Add-LabText -Path $WindowsPath -Text ((ConvertTo-Json -InputObject $record -Compress -Depth 6) + "`r`n")
}

# The agent runs, both its sessions are open and the server answers it.
function Wait-Agent {
    $took = Wait-LabCondition -Describe 'the agent has both sessions and is answered' -TimeoutSeconds 600 -IntervalSeconds 10 -Condition {
        if (@($script:CgSession | Where-Object { (Get-TraceCounts $_)[0] -ne 0 }).Count -gt 0) { return $false }
        $lines = Read-LabAgentLog -SinceUtc ([DateTime]::UtcNow.AddSeconds(-90)) -Label 'agent-log-ready'
        return (@($lines | Where-Object { $_.Message -eq 'signed heartbeat sent' }).Count -gt 0)
    }
    if ($null -eq $took) { throw 'the agent does not run with both sessions, or is not answered' }
}

# ---------------------------------------------------------------------------------------------
# The parts
# ---------------------------------------------------------------------------------------------

function Invoke-LadderPart {
    param($State)
    Show-Part $State $Known['ladder'].say
    $out = Join-Path $script:Lab.Evidence 'ladder'
    $before = Read-Sessions 'ladder-before'
    $from = [DateTime]::UtcNow
    $run = Invoke-LabNative -Name 'ladder' -FilePath $Node -Arguments "$Measure\lab-endpoint.mjs 61 --out $out" -TimeoutSeconds 2700
    if ($run.ExitCode -ne 0) { throw "the ladder ended $($run.ExitCode): $(@($run.Stderr) -join ' ')" }
    # Its own end, 90 s with no load, is longer than the agent's poll.
    $to = [DateTime]::UtcNow
    # The instrument waits for the count of each of its generators.
    $made = [ordered]@{ processes = 0; connections = 0; failed = 0; generatorsWithoutCount = 0 }
    $idle = @()
    foreach ($raw in [System.IO.File]::ReadAllLines("$out\steps.jsonl")) {
        $step = ConvertFrom-Json -InputObject $raw
        $made.processes += $step.made.processes
        $made.connections += $step.made.connections
        $made.failed += $step.made.procFailed + $step.made.tcpFailed
        if (($step.procRate -gt 0 -and $step.made.processes -eq 0) -or ($step.tcpRate -gt 0 -and $step.made.connections -eq 0)) { $idle += $step.name }
        # logman's readings around each step are the instrument's, in its folder.
        Add-LabText -Path $WindowsPath -Text ((ConvertTo-Json -InputObject ([ordered]@{ window = "ladder $($step.name)"; fromMs = $step.startMs; toMs = $step.endMs + 2000; made = $step.made }) -Compress) + "`r`n")
    }
    Add-LabResult -Name 'ladder: rungs that made none of what they asked for' -Observed ($idle -join ', ') -Expected ''
    Save-Window -Name 'ladder' -From $from -To $to -Before $before -After (Read-Sessions 'ladder-after') -Lines (Read-LabAgentLog -SinceUtc $from -Label 'agent-log-ladder') -Made $made
}

# Puts the computer to sleep, with a timer to wake it, and returns once it is awake. No test runs it.
function Suspend-Pc {
    param([DateTime]$Due)
    Register-LabSystemTask -Name $WakeTask -Wake -Arguments '-Command exit' -Trigger (New-ScheduledTaskTrigger -Once -At $Due.ToLocalTime())
    [void](Invoke-LabNative -Name 'waketimers' -FilePath 'powercfg.exe' -Arguments '/waketimers')
    Add-Type -AssemblyName System.Windows.Forms
    [void][CgLab.Native]::EnablePrivilege('SeShutdownPrivilege')
    if (-not [System.Windows.Forms.Application]::SetSuspendState('Suspend', $false, $false)) { throw 'Windows refused to sleep' }
}

function Invoke-SleepPart {
    param($State)
    $before = Read-Sessions 'sleep-before'
    $from = [DateTime]::UtcNow
    $load = Start-Load 'sleep' ($BeforeSeconds + 60 * $SleepMinutes + $AfterSeconds)
    Start-Sleep -Seconds $BeforeSeconds
    $acted = [DateTime]::UtcNow
    $due = $acted.AddMinutes($SleepMinutes)
    Show-Part $State ($Known['sleep'].say -f $due.ToLocalTime().ToString('HH:mm'), $due.AddMinutes(3).ToLocalTime().ToString('HH:mm'))
    Suspend-Pc $due
    $power = { param([string]$Provider, [int[]]$Id) @((Get-LabEvents -LogName 'System' -ProviderName $Provider -Id $Id -SinceUtc $acted).events) }
    $woken = Wait-LabCondition -Describe 'Windows wrote that it is awake' -TimeoutSeconds 120 -IntervalSeconds 2 -Condition { @(& $power 'Microsoft-Windows-Kernel-Power' 107).Count + @(& $power 'Microsoft-Windows-Power-Troubleshooter' 1).Count -gt 0 }
    $back = [DateTime]::UtcNow
    $slept = ($null -ne $woken -and @(& $power 'Microsoft-Windows-Kernel-Power' 42).Count -gt 0)
    Add-LabResult -Name 'sleep: the computer slept (Kernel-Power 42, then 107 or Power-Troubleshooter 1)' -Observed $slept -Expected $true -Note "$([int]($back - $acted).TotalSeconds) s from the order to the return"
    Add-LabResult -Name 'sleep: the timer woke it' -Observed ($back -le $due.AddSeconds(60)) -Note "due $(Format-LabUtc $due)"
    $made = Complete-Load $load
    if ($back -gt $due.AddSeconds(60)) {
        # The generators ended by the clock while it slept: the load of after the sleep is made now.
        $more = Complete-Load (Start-Load 'sleep-late' $AfterSeconds)
        foreach ($key in @($made.Keys)) { $made[$key] += $more[$key] }
    }
    Remove-Task $WakeTask
    $to = [DateTime]::UtcNow
    Start-Sleep -Seconds $PollSeconds
    $after = Read-Sessions 'sleep-after'
    Add-LabResult -Name 'sleep: one process of the agent throughout, so one count' -Observed ($after.processId -ne 0 -and $after.processId -eq $before.processId) -Expected $true
    Save-Window -Name 'sleep' -From $from -To $to -Before $before -After $after -Lines (Read-LabAgentLog -SinceUtc $from -Label 'agent-log-sleep') -Made $made
}

# Restarts the computer at once, whatever is open: nobody is there. No test runs it.
function Restart-Pc {
    $run = Invoke-LabNative -Name 'restart' -FilePath 'shutdown.exe' -Arguments '/r /f /t 0 /d p:4:1 /c "cg-lab E17"'
    if ($run.ExitCode -ne 0) { throw "shutdown.exe ended $($run.ExitCode)" }
}

function Get-BootTime { return (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() }

function Invoke-RestartPart {
    param($State)
    if ($State.phase -ne 'left') {
        Show-Part $State $Known['restart'].say
        $State.before = Read-Sessions 'restart-before'
        $State.fromUtc = Format-LabUtc ([DateTime]::UtcNow)
        # What a restart cuts says nothing of what it made: a load that ends is counted, and then the
        # same one is at work when the computer goes.
        $State.made = Complete-Load (Start-Load 'restart-before' $BeforeSeconds)
        $load = Start-Load 'restart-at-work' 900
        Start-Sleep -Seconds $AtWorkSeconds
        $State.last = Read-Sessions 'restart-last'
        Add-LabResult -Name 'restart, before it: every generator was at work when it restarted' -Observed (Test-LoadRuns $load) -Expected $true
        $State.actedUtc = Format-LabUtc ([DateTime]::UtcNow)
        $State.phase = 'left'
        Save-State $State
        Restart-Pc
    }
    $acted = ConvertFrom-LabUtc $State.actedUtc
    if ($null -eq (Wait-LabCondition -Describe 'Windows started again' -TimeoutSeconds 900 -IntervalSeconds 5 -Condition { (Get-BootTime) -gt $acted })) { throw 'Windows did not restart' }
    $boot = Get-BootTime
    Show-Part $State 'Windows has started and the load runs again. Hands off.'
    $from = ConvertFrom-LabUtc $State.fromUtc
    $lines = Read-LabAgentLog -SinceUtc $from -Label 'agent-log-restart-before'
    $lines = @($lines | Where-Object { $_.Time -lt $boot })
    Save-Window -Name 'restart, before it' -From $from -To $boot -Before $State.before -After $State.last -Lines $lines -Made $State.made

    Wait-Agent
    $made = Complete-Load (Start-Load 'restart-after' $AfterSeconds)
    $to = [DateTime]::UtcNow
    Start-Sleep -Seconds $PollSeconds
    Save-Window -Name 'restart, after it' -From $boot -To $to -Before $null -After (Read-Sessions 'restart-after') -Lines (Read-LabAgentLog -SinceUtc $boot -Label 'agent-log-restart-after') -Made $made
}

function Invoke-Parts {
    param($State)
    while ($State.index -lt @($State.parts).Count) {
        $name = @($State.parts)[$State.index]
        if ($State.phase -eq 'busy') { throw "the computer went off in the middle of $name" }
        if ($State.phase -ne 'left') {
            Wait-Agent
            $State.phase = 'busy'
            Save-State $State
        }
        switch ($name) {
            'ladder' { Invoke-LadderPart $State }
            'sleep' { Invoke-SleepPart $State }
            'restart' { Invoke-RestartPart $State }
        }
        $State.index = $State.index + 1
        $State.phase = 'next'
        Save-State $State
    }
    $State.phase = 'done'
}

# How E16's ladder, armed after this run, ended: 'done' or 'stopped', and '' while it has not. Either
# way it puts the computer back, and removes its startup task last.
function Get-E16End {
    param($State)
    $path = Join-Path (Get-LabParam 'evidenceRoot') 'e16\ladder\state.json'
    if (-not [System.IO.File]::Exists($path) -or [System.IO.File]::GetLastWriteTimeUtc($path) -lt (ConvertFrom-LabUtc $State.armedUtc)) { return '' }
    if (Get-ScheduledTask -TaskName 'CG-Lab-E16-Run' -ErrorAction SilentlyContinue) { return '' }
    try { $phase = Get-LabProp (ConvertFrom-Json -InputObject $script:CgUtf8.GetString((Read-LabSharedBytes -Path $path))) 'phase' } catch { return '' }
    if (@('done', 'stopped') -contains $phase) { return $phase }
    return ''
}

function Wait-E16 {
    param($State)
    if ($null -eq (Wait-LabCondition -Describe 'E16''s ladder has ended' -TimeoutSeconds 43200 -IntervalSeconds 15 -Condition { (Get-E16End $State) -ne '' })) { throw 'E16''s ladder did not end in 12 hours' }
    if ((Get-E16End $State) -ne 'done') { throw 'E16 stopped, so this one did not begin. To have it wait for what is left of E16, start it again with -AfterE16 before E16' }
}

# The run's last line, with how its readings went, those of before the restart among them: PE's
# evidence is read on H1 only once nothing can be repeated here. Failure: why it stopped. It never
# fails over a line it cannot read: the operator would be left with no last line.
function Show-End {
    param($State, [string]$Failure)
    $since = ConvertFrom-LabUtc $State.armedUtc
    $all = @(foreach ($file in [System.IO.Directory]::GetFiles((Split-Path -Parent $Live), 'results.jsonl', 'AllDirectories')) {
            if ([System.IO.File]::GetLastWriteTimeUtc($file) -lt $since) { continue }
            foreach ($raw in [System.IO.File]::ReadAllLines($file)) {
                try { $reading = ConvertFrom-Json -InputObject $raw } catch { $reading = [pscustomobject]@{ atUtc = $State.armedUtc; name = "a line of $file"; observed = 'not readable'; match = $false } }
                if ((ConvertFrom-LabUtc $reading.atUtc) -ge $since) { $reading }
            }
        })
    $off = @($all | Where-Object { $_.match -eq $false })
    foreach ($reading in $off) { Show-Line "NOT AS EXPECTED: $($reading.name): '$($reading.observed)'" }
    # A reading's name begins with its part's.
    $again = @(for ($i = 0; $i -lt @($State.parts).Count; $i++) {
            $name = @($State.parts)[$i]
            if ($i -ge $State.index -or @($off | Where-Object { $_.name -match "^$name\b" }).Count -gt 0) { $name }
        }) -join ','
    $text = "$(if ($Failure) { "STOPPED: $Failure" } else { 'DONE' }). $($all.Count) readings, $($off.Count) not as expected. Say it in the chat, and take $(Split-Path -Parent $Live) with you."
    if ($again) { $text += " Before E15 and before the agent is removed, -Parts $again runs again what is left or failed." }
    Show-Line $text
}

# Puts back what the run changed; what fails is named, and the rest goes on.
function Restore-Machine {
    param($State)
    $undo = [ordered]@{
        'the generators'   = { Stop-Load }
        'the wake timer'   = { Remove-Task $WakeTask }
        'the power plan'   = { if ($State.plan) { Restore-LabPlan -Plan $State.plan -Copy $State.planCopy; $State.plan = $null } }
        'the startup task' = { Remove-Task $RunTask }
    }
    foreach ($what in $undo.Keys) {
        $failure = ''
        try { & $undo[$what] } catch { $failure = $_.Exception.Message }
        Add-LabResult -Name "put back: $what" -Observed ($failure -eq '') -Expected $true -Note $failure
    }
    Save-State $State
}

$state = $null
try {
    if ((Test-LabDry) -and $Mode -ne 'Arm') { Write-LabLog "DRY-RUN: $Mode reads $StatePath and acts on it"; Exit-Lab -Code 0 }
    $state = Read-State
    $armed = ($state -and @('waiting', 'next', 'busy', 'left') -contains $state.phase)
    switch ($Mode) {
        'Arm' {
            if ($armed) { Exit-Lab -Code 1 -Message "a run is armed ($StatePath): -Mode Restore first" }
            Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
            [void](Invoke-LabNative -Name 'powercfg-a' -FilePath 'powercfg.exe' -Arguments '/a')
            Save-LabBuild -Commit (Get-LabParam 'commit') -Tree (Get-LabParam 'tree') -Files @($Brought | ForEach-Object { "$FilesDir\$_" })
            foreach ($name in $Parts) { Write-LabLog "part $name`: $($Known[$name].say)" }
            Invoke-LabAction -Describe "copy the scripts to $Live, register $RunTask (SYSTEM, at startup and every minute) and $WindowTask, and start both; the run then sets a power plan that allows wake timers and never sleeps by itself" -Action {
                [void][System.IO.Directory]::CreateDirectory($Live)
                $copies = [ordered]@{ 'e17-sessions.ps1' = $PSCommandPath; 'common.ps1' = (Join-Path $PSScriptRoot 'common.ps1'); 'e17-params.json' = $script:Lab.ParameterFile }
                foreach ($name in $copies.Keys) { Copy-Item -LiteralPath $copies[$name] -Destination (Join-Path $Live $name) -Force }
                # SYSTEM runs these: no other account may change them.
                foreach ($path in @($Live) + @($copies.Keys | ForEach-Object { Join-Path $Live $_ })) {
                    $why = Get-LabWriterRefusal -Path $path
                    if ($why) { Exit-Lab -Code 1 -Message "the run's copy can be changed by another account: $why" }
                }
                $script:state = [pscustomobject]@{
                    labHost  = [Environment]::MachineName
                    armedUtc = Format-LabUtc ([DateTime]::UtcNow)
                    afterE16 = [bool]$AfterE16
                    parts    = @($Parts)
                    index    = 0
                    phase    = 'waiting'
                    plan     = $null
                    planCopy = $null
                    before   = $null
                    last     = $null
                    made     = $null
                    fromUtc  = $null
                    actedUtc = $null
                }
                Save-State $script:state
                Write-LabFile -Path $NowPath -Text ''
                if ($AfterE16) { Show-Line 'This one waits for E16 to end, and then begins by itself. Now start e16-goodbyes.ps1, and follow its window.' }
                # As E16's: a start after a fast-startup shutdown fires no startup trigger.
                $every = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
                Register-LabSystemTask -Name $RunTask -Priority 4 -Trigger @((New-ScheduledTaskTrigger -AtStartup), $every) -Arguments "-File `"$(Join-Path $Live 'e17-sessions.ps1')`" -Mode Run -FilesDir `"$FilesDir`" -ParameterFile `"$(Join-Path $Live 'e17-params.json')`""
                Register-LabWindow -Name $WindowTask -Path $NowPath
                Start-ScheduledTask -TaskName $RunTask
            }
        }
        'Run' {
            if (-not $armed -or $state.labHost -ne [Environment]::MachineName) {
                Remove-Task $RunTask
                Exit-Lab -Code 0 -Message 'no run of this machine is armed: the startup task is removed'
            }
            if ($state.phase -eq 'waiting') {
                if ($state.afterE16) { Wait-E16 $state }
                $minutes = 0
                foreach ($name in @($state.parts)) { $minutes += $Known[$name].minutes }
                Show-Line "It begins: leave the computer alone until about $((Get-Date).AddMinutes($minutes).ToString('HH:mm')). It sleeps and restarts by itself."
                $state.plan = Get-LabPlan
                $state.planCopy = [guid]::NewGuid().ToString()
                $state.phase = 'next'
                Save-State $state
                Set-LabAwakePlan -Plan $state.plan -Copy $state.planCopy
            }
            Add-LabResult -Name "the load's priority" -Observed (Get-RunPriority) -Expected 'Normal'
            Invoke-Parts -State $state
            Restore-Machine -State $state
            foreach ($raw in [System.IO.File]::ReadAllLines($WindowsPath)) {
                $window = ConvertFrom-Json -InputObject $raw
                Write-LabLog "on S, $($window.window): lab-server-response.sh capture --experiment E17 --params <file> --agent-id <id> --from $($window.fromMs) --to $($window.toMs)"
            }
            Show-End -State $state
            [void](Start-LabSign -Folder $Live -Name 'cg-e17-done.exe')
        }
        'Restore' {
            if (-not $state) { Exit-Lab -Code 0 -Message "no run ($StatePath)" }
            if (Get-ScheduledTask -TaskName $RunTask -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $RunTask }
            if ($armed) { $state.phase = 'stopped' }
            Restore-Machine -State $state
            Remove-Task $WindowTask
        }
    }
    Exit-Lab -Code 0
} catch {
    $failure = $_.Exception.Message
    Write-LabLog "failed: $failure $($_.InvocationInfo.PositionMessage)"
    if ($state -and -not (Test-LabDry) -and $Mode -ne 'Restore' -and @('waiting', 'next', 'busy', 'left') -contains $state.phase) {
        $state.phase = 'stopped'
        Restore-Machine -State $state
        Show-End -State $state -Failure $failure
        [void](Start-LabSign -Folder $Live -Name 'cg-e17-done.exe')
    }
    Exit-Lab -Code 1
}
