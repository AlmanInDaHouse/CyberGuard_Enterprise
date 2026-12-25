# E6: the service's limits (docs/product/validation-plan.md:615-620; install_ac_007 and
# install_ac_010, SPEC-024 :339, :342; #145's stop deadline, persistent log failure under the SCM
# and rotated production archive, docs/debts.md #145). On V-10, V-11 and V-2019, each case from a
# checkpoint of an enrolled, reporting endpoint, and the stall and rotation cases on PE, enrolled
# and reporting, in the lab of 2026-12-20 (validation-plan.md:122, P6 :166-167), in an elevated
# Windows PowerShell.
#
#   -Case stall      a stalled final request: with ingest's container paused on S (docker pause;
#                    -ServerPaused says it is), the service is stopped (sc.exe stop) and timed
#                    from CIM: the stop's 60-second deadline expiring and its diagnostics, the
#                    service's code (12 when it expires, install.md :849) and entry 1003, which
#                    names the work pending and counts the events not delivered (:859); the
#                    agent's stop lines. The deadline expires only when the final request may
#                    outlast it: [heartbeat] request_timeout_seconds at 58 or more (the agent
#                    keeps 2 of the 60 seconds, service/mod.rs; the capture's teardown takes
#                    its part of them first, so a value just under 58 may expire too). With the
#                    default, 10, that request ends first, and the stop is a normal one, 0 and
#                    entry 1001, about 10 s long. The run reads the key in agent.toml and
#                    expects what follows from it. For the expiry, set the key to 90 before the
#                    run, as configuration.md :618-659 changes one, and take it out after it.
#                    -Phase restart, once ingest runs again (docker unpause): the service
#                    starts and reports, as a normal stop permits (:339).
#   -Case log-fill   a persistent log failure under the SCM: the log's volume filled with files of
#                    its own (fsutil file createnew, under C:\cg-lab-fill) on a disposable
#                    checkpoint (-Disposable): the service stops with 13 (:796) and a bounded
#                    entry 1002 (SPEC-024 :268-270), and is not restarted; the fillers are then
#                    removed and the service starts again.
#   -Case rotation   a rotated production archive: the agent's [log] level raised (-Level, debug
#                    by default) as configuration.md :618-659 changes a key, the agent run until
#                    agent.5.jsonl exists and one more rotation followed, then the readings: one
#                    active file and five archives, each at most 10 MiB, every line valid JSON
#                    under 64 KiB, and each file's owner and DACL, read as SYSTEM, as they were
#                    (install_ac_010; install.md :859). The former agent.toml is written back
#                    after it, on every exit once the change was made, a failure's included.
#                    Before the change its text is kept in the run's folder as
#                    agent.toml.former, the way back by hand when that write fails (on PE, which
#                    has no checkpoint): an agent.toml that still holds a token line (install.md
#                    :802, a removal after the enrollment that failed) is refused before any
#                    change, so that no token reaches the evidence, which leaves the machine.
#                    An idle endpoint does not get there in the default 240 minutes: at debug
#                    PE wrote about 72 KiB an hour in the lab of 2026-12-20: some 142 hours
#                    for one file, and the case fills six. Give the endpoint work to log.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e6-limits.ps1 -ParameterFile <file>
#     -Case stall|log-fill|rotation [-Phase run|restart] [-ServerPaused] [-Disposable]
#     [-Level debug|trace] [-TimeoutMinutes 240] [-FailWaitSeconds 600] [-DryRun]
#
# The parameter file gives commit, tree and timeServer, and inputsDir for rotation. -Disposable
# is the operator's word that log-fill starts from a checkpoint taken for it, beside the role.
# stall leaves the service stopped until its restart phase starts it, and rotation writes the
# former agent.toml back and starts the service, so neither leaves the endpoint broken: PE takes
# them (P6, :166-167).
#
# Roles, per case ($CaseRoles below, decided before the first action, under the same guard): stall
# and rotation on V-10, V-11, V-2019 and PE; log-fill on V-10, V-11 and V-2019 alone, from a
# checkpoint, and never on PE or DC (P1.6, validation-plan.md:858-859: it fills the system volume;
# $CaseBreaks names it, and common.ps1's guard refuses with it). In the lab of 2026-12-20 log-fill
# waits for a disposable machine (debt #204).
# Exit codes: 0 done (each reading is a result), 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('stall', 'log-fill', 'rotation')]
    [string]$Case,
    [ValidateSet('run', 'restart')]
    [string]$Phase = 'run',
    [switch]$ServerPaused,
    [switch]$Disposable,
    [ValidateSet('debug', 'trace')]
    [string]$Level = 'debug',
    [int]$TimeoutMinutes = 240,
    [int]$FailWaitSeconds = 600,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# The roles of each case, and what the case that breaks the endpoint on purpose leaves broken:
# with it, the guard refuses PE and DC and names it (common.ps1's -Breaks). Literals alone, which
# endpoint.test.mjs reads with PowerShell's parser. Without -Case, the roles of any case, so that
# the usage's own line refuses the run.
$CaseRoles = @{
    stall      = @('V-10', 'V-11', 'V-2019', 'PE')
    rotation   = @('V-10', 'V-11', 'V-2019', 'PE')
    'log-fill' = @('V-10', 'V-11', 'V-2019')
}
$CaseBreaks = @{
    'log-fill' = 'the system volume filled'
}
$roles = @('V-10', 'V-11', 'V-2019', 'PE')
if ($Case) { $roles = $CaseRoles[$Case] }

$require = @('commit', 'tree')
if ($Case -eq 'rotation') { $require += 'inputsDir' }
Enter-Lab -Experiment 'e6' -Step "$Case-$Phase" -Roles $roles -Breaks $CaseBreaks[$Case] -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    if (-not $Case) { '-Case is required' }
    elseif ($Phase -eq 'restart' -and $Case -ne 'stall') { '-Phase restart is the stall case''s' }
    elseif ($Case -eq 'stall' -and $Phase -eq 'run' -and -not $ServerPaused) { 'pause ingest''s container on S first (docker pause), then pass -ServerPaused' }
    elseif ($Case -eq 'log-fill' -and -not $Disposable) { 'filling the system volume is for a checkpoint taken for it: pass -Disposable on one' }
}

$Dir = Get-LabParam 'inputsDir'
$TimeServer = Get-LabParam 'timeServer'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'

$tenMiB = 10485760
# Run as SYSTEM: the log files' names, lengths, owners and DACLs.
$logReader = @'
param([string]$Out)
$result = [ordered]@{ readAtUtc = [DateTime]::UtcNow.ToString('o'); files = @(); error = $null }
try {
    $logs = Join-Path $env:ProgramData 'CyberGuard\agent\logs'
    foreach ($file in @(Get-ChildItem -Force -LiteralPath $logs)) {
        # From a handle, closed at once: the folder's entry of a file still open for writing
        # keeps an older length.
        $stream = [IO.FileStream]::new($file.FullName, 'Open', 'Read', 'ReadWrite, Delete')
        try { $length = $stream.Length } finally { $stream.Close() }
        $result.files += , [ordered]@{ name = $file.Name; length = $length; lastWriteUtc = $file.LastWriteTimeUtc.ToString('o'); sddl = $file.GetAccessControl('Owner, Access').GetSecurityDescriptorSddlForm('Owner, Access') }
    }
} catch { $result.error = $_.Exception.GetType().FullName + ': ' + $_.Exception.Message }
[IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $result -Depth 4), (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($Out + '.done', 'done')
'@

function Assert-Running {
    if (Test-LabDry) { return }
    $service = Get-LabService
    Add-LabResult -Name 'service before the case' -Observed $service.State -Expected 'Running'
    if ($service.State -ne 'Running') { Exit-Lab -Code 1 -Message 'start from an enrolled, reporting endpoint: revert its checkpoint (on PE, start the service)' }
}

# What the stopped service shows, by the agent's request timeout. From 58 s on, the deadline
# expires before the final request does; well under it, the request ends first. In between it
# depends on the capture's teardown, which takes its part of the 58 s before the request (its
# ETW thread alone is waited for up to 5 s, etw/session.rs): either outcome is the agent's.
function Get-StallExpectation {
    param([int]$RequestTimeout)
    $expired = [ordered]@{ state = @('Stopped,1066,12'); entry = @(1003); expired = @($true) }
    $ended = [ordered]@{ state = @('Stopped,0,0'); entry = @(1001); expired = @($false) }
    if ($RequestTimeout -ge 58) { return $expired }
    if ($RequestTimeout -lt 48) { return $ended }
    return [ordered]@{ state = $expired.state + $ended.state; entry = $expired.entry + $ended.entry; expired = $expired.expired + $ended.expired }
}

function Invoke-Stall {
    if ($Phase -eq 'restart') {
        $since = [DateTime]::UtcNow
        $took = Start-LabService
        $beat = Wait-LabCondition -Describe 'an acknowledged heartbeat after the start' -TimeoutSeconds 180 -IntervalSeconds 5 -Condition {
            @(Select-LabAgentLine -Lines (Read-LabAgentLog -SinceUtc $since -Label 'agent-log-poll') -Message 'signed heartbeat sent' | Where-Object { "$(Get-LabField $_ 'response_status')" -eq '200' }).Count -gt 0
        }
        if (-not (Test-LabDry)) { Add-LabResult -Name 'stall: the service starts again and reports' -Observed ('{0},{1}' -f (Get-LabService).State, ($null -ne $beat)) -Expected 'Running,True' -Note "running after $took s" }
        [void](Save-LabState -Label 'after-restart' -SinceUtc $since)
        return
    }
    Assert-Running
    Add-LabNote -Text 'the operator paused ingest''s container on S before the stop'
    $timeout = 10
    if (-not (Test-LabDry)) {
        $timeout = Get-LabRequestTimeout -Text ([System.IO.File]::ReadAllText((Join-Path $script:CgAgentDir 'agent.toml')))
        Add-LabResult -Name 'stall: [heartbeat] request_timeout_seconds in agent.toml' -Observed $timeout -Note 'at 58 or more the deadline expires; under 48 the final request ends first; between them either may'
    }
    $expected = Get-StallExpectation -RequestTimeout $timeout
    $since = [DateTime]::UtcNow
    [void](Invoke-LabNative -Name 'sc-stop' -FilePath 'sc.exe' -Arguments "stop $($script:CgService)")
    $took = Wait-LabCondition -Describe 'the service is stopped' -TimeoutSeconds 150 -Condition { (Get-LabService).State -eq 'Stopped' }
    if (Test-LabDry) { [void](Save-LabState -Label 'after-stall'); return }
    $service = Get-LabService
    Add-LabResult -Name 'stall: seconds from the stop request to STOPPED' -Observed $took -Note 'the agent''s deadline is 60 s'
    Add-LabResult -Name 'stall: state, Win32 exit code, service-specific code' -Observed ('{0},{1},{2}' -f $service.State, $service.ExitCode, $service.ServiceSpecificExitCode) -Expected $expected.state -Note "request timeout $timeout s"
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1001, 1002, 1003 -SinceUtc $since
    Save-LabJson -Name 'events-stall' -Object $events
    $entry = Get-LabLast @($events.events)
    Add-LabResult -Name 'stall: the stop''s entry' -Observed (Get-LabProp $entry 'id') -Expected $expected.entry -Note "$(Get-LabProp $entry 'message')"
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-stall'
    Save-LabText -Name 'stall-lines.txt' -Lines @($lines | ForEach-Object { '{0} {1} {2}' -f (Format-LabUtc $_.Time), $_.Level, $_.Message })
    Add-LabResult -Name 'stall: the agent logged the expired deadline' -Observed (@(Select-LabAgentLine -Lines $lines -Message 'the stop deadline expired').Count -gt 0) -Expected $expected.expired
    $etw = Test-LabEtwSession
    foreach ($session in $script:CgSession) {
        Add-LabResult -Name "stall: agent ETW session $session after the stop (logman exit, 0 present)" -Observed $etw[$session]['logmanExit']
    }
    [void](Save-LabState -Label 'after-stall' -SinceUtc $since)
    Write-LabLog 'now unpause ingest on S (docker unpause), then run this case with -Phase restart'
}

function Invoke-LogFill {
    Assert-Running
    $volume = Split-Path -Qualifier $env:ProgramData
    $folder = Join-Path $volume 'cg-lab-fill'
    $since = [DateTime]::UtcNow
    [void](Save-LabState -Label 'before' -SinceUtc $since.AddMinutes(-5))
    $fillers = @()
    try {
        $fillers = New-LabFiller -Folder $folder -LeaveBytes 0
        $stopped = Wait-LabCondition -Describe 'the service stops on its log''s failure' -TimeoutSeconds $FailWaitSeconds -IntervalSeconds 2 -Condition { (Get-LabService).State -eq 'Stopped' }
        if (-not (Test-LabDry)) {
            $service = Get-LabService
            Add-LabResult -Name 'log-fill: state, Win32 exit code, service-specific code' -Observed ('{0},{1},{2}' -f $service.State, $service.ExitCode, $service.ServiceSpecificExitCode) -Expected 'Stopped,1066,13' -Note "after $stopped s full"
            # Watched a while longer while the volume is still full: no restart of a code.
            $pids = New-Object System.Collections.Generic.List[int]
            $end = [DateTime]::UtcNow.AddSeconds(120)
            while ([DateTime]::UtcNow -lt $end) { $now = Get-LabService; if ($now.ProcessId -gt 0 -and -not $pids.Contains($now.ProcessId)) { $pids.Add($now.ProcessId) }; Start-Sleep -Seconds 2 }
            Add-LabResult -Name 'log-fill: processes started while full, over 120 s' -Observed $pids.Count -Expected 0
        }
    } finally {
        Remove-LabFiller -Files $fillers -Folder $folder
    }
    if (Test-LabDry) { return }
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1002 -SinceUtc $since
    Save-LabJson -Name 'events-log-fill' -Object $events
    $message = "$(Get-LabProp (Get-LabLast @($events.events)) 'message')"
    Add-LabResult -Name 'log-fill: entry 1002 names the service log' -Observed ($message -match 'the service log cannot be written') -Expected $true -Note "length $($message.Length): $message"
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-log-fill'
    Add-LabResult -Name 'log-fill: agent log lines written while it filled' -Observed @($lines).Count
    $took = Start-LabService
    Add-LabResult -Name 'log-fill: the service starts again once there is room' -Observed (Get-LabService).State -Expected 'Running' -Note "after $took s"
    [void](Save-LabState -Label 'after' -SinceUtc $since)
}

# Every line of a log file: valid JSON, under 64 KiB with its newline.
function Test-LogFile {
    param([string]$Path)
    $bytes = Read-LabSharedBytes -Path $Path
    $invalid = 0
    $long = 0
    $count = 0
    foreach ($raw in ($script:CgUtf8.GetString($bytes) -split "`n")) {
        $line = $raw.TrimEnd("`r")
        if (-not $line) { continue }
        $count++
        if ($script:CgUtf8.GetByteCount($line) + 1 -ge 65536) { $long++ }
        try { [void](ConvertFrom-Json -InputObject $line) } catch { $invalid++ }
    }
    return [ordered]@{ lines = $count; invalid = $invalid; oversized = $long }
}

function Invoke-Rotation {
    Assert-Running
    $since = [DateTime]::UtcNow
    $formerCopy = $null
    if ($script:Lab -and $script:Lab.Evidence) { $formerCopy = Join-Path $script:Lab.Evidence 'agent.toml.former' }
    if (-not (Test-LabDry)) {
        $current = [System.IO.File]::ReadAllText((Join-Path $script:CgAgentDir 'agent.toml'))
        if ($current -match '(?m)^\[log\]') {
            Exit-Lab -Code 1 -Message 'agent.toml has a [log] table already: set the level by hand, as configuration.md :618-659 says'
        }
        # The run's folder keeps the former text, and the evidence leaves the machine: an
        # agent.toml that still holds a token line, whose removal after the enrollment failed
        # (install.md :802), is refused before any change.
        if ($current -match '(?m)(^|[{,])\s*(["'']?enrollment["'']?\s*\.\s*)?["'']?token["'']?\s*=') {
            Exit-Lab -Code 1 -Message 'agent.toml still holds a token line (install.md :802): rotation starts from an enrolled endpoint whose agent.toml holds none, since the run keeps its text in the evidence'
        }
        if (-not $formerCopy) { Exit-Lab -Code 1 -Message 'the run has no evidence folder to keep the former agent.toml in' }
        Write-LabFile -Path $formerCopy -Text $current
        $current = $null
    } else {
        Write-LabLog "DRY-RUN: refuse an agent.toml with a [log] table or a token line; keep its text in the run's folder as agent.toml.former"
    }
    $before = Invoke-LabAsSystem -Name 'logs-before' -ScriptText $logReader
    # Named apart from Set-LabAgentConfig's own variables, which its -Edit block would see first.
    $script:RotationFormer = $null
    try {
        $script:RotationFormer = Set-LabAgentConfig -Dir $Dir -Describe "[log] level = $Level" -Edit {
            param($text)
            $text.TrimEnd() + "`n`n[log]`nlevel = `"$Level`"`n"
        }
        # The text Set-LabAgentConfig wrote over is the one to write back; the copy kept follows it.
        if ($null -ne $script:RotationFormer -and $null -ne $formerCopy) { Write-LabFile -Path $formerCopy -Text $script:RotationFormer }
        Invoke-RotationReadings -Before $before
    } finally {
        # Every exit once agent.toml changed, a failure's or a timeout's included: the former text
        # written back as configuration.md :618-659 writes a change, and the service started.
        if ($null -ne $script:RotationFormer) {
            # The way back by hand, logged first: Set-LabAgentConfig ends the run itself (Exit-Lab)
            # when agent.toml changed since its copy, which no catch below sees.
            $way = "on PE, which has no checkpoint, write the text of $formerCopy back into agent.toml as configuration.md :618-659 changes a key (the copy's text written into the existing file while the service is stopped), then start the service (sc.exe start $($script:CgService)) and check that it reports; on a virtual machine, revert the checkpoint"
            Write-LabLog "writing the former agent.toml back; should it not be written, $way"
            try {
                $former = $script:RotationFormer
                [void](Set-LabAgentConfig -Dir $Dir -Describe 'the former agent.toml, level info' -Edit { param($text) $former })
                [void](Start-LabService)
                $script:RotationFormer = $null
            } catch {
                Add-LabNote -Text "the former agent.toml was not written back, or the service did not start: $($_.Exception.Message); $way"
            }
        } elseif (Test-LabDry) {
            Write-LabLog 'DRY-RUN: on every exit, write the former agent.toml back as configuration.md :618-659 writes a change, and start the service'
        }
    }
    [void](Save-LabState -Label 'after' -SinceUtc $since)
}

# The readings, once the level is raised: the agent run until agent.5.jsonl exists and one more
# rotation followed.
function Invoke-RotationReadings {
    param($Before)
    [void](Start-LabService)
    $logs = $script:CgLogDir
    $fifth = Join-Path $logs 'agent.5.jsonl'
    $first = Join-Path $logs 'agent.1.jsonl'
    $appeared = Wait-LabCondition -Describe 'agent.5.jsonl exists' -TimeoutSeconds ($TimeoutMinutes * 60) -IntervalSeconds 60 -Condition { [System.IO.File]::Exists($fifth) }
    $rotatedAgain = $null
    if ($null -ne $appeared) {
        $mark = (Get-Item -Force -LiteralPath $first).LastWriteTimeUtc
        $rotatedAgain = Wait-LabCondition -Describe 'one more rotation (agent.1.jsonl replaced)' -TimeoutSeconds ($TimeoutMinutes * 60) -IntervalSeconds 30 -Condition { (Get-Item -Force -LiteralPath $first).LastWriteTimeUtc -gt $mark.AddSeconds(5) -and (Get-Item -Force -LiteralPath $first).Length -ge 10000000 }
    }
    if (-not (Test-LabDry)) {
        Add-LabResult -Name 'rotation: agent.5.jsonl appeared, then one more rotation' -Observed ('{0},{1}' -f ($null -ne $appeared), ($null -ne $rotatedAgain)) -Expected 'True,True' -Note "level $Level"
        $after = Invoke-LabAsSystem -Name 'logs-after' -ScriptText $logReader
        $files = @(Get-LabProp $after 'files')
        $names = (@($files | ForEach-Object { Get-LabProp $_ 'name' } | Sort-Object) -join ',')
        Add-LabResult -Name 'rotation: the log files' -Observed $names -Expected 'agent.1.jsonl,agent.2.jsonl,agent.3.jsonl,agent.4.jsonl,agent.5.jsonl,agent.jsonl'
        Add-LabResult -Name 'rotation: every file at most 10 MiB' -Observed (@($files | Where-Object { [int64](Get-LabProp $_ 'length') -gt $tenMiB }).Count -eq 0) -Expected $true -Note ((@($files | ForEach-Object { '{0}={1}' -f (Get-LabProp $_ 'name'), (Get-LabProp $_ 'length') })) -join ' ')
        $referenceSddl = Get-LabProp (Get-LabFirst (@(Get-LabProp $Before 'files') | Where-Object { (Get-LabProp $_ 'name') -eq 'agent.jsonl' })) 'sddl'
        $differing = @($files | Where-Object { (Get-LabProp $_ 'sddl') -ne $referenceSddl } | ForEach-Object { Get-LabProp $_ 'name' })
        Add-LabResult -Name 'rotation: each file''s owner and DACL as agent.jsonl''s before' -Observed ($differing -join ',') -Expected '' -Note "$referenceSddl"
        $checks = [ordered]@{}
        foreach ($name in 'agent.jsonl', 'agent.1.jsonl', 'agent.2.jsonl', 'agent.3.jsonl', 'agent.4.jsonl', 'agent.5.jsonl') {
            $path = Join-Path $logs $name
            if ([System.IO.File]::Exists($path)) { $checks[$name] = Test-LogFile -Path $path }
        }
        Save-LabJson -Name 'rotation-lines' -Object $checks
        $bad = @($checks.Keys | Where-Object { $checks[$_]['invalid'] -gt 0 -or $checks[$_]['oversized'] -gt 0 })
        Add-LabResult -Name 'rotation: files with an invalid or oversized line' -Observed ($bad -join ',') -Expected ''
    }
}

try {
    Save-LabMachine -TimeServer $TimeServer
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @()
    switch ($Case) {
        'stall' { Invoke-Stall }
        'log-fill' { Invoke-LogFill }
        'rotation' { Invoke-Rotation }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
