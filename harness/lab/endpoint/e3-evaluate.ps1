# E3's evaluator (docs/product/validation-plan.md, E3; install_ac_003, SPEC-024 :335): what
# install_ac_003 asks, read from e3-system-run.ps1's evidence folder (or e4-wizard.ps1 -Step
# collect's, for E4's wizard timed as E3 times it) and ingest's log from S. It is the analysis
# Claude Code runs where the logs come back, the development host's C:\tmp\ (*The evidence*), as
# P5.4's comparison runs there: it reads the files it is given, runs no command, connects to
# nothing and changes nothing; it prints its verdict, and writes it to -Out alone when -Out is
# given. It has no lab guard, and P1.6's refusal on the development host does not apply to it (see
# README.md, *What runs outside the lab*).
#
# What it measures, from which clock:
#   commit       the configuration's commit is the agent's last rename in its adoption, during
#                the service's start (SPEC-024 :1647-1652), which writes no time of its own. It
#                lies after Burn's `Applying execute package: Configure` line (configure starts
#                the service; Burn's log, the endpoint's local time, to the second, converted
#                with the endpoint's UTC offset recorded in machine.json) and before the agent's
#                first `agent starting` line (the file log opens after the adoption,
#                agent/cg-agent/src/service/windows.rs:350-428; the agent's log, UTC, endpoint's
#                clock).
#   heartbeat    the first `heartbeat accepted` line for the agent in ingest's log (pino's `time`,
#                S's clock; docker's own timestamp is kept beside it); and the agent's first
#                `signed heartbeat sent` with response_status 200 (the endpoint's clock).
#   capture      the agent's `ETW session opened` and `Security log subscription opened` lines,
#                before that first acknowledged heartbeat (the endpoint's clock).
#   clocks       both clocks are the time server's, the parameter file's timeServer (DC in the
#                plan's lab; in the lab of 2026-12-20, which has no DC, time.windows.com, the
#                source PE and H1 share: validation-plan.md, that lab's *The network*): the
#                endpoint's offset to it is e3-system-run.ps1's SNTP reading (time server -
#                endpoint, ms); S's (time server - S, ms) is -ServerOffsetMs, from S's own reading
#                of its NTP client or, for S in cg-lab, H1's SNTP offset to the time server plus
#                H1's clock minus cg-lab's, read through wsl.exe between two readings of H1's
#                clock (the session's run script on H1 prints it before and after each E3
#                run). Each time is moved to the time server's clock before a
#                difference across the two machines is taken; an offset not known counts as
#                -ClockToleranceMs of uncertainty, one read counts as half its round trip.
#   M1 = heartbeat(S) - Configure's start(endpoint): at least the true delay since the commit.
#   M2 = heartbeat(S) - agent starting(endpoint): at most the true delay.
#   M3 = the agent's acknowledged heartbeat - agent starting, on the endpoint's clock alone.
# PASS when M1 plus the clocks' uncertainty is at most 60 s; FAIL when M2 minus it exceeds 60 s;
# INCONCLUSIVE otherwise. Beside it: the setup's exit code (0), one enrollment (the agent's lines,
# ingest's `enroll succeeded` lines for that agent, and the number of agents S lists for the host,
# read from -ServerEvaluation, the evaluation.txt of ../server/lab-evaluate.sh --hostname, its
# `agents_for_host=` summary), the identity under SYSTEM (identity\ owned by SYSTEM and open to it
# alone, read as SYSTEM), and no one signed in before or after the run (E3's alone).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e3-evaluate.ps1 -Evidence <run dir>
#     -IngestLog <docker compose logs --no-color --timestamps ingest, saved on S>
#     [-ServerEvaluation <lab-evaluate.sh's evaluation.txt>]
#     [-ServerOffsetMs <the time server minus S>] [-EndpointOffsetMs <the time server minus the
#     endpoint>] [-ClockToleranceMs 1000] [-AgentId <id>] [-Out <file>]
#
# Exit codes: 0 evaluated (the verdict is in its output), 1 an input missing or unreadable, 2 usage.
[CmdletBinding()]
param(
    [string]$Evidence,
    [string]$IngestLog,
    [string]$ServerEvaluation,
    [Nullable[double]]$ServerOffsetMs,
    [Nullable[double]]$EndpointOffsetMs,
    [double]$ClockToleranceMs = 1000,
    [string]$AgentId,
    [string]$Out
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

if (-not $Evidence -or -not $IngestLog) { [Console]::Error.WriteLine('-Evidence and -IngestLog are required'); exit 2 }
if (-not [System.IO.Directory]::Exists($Evidence)) { [Console]::Error.WriteLine("no folder $Evidence"); exit 1 }
if (-not [System.IO.File]::Exists($IngestLog)) { [Console]::Error.WriteLine("no file $IngestLog"); exit 1 }
if ($ServerEvaluation -and -not [System.IO.File]::Exists($ServerEvaluation)) { [Console]::Error.WriteLine("no file $ServerEvaluation"); exit 1 }

function Read-Json {
    param([string]$Name)
    $path = Join-Path $Evidence $Name
    if (-not [System.IO.File]::Exists($path)) { return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($path)))
}

# The first file of the folder (or of a subfolder) whose name matches, read as JSON; $null if none.
function Read-JsonLike {
    param([string]$Folder, [string]$Filter)
    $path = Join-Path $Evidence $Folder
    if (-not [System.IO.Directory]::Exists($path)) { return $null }
    $file = Get-ChildItem -LiteralPath $path -Filter $Filter -File | Sort-Object Name | Select-Object -First 1
    if (-not $file) { return $null }
    return (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($file.FullName)))
}

# Docker's RFC 3339 time with nanoseconds, cut to the 7 digits .NET reads.
function ConvertFrom-DockerTime {
    param([string]$Text)
    $match = [regex]::Match($Text, '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.(\d+))?Z$')
    if (-not $match.Success) { return $null }
    $fraction = ''
    if ($match.Groups[3].Success) { $fraction = '.' + $match.Groups[3].Value.Substring(0, [math]::Min(7, $match.Groups[3].Value.Length)) }
    return (ConvertFrom-LabUtc ($match.Groups[1].Value + $fraction + 'Z'))
}

function Get-Seconds {
    param($Later, $Earlier)
    if ($null -eq $Later -or $null -eq $Earlier) { return $null }
    return [math]::Round(($Later - $Earlier).TotalSeconds, 3)
}

$verdict = [ordered]@{ evidence = $Evidence; ingestLog = $IngestLog; evaluatedUtc = Format-LabUtc ([DateTime]::UtcNow); times = [ordered]@{}; measures = [ordered]@{}; checks = [ordered]@{}; verdict = $null; notes = @() }

# The endpoint's records.
$machine = Read-Json 'machine.json'
$setup = Read-JsonLike -Folder '.' -Filter 'setup-*.json'
if (-not $machine -or -not $setup) { [Console]::Error.WriteLine('machine.json or a setup-*.json is missing: not an e3-system-run or e4 collect folder'); exit 1 }
$utcOffset = [double](Get-LabProp $machine 'utcOffsetMinutes')
$verdict.checks.setupExitCode = Get-LabProp $setup 'exitCode'

$configure = $null
foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $Evidence 'burn') -Filter '*.log' -ErrorAction SilentlyContinue)) {
    foreach ($line in [System.IO.File]::ReadAllLines($file.FullName)) {
        if ($line.Contains('Applying execute package: Configure')) {
            $time = ConvertFrom-LabBurnTime -Line $line -UtcOffsetMinutes $utcOffset
            if ($time -and ($null -eq $configure -or $time -lt $configure)) { $configure = $time }
        }
    }
}
if ($null -eq $configure) { $verdict.notes += 'no Configure line in burn\*.log: M1 cannot be read' }

$agentLines = @()
$agentLog = Join-Path $Evidence 'agent-log.jsonl'
if ([System.IO.File]::Exists($agentLog)) {
    foreach ($raw in [System.IO.File]::ReadAllLines($agentLog)) {
        $parsed = ConvertFrom-LabAgentLine -Line $raw -File 'agent-log.jsonl'
        if ($parsed -and $parsed.Time) { $agentLines += $parsed }
    }
}
$agentLines = @($agentLines | Sort-Object Time)
$starting = Get-LabFirst (Select-LabAgentLine -Lines $agentLines -Message 'agent starting')
$etw = Get-LabFirst (Select-LabAgentLine -Lines $agentLines -Message 'ETW session opened')
$logon = Get-LabFirst (Select-LabAgentLine -Lines $agentLines -Message 'Security log subscription opened')
$enrolled = @(Select-LabAgentLine -Lines $agentLines -Message 'enrollment response received')
$ready = Get-LabFirst (Select-LabAgentLine -Lines $agentLines -Message 'agent identity ready')
$beat = Get-LabFirst (@(Select-LabAgentLine -Lines $agentLines -Message 'signed heartbeat sent') | Where-Object { "$(Get-LabField $_ 'response_status')" -eq '200' })
if (-not $AgentId) { $AgentId = Get-LabField (Get-LabFirst $enrolled) 'agent_id' }
if (-not $AgentId) { $AgentId = Get-LabField $ready 'agent.id' }
$verdict.agentId = $AgentId

# Ingest's lines for the agent.
$accepted = @()
$enrollS = @()
foreach ($raw in [System.IO.File]::ReadAllLines($IngestLog)) {
    $brace = $raw.IndexOf('{')
    if ($brace -lt 0) { continue }
    $object = $null
    try { $object = ConvertFrom-Json -InputObject $raw.Substring($brace) } catch { continue }
    $message = Get-LabProp $object 'msg'
    if ($message -ne 'heartbeat accepted' -and $message -ne 'enroll succeeded') { continue }
    if ((Get-LabProp $object 'agent_id') -ne $AgentId) { continue }
    $pino = Get-LabProp $object 'time'
    $time = $null
    if ($null -ne $pino) { $time = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$pino).UtcDateTime }
    $docker = $null
    $stamp = [regex]::Match($raw.Substring(0, $brace), '(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z)')
    if ($stamp.Success) { $docker = ConvertFrom-DockerTime $stamp.Groups[1].Value }
    $entry = [pscustomobject]@{ Time = $time; Docker = $docker; Sequence = Get-LabProp $object 'sequence_number' }
    if ($message -eq 'heartbeat accepted') { $accepted += $entry } else { $enrollS += $entry }
}
$firstAccepted = Get-LabFirst (@($accepted | Sort-Object Time))

$verdict.times = [ordered]@{
    configureStartEndpoint       = Format-LabUtc $configure
    agentStartingEndpoint        = Format-LabUtc (Get-LabProp $starting 'Time')
    etwOpenedEndpoint            = Format-LabUtc (Get-LabProp $etw 'Time')
    logonSubscriptionEndpoint    = Format-LabUtc (Get-LabProp $logon 'Time')
    enrollmentResponseEndpoint   = Format-LabUtc (Get-LabProp (Get-LabFirst $enrolled) 'Time')
    identityReadyEndpoint        = Format-LabUtc (Get-LabProp $ready 'Time')
    firstAcknowledgedEndpoint    = Format-LabUtc (Get-LabProp $beat 'Time')
    firstAcceptedServerPino      = Format-LabUtc (Get-LabProp $firstAccepted 'Time')
    firstAcceptedServerDocker    = Format-LabUtc (Get-LabProp $firstAccepted 'Docker')
    firstAcceptedSequence        = Get-LabProp $firstAccepted 'Sequence'
}

# The clocks, moved to the time server's (DC's in the plan's lab; Move-ToDc keeps that name).
$endpointUncertainty = $ClockToleranceMs
if ($null -eq $EndpointOffsetMs) {
    $readings = @()
    foreach ($name in 'clock-offset.json', 'clock-offset-after.json') {
        $reading = Read-Json $name
        if ($reading -and $null -ne (Get-LabProp $reading 'offsetMs')) { $readings += $reading }
    }
    $best = Get-LabFirst (@($readings | Sort-Object { [double](Get-LabProp $_ 'delayMs') }))
    if ($best) {
        $EndpointOffsetMs = [double](Get-LabProp $best 'offsetMs')
        $endpointUncertainty = [math]::Abs([double](Get-LabProp $best 'delayMs')) / 2
    } else {
        $verdict.notes += "no SNTP reading of the endpoint's clock: -ClockToleranceMs ($ClockToleranceMs) counted"
    }
} else {
    $endpointUncertainty = 0
}
$serverUncertainty = 0
if ($null -eq $ServerOffsetMs) { $serverUncertainty = $ClockToleranceMs; $verdict.notes += "no -ServerOffsetMs: -ClockToleranceMs ($ClockToleranceMs) counted for S" }
$theta = 0.0
if ($null -ne $EndpointOffsetMs) { $theta = [double]$EndpointOffsetMs }
$thetaS = 0.0
if ($null -ne $ServerOffsetMs) { $thetaS = [double]$ServerOffsetMs }
$verdict.clocks = [ordered]@{ endpointOffsetMs = $EndpointOffsetMs; serverOffsetMs = $ServerOffsetMs; uncertaintyMs = $endpointUncertainty + $serverUncertainty; convention = 'offset = the time server minus the machine; a time plus its offset is on the time server''s clock' }

function Move-ToDc {
    param($Time, [double]$OffsetMs)
    if ($null -eq $Time) { return $null }
    return ([DateTime]$Time).AddMilliseconds($OffsetMs)
}
$hbDc = Move-ToDc (Get-LabProp $firstAccepted 'Time') $thetaS
$m1 = Get-Seconds $hbDc (Move-ToDc $configure $theta)
$m2 = Get-Seconds $hbDc (Move-ToDc (Get-LabProp $starting 'Time') $theta)
$m3 = Get-Seconds (Get-LabProp $beat 'Time') (Get-LabProp $starting 'Time')
$uncertainty = ($endpointUncertainty + $serverUncertainty) / 1000
$verdict.measures = [ordered]@{ M1_seconds = $m1; M2_seconds = $m2; M3_seconds_endpoint_clock = $m3; uncertainty_seconds = [math]::Round($uncertainty, 3) }
if ($null -ne $m1 -and ($m1 + $uncertainty) -le 60) { $verdict.verdict = 'PASS' }
elseif ($null -ne $m2 -and ($m2 - $uncertainty) -gt 60) { $verdict.verdict = 'FAIL' }
else { $verdict.verdict = 'INCONCLUSIVE' }

$beatTime = Get-LabProp $beat 'Time'
$verdict.checks.captureBeforeFirstHeartbeat = ($null -ne $beatTime -and $null -ne $etw -and $null -ne $logon -and $etw.Time -le $beatTime -and $logon.Time -le $beatTime)
$verdict.checks.enrollmentLinesEndpoint = $enrolled.Count
$verdict.checks.enrollSucceededServer = $enrollS.Count
$verdict.checks.agentsListedForHost = 'not read'
if ($ServerEvaluation) {
    $count = [regex]::Match([System.IO.File]::ReadAllText($ServerEvaluation), 'agents_for_host=(\d+)')
    if ($count.Success) { $verdict.checks.agentsListedForHost = [int]$count.Groups[1].Value } else { $verdict.notes += "no agents_for_host= in $ServerEvaluation" }
} else {
    $verdict.notes += 'no -ServerEvaluation: the agents S lists for the host are not read'
}
$identity = Read-JsonLike -Folder 'system' -Filter 'identity-*.json'
$custody = 'not read'
if ($identity) {
    $custody = 'SY alone'
    foreach ($item in @(Get-LabProp $identity 'items')) {
        $path = Get-LabProp $item 'path'
        if (-not (Get-LabProp $item 'exists')) { continue }
        if ($path -like '*\identity' -or $path -like '*\identity\*') {
            $sddl = Get-LabProp $item 'sddl'
            $others = @(Get-LabSddlTrustees $sddl | Where-Object { $_ -ne 'SY' })
            if ((Get-LabSddlOwner $sddl) -ne 'SY' -or $others.Count -gt 0) { $custody = "not SYSTEM's alone: $path $sddl" }
        }
    }
}
$verdict.checks.identityCustody = $custody
foreach ($name in 'session-before', 'session-after') {
    $session = Read-Json "$name.json"
    $verdict.checks[$name] = if ($session) { '{0}; explorer {1}' -f (Get-LabProp $session 'consoleUser'), @(Get-LabProp $session 'explorerOwnerSids').Count } else { 'not read' }
}

$json = ConvertTo-Json -InputObject $verdict -Depth 6
Write-Host ([string]::Format($script:CgInvariant, 'E3 {0}: M1 {1} s, M2 {2} s, M3 {3} s (endpoint clock), uncertainty {4} s; setup exit {5}; enrollments {6} on the endpoint, {7} on S; agents S lists for the host {8}; identity {9}', $verdict.verdict, $m1, $m2, $m3, [math]::Round($uncertainty, 3), $verdict.checks.setupExitCode, $enrolled.Count, $enrollS.Count, $verdict.checks.agentsListedForHost, $custody))
foreach ($note in $verdict.notes) { Write-Host "note: $note" }
if ($Out) {
    [System.IO.File]::WriteAllText($Out, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "written: $Out"
} else {
    Write-Output $json
}
exit 0
