# E4: the setup with a real elevation prompt (docs/product/validation-plan.md, E4; SPEC-024's
# isolated-machine readings, :2645-2672), its readings on the endpoint. On PE and V-2019, from an
# administrator's desktop, the setup downloaded with the Mark of the Web (the parameter file's
# downloadedSetup). What only the eye reads (SmartScreen's prompt, the dialog above the setup's
# window and whether it takes the keyboard, the display at 100 %, 150 % and 200 %) goes in with
# -Step note; the keys typed into the dialog are P3's observer's
# (agent/cg-setup/examples/lab_key_observer.rs), with a string of the lab's own, never a token.
#
#   -Step motw     unelevated: the downloaded setup's SHA-256 against setupSha256 and its
#                  Zone.Identifier stream (ZoneId=3 for a download from the internet zone).
#   -Step run      unelevated, in the administrator's desktop session: the setup started with its
#                  window and no argument, as a client starts it, by the operator in File Explorer
#                  (-Launch operator, the default, which SmartScreen meets as a client's start) or
#                  by this script (-Launch script, Start-Process, ShellExecute's own path). It
#                  waits for the setup's process, records its start, end and exit code against the
#                  -Scenario's (install 0; decline-elevation 1602, install.md :519, or 1223,
#                  SPEC-024 :2381, which differ and which the reading decides; cancel-dialog 22;
#                  close-window 1602, install.md :502; cancel-preflight recorded), and each second
#                  the setup's and cg-setup's processes, their start and the last second each was
#                  seen: the unelevated start's duration while the dialog waits (:2645-2646).
#                  Burn's logs the run wrote in %TEMP% are copied. The token is typed into the
#                  dialog by the operator: this script never holds it.
#   -Step collect  elevated, after the run: the run's folder (-RunEvidence) copied in, the machine
#                  and its clock's offset, the agent's log since the run's start (agent-log.jsonl),
#                  the identity read as SYSTEM, the service and the events, so that
#                  e3-evaluate.ps1 times the wizard's first heartbeat as it times E3's (:1703-1705).
#   -Step note     the operator's reading (-Text).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e4-wizard.ps1 -ParameterFile <file>
#     -Step motw|run|collect|note [-Scenario <scenario>] [-Launch operator|script]
#     [-StartWaitSeconds 300] [-RunEvidence <the run step's folder>] [-Text <text>] [-DryRun]
#
# The parameter file gives downloadedSetup and setupSha256, and commit, tree and timeServer for
# collect. motw and run write under %TEMP%\cg-evidence (the unelevated user's); collect and note
# under evidenceRoot.
#
# Roles: PE and V-2019.
# Exit codes: 0 done (each reading is a result), 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('motw', 'run', 'collect', 'note')]
    [string]$Step = 'motw',
    [ValidateSet('install', 'decline-elevation', 'cancel-preflight', 'cancel-dialog', 'close-window')]
    [string]$Scenario = 'install',
    [ValidateSet('operator', 'script')]
    [string]$Launch = 'operator',
    [int]$StartWaitSeconds = 300,
    [int]$RunTimeoutMinutes = 30,
    [string]$RunEvidence,
    [string]$Text,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$unelevated = ($Step -eq 'motw' -or $Step -eq 'run')
$require = switch ($Step) {
    'motw' { @('downloadedSetup', 'setupSha256') }
    'run' { @('downloadedSetup') }
    'collect' { @('commit', 'tree') }
    default { @() }
}
$label = $Step
if ($Step -eq 'run') { $label = "run-$Scenario" }
Enter-Lab -Experiment 'e4' -Step $label -Roles 'PE', 'V-2019' -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -AllowUnelevated:$unelevated -UserRoot:$unelevated -Parameters $PSBoundParameters -Usage {
    if ($script:Step -eq 'collect' -and -not ($RunEvidence -and [System.IO.File]::Exists((Join-Path $RunEvidence 'setup-e4.json')))) { '-RunEvidence is the run step''s folder, which holds setup-e4.json' }
    elseif ($script:Step -eq 'note' -and -not $Text) { '-Text is the operator''s reading' }
}

$Downloaded = Get-LabParam 'downloadedSetup'
$SetupSha256 = Get-LabParam 'setupSha256'

function Invoke-Motw {
    if ($script:Lab.Token.IsElevatedAdmin) { Add-LabNote -Text 'this token is elevated; the reading is the same' }
    if (Test-LabDry) { Write-LabLog "DRY-RUN: read $Downloaded's SHA-256 and its Zone.Identifier stream"; return }
    $actual = Get-LabSha256 -Path $Downloaded
    Add-LabResult -Name 'the downloaded setup''s SHA-256 matches SHA256SUMS' -Observed ($actual -eq $SetupSha256.ToUpperInvariant()) -Expected $true -Note $actual
    # Every stream of the file, the short ones with their text: Edge wrote no Zone.Identifier in the
    # lab of 2026-12-20, only a stream named SmartScreen.
    $streams = @(Get-Item -LiteralPath $Downloaded -Stream * | ForEach-Object { [ordered]@{ name = $_.Stream; length = $_.Length } })
    Save-LabJson -Name 'streams' -Object $streams
    $names = @($streams | ForEach-Object { $_['name'] } | Where-Object { $_ -ne ':$DATA' })
    Add-LabResult -Name 'the downloaded setup''s streams beside its data' -Observed ($names -join ',')
    $zone = @()
    foreach ($stream in $streams) {
        if ('Zone.Identifier', 'SmartScreen' -notcontains $stream['name'] -or $stream['length'] -gt 65536) { continue }
        try { $text = @(Get-Content -LiteralPath $Downloaded -Stream $stream['name'] -ErrorAction Stop) } catch { Add-LabNote -Text "the stream $($stream['name']) could not be read: $($_.Exception.Message)"; continue }
        if ($stream['name'] -eq 'Zone.Identifier') { $zone = $text } else { Save-LabText -Name 'smartscreen-stream.txt' -Lines $text }
    }
    Save-LabText -Name 'zone-identifier.txt' -Lines $zone
    $id = Get-LabFirst (@($zone | Where-Object { $_ -match '^ZoneId=(\d+)' } | ForEach-Object { [int]($_ -replace '^ZoneId=', '') }))
    Add-LabResult -Name 'Mark of the Web: ZoneId' -Observed $id -Expected 3 -Note 'the Zone.Identifier stream, saved as zone-identifier.txt'
}

# The setup's and cg-setup's processes, polled each second until the setup's process ends.
function Watch-SetupRun {
    param($Process, [DateTime]$Start)
    $name = [System.IO.Path]::GetFileName($Downloaded)
    $seen = @{}
    $deadline = $Start.AddMinutes($RunTimeoutMinutes)
    while (-not $Process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        $now = [DateTime]::UtcNow
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process | Where-Object { $_.Name -eq $name -or $_.Name -eq 'cg-setup.exe' })) {
            $id = [int]$p.ProcessId
            if (-not $seen.ContainsKey($id)) {
                $seen[$id] = [ordered]@{ pid = $id; name = $p.Name; parent = [int]$p.ParentProcessId; createdUtc = Format-LabUtc $p.CreationDate; firstSeenUtc = Format-LabUtc $now; lastSeenUtc = $null }
            }
            $seen[$id]['lastSeenUtc'] = Format-LabUtc $now
        }
        Start-Sleep -Seconds 1
    }
    return @($seen.Values)
}

function Invoke-Run {
    $name = [System.IO.Path]::GetFileName($Downloaded)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: $(if ($Launch -eq 'script') { "Start-Process $Downloaded, no argument" } else { "wait up to $StartWaitSeconds s for the operator to start $name in File Explorer" }); then poll each second for $name's and cg-setup.exe's processes until the setup ends; record its exit code against the scenario $Scenario; copy Burn's logs from %TEMP%"
        return
    }
    $start = [DateTime]::UtcNow
    $process = $null
    if ($Launch -eq 'script') {
        $process = Start-Process -FilePath $Downloaded -PassThru
        $null = $process.Handle
    } else {
        Write-LabLog "start $Downloaded now, from File Explorer, as a client does (within $StartWaitSeconds s)"
        $deadline = $start.AddSeconds($StartWaitSeconds)
        while ($null -eq $process -and [DateTime]::UtcNow -lt $deadline) {
            foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='$name'")) {
                if ($p.ExecutablePath -and [string]::Equals($p.ExecutablePath, $Downloaded, [StringComparison]::OrdinalIgnoreCase) -and $p.CreationDate.ToUniversalTime() -ge $start.AddSeconds(-1)) {
                    try { $process = Get-Process -Id ([int]$p.ProcessId); $null = $process.Handle } catch { $process = $null }
                    if ($process) { break }
                }
            }
            if ($null -eq $process) { Start-Sleep -Milliseconds 100 }
        }
        if ($null -eq $process) { Exit-Lab -Code 1 -Message "no process of $Downloaded started within $StartWaitSeconds s" }
    }
    Write-LabLog "the setup's process: $($process.Id)"
    $timeline = Watch-SetupRun -Process $process -Start $start
    if (-not $process.HasExited) { Exit-Lab -Code 1 -Message "the setup still runs after $RunTimeoutMinutes minutes" }
    $process.WaitForExit()
    $end = [DateTime]::UtcNow
    $code = $process.ExitCode
    Save-LabJson -Name 'process-timeline' -Object $timeline
    $logs = @(Get-ChildItem -LiteralPath $env:TEMP -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'CyberGuard*' -and $_.LastWriteTimeUtc -ge $start.AddSeconds(-5) })
    $copied = Copy-LabSetupLogs -Files $logs -Secret $null
    $lines = @()
    foreach ($copy in $copied) { $lines += @(Get-LabBurnLines -Path (Join-Path (Join-Path $script:Lab.Evidence 'burn') $copy)) }
    foreach ($line in $lines) { Write-LabLog "burn: $line" }
    Save-LabJson -Name 'setup-e4' -Object ([ordered]@{
            scenario  = $Scenario
            launch    = $Launch
            setup     = $Downloaded
            pid       = $process.Id
            startUtc  = Format-LabUtc $start
            endUtc    = Format-LabUtc $end
            exitCode  = $code
            hex       = ConvertTo-LabHex -Code $code
            burnLogs  = $copied
            burnLines = $lines
        })
    $expected = switch ($Scenario) {
        'install' { @(0) }
        'decline-elevation' { @(1602, 1223) }
        'cancel-dialog' { @(22) }
        'close-window' { @(1602) }
        default { $null }
    }
    if ($null -ne $expected) {
        Add-LabResult -Name "$Scenario exit code" -Observed $code -Expected $expected -Note (ConvertTo-LabHex -Code $code)
    } else {
        Add-LabResult -Name "$Scenario exit code" -Observed $code -Note (ConvertTo-LabHex -Code $code)
    }
    $elevated = @($timeline | Where-Object { $_['name'] -eq 'cg-setup.exe' })
    # 1602 is also what a setup closed before its elevation gives: whether cg-setup.exe, which asks
    # for the data, was seen tells one from the other. The preflight may end between two polls.
    switch ($Scenario) {
        'decline-elevation' { Add-LabResult -Name "$Scenario cg-setup.exe seen" -Observed ($elevated.Count -gt 0) -Expected $false }
        { $_ -eq 'cancel-dialog' -or $_ -eq 'close-window' } { Add-LabResult -Name "$Scenario cg-setup.exe seen" -Observed ($elevated.Count -gt 0) -Expected $true -Note 'the dialog was not reached without it: the run is not this scenario' }
        default { Add-LabResult -Name "$Scenario cg-setup.exe seen" -Observed ($elevated.Count -gt 0) }
    }
    foreach ($entry in $elevated) {
        $first = ConvertFrom-LabUtc $entry['firstSeenUtc']
        $last = ConvertFrom-LabUtc $entry['lastSeenUtc']
        Add-LabResult -Name "cg-setup.exe $($entry['pid']) seen for, s" -Observed ([math]::Round(($last - $first).TotalSeconds, 0)) -Note "created $($entry['createdUtc']); the setup ended $(Format-LabUtc $end)"
    }
    Write-LabLog "the run's folder, for -Step collect -RunEvidence: $($script:Lab.Evidence)"
}

function Invoke-Collect {
    Save-LabMachine -TimeServer (Get-LabParam 'timeServer')
    Save-LabBuild -Commit (Get-LabParam 'commit') -Tree (Get-LabParam 'tree') -Files @($Downloaded)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: copy $RunEvidence's records and burn\ into the evidence; read the agent's log since the run's start, the identity as SYSTEM, the service and the events"
        return
    }
    foreach ($name in 'setup-e4.json', 'process-timeline.json', 'run.json', 'results.jsonl', 'run.log') {
        $source = Join-Path $RunEvidence $name
        if ([System.IO.File]::Exists($source)) { Copy-Item -LiteralPath $source -Destination (Join-Path $script:Lab.Evidence ("run-$name" -replace '^run-setup-e4', 'setup-e4')) }
    }
    $burn = Join-Path $RunEvidence 'burn'
    if ([System.IO.Directory]::Exists($burn)) {
        $folder = Join-Path $script:Lab.Evidence 'burn'
        [void][System.IO.Directory]::CreateDirectory($folder)
        foreach ($file in @(Get-ChildItem -LiteralPath $burn -Filter '*.log')) { Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $folder $file.Name) }
    }
    $run = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path $RunEvidence 'setup-e4.json')))
    $since = ConvertFrom-LabUtc (Get-LabProp $run 'startUtc')
    $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log'
    Add-LabResult -Name 'enrollment response lines since the run' -Observed @(Select-LabAgentLine -Lines $lines -Message 'enrollment response received').Count -Note "scenario $(Get-LabProp $run 'scenario'): one for install, none otherwise"
    $reading = Read-LabIdentity -Label 'e4'
    Add-LabCustodyResults -Reading $reading -Label 'e4'
    [void](Save-LabServiceRecord -Label 'e4')
    [void](Save-LabEvents -Label 'e4' -SinceUtc $since.AddMinutes(-5))
    Write-LabLog "e3-evaluate.ps1 -Evidence $($script:Lab.Evidence) times the wizard's first heartbeat"
}

try {
    switch ($Step) {
        'motw' { Invoke-Motw }
        'run' { Invoke-Run }
        'collect' { Invoke-Collect }
        'note' { Add-LabNote -Text $Text }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
