# E5: crash recovery (docs/product/validation-plan.md:590-604; install_ac_008, SPEC-024 :340, and
# its Operational section 3, :244-252), on V-10 and V-2019, each step from a checkpoint of an
# enrolled, reporting endpoint, and its kills, reset, stop and revoked steps on PE, enrolled and
# reporting, in the lab of 2026-12-20 (validation-plan.md:121, P6 :166-167), in an elevated Windows
# PowerShell:
#
#   -Step kills     the service's process killed with taskkill /F, -Kills times (3), each once the
#                   service runs again: the restarts are expected 60, 120 and 300 s after each
#                   kill (the failure actions, install.md :712, :793). Each delay is read from
#                   CIM, polled each second, from the kill to the service running with a new
#                   process; System entries 7031 are saved.
#   -Step reset     the reset period: one kill, at least a day (86400 s) after the last failure
#                   7031 records, its restart expected after 60 s again.
#   -Step stop      a deliberate stop (sc.exe stop): not restarted over -ObserveSeconds (330, past
#                   the longest delay), Win32 exit code 0, no agent ETW session left, and a second
#                   start that succeeds (install_ac_007's normal stop, :339).
#   -Step config    a configuration the agent refuses: [heartbeat] interval_seconds = 0 written
#                   into agent.toml as configuration.md :618-659 writes a change (code 2).
#   -Step identity  an identity it cannot read: identity\ taken by the administrator with
#                   takeown, which install.md :798 says the service refuses (code 5).
#   -Step anchor    a trust anchor that does not match: server-ca.pem's text replaced, in place,
#                   by another CA's certificate, the parameter file's otherCaSource (code 6).
#   -Step revoked   the agent revoked on the dashboard first (-RevokedOnDashboard): the agent
#                   keeps running and logs the refusals (agent-identity.md :63), no restart, no
#                   enrollment. On PE the revoked agent stays installed until E2's purge removes
#                   it, later in the campaign's order there (validation-plan.md:152-154).
# Each permanent failure is then watched for -ObserveSeconds: it must end without a loop of
# restarts and without a new enrollment, its code as install.md :831-859 gives it. Each step
# records the state before and after (common.ps1's Save-LabState), the service's transitions, the
# Application and System entries and the agent's log over its window, and the identity read as
# SYSTEM before and after. config, identity and anchor leave the endpoint broken on purpose (a
# refused agent.toml, identity\ taken by the administrator, another anchor): the checkpoint's
# revert is the way back, which is why those three steps refuse on PE and DC (P1.6,
# validation-plan.md:858-859), each naming what it would leave broken. kills, reset and stop leave
# the service running again, the SCM's restarts or the step's own start, and revoked leaves a
# revoked agent that keeps running, so PE takes those four (P6, :166-167).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File e5-crash.ps1 -ParameterFile <file>
#     -Step kills|reset|stop|config|identity|anchor|revoked [-Kills 3] [-ObserveSeconds 330]
#     [-RevokedOnDashboard] [-DryRun]
#
# The parameter file gives commit, tree and timeServer; inputsDir for config; otherCaSource for
# anchor.
#
# Roles, per step ($StepRoles below, decided before the first action, under the same guard): kills,
# reset, stop and revoked on V-10, V-11 (in V-10's place, *Licences*), V-2019 and PE; config,
# identity and anchor on V-10, V-11 and V-2019 alone, each from a checkpoint, and never on PE or
# DC (P1.6: they break the machine's state; $StepBreaks names how, and common.ps1's guard refuses
# with it). In the lab of 2026-12-20 those three wait for a disposable machine (debt #204).
# Exit codes: 0 done (each reading is a result), 1 failed, 2 refused before the first action.
[CmdletBinding()]
param(
    [string]$ParameterFile,
    [ValidateSet('kills', 'reset', 'stop', 'config', 'identity', 'anchor', 'revoked')]
    [string]$Step = 'kills',
    [int]$Kills = 3,
    [int]$ObserveSeconds = 330,
    [switch]$RevokedOnDashboard,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

# The roles of each step, and what each step that breaks the endpoint on purpose leaves broken:
# with it, the guard refuses PE and DC and names it (common.ps1's -Breaks). Literals alone, which
# endpoint.test.mjs reads with PowerShell's parser.
$StepRoles = @{
    kills    = @('V-10', 'V-11', 'V-2019', 'PE')
    reset    = @('V-10', 'V-11', 'V-2019', 'PE')
    stop     = @('V-10', 'V-11', 'V-2019', 'PE')
    revoked  = @('V-10', 'V-11', 'V-2019', 'PE')
    config   = @('V-10', 'V-11', 'V-2019')
    identity = @('V-10', 'V-11', 'V-2019')
    anchor   = @('V-10', 'V-11', 'V-2019')
}
$StepBreaks = @{
    config   = 'a refused agent.toml'
    identity = 'identity\ taken by the administrator'
    anchor   = 'another CA''s certificate in server-ca.pem'
}

$require = @('commit', 'tree')
if ($Step -eq 'config') { $require += 'inputsDir' }
if ($Step -eq 'anchor') { $require += 'otherCaSource' }
Enter-Lab -Experiment 'e5' -Step $Step -Roles $StepRoles[$Step] -Breaks $StepBreaks[$Step] -ParameterFile $ParameterFile -Require $require -DryRun:$DryRun -Parameters $PSBoundParameters -Usage {
    if ($Step -eq 'revoked' -and -not $RevokedOnDashboard) { 'revoke the agent on the dashboard first (agent-identity.md, Revoking an agent), then pass -RevokedOnDashboard' }
    elseif ($Kills -lt 1) { '-Kills is 1 or more' }
}

$Dir = Get-LabParam 'inputsDir'
$OtherCaSource = Get-LabParam 'otherCaSource'
$TimeServer = Get-LabParam 'timeServer'
$Commit = Get-LabParam 'commit'
$Tree = Get-LabParam 'tree'

$expectedDelays = @(60, 120, 300)
$config = Join-Path $script:CgAgentDir 'agent.toml'
$anchor = Join-Path $script:CgAgentDir 'server-ca.pem'
$identityDir = Join-Path $script:CgAgentDir 'identity'

# The service's transitions over Seconds, polled each second from CIM; the processes it ran
# that are not KnownPid.
function Watch-Service {
    param([int]$Seconds, [string]$Label, [int]$KnownPid = 0)
    if (Test-LabDry) { Write-LabLog "DRY-RUN: watch the service for $Seconds s, each second, recording each change"; return $null }
    $end = [DateTime]::UtcNow.AddSeconds($Seconds)
    $pids = New-Object System.Collections.Generic.List[int]
    $changes = New-Object System.Collections.Generic.List[object]
    $last = $null
    while ([DateTime]::UtcNow -lt $end) {
        $now = Get-LabService
        if ($now.ProcessId -gt 0 -and $now.ProcessId -ne $KnownPid -and -not $pids.Contains($now.ProcessId)) { $pids.Add($now.ProcessId) }
        if ($null -eq $last -or $last.State -ne $now.State -or $last.ProcessId -ne $now.ProcessId) {
            $changes.Add($now)
            Write-LabLog ('service: {0}, pid {1}, exit {2}/{3}' -f $now.State, $now.ProcessId, $now.ExitCode, $now.ServiceSpecificExitCode)
        }
        $last = $now
        Start-Sleep -Seconds 1
    }
    Save-LabJson -Name "service-watch-$Label" -Object $changes.ToArray()
    return [pscustomobject]@{ NewPids = $pids.ToArray(); Last = $last; Changes = $changes.ToArray() }
}

function Read-AgentId {
    param([string]$Label)
    return (Get-LabProp (Get-LabProp (Read-LabIdentity -Label $Label) 'identity') 'agent_id')
}

function Assert-Running {
    if (Test-LabDry) { return }
    $service = Get-LabService
    Add-LabResult -Name 'service before the step' -Observed $service.State -Expected 'Running'
    if ($service.State -ne 'Running') { Exit-Lab -Code 1 -Message 'E5 starts from an enrolled, reporting endpoint: revert its checkpoint (on PE, start the service)' }
}

# Kills the service's process and returns the seconds until the service runs a new one.
function Invoke-Kill {
    param([int]$Index, [int]$Expected)
    if (Test-LabDry) {
        Write-LabLog "DRY-RUN: kill $Index`: taskkill /F /PID <the service's process>, then poll each second until the service runs a new process (expected after about $Expected s)"
        return
    }
    [void](Wait-LabCondition -Describe 'the service runs' -TimeoutSeconds 600 -Condition { (Get-LabService).State -eq 'Running' })
    $before = Get-LabService
    $killedAt = [DateTime]::UtcNow
    $kill = Invoke-LabNative -Name "taskkill-$Index" -FilePath 'taskkill.exe' -Arguments "/F /PID $($before.ProcessId)"
    if ($kill.ExitCode -ne 0) {
        # taskkill refused: the same kill through SeDebugPrivilege, recorded as such.
        Write-LabLog "taskkill exit $($kill.ExitCode): Stop-Process with SeDebugPrivilege instead"
        Initialize-LabNative
        Add-LabResult -Name 'SeDebugPrivilege enabled (Win32)' -Observed ([CgLab.Native]::EnablePrivilege('SeDebugPrivilege')) -Expected 0
        $killedAt = [DateTime]::UtcNow
        Stop-Process -Id $before.ProcessId -Force
    }
    $back = Wait-LabCondition -Describe "the service runs a process other than $($before.ProcessId)" -TimeoutSeconds ($Expected + 180) -IntervalSeconds 1 -Condition {
        $now = Get-LabService
        $now.State -eq 'Running' -and $now.ProcessId -gt 0 -and $now.ProcessId -ne $before.ProcessId
    }
    $delay = $null
    if ($null -ne $back) { $delay = [math]::Round(([DateTime]::UtcNow - $killedAt).TotalSeconds, 1) }
    Add-LabResult -Name "kill $Index`: seconds to a running restart" -Observed $delay -Note "expected about $Expected s; pid $($before.ProcessId) killed at $(Format-LabUtc $killedAt)"
    Add-LabResult -Name "kill $Index`: restart within $Expected to $($Expected + 30) s" -Observed ($null -ne $delay -and $delay -ge ($Expected - 2) -and $delay -le ($Expected + 30)) -Expected $true
}

# Starts the service on a state it must refuse, and watches it: stopped with the code expected,
# not restarted, nothing enrolled.
# The service control manager's entries for the agent's service alone: 7031 and 7034 name the
# service in their first insertion string, by its display name; any other service's crash on the
# machine (PE has no checkpoint, so it runs whatever its owner installed) neither counts nor
# delays the reset period's reading.
function Get-AgentScmEvents {
    param([int[]]$Id, $SinceUtc)
    $set = Get-LabEvents -LogName 'System' -ProviderName 'Service Control Manager' -Id $Id -SinceUtc $SinceUtc
    $names = @($script:CgService)
    try { $names += (Get-Service -Name $script:CgService -ErrorAction Stop).DisplayName } catch { }
    $set.events = @(@($set.events) | Where-Object { $names -contains @($_.properties)[0] })
    $set.filter = "$($set.filter), the agent's service ($($names -join ' / ')) alone"
    return $set
}

function Watch-PermanentFailure {
    param([int]$Code, [string]$Name, [string]$KnownId)
    $since = [DateTime]::UtcNow
    [void](Invoke-LabNative -Name "sc-start-$Name" -FilePath 'sc.exe' -Arguments "start $($script:CgService)")
    $stopped = Wait-LabCondition -Describe 'the service stops' -TimeoutSeconds 180 -Condition { $s = Get-LabService; $s.State -eq 'Stopped' }
    $watch = Watch-Service -Seconds $ObserveSeconds -Label $Name
    if (Test-LabDry) { Add-LabResult -Name "$Name service-specific code" -Expected $Code; return }
    $service = Get-LabService
    Add-LabResult -Name "$Name service stopped with Win32 1066 and its own code" -Observed ('{0},{1},{2}' -f $service.State, $service.ExitCode, $service.ServiceSpecificExitCode) -Expected "Stopped,1066,$Code" -Note "stopped after $stopped s"
    Add-LabResult -Name "$Name processes started after the stop, over $ObserveSeconds s (a loop of restarts)" -Observed @($watch.NewPids).Count -Expected 0 -Note "pids $(@($watch.NewPids) -join ',')"
    $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1002 -SinceUtc $since
    Save-LabJson -Name "events-1002-$Name" -Object $events
    Add-LabResult -Name "$Name entry 1002" -Observed (Get-LabProp (Get-LabLast @($events.events)) 'message')
    $scm = Get-AgentScmEvents -Id 7031, 7034 -SinceUtc $since
    Add-LabResult -Name "$Name SCM crash entries 7031/7034 since the start" -Observed @($scm.events).Count -Expected 0
    $lines = Read-LabAgentLog -SinceUtc $since -Label "agent-log-$Name"
    $enrolling = @($lines | Where-Object { $_.Message -eq 'enrollment starting' -or $_.Message -eq 'keypair generated' -or $_.Message -eq 'enrollment request sent' })
    Add-LabResult -Name "$Name enrollment lines since the start" -Observed $enrolling.Count -Expected 0
    Add-LabResult -Name "$Name identity unchanged (agent_id read as SYSTEM)" -Observed (Test-LabSame (Read-AgentId -Label "after-$Name") $KnownId) -Expected $true -Note "before $KnownId"
}

# configuration.md :618-659 (common.ps1's Set-LabAgentConfig): [heartbeat] interval_seconds = 0
# appended. Where agent.toml already has a [heartbeat] table, the second one is itself invalid
# TOML; either is code 2 (install.md :839).
function Set-RefusedConfiguration {
    $original = Set-LabAgentConfig -Dir $Dir -Describe 'interval_seconds = 0' -Edit { param($text) $text.TrimEnd() + "`n`n[heartbeat]`ninterval_seconds = 0`n" }
    if ($null -ne $original) {
        Add-LabResult -Name 'agent.toml had a [heartbeat] table before' -Observed ($original -match '(?m)^\[heartbeat\]')
    }
}

try {
    Save-LabMachine -TimeServer $TimeServer
    Save-LabBuild -Commit $Commit -Tree $Tree -Files @()
    $since = [DateTime]::UtcNow
    switch ($Step) {
        'kills' {
            Assert-Running
            [void](Save-LabState -Label 'before' -SinceUtc $since.AddMinutes(-10))
            for ($i = 1; $i -le $Kills; $i++) {
                $expected = $expectedDelays[[math]::Min($i, $expectedDelays.Count) - 1]
                Invoke-Kill -Index $i -Expected $expected
            }
            if (-not (Test-LabDry)) {
                $scm = Get-AgentScmEvents -Id 7031 -SinceUtc $since
                Save-LabJson -Name 'events-7031' -Object $scm
                Add-LabResult -Name 'SCM entries 7031 (terminated unexpectedly, corrective action taken)' -Observed @($scm.events).Count -Expected $Kills
            }
            [void](Save-LabState -Label 'after' -SinceUtc $since)
        }
        'reset' {
            Assert-Running
            if (-not (Test-LabDry)) {
                $scm = Get-AgentScmEvents -Id 7031, 7034 -SinceUtc ([DateTime]::UtcNow.AddDays(-30))
                $last = Get-LabLast @($scm.events)
                $lastTime = ConvertFrom-LabUtc (Get-LabProp $last 'timeUtc')
                if ($lastTime -and ([DateTime]::UtcNow - $lastTime).TotalSeconds -lt 86400) {
                    Exit-Lab -Code 1 -Message "the last failure was at $(Format-LabUtc $lastTime): the reset period, 86400 s, has not passed"
                }
                Add-LabResult -Name 'last failure before the reset reading' -Observed (Format-LabUtc $lastTime)
            }
            Invoke-Kill -Index 1 -Expected 60
            [void](Save-LabState -Label 'after' -SinceUtc $since)
        }
        'stop' {
            Assert-Running
            $before = $null
            if (-not (Test-LabDry)) { $before = Get-LabService }
            $took = Stop-LabService
            if (-not (Test-LabDry)) {
                $service = Get-LabService
                Add-LabResult -Name 'deliberate stop: state and Win32 exit code' -Observed ('{0},{1}' -f $service.State, $service.ExitCode) -Expected 'Stopped,0' -Note "stopped after $took s"
            }
            $watch = Watch-Service -Seconds $ObserveSeconds -Label 'after-stop' -KnownPid $(if ($before) { $before.ProcessId } else { 0 })
            if ($watch) { Add-LabResult -Name "deliberate stop: processes started over $ObserveSeconds s" -Observed @($watch.NewPids).Count -Expected 0 }
            if (-not (Test-LabDry)) {
                $etw = Test-LabEtwSession
                foreach ($session in $script:CgSession) {
                    Add-LabResult -Name "no agent ETW session $session after the normal stop (logman exit nonzero)" -Observed ($etw[$session]['logmanExit'] -ne 0) -Expected $true -Note "logman exit $($etw[$session]['logmanExit']); Get-EtwTraceSession $($etw[$session]['getEtwTraceSession'])"
                }
                $events = Get-LabEvents -LogName 'Application' -ProviderName $script:CgService -Id 1001, 1003 -SinceUtc $since
                Save-LabJson -Name 'events-stop' -Object $events
                Add-LabResult -Name 'deliberate stop: entry' -Observed (Get-LabProp (Get-LabLast @($events.events)) 'id') -Expected 1001
            }
            $started = Start-LabService
            if (-not (Test-LabDry)) { Add-LabResult -Name 'a second start succeeds' -Observed ((Get-LabService).State) -Expected 'Running' -Note "after $started s" }
            [void](Save-LabState -Label 'after' -SinceUtc $since)
        }
        'config' {
            Assert-Running
            $known = $null
            if (-not (Test-LabDry)) { $known = Read-AgentId -Label 'before' }
            Set-RefusedConfiguration
            Watch-PermanentFailure -Code 2 -Name 'config' -KnownId $known
            Add-LabNote -Text 'agent.toml is left refused on purpose: revert the checkpoint before the next step'
        }
        'identity' {
            Assert-Running
            $known = $null
            if (-not (Test-LabDry)) { $known = Read-AgentId -Label 'before' }
            [void](Stop-LabService)
            $take = Invoke-LabNative -Name 'takeown-identity' -FilePath 'takeown.exe' -Arguments "/F `"$identityDir`""
            if ($take) { Add-LabResult -Name 'takeown of identity\ exit code' -Observed $take.ExitCode -Expected 0 }
            Watch-PermanentFailure -Code 5 -Name 'identity' -KnownId $known
            Add-LabNote -Text 'identity\ is left taken by the administrator on purpose: revert the checkpoint before the next step'
        }
        'anchor' {
            Assert-Running
            $known = $null
            if (-not (Test-LabDry)) { $known = Read-AgentId -Label 'before' }
            [void](Stop-LabService)
            Invoke-LabAction -Describe "write $OtherCaSource's text into $anchor in place (its owner and DACL kept)" -Action {
                $other = [System.IO.File]::ReadAllText($OtherCaSource)
                if ($other -notmatch '-----BEGIN CERTIFICATE-----') { Exit-Lab -Code 1 -Message "$OtherCaSource holds no PEM certificate" }
                [System.IO.File]::WriteAllText($anchor, $other)
                Add-LabResult -Name 'server-ca.pem replaced in place' -Observed (Get-LabSha256 -Path $anchor)
            }
            Watch-PermanentFailure -Code 6 -Name 'anchor' -KnownId $known
            Add-LabNote -Text 'server-ca.pem is left replaced on purpose: revert the checkpoint before the next step'
        }
        'revoked' {
            Assert-Running
            Add-LabNote -Text 'the operator revoked the agent on the dashboard before this step'
            $before = $null
            $known = $null
            if (-not (Test-LabDry)) { $before = Get-LabService; $known = Read-AgentId -Label 'before' }
            $watch = Watch-Service -Seconds $ObserveSeconds -Label 'revoked' -KnownPid $(if ($before) { $before.ProcessId } else { 0 })
            if (-not (Test-LabDry)) {
                $service = Get-LabService
                Add-LabResult -Name 'revoked: the service runs the same process' -Observed ('{0},{1}' -f $service.State, ($service.ProcessId -eq $before.ProcessId)) -Expected 'Running,True'
                Add-LabResult -Name 'revoked: processes started' -Observed @($watch.NewPids).Count -Expected 0
                $lines = Read-LabAgentLog -SinceUtc $since -Label 'agent-log-revoked'
                $refused = @(Select-LabAgentLine -Lines $lines -Message 'signed envelope rejected by server' | Where-Object { "$(Get-LabField $_ 'response_status')" -eq '403' })
                Add-LabResult -Name 'revoked: refusals logged with 403' -Observed ($refused.Count -gt 0) -Expected $true -Note "$($refused.Count) lines"
                $enrolling = @($lines | Where-Object { $_.Message -eq 'enrollment starting' -or $_.Message -eq 'keypair generated' })
                Add-LabResult -Name 'revoked: enrollment lines' -Observed $enrolling.Count -Expected 0
                Add-LabResult -Name 'revoked: identity unchanged' -Observed (Test-LabSame (Read-AgentId -Label 'after-revoked') $known) -Expected $true
            }
            [void](Save-LabState -Label 'after' -SinceUtc $since)
        }
    }
    Exit-Lab -Code 0
} catch {
    Write-LabLog "failed: $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"
    Exit-Lab -Code 1
}
